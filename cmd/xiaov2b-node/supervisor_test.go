package main

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"xiaov2b-node/internal/audit"
	"xiaov2b-node/internal/config"
	"xiaov2b-node/internal/dns"
	"xiaov2b-node/internal/node"
	"xiaov2b-node/internal/outbound"
)

type fakeManagedNode struct {
	mu       sync.Mutex
	failLeft int
	delay    time.Duration
	summary  string
	started  atomic.Bool
	stopped  atomic.Bool
	attempts atomic.Int32
}

func (f *fakeManagedNode) Start(ctx context.Context) error {
	f.attempts.Add(1)
	if f.delay > 0 {
		t := time.NewTimer(f.delay)
		select {
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-t.C:
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failLeft > 0 {
		f.failLeft--
		return errors.New("address already in use")
	}
	f.started.Store(true)
	return nil
}

func (f *fakeManagedNode) Stop() {
	f.stopped.Store(true)
}

func (f *fakeManagedNode) ListenSummary() string {
	return f.summary
}

type notifyCollector struct {
	mu   sync.Mutex
	msgs []string
	ch   chan string
}

func newNotifyCollector() *notifyCollector {
	return &notifyCollector{ch: make(chan string, 64)}
}

func (nc *notifyCollector) notify(s string) error {
	nc.mu.Lock()
	nc.msgs = append(nc.msgs, s)
	nc.mu.Unlock()
	select {
	case nc.ch <- s:
	default:
	}
	return nil
}

func (nc *notifyCollector) waitFor(t *testing.T, substr string, timeout time.Duration) string {
	t.Helper()
	deadline := time.After(timeout)
	for {
		nc.mu.Lock()
		for _, m := range nc.msgs {
			if strings.Contains(m, substr) {
				nc.mu.Unlock()
				return m
			}
		}
		nc.mu.Unlock()
		select {
		case <-nc.ch:
		case <-deadline:
			nc.mu.Lock()
			got := append([]string(nil), nc.msgs...)
			nc.mu.Unlock()
			t.Fatalf("timed out waiting for sd_notify containing %q; got=%v", substr, got)
		}
	}
}

func TestSupervisorDegradedPartialStartAndBackgroundRecovery(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	n1 := &fakeManagedNode{summary: "127.0.0.1:10001/TCP"}
	n2 := &fakeManagedNode{failLeft: 2, summary: "127.0.0.1:10002/TCP"}
	nc := newNotifyCollector()

	done := make(chan int, 1)
	go func() {
		done <- runSupervisor(ctx, cancel, []managedNode{n1, n2}, []string{"node-1", "node-2"}, supervisorOptions{
			StrictStartup:  false,
			ExtendInterval: 500 * time.Millisecond,
			ExtendStep:     2 * time.Second,
			MaxStartWait:   5 * time.Second,
			RetryBase:      25 * time.Millisecond,
			RetryMax:       50 * time.Millisecond,
		}, nc.notify, slog.Default())
	}()

	// 1. Healthy node stays alive and supervisor publishes READY=1 + degraded status.
	degMsg := nc.waitFor(t, "READY=1\nSTATUS=degraded (1/2 nodes listening; retrying: node-2)", 2*time.Second)
	if !strings.Contains(degMsg, "READY=1") || !n1.started.Load() {
		t.Fatalf("expected degraded READY=1 with node-1 running, got %q", degMsg)
	}

	// 2. Background retry recovers node-2 and transitions STATUS to full ready (2/2).
	nc.waitFor(t, "STATUS=ready (2/2 nodes listening)", 2*time.Second)
	if !n2.started.Load() || n2.attempts.Load() < 3 {
		t.Fatalf("expected node-2 background recovery after >=3 attempts, started=%t attempts=%d", n2.started.Load(), n2.attempts.Load())
	}

	cancel()
	if code := <-done; code != 0 {
		t.Fatalf("expected clean exit code 0, got %d", code)
	}
	if !n1.stopped.Load() || !n2.stopped.Load() {
		t.Fatalf("expected both nodes stopped cleanly on shutdown")
	}
}

func TestSupervisorStrictStartupExitsOnPartialFailure(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	n1 := &fakeManagedNode{summary: "127.0.0.1:10011/TCP"}
	n2 := &fakeManagedNode{failLeft: 10, summary: "127.0.0.1:10012/TCP"}
	nc := newNotifyCollector()

	code := runSupervisor(ctx, cancel, []managedNode{n1, n2}, []string{"node-1", "node-2"}, supervisorOptions{
		StrictStartup:  true,
		ExtendInterval: 500 * time.Millisecond,
		ExtendStep:     2 * time.Second,
		MaxStartWait:   5 * time.Second,
		RetryBase:      25 * time.Millisecond,
		RetryMax:       50 * time.Millisecond,
	}, nc.notify, slog.Default())

	if code != 1 {
		t.Fatalf("strict startup expected exit code 1, got %d", code)
	}
	nc.waitFor(t, "ERRNO=1", time.Second)
	if !n1.stopped.Load() {
		t.Fatalf("expected started node-1 to be cleanly stopped on strict startup failure")
	}
}

func TestSupervisorExtendsTimeoutDuringSlowInit(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	// Simulates slow ACME certificate issuance taking > ExtendInterval (e.g. 50s in production).
	slowNode := &fakeManagedNode{delay: 140 * time.Millisecond, summary: "127.0.0.1:10021/TCP"}
	nc := newNotifyCollector()

	done := make(chan int, 1)
	go func() {
		done <- runSupervisor(ctx, cancel, []managedNode{slowNode}, []string{"slow-acme"}, supervisorOptions{
			ExtendInterval: 30 * time.Millisecond,
			ExtendStep:     60 * time.Second,
			MaxStartWait:   2 * time.Second,
		}, nc.notify, slog.Default())
	}()

	nc.waitFor(t, "EXTEND_TIMEOUT_USEC=60000000", 2*time.Second)
	nc.waitFor(t, "READY=1\nSTATUS=ready (1/1 nodes listening)", 2*time.Second)

	cancel()
	if code := <-done; code != 0 {
		t.Fatalf("expected exit 0, got %d", code)
	}
}

func TestSupervisorHardCapExitsWhenZeroNodesReady(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	stuckNode := &fakeManagedNode{delay: 10 * time.Second, summary: "127.0.0.1:10031/TCP"}
	nc := newNotifyCollector()

	code := runSupervisor(ctx, cancel, []managedNode{stuckNode}, []string{"stuck-node"}, supervisorOptions{
		ExtendInterval: 20 * time.Millisecond,
		ExtendStep:     1 * time.Second,
		MaxStartWait:   90 * time.Millisecond,
	}, nc.notify, slog.Default())

	if code != 1 {
		t.Fatalf("expected hard startup timeout to exit 1 when 0 nodes ready, got %d", code)
	}
	nc.waitFor(t, "ERRNO=1", time.Second)
}

func TestSupervisorNoCacheUnreachableNodeDoesNotBlockHealthyNode(t *testing.T) {
	// Free port for healthy Trojan node.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	goodPort := ln.Addr().(*net.TCPAddr).Port
	ln.Close()

	// Closed port for unreachable panel (guaranteed immediate ECONNREFUSED, no local cache).
	deadLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadURL := "http://" + deadLn.Addr().String()
	deadLn.Close()

	panelSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/server/UniProxy/config":
			_ = json.NewEncoder(w).Encode(map[string]any{"server_port": goodPort})
		case "/api/v1/server/UniProxy/user":
			_ = json.NewEncoder(w).Encode(map[string]any{"users": []map[string]any{{"id": 1, "uuid": "u1"}}})
		default:
			_, _ = w.Write([]byte(`{"data":true,"alive":{}}`))
		}
	}))
	defer panelSrv.Close()

	logger := slog.Default()
	dnsR, err := dns.NewRouter(config.DNSConfig{Strategy: "system"}, logger)
	if err != nil {
		t.Fatal(err)
	}
	aud, err := audit.NewDomainMatcher(nil, logger)
	if err != nil {
		t.Fatal(err)
	}
	cr, err := outbound.NewChainRouter(nil, logger)
	if err != nil {
		t.Fatal(err)
	}

	shared := node.SharedDeps{
		Runtime:                config.RuntimeConfig{MaxConns: 256, MaxConnsPerUser: 64, HandshakeTimeout: "5s"},
		CacheDir:               t.TempDir(),
		CacheMaxAge:            time.Hour,
		CertDir:                t.TempDir(),
		DNS:                    dnsR,
		GlobalAuditMatch:       aud,
		ChainRouter:            cr,
		GlobalActiveConns:      &atomic.Int64{},
		PreAuthSem:             make(chan struct{}, 64),
		Sniff:                  true,
		InitialNoCacheAttempts: 2,
		Logger:                 logger,
	}

	nd1, err := node.New(config.NodeConfig{
		Name: "healthy-node", PanelURL: panelSrv.URL, PanelToken: "tok", NodeID: 1,
		NodeType: "trojan", ListenIP: "127.0.0.1", CertMode: "selfsigned", SNI: "localhost",
	}, shared)
	if err != nil {
		t.Fatal(err)
	}
	nd2, err := node.New(config.NodeConfig{
		Name: "nocache-down-node", PanelURL: deadURL, PanelToken: "tok", NodeID: 2,
		NodeType: "trojan", ListenIP: "127.0.0.1", CertMode: "selfsigned", SNI: "localhost",
	}, shared)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	nc := newNotifyCollector()
	done := make(chan int, 1)
	go func() {
		done <- runSupervisor(ctx, cancel, []managedNode{nd1, nd2}, []string{"healthy-node", "nocache-down-node"}, supervisorOptions{
			ExtendInterval: 500 * time.Millisecond,
			ExtendStep:     5 * time.Second,
			MaxStartWait:   10 * time.Second,
			RetryBase:      200 * time.Millisecond,
			RetryMax:       500 * time.Millisecond,
		}, nc.notify, logger)
	}()

	// Must reach degraded READY=1 quickly (NOT stall forever waiting on nocache-down-node!).
	nc.waitFor(t, "READY=1\nSTATUS=degraded (1/2 nodes listening; retrying: nocache-down-node)", 5*time.Second)

	// Healthy node port must remain connectable!
	c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strings.Split(strings.Split(nd1.ListenSummary(), "/")[0], ":")[1]), time.Second)
	if err != nil {
		t.Fatalf("healthy node should remain reachable in degraded mode: %v", err)
	}
	c.Close()

	cancel()
	if code := <-done; code != 0 {
		t.Fatalf("expected clean exit 0, got %d", code)
	}
}

// Regression for v1.1.7 review P1-1: if panel serves ETags on /config and /user and node-2 fails
// initial port bind (EADDRINUSE), background retry MUST clear both ETags so recovery never
// deadlocks on HTTP 304 ErrNotModified once the occupied port is released!
func TestSupervisorBackgroundRetryWithPanelETagRecovers(t *testing.T) {
	ln1, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port1 := ln1.Addr().(*net.TCPAddr).Port
	ln1.Close()

	// Hold port2 occupied during initial startup so node-2 fails bind AFTER fetching ETags!
	busyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port2 := busyLn.Addr().(*net.TCPAddr).Port
	busyClosed := false
	defer func() {
		if !busyClosed {
			busyLn.Close()
		}
	}()

	const cfgETag = `"cfg-v1"`
	const userETag = `"usr-v1"`
	panelSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nodeID := r.URL.Query().Get("node_id")
		switch r.URL.Path {
		case "/api/v1/server/UniProxy/config":
			if r.Header.Get("If-None-Match") == cfgETag {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("ETag", cfgETag)
			p := port1
			if nodeID == "2" {
				p = port2
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"server_port": p})
		case "/api/v1/server/UniProxy/user":
			if r.Header.Get("If-None-Match") == userETag {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("ETag", userETag)
			_ = json.NewEncoder(w).Encode(map[string]any{"users": []map[string]any{{"id": 1, "uuid": "u1"}}})
		default:
			_, _ = w.Write([]byte(`{"data":true,"alive":{}}`))
		}
	}))
	defer panelSrv.Close()

	logger := slog.Default()
	dnsR, _ := dns.NewRouter(config.DNSConfig{Strategy: "system"}, logger)
	aud, _ := audit.NewDomainMatcher(nil, logger)
	cr, _ := outbound.NewChainRouter(nil, logger)
	shared := node.SharedDeps{
		Runtime:                config.RuntimeConfig{MaxConns: 256, MaxConnsPerUser: 64, HandshakeTimeout: "5s"},
		CacheDir:               t.TempDir(),
		CacheMaxAge:            time.Hour,
		CertDir:                t.TempDir(),
		DNS:                    dnsR,
		GlobalAuditMatch:       aud,
		ChainRouter:            cr,
		GlobalActiveConns:      &atomic.Int64{},
		PreAuthSem:             make(chan struct{}, 64),
		Sniff:                  true,
		InitialNoCacheAttempts: 2,
		Logger:                 logger,
	}

	nd1, err := node.New(config.NodeConfig{
		Name: "n1", PanelURL: panelSrv.URL, PanelToken: "tok", NodeID: 1,
		NodeType: "trojan", ListenIP: "127.0.0.1", CertMode: "selfsigned", SNI: "localhost",
	}, shared)
	if err != nil {
		t.Fatal(err)
	}
	nd2, err := node.New(config.NodeConfig{
		Name: "n2", PanelURL: panelSrv.URL, PanelToken: "tok", NodeID: 2,
		NodeType: "trojan", ListenIP: "127.0.0.1", CertMode: "selfsigned", SNI: "localhost",
	}, shared)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	nc := newNotifyCollector()
	done := make(chan int, 1)
	go func() {
		done <- runSupervisor(ctx, cancel, []managedNode{nd1, nd2}, []string{"n1", "n2"}, supervisorOptions{
			ExtendInterval: 500 * time.Millisecond,
			ExtendStep:     5 * time.Second,
			MaxStartWait:   10 * time.Second,
			RetryBase:      50 * time.Millisecond,
			RetryMax:       100 * time.Millisecond,
		}, nc.notify, logger)
	}()

	nc.waitFor(t, "READY=1\nSTATUS=degraded (1/2 nodes listening; retrying: n2)", 5*time.Second)

	// Release occupied port2; n2 MUST reset ETags and recover cleanly to ready (2/2)!
	busyLn.Close()
	busyClosed = true
	nc.waitFor(t, "STATUS=ready (2/2 nodes listening)", 5*time.Second)

	cancel()
	if code := <-done; code != 0 {
		t.Fatalf("expected clean exit 0, got %d", code)
	}
}

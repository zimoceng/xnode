package mieru

import (
	"context"
	"io"
	"log/slog"
	"net"
	"sync"
	"testing"
	"time"

	"xiaov2b-node/internal/config"
	"xiaov2b-node/internal/limiter"
	"xiaov2b-node/internal/panel"
	"xiaov2b-node/internal/protocol"
)

// mockClearingDeadlineConn mimics upstream enfein/mieru Session.Read(), which resets
// its internal read deadline to zero after EVERY Read() return!
type mockClearingDeadlineConn struct {
	net.Conn
	mu     sync.Mutex
	readDL time.Time
}

func (m *mockClearingDeadlineConn) SetReadDeadline(t time.Time) error {
	m.mu.Lock()
	m.readDL = t
	m.mu.Unlock()
	return m.Conn.SetReadDeadline(t)
}

func (m *mockClearingDeadlineConn) Read(p []byte) (int, error) {
	n, err := m.Conn.Read(p)
	// Mimic upstream mieru Session.Read clearing deadline right before returning!
	m.mu.Lock()
	m.readDL = time.Time{}
	m.mu.Unlock()
	_ = m.Conn.SetReadDeadline(time.Time{})
	return n, err
}

// H-5: deadlineStickyConn MUST preserve SetReadDeadline across consecutive Read() calls even when
// underlying mieru Session.Read clears its deadline after returning the first 1-byte chunk!
func TestH5_DeadlineStickyConnSurvivesUnderlyingReset(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	mock := &mockClearingDeadlineConn{Conn: server}
	sticky := &deadlineStickyConn{Conn: mock}

	// Set a 120ms deadline once (just like ReadSniffBuffer / CopyBidiTCP does)
	if err := sticky.SetReadDeadline(time.Now().Add(120 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}

	// Client sends ONLY 1 byte (0x16) and then goes silent forever!
	go func() {
		_, _ = client.Write([]byte{0x16})
	}()

	var b [8]byte
	n, err := sticky.Read(b[:])
	if err != nil || n != 1 || b[0] != 0x16 {
		t.Fatalf("first read failed: n=%d err=%v", n, err)
	}

	// Second Read MUST STILL honor the 120ms deadline instead of hanging forever!
	start := time.Now()
	_, err = sticky.Read(b[:])
	elapsed := time.Since(start)
	if err == nil {
		t.Fatalf("H-5 REGRESSION: expected timeout error on second Read, got nil")
	}
	ne, ok := err.(net.Error)
	if !ok || !ne.Timeout() {
		t.Fatalf("H-5 REGRESSION: expected net.Error timeout, got %v", err)
	}
	if elapsed > time.Second {
		t.Fatalf("H-5 REGRESSION: second Read took too long (%v)", elapsed)
	}
}

// H-4: Close() sets closed=true under opMu so a concurrent/subsequent UpdateConfig cannot spawn a leaked Mux!
func TestH4_UpdateConfigAfterCloseIsNoOp(t *testing.T) {
	srv := New(protocol.Deps{})
	if err := srv.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := srv.UpdateConfig(&panel.NodeConfigResp{ServerPort: 443}); err != nil {
		t.Fatalf("UpdateConfig after Close should cleanly no-op, got: %v", err)
	}
	if srv.ListenSummary() != "" {
		t.Fatalf("expected empty ListenSummary after Close, got %q", srv.ListenSummary())
	}
}

// H-3: After UpdateConfig fails to start newMux (leaving s.mux==nil), a subsequent valid UpdateConfig
// MUST cleanly recover the node instead of permanently bricking it!
func TestH3_UpdateConfigRecoversAfterFailedRestart(t *testing.T) {
	pickFreePort := func() int {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		p := ln.Addr().(*net.TCPAddr).Port
		_ = ln.Close()
		return p
	}
	p1 := pickFreePort()
	// Hold a busy TCP port to force UpdateConfig's newMux.Start() to fail with EADDRINUSE!
	busyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busyLn.Close()
	busyPort := busyLn.Addr().(*net.TCPAddr).Port
	p2 := pickFreePort()

	lim := limiter.NewManager(limiter.Options{MaxConns: 16, MaxConnsPerUser: 8})
	srv := New(protocol.Deps{
		NodeConfig: config.NodeConfig{
			Name:              "mieru-h3-test",
			ListenIP:          "127.0.0.1",
			TransportOverride: "TCP",
			MTU:               1400,
		},
		PanelConfig: &panel.NodeConfigResp{
			ServerPort: panel.FlexInt(p1),
			Transport:  "TCP",
		},
		Limiter:        lim,
		Logger:         slog.New(slog.NewTextHandler(io.Discard, nil)),
		TCPIdleTimeout: 10 * time.Second,
		UDPIdleTimeout: 10 * time.Second,
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := srv.Start(ctx, []panel.User{{ID: 1, UUID: "11111111-2222-3333-4444-555555555555"}}); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer srv.Close()

	origSummary := srv.ListenSummary()

	// 1. Force UpdateConfig to fail on busyPort: MUST return error AND restore previous listener p1!
	if err := srv.UpdateConfig(&panel.NodeConfigResp{ServerPort: panel.FlexInt(busyPort), Transport: "TCP"}); err == nil {
		t.Fatalf("expected UpdateConfig to busy TCP port %d to fail", busyPort)
	}
	if srv.ListenSummary() != origSummary {
		t.Fatalf("P1-2 REGRESSION: expected failed UpdateConfig to restore previous listener %q, got %q", origSummary, srv.ListenSummary())
	}

	// 2. Semantically equivalent traffic_pattern JSON (different whitespace/key order) MUST NOT rebuild Mux!
	_, k1, err := srv.buildTrafficPattern(&panel.NodeConfigResp{
		TrafficPattern: []byte(`{"seed": 42, "tcpFragment": {"enable": true, "maxSleepMs": 5}}`),
	})
	if err != nil {
		t.Fatalf("buildTrafficPattern k1: %v", err)
	}
	_, k2, err := srv.buildTrafficPattern(&panel.NodeConfigResp{
		TrafficPattern: []byte(`{"tcpFragment":{"maxSleepMs":5,"enable":true},"seed":42}`),
	})
	if err != nil {
		t.Fatalf("buildTrafficPattern k2: %v", err)
	}
	if k1 != k2 || k1 == "" {
		t.Fatalf("equivalent traffic_pattern JSON produced different canonical keys: %q vs %q", k1, k2)
	}

	// 3. Subsequent valid UpdateConfig to free port p2 MUST switch cleanly (H-3)!
	if err := srv.UpdateConfig(&panel.NodeConfigResp{ServerPort: panel.FlexInt(p2), Transport: "TCP"}); err != nil {
		t.Fatalf("H-3 REGRESSION: UpdateConfig failed to recover after prior error: %v", err)
	}
	if srv.ListenSummary() == "" || srv.ListenSummary() == origSummary {
		t.Fatalf("H-3 REGRESSION: expected switched ListenSummary for port %d, got %q", p2, srv.ListenSummary())
	}
}

func TestBoundedAddrLRUEnforcesCap(t *testing.T) {
	lru := newBoundedAddrLRU(3)
	lru.Put("a", []byte{1})
	lru.Put("b", []byte{2})
	lru.Put("c", []byte{3})
	// Touch "a" so "b" becomes least recently used
	if _, ok := lru.Get("a"); !ok {
		t.Fatalf("expected 'a' hit")
	}
	lru.Put("d", []byte{4})
	if _, ok := lru.Get("b"); ok {
		t.Fatalf("expected LRU 'b' to be evicted")
	}
	if _, ok := lru.Get("a"); !ok {
		t.Fatalf("expected recently touched 'a' to remain")
	}
	if _, ok := lru.Get("d"); !ok {
		t.Fatalf("expected 'd' to remain")
	}
}

func TestPlaceholderUserMapUsesRandomCredentials(t *testing.T) {
	m1 := placeholderUserMap()
	m2 := placeholderUserMap()
	if len(m1) != 1 || len(m2) != 1 {
		t.Fatalf("expected 1 placeholder user each")
	}
	for k1, u1 := range m1 {
		for k2, u2 := range m2 {
			if k1 == k2 || u1.GetHashedPassword() == u2.GetHashedPassword() {
				t.Fatalf("placeholder credentials must be cryptographically random across calls")
			}
		}
	}
}

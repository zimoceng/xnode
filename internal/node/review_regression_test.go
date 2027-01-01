// Regression cases for internal/node/ of zimoceng/xnode.
// Run: go test ./internal/node -run '^TestReview' -v -count=1
// These assertions describe the expected behavior and fail on db6b0f4.
// All network operations use local loopback listeners.
package node

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"xiaov2b-node/internal/config"
	"xiaov2b-node/internal/panel"
)

const reviewAPI = "/api/v1/server/UniProxy/"

func reviewNode(t *testing.T, url string) *Node {
	t.Helper()
	n, err := New(config.NodeConfig{
		Name: "review", PanelURL: url, PanelToken: "test-only", NodeID: 1,
		NodeType: "trojan", ReportMode: "v1", ListenIP: "127.0.0.1",
		CertMode: "selfsigned", SNI: "localhost",
	}, SharedDeps{
		CacheDir: t.TempDir(), CacheMaxAge: time.Hour, CertDir: t.TempDir(),
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func reviewPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func TestReviewClearCommittedWALBeforeAlive(t *testing.T) {
	var port atomic.Int32
	var pushes atomic.Int32
	alive := make(chan struct{}, 1)
	resume := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case reviewAPI + "config":
			fmt.Fprintf(w, `{"server_port":%d}`, port.Load())
		case reviewAPI + "user":
			io.WriteString(w, `{"users":[{"id":42,"uuid":"u42"}]}`)
		case reviewAPI + "push":
			var delta map[int][2]int64
			if err := json.NewDecoder(r.Body).Decode(&delta); err != nil || delta[42] != [2]int64{1234, 5678} {
				t.Errorf("unexpected traffic batch %v, error %v", delta, err)
			}
			pushes.Add(1)
			io.WriteString(w, `{"data":true}`)
		case reviewAPI + "alive":
			alive <- struct{}{}
			select {
			case <-resume:
				io.WriteString(w, `{"data":true}`)
			case <-r.Context().Done():
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	port.Store(int32(reviewPort(t)))
	n := reviewNode(t, srv.URL)
	n.limiter.SyncUsers(toUserSpecs([]panel.User{{ID: 42, UUID: "u42"}}))
	h, err := n.limiter.RegisterConn("u42", "192.0.2.1:1001", http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Release()
	h.AddUploadOnly(1234)
	h.AddDownloadOnly(5678)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); n.flushReport(ctx) }()
	// Freeze the on-disk state at the point of simulated process loss.
	// Let the original request finish, then use the frozen copy for recovery.
	shared := n.shared
	shared.CacheDir = t.TempDir()
	select {
	case <-alive:
		err = os.CopyFS(shared.CacheDir, os.DirFS(n.shared.CacheDir))
	case <-ctx.Done():
		err = fmt.Errorf("missing /alive request: %w", ctx.Err())
	}
	close(resume)
	<-done
	if err != nil {
		t.Fatal(err)
	}
	if pushes.Load() != 1 {
		t.Fatalf("expected one initial push, got %d", pushes.Load())
	}
	restarted, err := New(n.cfg, shared)
	if err != nil {
		t.Fatal(err)
	}
	if err := restarted.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer restarted.Stop()
	restarted.flushReport(ctx)
	if pushes.Load() != 1 {
		t.Fatalf("/push acknowledged before /alive, recovered node sent same batch again: %d total pushes", pushes.Load())
	}
}

func TestReviewReconnectionAfterEmptyFlush(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != reviewAPI+"alive" {
			http.NotFound(w, r)
			return
		}
		io.WriteString(w, `{"data":true}`)
	}))
	defer srv.Close()
	n := reviewNode(t, srv.URL)
	n.limiter.SyncUsers(toUserSpecs([]panel.User{{ID: 42, UUID: "u42", DeviceLimit: 1}}))
	h, err := n.limiter.RegisterConn("u42", "192.0.2.1:1001", http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	n.flushReport(t.Context())
	n.limiter.UpdateRemoteAlive(map[int]int{42: 1}) // Cluster total includes this IP.
	h.Release()
	if err := n.limiter.CheckDeviceLimit("u42", "192.0.2.2:1002"); err != nil {
		t.Fatalf("reconnection already blocked before empty flush: %v", err)
	}
	n.flushReport(t.Context()) // No traffic or live IPs, no new cluster snapshot.
	h2, err := n.limiter.RegisterConn("u42", "192.0.2.2:1002", http.NoBody)
	if err != nil {
		t.Fatalf("only local client cannot reconnect: %v", err)
	}
	h2.Release()
}

func TestReviewUntaggedUserListReplacesETag(t *testing.T) {
	var phase atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != reviewAPI+"user" {
			http.NotFound(w, r)
			return
		}
		if phase.Load() == 1 {
			io.WriteString(w, `{"users":[{"id":2,"uuid":"user-B"}]}`)
			return
		}
		w.Header().Set("ETag", `"A"`)
		if r.Header.Get("If-None-Match") == `"A"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		io.WriteString(w, `{"users":[{"id":1,"uuid":"user-A"}]}`)
	}))
	defer srv.Close()
	n := reviewNode(t, srv.URL)
	for i, want := range []string{"user-A", "user-B", "user-A"} {
		phase.Store(int32(i))
		n.syncOnce(t.Context())
		if !n.limiter.IsActive(want) {
			t.Fatalf("sync %d: want %s, B active=%t", i+1, want, n.limiter.IsActive("user-B"))
		}
	}
}

func TestReviewOccupiedPortKeepsWorkingSnapshot(t *testing.T) {
	occupied, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	b := occupied.Addr().(*net.TCPAddr).Port
	var port atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case reviewAPI + "config":
			fmt.Fprintf(w, `{"server_port":%d}`, port.Load())
		case reviewAPI + "user":
			io.WriteString(w, `{"users":[{"id":1,"uuid":"user-A"}]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	a := reviewPort(t)
	port.Store(int32(a))
	n := reviewNode(t, srv.URL)
	if err := n.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer n.Stop()
	port.Store(int32(b))
	n.syncOnce(t.Context())
	snap, err := n.cache.Load()
	if err != nil {
		t.Fatal(err)
	}
	if int(snap.Config.ServerPort) != a {
		t.Errorf("listener=%s, occupied port=%d, snapshot=%d", n.ListenSummary(), b, snap.Config.ServerPort)
	}
	n.Stop()
	srv.Close()
	restarted, err := New(n.cfg, n.shared)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := restarted.Start(ctx); err != nil {
		t.Fatalf("offline restart should use the working port %d: %v", a, err)
	}
	defer restarted.Stop()
}

package node

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"xiaov2b-node/internal/limiter"
	"xiaov2b-node/internal/panel"
)

// A valid listener does not imply the rest of the candidate can be used at startup.
func TestReview116VLESSRejectsUnsupportedTransport(t *testing.T) {
	var change atomic.Bool
	var port atomic.Int32
	panelServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case reviewAPI + "config":
			network := "tcp"
			if change.Load() {
				network = "ws"
			}
			fmt.Fprintf(w, `{"server_port":%d,"network":%q,"tls":1}`, port.Load(), network)
		case reviewAPI + "user":
			io.WriteString(w, `{"users":[{"id":42,"uuid":"11111111-2222-3333-4444-555555555555"}]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer panelServer.Close()
	port.Store(int32(reviewPort(t)))
	base := reviewNode(t, panelServer.URL)
	cfg := base.cfg
	cfg.NodeType = "vless"
	n, err := New(cfg, base.shared)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if err = n.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer n.Stop()
	change.Store(true)
	n.syncOnce(ctx)
	snap, err := n.cache.Load()
	if err != nil {
		t.Fatal(err)
	}
	if snap.Config.Network != "tcp" {
		t.Errorf("still listening on %s, but snapshot network=%q", n.ListenSummary(), snap.Config.Network)
	}
	n.Stop()
	panelServer.Close()
	restart, err := New(cfg, base.shared)
	if err != nil {
		t.Fatal(err)
	}
	if err = restart.Start(ctx); err != nil {
		t.Fatalf("offline restart failed: %v", err)
	}
	defer restart.Stop()
}

// A single-user offline transition can occur without a globally empty flush.
func TestReview116AnotherUserStaysOnline(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != reviewAPI+"alive" {
			http.NotFound(w, r)
			return
		}
		requests.Add(1)
		io.WriteString(w, `{"data":true}`)
	}))
	defer srv.Close()
	n := reviewNode(t, srv.URL)
	n.limiter.SyncUsers(toUserSpecs([]panel.User{{ID: 42, UUID: "u42", DeviceLimit: 1}, {ID: 43, UUID: "u43"}}))
	h, err := n.limiter.RegisterConn("u42", "192.0.2.1:1300", http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	other, err := n.limiter.RegisterConn("u43", "192.0.2.2:1300", http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Release()
	n.flushReport(t.Context())
	n.limiter.UpdateRemoteAlive(map[int]int{42: 1, 43: 1})
	h.Release()
	if err := n.limiter.CheckDeviceLimit("u42", "192.0.2.3"); err != nil {
		t.Fatal(err)
	}
	n.flushReport(t.Context())
	if requests.Load() != 2 {
		t.Fatalf("want 2 /alive requests, got %d", requests.Load())
	}
	rejoined, err := n.limiter.RegisterConn("u42", "192.0.2.3:1300", http.NoBody)
	if err != nil {
		t.Fatalf("u43 remained online, u42 failed to reconnect: %v", err)
	}
	rejoined.Release()
}

// An explicit zero from the panel ends the previous local contribution.
func TestReview116RemoteZeroRetiresLocalCount(t *testing.T) {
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
	n.limiter.UpdateRemoteAlive(map[int]int{42: 1})
	h.Release()
	n.flushReport(t.Context())
	n.limiter.UpdateRemoteAlive(map[int]int{})      // All nodes idle.
	n.limiter.UpdateRemoteAlive(map[int]int{42: 1}) // No local change; one remote device.
	err = n.limiter.CheckDeviceLimit("u42", "192.0.2.2")
	if !errors.Is(err, limiter.ErrDeviceLimitExceeded) {
		t.Fatalf("want remote device to fill the only slot, got %v", err)
	}
}

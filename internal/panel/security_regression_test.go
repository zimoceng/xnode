package panel

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

// P1-1: panel_token MUST NEVER appear in any error returned by panel.Client!
func TestClientRedactsPanelTokenOnErrors(t *testing.T) {
	secretTok := "SUPER_SECRET_PANEL_TOKEN_987654"
	c, err := NewClient(ClientOptions{
		PanelURL: "https://127.0.0.1:1", // immediate connection refused
		Token:    secretTok,
		NodeID:   1,
		NodeType: "vless",
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	if _, err := c.FetchConfig(ctx); err == nil || strings.Contains(err.Error(), secretTok) {
		t.Fatalf("FetchConfig error leaked panel_token! err=%v", err)
	}
	if _, err := c.FetchUsers(ctx); err == nil || strings.Contains(err.Error(), secretTok) {
		t.Fatalf("FetchUsers error leaked panel_token! err=%v", err)
	}
}

// P1-2, P1-4, P2-8: Decoupled /push vs /alive, PHP {"alive":[]}, missing "users" key, FlexInt NaN rejection!
func TestClientReportDecouplingAliveEmptyArrayAndMissingUsers(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/server/UniProxy/push":
			_, _ = w.Write([]byte(`{"data":true}`))
		case "/api/v1/server/UniProxy/alive":
			http.Error(w, "panel alive 500", 500)
		case "/api/v1/server/UniProxy/alivelist":
			// PHP empty array instead of empty object!
			_, _ = w.Write([]byte(`{"alive":[]}`))
		case "/api/v1/server/UniProxy/user":
			// Malformed 200 OK missing "users" key MUST NOT wipe all active users!
			_, _ = w.Write([]byte(`{}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c, err := NewClient(ClientOptions{
		PanelURL:   srv.URL,
		Token:      "tok",
		NodeID:     1,
		NodeType:   "vless",
		ReportMode: "v1",
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. P1-2: /push succeeds while /alive returns 500 -> TrafficCommitted MUST be true!
	out := c.ReportDetailed(context.Background(), map[int][2]int64{1: {100, 200}}, map[int][]string{1: {"1.2.3.4_1"}})
	if !out.TrafficCommitted {
		t.Fatalf("expected TrafficCommitted=true when /push succeeded (even if /alive failed), got %+v", out)
	}
	if out.AliveErr == nil {
		t.Fatalf("expected AliveErr to be populated on /alive 500")
	}

	// 2. P1-4: {"alive":[]} MUST return empty non-nil map (so Limiter clears stale remoteAlive!)
	alive, err := c.FetchAliveList(context.Background())
	if err != nil || alive == nil || len(alive) != 0 {
		t.Fatalf("expected non-nil empty map for PHP alive:[], got alive=%#v err=%v", alive, err)
	}

	// 3. P2-8: Missing "users" key MUST return error (NOT empty slice that kicks everyone!)
	if _, err := c.FetchUsers(context.Background()); err == nil {
		t.Fatalf("expected error when 200 response omits 'users' key")
	}

	// 4. P2-8: FlexInt rejects NaN/Inf
	var fi FlexInt
	if err := json.Unmarshal([]byte(`"NaN"`), &fi); err == nil {
		t.Fatalf("FlexInt must reject NaN")
	}
	if err := json.Unmarshal([]byte(`"Inf"`), &fi); err == nil {
		t.Fatalf("FlexInt must reject Inf")
	}
}

// P1-13 & P1-2: SnapshotStore HMAC verification, MaxAge expiry, and PendingTraffic persistence!
func TestSnapshotStoreHMACExpiryAndPendingTraffic(t *testing.T) {
	dir := t.TempDir()
	store := NewSnapshotStore(dir, "https://panel.test", "vless", 9, "hmac-secret-key", time.Hour)

	cfg := &NodeConfigResp{ServerPort: 443}
	users := []User{{ID: 1, UUID: "u1"}}
	if err := store.Save(cfg, users); err != nil {
		t.Fatalf("Save: %v", err)
	}
	snap, err := store.Load()
	if err != nil || len(snap.Users) != 1 {
		t.Fatalf("Load valid snapshot failed: snap=%+v err=%v", snap, err)
	}

	// Tampering with snapshot bytes MUST fail HMAC check!
	raw, _ := os.ReadFile(store.path)
	tampered := strings.Replace(string(raw), `"u1"`, `"u9"`, 1)
	_ = os.WriteFile(store.path, []byte(tampered), 0600)
	if _, err := store.Load(); err == nil {
		t.Fatalf("expected tampered snapshot to fail HMAC integrity verification")
	}

	// Expired snapshot MUST be rejected!
	shortStore := NewSnapshotStore(dir, "https://panel.test", "vless", 9, "hmac-secret-key", time.Nanosecond)
	_ = shortStore.Save(cfg, users)
	time.Sleep(2 * time.Millisecond)
	if _, err := shortStore.Load(); err == nil {
		t.Fatalf("expected expired snapshot to be rejected")
	}

	// Pending traffic persistence roundtrip & clear
	pending := map[int][2]int64{10: {500, 1500}}
	if err := store.SavePendingTraffic(pending); err != nil {
		t.Fatalf("SavePendingTraffic: %v", err)
	}
	got, err := store.LoadPendingTraffic()
	if err != nil || got[10] != [2]int64{500, 1500} {
		t.Fatalf("LoadPendingTraffic mismatch: got=%+v err=%v", got, err)
	}
	if err := store.SavePendingTraffic(nil); err != nil {
		t.Fatalf("clear pending traffic: %v", err)
	}
	got2, err := store.LoadPendingTraffic()
	if err != nil || len(got2) != 0 {
		t.Fatalf("expected cleared pending traffic to be empty, got=%+v err=%v", got2, err)
	}
}

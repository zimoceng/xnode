package panel

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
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

	// M-3: Cross-node HMAC isolation (same panelURL & token, different nodeID MUST NOT verify!)
	storeNode2 := NewSnapshotStore(dir, "https://panel.test", "vless", 10, "hmac-secret-key", time.Hour)
	_ = store.Save(cfg, users)
	rawNode1, _ := os.ReadFile(store.path)
	_ = os.WriteFile(storeNode2.path, rawNode1, 0600)
	if _, err := storeNode2.Load(); err == nil {
		t.Fatalf("M-3 REGRESSION: node 9 snapshot verified under node 10 HMAC key!")
	}

	// M-3: Zero SavedAt timestamp MUST be rejected when maxAge > 0!
	zeroSnap, _ := json.Marshal(&Snapshot{Config: cfg, Users: users})
	zeroEnv, _ := json.Marshal(&signedEnvelope{Payload: zeroSnap, MAC: signWith(store.snapKey, zeroSnap)})
	_ = os.WriteFile(store.path, zeroEnv, 0600)
	if _, err := store.Load(); !errors.Is(err, ErrSnapshotExpired) {
		t.Fatalf("M-3 REGRESSION: SavedAt.IsZero() must be rejected when maxAge > 0, got %v", err)
	}

	// M-3: maxAge == 0 explicitly disables TTL expiration!
	noExpireStore := NewSnapshotStore(dir, "https://panel.test", "vless", 9, "hmac-secret-key", 0)
	if _, err := noExpireStore.Load(); err != nil {
		t.Fatalf("M-3: maxAge==0 should disable TTL expiration, got %v", err)
	}
}

// H-6 & M-15: Block POST redirects, reject HTML 200 on POST, block cross-port GET redirects,
// and keep sanitizeHTTPError nil-safe while preserving errors.Is error wrapping!
func TestH6AndM15_RedirectHardeningHTMLRejectionAndErrorWrapping(t *testing.T) {
	otherSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"server_port":443}`))
	}))
	defer otherSrv.Close()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/server/UniProxy/push":
			if r.Header.Get("X-Test-HTML") == "1" {
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				_, _ = w.Write([]byte("<html><body>WAF Login</body></html>"))
				return
			}
			// Simulate WAF redirecting POST /push -> /login (302)
			http.Redirect(w, r, "/login", http.StatusFound)
		case "/login":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("<html>Login Page</html>"))
		case "/api/v1/server/UniProxy/config":
			// Cross-port redirect on same 127.0.0.1 host MUST be refused (H-6)!
			http.Redirect(w, r, otherSrv.URL+"/config", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c, err := NewClient(ClientOptions{
		PanelURL:   srv.URL,
		Token:      "tok-h6",
		NodeID:     1,
		NodeType:   "vless",
		ReportMode: "v1",
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. POST /push redirected to /login MUST fail (TrafficCommitted=false, NEVER silently drop billing!)
	out := c.ReportDetailed(context.Background(), map[int][2]int64{1: {100, 200}}, nil)
	if out.TrafficCommitted {
		t.Fatalf("H-6 REGRESSION: POST /push 302 redirect to /login must NOT commit traffic!")
	}

	// 2. GET /config cross-port redirect MUST fail!
	if _, err := c.FetchConfig(context.Background()); err == nil {
		t.Fatalf("H-6 REGRESSION: cross-port GET redirect should be blocked!")
	}

	// 3. Direct HTML 200 on postJSON MUST be rejected!
	htmlSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<!DOCTYPE html><html>WAF challenge</html>"))
	}))
	defer htmlSrv.Close()
	cHTML, _ := NewClient(ClientOptions{PanelURL: htmlSrv.URL, Token: "tok", NodeID: 1, NodeType: "vless", ReportMode: "v1"})
	if outH := cHTML.ReportDetailed(context.Background(), map[int][2]int64{1: {10, 20}}, nil); outH.TrafficCommitted {
		t.Fatalf("H-6 REGRESSION: HTML 200 response on POST /push must NOT commit traffic!")
	}

	// 4. M-15: sanitizeHTTPError nil ue.Err safety + errors.Is preservation!
	nilErr := c.sanitizeHTTPError(&url.Error{Op: "Get", URL: "https://panel.test/api?token=SECRET123", Err: nil})
	if nilErr == nil || strings.Contains(nilErr.Error(), "SECRET123") {
		t.Fatalf("M-15 REGRESSION: nil ue.Err leaked token or returned nil: %v", nilErr)
	}
	wrapped := c.sanitizeHTTPError(&url.Error{Op: "Post", URL: "https://panel.test/push?token=SECRET456", Err: context.DeadlineExceeded})
	if !errors.Is(wrapped, context.DeadlineExceeded) {
		t.Fatalf("M-15 REGRESSION: sanitizeHTTPError lost errors.Is(DeadlineExceeded) chain: %v", wrapped)
	}
	if strings.Contains(wrapped.Error(), "SECRET456") {
		t.Fatalf("M-15 REGRESSION: token leaked in wrapped error: %v", wrapped)
	}
}

// #06 & P1-3: Independent config/users snapshot freshness expiration, truncated 200 response read
// failure fail-closed, and explicit AliveUnsupported on /alive 404.
func Test06AndP1_3_SeparateFreshnessTruncatedBodyAndAlive404(t *testing.T) {
	dir := t.TempDir()
	store := NewSnapshotStore(dir, "https://panel.test", "vless", 11, "hmac-secret", 2*time.Second)
	cfg := &NodeConfigResp{ServerPort: 443}
	users := []User{{ID: 1, UUID: "u1"}}

	// 1. Fresh users MUST NOT mask an expired config timestamp!
	now := time.Now().UTC()
	if err := store.SaveWithFreshness(cfg, users, now.Add(-10*time.Second), now); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Load(); !errors.Is(err, ErrSnapshotExpired) {
		t.Fatalf("#06 REGRESSION: fresh users masked expired config! err=%v", err)
	}

	// 2. Fresh config MUST NOT mask an expired users timestamp!
	if err := store.SaveWithFreshness(cfg, users, now, now.Add(-10*time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Load(); !errors.Is(err, ErrSnapshotExpired) {
		t.Fatalf("#06 REGRESSION: fresh config masked expired users! err=%v", err)
	}

	// 3. Truncated 200 OK body on /push (io.ReadAll ErrUnexpectedEOF) MUST fail closed!
	truncSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "no hijack", 500)
			return
		}
		conn, bufw, err := hj.Hijack()
		if err != nil {
			return
		}
		_, _ = bufw.WriteString("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{\"da")
		_ = bufw.Flush()
		_ = conn.Close()
	}))
	defer truncSrv.Close()
	cTrunc, _ := NewClient(ClientOptions{PanelURL: truncSrv.URL, Token: "tok", NodeID: 1, NodeType: "vless", ReportMode: "v1"})
	outTrunc := cTrunc.ReportDetailed(context.Background(), map[int][2]int64{1: {100, 200}}, nil)
	if outTrunc.TrafficCommitted || outTrunc.Err == nil {
		t.Fatalf("P1-3 REGRESSION: truncated 200 body must fail closed! out=%+v", outTrunc)
	}

	// 4. /alive returning 404 MUST set AliveUnsupported=true while preserving TrafficCommitted=true!
	a404Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/server/UniProxy/push" {
			_, _ = w.Write([]byte(`{"data":true}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer a404Srv.Close()
	c404, _ := NewClient(ClientOptions{PanelURL: a404Srv.URL, Token: "tok", NodeID: 1, NodeType: "vless", ReportMode: "v1"})
	out404 := c404.ReportDetailed(context.Background(), map[int][2]int64{1: {10, 20}}, map[int][]string{1: {"1.2.3.4"}})
	if !out404.TrafficCommitted || !out404.AliveUnsupported || out404.AliveErr != nil {
		t.Fatalf("expected TrafficCommitted=true AliveUnsupported=true AliveErr=nil, got %+v", out404)
	}
}

// #4: HTTP 200 without an ETag header MUST clear the previously stored config ETag (A -> B untagged -> A).
func Test04_UntaggedConfig200ClearsStaleETag(t *testing.T) {
	var phase atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if phase.Load() == 1 {
			_, _ = w.Write([]byte(`{"server_port":20002}`))
			return
		}
		w.Header().Set("ETag", `"cfg-A"`)
		if r.Header.Get("If-None-Match") == `"cfg-A"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		_, _ = w.Write([]byte(`{"server_port":20001}`))
	}))
	defer srv.Close()

	c, err := NewClient(ClientOptions{PanelURL: srv.URL, Token: "tok", NodeID: 1, NodeType: "trojan"})
	if err != nil {
		t.Fatal(err)
	}

	phase.Store(0)
	c1, err := c.FetchConfig(context.Background())
	if err != nil || int(c1.ServerPort) != 20001 {
		t.Fatalf("phase 0: got %+v err=%v", c1, err)
	}
	phase.Store(1)
	c2, err := c.FetchConfig(context.Background())
	if err != nil || int(c2.ServerPort) != 20002 {
		t.Fatalf("phase 1: got %+v err=%v", c2, err)
	}
	phase.Store(2)
	c3, err := c.FetchConfig(context.Background())
	if err != nil || int(c3.ServerPort) != 20001 {
		t.Fatalf("#4 REGRESSION: untagged config 200 kept stale ETag A! got=%+v err=%v", c3, err)
	}
}

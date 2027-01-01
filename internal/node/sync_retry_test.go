package node

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"xiaov2b-node/internal/config"
	"xiaov2b-node/internal/panel"
)

type failingUpdateServer struct {
	failFirst atomic.Bool
	calls     atomic.Int32
}

func (f *failingUpdateServer) Start(_ context.Context, _ []panel.User) error { return nil }
func (f *failingUpdateServer) UpdateUsers(_ []panel.User) error              { return nil }
func (f *failingUpdateServer) ListenSummary() string                         { return "127.0.0.1:1/TCP" }
func (f *failingUpdateServer) Close() error                                  { return nil }
func (f *failingUpdateServer) UpdateConfig(_ *panel.NodeConfigResp) error {
	f.calls.Add(1)
	if f.failFirst.CompareAndSwap(true, false) {
		return errors.New("simulated transient EADDRINUSE")
	}
	return nil
}

// M-1: When srv.UpdateConfig fails inside syncOnce, ResetConfigETag() MUST be called so the next
// poll fetches config again (instead of getting stuck on HTTP 304 forever) and retries successfully!
func TestM1_SyncOnceResetsConfigETagOnUpdateConfigFailure(t *testing.T) {
	var config200s, config304s atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/server/UniProxy/user":
			w.WriteHeader(http.StatusNotModified)
		case "/api/v1/server/UniProxy/config":
			if r.Header.Get("If-None-Match") == `"v2"` {
				config304s.Add(1)
				w.WriteHeader(http.StatusNotModified)
				return
			}
			config200s.Add(1)
			w.Header().Set("ETag", `"v2"`)
			_, _ = w.Write([]byte(`{"server_port":20001,"base_config":{"pull_interval":60,"push_interval":60}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	boolFalse := false
	nd, err := New(config.NodeConfig{
		Name:             "m1-etag-retry",
		PanelURL:         srv.URL,
		PanelToken:       "tok",
		NodeID:           1,
		NodeType:         "mieru",
		EnforceDeviceLim: &boolFalse,
	}, SharedDeps{
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}

	stub := &failingUpdateServer{}
	stub.failFirst.Store(true)
	nd.mu.Lock()
	nd.srv = stub
	nd.mu.Unlock()

	ctx := context.Background()
	// 1st syncOnce: FetchConfig returns 200 (ETag "v2"), UpdateConfig fails -> MUST reset ETag!
	nd.syncOnce(ctx)
	if stub.calls.Load() != 1 || config200s.Load() != 1 {
		t.Fatalf("after sync 1: expected 1 call & 1 200, got calls=%d 200s=%d", stub.calls.Load(), config200s.Load())
	}

	// 2nd syncOnce: Because ETag was reset, FetchConfig MUST get 200 again (NOT 304!) and retry UpdateConfig -> succeeds!
	nd.syncOnce(ctx)
	if stub.calls.Load() != 2 || config200s.Load() != 2 || config304s.Load() != 0 {
		t.Fatalf("M-1 REGRESSION: 2nd syncOnce did not retry UpdateConfig! calls=%d 200s=%d 304s=%d",
			stub.calls.Load(), config200s.Load(), config304s.Load())
	}

	// 3rd syncOnce: After UpdateConfig succeeded, ETag "v2" is kept -> gets 304 and does NOT re-call UpdateConfig!
	nd.syncOnce(ctx)
	if stub.calls.Load() != 2 || config304s.Load() != 1 {
		t.Fatalf("expected 3rd syncOnce to hit 304 with no extra UpdateConfig, got calls=%d 304s=%d",
			stub.calls.Load(), config304s.Load())
	}
}

// P1-2: A rejected candidate config B MUST NOT overwrite committed lastCfg, active routes, or
// the offline disk snapshot (even after a subsequent user sync and offline restart!).
func TestP1_2_FailedConfigNeverPollutesSnapshotAndRoutes(t *testing.T) {
	cacheDir := t.TempDir()
	var serveConfigB atomic.Bool
	var serveUsersV2 atomic.Bool
	var allowUpdate atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/server/UniProxy/user":
			if serveUsersV2.Load() {
				_, _ = w.Write([]byte(`{"users":[{"id":1,"uuid":"u-1"},{"id":2,"uuid":"u-2"}]}`))
				return
			}
			_, _ = w.Write([]byte(`{"users":[{"id":1,"uuid":"u-1"}]}`))
		case "/api/v1/server/UniProxy/config":
			if serveConfigB.Load() {
				w.Header().Set("ETag", `"cfg-B"`)
				_, _ = w.Write([]byte(`{"server_port":20002,"routes":[{"id":2,"action":"block","match":["block-b.invalid"]}],"base_config":{"pull_interval":60,"push_interval":60}}`))
				return
			}
			w.Header().Set("ETag", `"cfg-A"`)
			_, _ = w.Write([]byte(`{"server_port":20001,"routes":[{"id":1,"action":"block","match":["block-a.invalid"]}],"base_config":{"pull_interval":60,"push_interval":60}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	boolFalse := false
	nc := config.NodeConfig{
		Name:             "p1-2-snapshot-guard",
		PanelURL:         srv.URL,
		PanelToken:       "tok-p1-2",
		NodeID:           7,
		NodeType:         "mieru",
		EnforceDeviceLim: &boolFalse,
	}
	shared := SharedDeps{
		CacheDir:    cacheDir,
		CacheMaxAge: time.Hour,
		Logger:      slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	nd, err := New(nc, shared)
	if err != nil {
		t.Fatal(err)
	}

	stub := &failingUpdateServer{}
	nd.mu.Lock()
	nd.srv = stub
	nd.mu.Unlock()

	ctx := context.Background()
	// 1. Commit config A cleanly.
	allowUpdate.Store(true)
	stub.failFirst.Store(false)
	nd.syncOnce(ctx)
	if nd.lastCfg == nil || nd.lastCfg.ServerPort != 20001 {
		t.Fatalf("expected committed config A (20001), got %+v", nd.lastCfg)
	}
	if nd.dialer.CheckDomain("block-a.invalid") == nil {
		t.Fatalf("expected config A route block-a.invalid to be active")
	}

	// 2. Panel publishes candidate B, but srv.UpdateConfig rejects it!
	serveConfigB.Store(true)
	stub.failFirst.Store(true)
	nd.syncOnce(ctx)

	nd.mu.Lock()
	curPort := nd.lastCfg.ServerPort
	nd.mu.Unlock()
	if curPort != 20001 {
		t.Fatalf("P1-2 REGRESSION: rejected config B overwrote committed lastCfg! port=%d", curPort)
	}
	if nd.dialer.CheckDomain("block-b.invalid") != nil || nd.dialer.CheckDomain("block-a.invalid") == nil {
		t.Fatalf("P1-2 REGRESSION: rejected config B mutated active routes!")
	}

	// 3. Subsequent user sync MUST persist config A (20001) alongside updated users, NEVER B!
	serveUsersV2.Store(true)
	nd.ApplyUsersHot([]panel.User{{ID: 1, UUID: "u-1"}, {ID: 2, UUID: "u-2"}})

	snap, err := nd.cache.Load()
	if err != nil {
		t.Fatalf("load snapshot: %v", err)
	}
	if snap.Config.ServerPort != 20001 || len(snap.Users) != 2 {
		t.Fatalf("P1-2 REGRESSION: snapshot polluted! port=%d users=%d", snap.Config.ServerPort, len(snap.Users))
	}

	// 4. Panel goes offline and node restarts -> cold-start from cache MUST load config A (20001)!
	srv.Close()
	ndRestart, err := New(nc, shared)
	if err != nil {
		t.Fatal(err)
	}
	loadedCfg, loadedUsers, fromCache, _, _, err := ndRestart.loadInitialState(ctx)
	if err != nil || !fromCache {
		t.Fatalf("expected offline cold-start from cache, fromCache=%v err=%v", fromCache, err)
	}
	if loadedCfg.ServerPort != 20001 || len(loadedUsers) != 2 {
		t.Fatalf("P1-2 REGRESSION: offline restart loaded wrong config! port=%d users=%d", loadedCfg.ServerPort, len(loadedUsers))
	}
	_ = allowUpdate.Load()

	// 5. Bring panel back up serving B and let UpdateConfig succeed -> snapshot & routes switch to B!
	srvB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/server/UniProxy/user":
			w.WriteHeader(http.StatusNotModified)
		case "/api/v1/server/UniProxy/config":
			w.Header().Set("ETag", `"cfg-B"`)
			_, _ = w.Write([]byte(`{"server_port":20002,"routes":[{"id":2,"action":"block","match":["block-b.invalid"]}],"base_config":{"pull_interval":60,"push_interval":60}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srvB.Close()
	pcB, _ := panel.NewClient(panel.ClientOptions{PanelURL: srvB.URL, Token: "tok-p1-2", NodeID: 7, NodeType: "mieru"})
	nd.panelClient = pcB
	stub.failFirst.Store(false)
	nd.syncOnce(ctx)
	snapB, err := nd.cache.Load()
	if err != nil || snapB.Config.ServerPort != 20002 {
		t.Fatalf("expected snapshot to switch to config B (20002) after UpdateConfig succeeded, snap=%+v err=%v", snapB, err)
	}
	if nd.dialer.CheckDomain("block-b.invalid") == nil {
		t.Fatalf("expected config B route block-b.invalid to become active after commit")
	}
}

// #06: Continuous HTTP 304 responses spanning beyond CacheMaxAge MUST refresh snapshot timestamps so
// an offline cold-start does not falsely expire a continuously confirmed snapshot!
func Test06_Continuous304RefreshesSnapshotAcrossMaxAge(t *testing.T) {
	cacheDir := t.TempDir()
	var servedInitial atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if servedInitial.Load() {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		switch r.URL.Path {
		case "/api/v1/server/UniProxy/user":
			w.Header().Set("ETag", `"u1"`)
			_, _ = w.Write([]byte(`{"users":[{"id":1,"uuid":"u-1"}]}`))
		case "/api/v1/server/UniProxy/config":
			w.Header().Set("ETag", `"c1"`)
			_, _ = w.Write([]byte(`{"server_port":20010,"base_config":{"pull_interval":60,"push_interval":60}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	boolFalse := false
	nd, err := New(config.NodeConfig{
		Name:             "304-freshness",
		PanelURL:         srv.URL,
		PanelToken:       "tok-304",
		NodeID:           8,
		NodeType:         "mieru",
		EnforceDeviceLim: &boolFalse,
	}, SharedDeps{
		CacheDir:    cacheDir,
		CacheMaxAge: 160 * time.Millisecond,
		Logger:      slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	nd.mu.Lock()
	nd.srv = &failingUpdateServer{}
	nd.mu.Unlock()

	ctx := context.Background()
	nd.syncOnce(ctx)
	servedInitial.Store(true)

	// Poll 304 repeatedly past the 160ms CacheMaxAge window (~260ms total elapsed).
	for i := 0; i < 6; i++ {
		time.Sleep(45 * time.Millisecond)
		nd.syncOnce(ctx)
	}

	snap, err := nd.cache.Load()
	if err != nil {
		t.Fatalf("#06 REGRESSION: continuously 304-confirmed snapshot falsely expired: %v", err)
	}
	if snap.Config.ServerPort != 20010 {
		t.Fatalf("unexpected cached port: %d", snap.Config.ServerPort)
	}
}

// P1-3: flushReport MUST persist WAL pending traffic BEFORE issuing HTTP /push, and clear it only
// after panel commit; HTTP 404 on /alive is handled as AliveUnsupported without dropping traffic commit.
func TestP1_3_WALPersistedBeforeHTTPPushAndAlive404(t *testing.T) {
	cacheDir := t.TempDir()
	inPush := make(chan struct{})
	releasePush := make(chan struct{})
	var aliveHits atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/server/UniProxy/push":
			close(inPush)
			<-releasePush
			_, _ = w.Write([]byte(`{"data":true}`))
		case "/api/v1/server/UniProxy/alive":
			aliveHits.Add(1)
			http.NotFound(w, r)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	nd, err := New(config.NodeConfig{
		Name:       "wal-push",
		PanelURL:   srv.URL,
		PanelToken: "tok-wal",
		NodeID:     9,
		NodeType:   "vless",
		ReportMode: "v1",
	}, SharedDeps{
		CacheDir:    cacheDir,
		CacheMaxAge: time.Hour,
		Logger:      slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	nd.limiter.SyncUsers(toUserSpecs([]panel.User{{ID: 42, UUID: "u-42"}}))
	h, err := nd.limiter.RegisterConn("u-42", "198.51.100.10:1234", io.NopCloser(nil))
	if err != nil {
		t.Fatal(err)
	}
	h.AddUploadOnly(1234)
	h.AddDownloadOnly(5678)

	done := make(chan struct{})
	go func() {
		defer close(done)
		nd.flushReport(context.Background())
	}()

	<-inPush
	// While HTTP /push is in-flight, WAL MUST ALREADY exist on disk!
	walPending, err := nd.cache.LoadPendingTraffic()
	if err != nil {
		t.Fatalf("P1-3 REGRESSION: WAL pending traffic missing before HTTP completion: %v", err)
	}
	if got := walPending[42]; got != [2]int64{1234, 5678} {
		t.Fatalf("P1-3 REGRESSION: unexpected WAL delta during in-flight push: %+v", walPending)
	}

	close(releasePush)
	<-done
	h.Release()

	// After commit, WAL must be cleared and /alive 404 must not leave traffic stuck!
	after, err := nd.cache.LoadPendingTraffic()
	if err != nil || len(after) != 0 {
		t.Fatalf("expected WAL cleared after commit, got %+v err=%v", after, err)
	}
	if aliveHits.Load() != 1 {
		t.Fatalf("expected 1 /alive attempt, got %d", aliveHits.Load())
	}
}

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

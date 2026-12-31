package node_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"xiaov2b-node/internal/config"
	"xiaov2b-node/internal/node"
	"xiaov2b-node/internal/panel"
)

// P1-3: Boot-time ETag 304 MUST NEVER deadlock startup when FetchConfig succeeds on attempt 1
// and FetchUsers fails transiently on attempt 1 before succeeding on attempt 2!
func TestBootETag304DoesNotDeadlock(t *testing.T) {
	port := freePort(t)
	var userAttempts atomic.Int32
	var cfgETag = `"cfg-v1-etag"`

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/server/UniProxy/config":
			if r.Header.Get("If-None-Match") == cfgETag {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("ETag", cfgETag)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"protocol":    "trojan",
				"listen_ip":   "127.0.0.1",
				"server_port": port,
				"base_config": map[string]int{"pull_interval": 60, "push_interval": 60},
			})
		case "/api/v1/server/UniProxy/user":
			if userAttempts.Add(1) == 1 {
				http.Error(w, "transient 502", 502)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"users": []panel.User{{ID: 1, UUID: "boot-304-user"}},
			})
		default:
			_, _ = w.Write([]byte(`{"data":true,"alive":{}}`))
		}
	}))
	defer srv.Close()

	boolTrue := true
	nd, err := node.New(config.NodeConfig{
		Name:             "boot-304-node",
		PanelURL:         srv.URL,
		PanelToken:       "tok",
		NodeID:           99,
		NodeType:         "trojan",
		ReportMode:       "v1",
		ListenIP:         "127.0.0.1",
		CertMode:         "selfsigned",
		TCPIdleTimeout:   "1m",
		UDPIdleTimeout:   "30s",
		BlockPrivateIP:   &boolTrue,
		BlockBT:          &boolTrue,
		EnforceDeviceLim: &boolTrue,
	}, newTestShared(t, t.TempDir())) // fresh empty cacheDir -> forces retry!
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := nd.Start(ctx); err != nil {
		t.Fatalf("boot deadlocked on ETag 304 (P1-3): %v", err)
	}
	defer nd.Stop()
	if userAttempts.Load() < 2 {
		t.Fatalf("expected >=2 user fetch attempts, got %d", userAttempts.Load())
	}
}

package node

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"xiaov2b-node/internal/tlsutil"
)

// Verify both modes using a local disk fixture. No issuance or external DNS is needed.
func TestReview118DomainTransitions(t *testing.T) {
	for _, mode := range []string{"http", "dns"} {
		for _, protocol := range []string{"vless", "trojan", "anytls", "hysteria2"} {
			t.Run(mode+"/"+protocol, func(t *testing.T) {
				const domain = "edge.example.com"
				port := reviewPort(t)
				if protocol == "hysteria2" {
					l, err := net.ListenPacket("udp4", "127.0.0.1:0")
					if err != nil {
						t.Fatal(err)
					}
					port = l.LocalAddr().(*net.UDPAddr).Port
					l.Close()
				}
				var phase atomic.Int32
				hosts := []string{domain, "", "other.example.com", "not_a_name", "EDGE.EXAMPLE.COM."}
				var lastRequest atomic.Int32
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch r.URL.Path {
					case reviewAPI + "config":
						i := phase.Load()
						lastRequest.Store(i)
						if i >= 2 && r.Header.Get("If-None-Match") != "" {
							t.Errorf("phase %d: rejected config still has ETag %q", i, r.Header.Get("If-None-Match"))
						}
						w.Header().Set("ETag", fmt.Sprintf("\"phase-%d\"", i))
						host := ""
						if hosts[i] != "" {
							host = fmt.Sprintf(`,"host":%q`, hosts[i])
						}
						fmt.Fprintf(w, `{"server_port":%d,"network":"tcp","tls":1%s}`, port, host)
					case reviewAPI + "user":
						io.WriteString(w, `{"users":[{"id":42,"uuid":"11111111-2222-3333-4444-555555555555"}]}`)
					default:
						http.NotFound(w, r)
					}
				}))
				defer srv.Close()
				base := reviewNode(t, srv.URL)
				cfg := base.cfg
				cfg.NodeType = protocol
				cfg.CertMode = mode
				if mode == "dns" {
					cfg.DNSProvider = "cloudflare"
					cfg.DNSEnv = map[string]string{"CF_DNS_API_TOKEN": "dummy-local-only"}
				}
				cfg.SNI = ""
				cfg.CertDomain = ""

				cp, kp := tlsutil.CertPathsForDomain(base.shared.CertDir, domain)
				if err := os.MkdirAll(filepath.Dir(cp), 0700); err != nil {
					t.Fatal(err)
				}
				cert, key := review117Pair(t, domain)
				if err := os.WriteFile(cp, cert, 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(kp, key, 0600); err != nil {
					t.Fatal(err)
				}
				n, err := New(cfg, base.shared)
				if err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
				defer cancel()
				if err = n.Start(ctx); err != nil {
					t.Fatalf("first start: %v", err)
				}
				defer n.Stop()
				before, err := n.cache.Load()
				if err != nil || before == nil || before.Config == nil || before.Config.Host != domain {
					t.Fatalf("expected initial host in cache: %v", err)
				}
				for step := 1; step < len(hosts); step++ {
					phase.Store(int32(step))
					n.syncOnce(ctx)
					snap, err := n.cache.Load()
					if err != nil || snap == nil || snap.Config == nil || lastRequest.Load() != int32(step) {
						t.Fatalf("phase %d: missing cache or poll: %v", step, err)
					}
					want := domain
					if step == len(hosts)-1 {
						want = hosts[step]
					}
					if snap.Config.Host != want {
						t.Fatalf("phase %d: cached %q, expected %q", step, snap.Config.Host, want)
					}
				}
				n.Stop()
				srv.Close()
				restarted, err := New(cfg, base.shared)
				if err != nil {
					t.Fatal(err)
				}
				if err = restarted.Start(ctx); err != nil {
					t.Fatalf("offline restart failed: %v", err)
				}
				defer restarted.Stop()
			})
		}
	}

}

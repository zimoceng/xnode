package node

import (
	"context"
	"crypto/x509"
	"encoding/pem"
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

func review117Pair(t *testing.T, host string) ([]byte, []byte) {
	t.Helper()
	cert, err := tlsutil.GenerateSelfSigned(host)
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})
}

// Use an unexpired disk fixture. No CA request is required.
func TestReview117KeepDomainForOfflineStart(t *testing.T) {
	review117Domain(t, false)
}

func TestReview117ControlPinnedDomain(t *testing.T) {
	review117Domain(t, true)
}

func review117Domain(t *testing.T, pin bool) {
	for _, protocol := range []string{"vless", "trojan", "anytls", "hysteria2"} {
		t.Run(protocol, func(t *testing.T) {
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
			var change atomic.Bool
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case reviewAPI + "config":
					host := ""
					if !change.Load() {
						host = `,"host":"` + domain + `"`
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
			cfg.CertMode = "http"
			cfg.SNI = ""
			cfg.CertDomain = ""
			if pin {
				cfg.CertDomain = domain
			}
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
			change.Store(true)
			n.syncOnce(ctx)
			snap, err := n.cache.Load()
			if err != nil || snap == nil || snap.Config == nil {
				t.Fatalf("missing snapshot after sync: %v", err)
			}
			if !pin && snap.Config.Host != domain {
				t.Errorf("listener %s still running, cached host=%q", n.ListenSummary(), snap.Config.Host)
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

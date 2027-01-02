package tlsutil

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Exercise the real CLI using fresh temporary test fixtures.
func TestReview118CertCLI(t *testing.T) {
	bin := os.Getenv("XNODE_REVIEW_118_BIN")
	if bin == "" {
		t.Skip("provide XNODE_REVIEW_118_BIN to run the command-line test")
	}
	const domain = "edge.example.com"
	dir := t.TempDir()
	_, _, bp, pbp := certStoragePaths(dir, domain)
	if err := os.MkdirAll(filepath.Dir(bp), 0700); err != nil {
		t.Fatal(err)
	}
	for path, name := range map[string]string{bp: "other.example.com", pbp: domain} {
		cert, key := review117Pair(t, name)
		if err := os.WriteFile(path, append(cert, key...), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, test := range []struct{ domains, expected string }{
		{domain, "source=prev_bundle"},
		{domain + ",alt.example.com", "status=UNUSABLE("},
	} {
		cfg := map[string]any{"cert_dir": dir, "cache_dir": dir, "nodes": []map[string]any{{"name": "test", "node_type": "trojan", "panel_url": "http://127.0.0.1:1", "panel_token": "mock", "node_id": 1, "cert_mode": "http", "cert_domain": test.domains}}}
		b, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(dir, "config.yml")
		if err = os.WriteFile(p, b, 0600); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command(bin, "-cert-status", "-c", p).CombinedOutput()
		if err != nil || !strings.Contains(string(out), test.expected) {
			t.Fatalf("%q expected %q, err=%v, out=%q", test.domains, test.expected, err, out)
		}
		t.Logf("domains %q: %s", test.domains, test.expected)
	}
}

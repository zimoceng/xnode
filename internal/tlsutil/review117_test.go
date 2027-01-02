package tlsutil

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

func review117Pair(t *testing.T, host string) ([]byte, []byte) {
	t.Helper()
	cert, err := GenerateSelfSigned(host)
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})
}

// A parseable primary bundle may not cover the configured name.
func TestReview117StatusSelectsUsableBundle(t *testing.T) {
	dir := t.TempDir()
	const domain = "edge.example.com"
	m, err := NewACMEManager(ACMEOptions{Mode: "http", Domains: []string{domain}, CertDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.MkdirAll(filepath.Dir(m.bundlePath), 0700); err != nil {
		t.Fatal(err)
	}
	for path, name := range map[string]string{m.bundlePath: "other.example.com", m.prevBundlePath: domain} {
		cert, key := review117Pair(t, name)
		if err = os.WriteFile(path, append(cert, key...), 0600); err != nil {
			t.Fatal(err)
		}
	}
	_, leaf, ok := m.loadValidDiskCert()
	if !ok || leaf.Subject.CommonName != domain {
		t.Fatal("test setup: runtime must select matching backup")
	}
	info := InspectStoredCert(dir, domain)
	if info.Source != "prev_bundle" || info.Subject != leaf.Subject.CommonName {
		t.Fatalf("runtime chose prev_bundle for %q, status chose %q for %q", leaf.Subject.CommonName, info.Source, info.Subject)
	}
}

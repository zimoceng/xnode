package tlsutil

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// P1-9: Reject path-traversal domain names like "...", "..", "a/b", and verify wildcard cert check uses "_.apex".
func TestACMEDomainPathTraversalAndWildcardValidation(t *testing.T) {
	bad := []string{
		"...",
		"..",
		".",
		"../etc/passwd",
		"a/b.example.com",
		`a\b.example.com`,
		"*.*.example.com",
		"*",
		"*.com",
		"-bad.example.com",
	}
	baseDir := t.TempDir()
	for _, d := range bad {
		if IsValidACMEDomain(d) {
			t.Fatalf("expected %q to be rejected by IsValidACMEDomain", d)
		}
		cp, kp := CertPathsForDomain(baseDir, d)
		// Confined strictly inside baseDir/default (never traversing outside baseDir!)
		relC, errC := filepath.Rel(baseDir, cp)
		relK, errK := filepath.Rel(baseDir, kp)
		if errC != nil || errK != nil || filepath.IsAbs(relC) || relC[:2] == ".." || relK[:2] == ".." {
			t.Fatalf("CertPathsForDomain(%q) escaped baseDir: cp=%q kp=%q", d, cp, kp)
		}
		if filepath.Base(filepath.Dir(cp)) != "default" {
			t.Fatalf("expected invalid domain %q to fall back to default dir, got %q", d, cp)
		}
	}
	for _, ok := range []string{"jp1.example.com", "*.edge.example.com"} {
		if !IsValidACMEDomain(ok) {
			t.Fatalf("expected %q to be valid", ok)
		}
	}

	// Wildcard cache check: a cert ONLY valid for apex "example.com" MUST NOT satisfy "*.example.com"!
	dir := t.TempDir()
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "example.com"},
		DNSNames:     []string{"example.com"}, // NO wildcard SAN!
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(60 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalECPrivateKey(priv)
	certPath, keyPath := CertPathsForDomain(dir, "*.example.com")
	_ = os.MkdirAll(filepath.Dir(certPath), 0700)
	_ = os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600)
	_ = os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0600)

	mgr := &ACMEManager{
		opts:     ACMEOptions{Domains: []string{"*.example.com"}},
		certPath: certPath,
		keyPath:  keyPath,
	}
	if cert, _, ok := mgr.loadValidDiskCert(); ok || cert != nil {
		t.Fatalf("apex-only cert must NEVER satisfy wildcard domain *.example.com!")
	}
}

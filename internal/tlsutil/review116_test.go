package tlsutil

import (
	"context"
	"net"
	"os"
	"testing"
	"time"
)

// Simulate exiting after the bundle commit but before the legacy files exist.
func TestReview116CertStatusMatchesBundle(t *testing.T) {
	ca := newMockACMEServer(t, "", nil)
	defer ca.srv.Close()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ca.http01Addr = l.Addr().String()
	l.Close()
	dir := t.TempDir()
	const domain = "status.example.com"
	opts := ACMEOptions{Mode: "http", Domains: []string{domain}, KeyLength: "ec-256", CertDir: dir, HTTPListen: ca.http01Addr, DirectoryURL: ca.srv.URL + "/directory"}
	mgr, err := NewACMEManager(opts)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if err := mgr.EnsureCert(ctx); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(mgr.certPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(mgr.keyPath); err != nil {
		t.Fatal(err)
	}
	ca.srv.Close()
	after, err := NewACMEManager(opts)
	if err != nil {
		t.Fatal(err)
	}
	if err := after.EnsureCert(ctx); err != nil {
		t.Fatalf("bundle did not load: %v", err)
	}
	info := InspectStoredCert(dir, domain)
	if !info.Exists || info.ParseErr != "" || info.NotAfter.IsZero() {
		t.Fatalf("runtime loaded bundle, but cert status exists=%t, error=%q, expiry=%v", info.Exists, info.ParseErr, info.NotAfter)
	}
}

package protocol

import (
	"errors"
	"testing"

	"xiaov2b-node/internal/config"
)

func TestCheckStaticTLSUnchanged(t *testing.T) {
	// 1. ACME HTTP/DNS mode rejects dropped domain, changed domain, or HTTP wildcard.
	httpCfg := config.NodeConfig{CertMode: "http"}
	if err := CheckStaticTLSUnchanged(httpCfg, []string{"edge.example.com"}, ""); !errors.Is(err, ErrRestartRequired) {
		t.Fatalf("expected ErrRestartRequired when ACME domain dropped, got %v", err)
	}
	if err := CheckStaticTLSUnchanged(httpCfg, []string{"edge.example.com"}, "other.example.com"); !errors.Is(err, ErrRestartRequired) {
		t.Fatalf("expected ErrRestartRequired when ACME domain changed, got %v", err)
	}
	if err := CheckStaticTLSUnchanged(httpCfg, []string{"edge.example.com"}, "*.example.com"); !errors.Is(err, ErrRestartRequired) {
		t.Fatalf("expected ErrRestartRequired for wildcard under cert_mode=http, got %v", err)
	}

	// 2. Equivalent case / trailing dot / multi-domain normalization succeeds cleanly.
	if err := CheckStaticTLSUnchanged(httpCfg, []string{"edge.example.com", "b.example.com"}, "EDGE.example.com., B.EXAMPLE.COM"); err != nil {
		t.Fatalf("expected normalized identical domains to pass, got %v", err)
	}

	// 3. Pinned local CertDomain stays valid even if panel drops host.
	pinnedCfg := config.NodeConfig{CertMode: "http", CertDomain: "edge.example.com"}
	if err := CheckStaticTLSUnchanged(pinnedCfg, []string{"edge.example.com"}, ""); err != nil {
		t.Fatalf("expected pinned cert_domain to survive empty panel SNI, got %v", err)
	}

	// 4. Non-ACME modes (file / selfsigned / auto / empty) MUST allow panel host updates without false ErrRestartRequired.
	for _, mode := range []string{"file", "selfsigned", "auto", ""} {
		nc := config.NodeConfig{CertMode: mode}
		if err := CheckStaticTLSUnchanged(nc, []string{"a.example.com"}, "b.example.com"); err != nil {
			t.Fatalf("cert_mode=%q unexpectedly rejected host update: %v", mode, err)
		}
		if err := CheckStaticTLSUnchanged(nc, []string{"a.example.com"}, ""); err != nil {
			t.Fatalf("cert_mode=%q unexpectedly rejected empty host update: %v", mode, err)
		}
	}
}

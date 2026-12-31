package outbound

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"

	"xiaov2b-node/internal/audit"
	"xiaov2b-node/internal/config"
)

// P0-8: SOCKS5 chain MUST NEVER bypass literal private/bogon/zone-scoped IP SSRF protection!
func TestSOCKS5ChainCannotBypassSSRF(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	chain, err := NewChainRouter([]config.OutboundConfig{{
		Name:          "res-s5",
		Type:          "socks5",
		Address:       "127.0.0.1:1", // unreachable port; SSRF must block BEFORE dialing SOCKS5!
		DomainKeyword: []string{"127", "169", "fe80", "localhost"},
	}}, logger)
	if err != nil {
		t.Fatal(err)
	}

	d := &Dialer{
		IPFilter: audit.NewIPFilter(true),
		Chain:    chain,
	}

	for _, target := range []string{
		"127.0.0.1",
		"169.254.169.254",
		"192.168.1.1",
		"::1",
		"fe80::1%eth0",
		"64:ff9b:1::127.0.0.1",
	} {
		if chain.Match(target) != nil {
			t.Fatalf("ChainRouter.Match(%q) should skip literal/zone-scoped IPs", target)
		}
		_, err := d.DialTCP(context.Background(), target, 80)
		if !errors.Is(err, ErrBlockedBySSRF) {
			t.Fatalf("DialTCP(%q) expected ErrBlockedBySSRF, got: %v", target, err)
		}
	}
}

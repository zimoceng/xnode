package dns

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"xiaov2b-node/internal/config"
)

func startMockUDPNS(t *testing.T, replyIP [4]byte, ttl uint32) string {
	t.Helper()
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := pc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			var p dnsmessage.Parser
			hdr, err := p.Start(buf[:n])
			if err != nil {
				continue
			}
			q, err := p.Question()
			if err != nil {
				continue
			}
			resp := dnsmessage.Message{
				Header: dnsmessage.Header{
					ID:                 hdr.ID,
					Response:           true,
					RecursionAvailable: true,
					RCode:              dnsmessage.RCodeSuccess,
				},
				Questions: []dnsmessage.Question{q},
				Answers: []dnsmessage.Resource{
					{
						Header: dnsmessage.ResourceHeader{
							Name:  q.Name,
							Type:  dnsmessage.TypeA,
							Class: dnsmessage.ClassINET,
							TTL:   ttl,
						},
						Body: &dnsmessage.AResource{A: replyIP},
					},
				},
			}
			wire, err := resp.Pack()
			if err != nil {
				continue
			}
			_, _ = pc.WriteToUDP(wire, addr)
		}
	}()
	return pc.LocalAddr().String()
}

func TestDNSUnlockRoutingAndRuleFileHotReload(t *testing.T) {
	defaultDNS := startMockUDPNS(t, [4]byte{203, 0, 113, 1}, 120)
	unlockDNS := startMockUDPNS(t, [4]byte{198, 51, 100, 99}, 45)

	tmpDir := t.TempDir()
	ruleFile := filepath.Join(tmpDir, "unlock.txt")
	if err := os.WriteFile(ruleFile, []byte("+.netflix.com\n"), 0600); err != nil {
		t.Fatal(err)
	}

	router, err := NewRouter(config.DNSConfig{
		Strategy:    "ipv4_only",
		Servers:     []string{defaultDNS},
		MinTTL:      "15s",
		MaxTTL:      "300s",
		NegativeTTL: "10s",
		Timeout:     "2s",
		UnlockRules: []config.DNSUnlockRule{
			{
				Name:      "jp-unlock",
				DNS:       unlockDNS,
				RuleFiles: []string{ruleFile},
			},
		},
	}, nil)
	if err != nil {
		t.Fatalf("NewRouter: %v", err)
	}

	ctx := context.Background()

	// 1. Unlocked domain hits unlockDNS (198.51.100.99)
	ip, err := router.ResolveOne(ctx, "www.netflix.com")
	if err != nil || ip.String() != "198.51.100.99" {
		t.Fatalf("expected unlock IP 198.51.100.99 for www.netflix.com, got ip=%v err=%v", ip, err)
	}
	// 2. Normal domain hits defaultDNS (203.0.113.1)
	ip2, err := router.ResolveOne(ctx, "example.com")
	if err != nil || ip2.String() != "203.0.113.1" {
		t.Fatalf("expected default IP 203.0.113.1 for example.com, got ip=%v err=%v", ip2, err)
	}

	// 3. Hot-reload ruleFile with new domain disneyplus.com (advance mtime & scan clock)
	if err := os.WriteFile(ruleFile, []byte("+.netflix.com\nDOMAIN-SUFFIX,disneyplus.com\n"), 0600); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(2 * time.Second)
	_ = os.Chtimes(ruleFile, future, future)
	router.lastFileScan.Store(0)

	ip3, err := router.ResolveOne(ctx, "api.disneyplus.com")
	if err != nil || ip3.String() != "198.51.100.99" {
		t.Fatalf("expected hot-reloaded unlock IP 198.51.100.99 for api.disneyplus.com, got ip=%v err=%v", ip3, err)
	}
}

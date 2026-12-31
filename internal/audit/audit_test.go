package audit

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestIPFilterFullBogonAndMappedIPv6(t *testing.T) {
	f := NewIPFilter(true)

	blocked := []string{
		"0.0.0.0",
		"0.1.2.3",
		"10.0.0.1",
		"100.64.0.1",
		"127.0.0.1",
		"169.254.169.254",
		"172.16.0.1",
		"192.168.1.1",
		"198.18.0.1",
		"224.0.0.1",
		"::1",
		"fc00::1",
		"fe80::1",
		"::ffff:127.0.0.1",
		"::ffff:169.254.169.254",
	}
	for _, s := range blocked {
		if !f.IsBlocked(net.ParseIP(s)) {
			t.Fatalf("expected bogon/private IP %s to be blocked", s)
		}
	}

	allowed := []string{"1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"}
	for _, s := range allowed {
		if f.IsBlocked(net.ParseIP(s)) {
			t.Fatalf("expected public IP %s to be allowed", s)
		}
	}
}

func TestPlaintextBTSniffing(t *testing.T) {
	btMagic := append([]byte("\x13BitTorrent protocol"), make([]byte, 48)...)
	if !IsPlaintextBT(btMagic) {
		t.Fatalf("expected BitTorrent handshake magic to be detected")
	}
	httpAnnounce := []byte("GET /announce?info_hash=%12%34&peer_id=abc HTTP/1.1\r\nHost: tracker.test\r\n\r\n")
	if !IsPlaintextBT(httpAnnounce) {
		t.Fatalf("expected HTTP tracker announce to be detected")
	}
	dht := []byte("d1:ad2:id20:abcdefghij0123456789e1:q4:ping1:t2:aa1:y1:qe")
	if !IsPlaintextBT(dht) {
		t.Fatalf("expected UDP DHT bencode packet to be detected")
	}
	normalHTTP := []byte("GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n")
	if IsPlaintextBT(normalHTTP) {
		t.Fatalf("normal HTTP must not trigger BT detector")
	}
}

func TestDomainMatcherTrieAndClashRuleFile(t *testing.T) {
	tmpDir := t.TempDir()
	ruleFile := filepath.Join(tmpDir, "unlock-jp.txt")
	content := `
# Clash & plain mixed rules
+.netflix.com
DOMAIN-SUFFIX,disneyplus.com
DOMAIN,api.openai.com
DOMAIN-KEYWORD,abema
IP-CIDR,1.2.3.0/24,DIRECT
regexp:(^|\.)dmm\.co\.jp$
bahamut.com.tw
`
	if err := os.WriteFile(ruleFile, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}

	m, err := NewDomainMatcher([]RuleSpec{
		{GroupID: 1, Name: "jp", Files: []string{ruleFile}},
		{GroupID: 2, Name: "us", Suffixes: []string{"hulu.com"}},
	}, nil)
	if err != nil {
		t.Fatalf("NewDomainMatcher: %v", err)
	}

	tests := map[string]int{
		"netflix.com":            1,
		"www.netflix.com":        1,
		"a.b.disneyplus.com":     1,
		"api.openai.com":         1,
		"chat.openai.com":        0, // exact DOMAIN,api.openai.com only
		"live-abema.example.org": 1,
		"www.dmm.co.jp":          1,
		"ani.gamer.bahamut.com.tw": 1,
		"play.hulu.com":          2,
		"google.com":             0,
	}
	for dom, want := range tests {
		if got := m.Match(dom); got != want {
			t.Fatalf("Match(%q) = %d, want %d", dom, got, want)
		}
	}
}

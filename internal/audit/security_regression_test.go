package audit

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"io"
	"log/slog"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

// P1-11: IPv6 transition ranges + zone-scoped IPv6 SSRF protection.
func TestIPFilterIPv6TransitionAndZoneID(t *testing.T) {
	f := NewIPFilter(true)
	blocked := []string{
		"64:ff9b::127.0.0.1",
		"64:ff9b:1::10.0.0.1",
		"::ffff:0:127.0.0.1",
		"::127.0.0.1",
		"2002:c0a8:0101::1",
		"2001:0000:4136:e378:8000:63bf:3fff:fdd2", // Teredo 2001::/32
		"fec0::1",
		"fe80::1%eth0",
	}
	for _, host := range blocked {
		isLit, isBlk := f.IsBlockedLiteralHost(host)
		if !isLit || !isBlk {
			t.Fatalf("expected %q to be detected as blocked literal IP (isLit=%v isBlk=%v)", host, isLit, isBlk)
		}
	}
	// Public IPv6 must remain allowed
	if isLit, isBlk := f.IsBlockedLiteralHost("2606:4700:4700::1111"); !isLit || isBlk {
		t.Fatalf("expected public IPv6 to be allowed (isLit=%v isBlk=%v)", isLit, isBlk)
	}
}

type oneByteReader struct {
	data []byte
	pos  int
}

func (r *oneByteReader) Read(p []byte) (int, error) {
	if r.pos >= len(r.data) {
		return 0, io.EOF
	}
	p[0] = r.data[r.pos]
	r.pos++
	return 1, nil
}

// P0-9: 1-byte TCP split ClientHello, multi-record 0x16 TLS, HTTP CONNECT/LF/abs-URI, and BEP 15 UDP tracker.
func TestSniffReassemblyAndProtocolEdgeCases(t *testing.T) {
	// Capture real TLS ClientHello
	p1, p2 := net.Pipe()
	go func() {
		c := tls.Client(p1, &tls.Config{ServerName: "secret.blocked.test", InsecureSkipVerify: true})
		_ = c.Handshake()
		_ = p1.Close()
	}()
	rawCH := make([]byte, 4096)
	nCH, _ := p2.Read(rawCH)
	_ = p2.Close()
	ch := rawCH[:nCH]

	// 1. Feed 1 byte at a time through ReadSniffBuffer!
	buf, err := ReadSniffBuffer(&oneByteReader{data: ch})
	if err != nil && err != io.EOF {
		t.Fatalf("ReadSniffBuffer 1-byte split err: %v", err)
	}
	if h, proto := SniffHost(buf); h != "secret.blocked.test" || proto != "tls" {
		t.Fatalf("1-byte split TLS SNI failed: host=%q proto=%q (len=%d)", h, proto, len(buf))
	}

	// 2. Multi-record 0x16 fragmented TLS ClientHello (split inner handshake body across 2 TLS records!)
	hsBody := ch[5:]
	mid := len(hsBody) / 2
	var multiRec bytes.Buffer
	multiRec.Write([]byte{0x16, 0x03, 0x01, byte(mid >> 8), byte(mid)})
	multiRec.Write(hsBody[:mid])
	rem := len(hsBody) - mid
	multiRec.Write([]byte{0x16, 0x03, 0x01, byte(rem >> 8), byte(rem)})
	multiRec.Write(hsBody[mid:])
	if h, _ := SniffHost(multiRec.Bytes()); h != "secret.blocked.test" {
		t.Fatalf("multi-record 0x16 TLS SNI failed: got %q", h)
	}

	// 3. HTTP edge cases: bare LF, CONNECT host:443, absolute URI
	if h, _ := SniffHost([]byte("GET / HTTP/1.1\nHost: barelf.test:8080\n\n")); h != "barelf.test" {
		t.Fatalf("bare LF HTTP Host failed: got %q", h)
	}
	if h, _ := SniffHost([]byte("CONNECT proxy.connect.test:443 HTTP/1.1\r\n\r\n")); h != "proxy.connect.test" {
		t.Fatalf("HTTP CONNECT failed: got %q", h)
	}
	if h, _ := SniffHost([]byte("GET http://absuri.test/file HTTP/1.1\r\n\r\n")); h != "absuri.test" {
		t.Fatalf("HTTP absolute URI failed: got %q", h)
	}

	// 4. BEP 15 UDP Tracker connect magic 0x0000041727101980
	var bep15 [16]byte
	binary.BigEndian.PutUint64(bep15[0:8], 0x0000041727101980)
	if !IsPlaintextBT(bep15[:]) {
		t.Fatalf("expected BEP 15 UDP tracker packet to be blocked by IsPlaintextBT")
	}
}

// P1-12 & P2-9: Lenient regex compilation, DOMAIN-REGEX with commas inside {3,5}, *. prefix, inline comments.
func TestDomainMatcherLenientAndRuleParsing(t *testing.T) {
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))
	m, err := NewDomainMatcherLenient([]RuleSpec{{
		GroupID:  1,
		Name:     "panel",
		Suffixes: []string{"*.valid.test"},
		Regexes:  []string{"(?!invalid_pcre)", `^cdn[0-9]{1,3}\.media\.test$`},
	}}, logger)
	if err != nil {
		t.Fatalf("NewDomainMatcherLenient must not fail on invalid PCRE regex: %v", err)
	}
	if !strings.Contains(logBuf.String(), "skipping") && !strings.Contains(strings.ToLower(logBuf.String()), "regex") {
		t.Fatalf("expected warning log for skipped invalid PCRE regex, got %q", logBuf.String())
	}
	if m.Match("sub.valid.test") != 1 {
		t.Fatalf("expected valid suffix rule to survive alongside invalid PCRE regex")
	}
	if m.Match("CDN42.MEDIA.TEST") != 1 {
		t.Fatalf("expected case-insensitive regex with {1,3} quantifier to match")
	}

	// Clash rule file parser: inline comment before quotes + comma inside regex quantifier + trailing policy!
	tmpRule := t.TempDir() + "/rules.list"
	if err := os.WriteFile(tmpRule, []byte(
		"DOMAIN-SUFFIX,\"quoted.test\" # trailing comment\n"+
			"DOMAIN-REGEX,^vid[0-9]{2,4}\\.stream\\.test$,REJECT # comment\n",
	), 0600); err != nil {
		t.Fatal(err)
	}
	m2, err := NewDomainMatcher([]RuleSpec{{GroupID: 2, Name: "clash", Files: []string{tmpRule}}}, nil)
	if err != nil {
		t.Fatalf("NewDomainMatcher clash parse failed: %v", err)
	}
	if m2.Match("a.quoted.test") != 2 || m2.Match("vid99.stream.test") != 2 {
		t.Fatalf("expected parsed Clash quoted suffix & comma-quantifier regex (with ,REJECT stripped) to match")
	}
}

// CR-6: 1-byte HTTP split MUST NOT return partial host ("s"), and multi-record TLS with recLen<=3 MUST reassemble!
func TestCR6_OneByteHTTPSplitAndTinyRecordTLSReassembly(t *testing.T) {
	// 1. 1-byte HTTP GET split
	httpReq := []byte("GET /path HTTP/1.1\r\nHost: secret.blocked.test:8080\r\nUser-Agent: curl\r\n\r\n")
	buf, err := ReadSniffBuffer(&oneByteReader{data: httpReq})
	if err != nil && err != io.EOF {
		t.Fatalf("ReadSniffBuffer 1-byte HTTP GET err: %v", err)
	}
	if h, proto := SniffHost(buf); h != "secret.blocked.test" || proto != "http" {
		t.Fatalf("CR-6 REGRESSION: 1-byte HTTP split returned partial host=%q proto=%q (buf=%q)", h, proto, string(buf))
	}

	// 2. 1-byte HTTP CONNECT split
	connReq := []byte("CONNECT secret.blocked.test:443 HTTP/1.1\r\n\r\n")
	bufC, err := ReadSniffBuffer(&oneByteReader{data: connReq})
	if err != nil && err != io.EOF {
		t.Fatalf("ReadSniffBuffer 1-byte HTTP CONNECT err: %v", err)
	}
	if h, proto := SniffHost(bufC); h != "secret.blocked.test" || proto != "http" {
		t.Fatalf("CR-6 REGRESSION: 1-byte HTTP CONNECT returned partial host=%q proto=%q", h, proto)
	}

	// 3. Multi-record TLS ClientHello with first record payload length = 2 bytes (recLen <= 3)!
	p1, p2 := net.Pipe()
	go func() {
		c := tls.Client(p1, &tls.Config{ServerName: "tiny-rec.blocked.test", InsecureSkipVerify: true})
		_ = c.Handshake()
		_ = p1.Close()
	}()
	rawCH := make([]byte, 4096)
	nCH, _ := p2.Read(rawCH)
	_ = p2.Close()
	hsBody := rawCH[5:nCH]

	var tinyMulti bytes.Buffer
	tinyMulti.Write([]byte{0x16, 0x03, 0x01, 0x00, 0x02})
	tinyMulti.Write(hsBody[:2])
	tinyMulti.Write([]byte{0x16, 0x03, 0x01, 0x00, 0x03})
	tinyMulti.Write(hsBody[2:5])
	rem := hsBody[5:]
	tinyMulti.Write([]byte{0x16, 0x03, 0x01, byte(len(rem) >> 8), byte(len(rem))})
	tinyMulti.Write(rem)

	bufT, err := ReadSniffBuffer(&oneByteReader{data: tinyMulti.Bytes()})
	if err != nil && err != io.EOF {
		t.Fatalf("ReadSniffBuffer tiny-record TLS err: %v", err)
	}
	if h, proto := SniffHost(bufT); h != "tiny-rec.blocked.test" || proto != "tls" {
		t.Fatalf("CR-6 REGRESSION: tiny-record (recLen=2) TLS SNI failed: host=%q proto=%q (read=%d/%d)", h, proto, len(bufT), tinyMulti.Len())
	}
}

// H-9 & M-6: Non-standard numeric IPv4 SSRF forms, internal hostnames, SetExtraBlocked, and extended DHT window.
func TestH9AndM6_NonStandardIPv4InternalHostnamesAndDHT(t *testing.T) {
	f := NewIPFilter(true)
	for _, tricky := range []string{
		"127.1",
		"0177.0.0.1",
		"2130706433",
		"0x7f000001",
		"127.0.0.1.",
		"10.1",
		"169.254.169.254.",
	} {
		isLit, isBlk := f.IsBlockedLiteralHost(tricky)
		if !isLit || !isBlk {
			t.Fatalf("H-9 REGRESSION: non-standard IPv4 %q was not blocked (isLit=%v isBlk=%v)", tricky, isLit, isBlk)
		}
	}
	// Public dotted-decimal remains allowed
	if isLit, isBlk := f.IsBlockedLiteralHost("93.184.216.34"); !isLit || isBlk {
		t.Fatalf("expected public IPv4 93.184.216.34 to be allowed (isLit=%v isBlk=%v)", isLit, isBlk)
	}

	for _, internal := range []string{
		"localhost",
		"sub.localhost",
		"printer.local",
		"metadata.google.internal",
		"router.lan",
		"nas.home.arpa",
		"singlelabelhost",
	} {
		if !f.IsBlockedInternalHostname(internal) {
			t.Fatalf("H-9 REGRESSION: internal hostname %q was not blocked", internal)
		}
	}
	if f.IsBlockedInternalHostname("api.example.com") {
		t.Fatalf("public domain api.example.com must not be marked internal")
	}

	// M-6: Extended 256B DHT sniff window catching 1:rd2:id20: past byte 96!
	dhtPkt := append([]byte("d1:ad2:id20:01234567890123456789e1:x90:"), bytes.Repeat([]byte("z"), 90)...)
	dhtPkt = append(dhtPkt, []byte("1:rd2:id20:abcdefghij0123456789ee")...)
	if !IsPlaintextBT(dhtPkt) {
		t.Fatalf("M-6 REGRESSION: DHT packet with 1:rd2:id20: past byte 96 was not blocked")
	}
}

// H-1: Non-TLS binary streams starting with 0x16 MUST NOT stall in NeedsMoreSniffBytes / ReadSniffBuffer!
func TestH1_NonTLSBinaryStartingWith0x16NeverBlocks(t *testing.T) {
	cases := []struct {
		name string
		data []byte
	}{
		{"2B_non_tls", []byte{0x16, 0x99}},
		{"5B_non_tls", []byte{0x16, 0xde, 0xad, 0xbe, 0xef}},
		{"invalid_recLen_0", []byte{0x16, 0x03, 0x01, 0x00, 0x00, 0xaa}},
		{"invalid_recLen_huge", []byte{0x16, 0x03, 0x01, 0x99, 0x99, 0xaa}},
		{"non_tls_after_tiny_record", []byte{0x16, 0x03, 0x01, 0x00, 0x02, 0x01, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}},
	}
	for _, tc := range cases {
		if NeedsMoreSniffBytes(tc.data) {
			t.Fatalf("H-1 REGRESSION (%s): NeedsMoreSniffBytes returned true for non-TLS %x", tc.name, tc.data)
		}
	}

	// Verify ReadSniffBuffer returns immediately on live conn sending [0x16, 0xde, 0xad, 0xbe, 0xef] without closing!
	c, s := net.Pipe()
	defer c.Close()
	defer s.Close()
	go func() {
		_, _ = c.Write([]byte{0x16, 0xde, 0xad, 0xbe, 0xef})
	}()
	_ = s.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	start := time.Now()
	got, err := ReadSniffBuffer(s)
	if err != nil {
		t.Fatalf("H-1 REGRESSION: ReadSniffBuffer stalled/failed on non-TLS 0x16 stream: err=%v elapsed=%v", err, time.Since(start))
	}
	if !bytes.Equal(got, []byte{0x16, 0xde, 0xad, 0xbe, 0xef}) {
		t.Fatalf("unexpected sniff buffer: %x", got)
	}
}

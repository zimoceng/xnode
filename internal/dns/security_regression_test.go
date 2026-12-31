package dns

import (
	"context"
	"encoding/binary"
	"io"
	"log/slog"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"xiaov2b-node/internal/config"
)

// P1-10: Verify SERVFAIL is NOT negatively cached, multi-upstream failover works, and bounded LRU does not wipe all entries!
func TestDNSFailoverNoServfailNegCacheAndBoundedLRU(t *testing.T) {
	// Server 1: returns SERVFAIL on first query, then fails/drops
	var s1Calls atomic.Int32
	s1, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer s1.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := s1.ReadFromUDP(buf)
			if err != nil {
				return
			}
			s1Calls.Add(1)
			if n < 12 {
				continue
			}
			// Reply QR=1, RCODE=2 (SERVFAIL), QDCOUNT=1, ANCOUNT=0 echoing question
			resp := make([]byte, n)
			copy(resp, buf[:n])
			resp[2] = 0x81 // QR=1, RD=1
			resp[3] = 0x82 // RA=1, RCODE=SERVFAIL(2)
			resp[6], resp[7] = 0, 0
			resp[8], resp[9] = 0, 0
			resp[10], resp[11] = 0, 0
			_, _ = s1.WriteToUDP(resp, addr)
		}
	}()

	// Server 2: valid authoritative A record 93.184.216.34
	s2, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := s2.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if n < 12 {
				continue
			}
			// Find end of QNAME + QTYPE(2) + QCLASS(2)
			off := 12
			for off < n && buf[off] != 0 {
				off += int(buf[off]) + 1
			}
			qEnd := off + 1 + 4
			if qEnd > n {
				continue
			}
			resp := make([]byte, 0, qEnd+16)
			resp = append(resp, buf[:qEnd]...)
			resp[2] = 0x81
			resp[3] = 0x80 // NOERROR
			binary.BigEndian.PutUint16(resp[4:6], 1)
			binary.BigEndian.PutUint16(resp[6:8], 1)
			binary.BigEndian.PutUint16(resp[8:10], 0)
			binary.BigEndian.PutUint16(resp[10:12], 0)
			// Answer: pointer 0xc00c, Type A (1), Class IN (1), TTL 60, RDLEN 4, 93.184.216.34
			resp = append(resp, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 93, 184, 216, 34)
			_, _ = s2.WriteToUDP(resp, addr)
		}
	}()

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	router, err := NewRouter(config.DNSConfig{
		Strategy: "ipv4_only",
		Servers:  []string{s1.LocalAddr().String(), s2.LocalAddr().String()},
		Timeout:  "2s",
	}, logger)
	if err != nil {
		t.Fatal(err)
	}

	ip, err := router.ResolveOne(context.Background(), "failover.example.com")
	if err != nil {
		t.Fatalf("expected failover from SERVFAIL s1 to healthy s2, got err: %v", err)
	}
	if ip.String() != "93.184.216.34" {
		t.Fatalf("unexpected resolved IP: %s", ip.String())
	}

	// Verify SERVFAIL-only upstream is NOT negatively cached!
	routerOnlyFail, _ := NewRouter(config.DNSConfig{
		Strategy:    "ipv4_only",
		Servers:     []string{s1.LocalAddr().String()},
		NegativeTTL: "30s",
		Timeout:     "1s",
	}, logger)
	before := s1Calls.Load()
	_, _ = routerOnlyFail.ResolveOne(context.Background(), "servfail-only.test")
	_, _ = routerOnlyFail.ResolveOne(context.Background(), "servfail-only.test")
	if s1Calls.Load()-before < 2 {
		t.Fatalf("SERVFAIL must NOT be negatively cached! expected >=2 upstream calls, got %d", s1Calls.Load()-before)
	}

	// Verify bounded LRU evicts only oldest entries rather than wiping the whole cache!
	for i := 0; i < maxDNSCacheEntries+50; i++ {
		key := "lru-key-" + string(rune('a'+(i%26))) + "-" + time.Duration(i).String()
		router.storeCache(key, cacheEntry{key: key, ips: []net.IP{net.ParseIP("1.1.1.1")}, expiresAt: time.Now().Add(time.Minute)})
	}
	router.mu.Lock()
	sz := len(router.cacheMap)
	router.mu.Unlock()
	if sz != maxDNSCacheEntries {
		t.Fatalf("expected LRU cache to stay bounded at exactly %d entries (no full wipe!), got %d", maxDNSCacheEntries, sz)
	}
}

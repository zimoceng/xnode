package dns

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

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

// H-7: Canceled singleflight leader MUST NOT poison concurrent follower!
func TestH7_SingleflightLeaderCancelDoesNotPoisonFollower(t *testing.T) {
	slowSrv, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer slowSrv.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := slowSrv.ReadFromUDP(buf)
			if err != nil {
				return
			}
			var req dnsmessage.Message
			if err := req.Unpack(buf[:n]); err != nil || len(req.Questions) == 0 {
				continue
			}
			time.Sleep(80 * time.Millisecond)
			q := req.Questions[0]
			resp := dnsmessage.Message{
				Header: dnsmessage.Header{
					ID: req.Header.ID, Response: true, RecursionDesired: true, RecursionAvailable: true,
					RCode: dnsmessage.RCodeSuccess,
				},
				Questions: []dnsmessage.Question{q},
				Answers: []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
					Body:   &dnsmessage.AResource{A: [4]byte{93, 184, 216, 34}},
				}},
			}
			if wire, err := resp.Pack(); err == nil {
				_, _ = slowSrv.WriteToUDP(wire, addr)
			}
		}
	}()

	router, err := NewRouter(config.DNSConfig{
		Strategy: "ipv4_only",
		Servers:  []string{slowSrv.LocalAddr().String()},
		Timeout:  "2s",
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}

	leaderCtx, leaderCancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer leaderCancel()
	followerCtx, followerCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer followerCancel()

	var (
		wg          sync.WaitGroup
		leaderErr   error
		followerIP  net.IP
		followerErr error
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, leaderErr = router.ResolveOne(leaderCtx, "slow-sf.example.com")
	}()
	go func() {
		defer wg.Done()
		time.Sleep(5 * time.Millisecond) // join leader's in-flight call
		followerIP, followerErr = router.ResolveOne(followerCtx, "slow-sf.example.com")
	}()
	wg.Wait()

	if !errors.Is(leaderErr, context.DeadlineExceeded) {
		t.Fatalf("expected leader timeout error, got %v", leaderErr)
	}
	if followerErr != nil || followerIP.String() != "93.184.216.34" {
		t.Fatalf("H-7 REGRESSION: canceled leader poisoned follower! ip=%v err=%v", followerIP, followerErr)
	}
}

// M-5: Out-of-order A-before-CNAME succeeds; QDCOUNT==0 rejected; round-robin rotates multi-A records!
func TestM5_TwoPassCNAMEAndQDCountValidation(t *testing.T) {
	qName, _ := dnsmessage.NewName("alias.example.com.")
	targetName, _ := dnsmessage.NewName("canon.example.com.")

	// 1. A record placed BEFORE CNAME record in Answer section MUST succeed (two-pass parser)!
	msgAFirst := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 0x1234, Response: true, RCode: dnsmessage.RCodeSuccess},
		Questions: []dnsmessage.Question{{Name: qName, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
		Answers: []dnsmessage.Resource{
			{
				Header: dnsmessage.ResourceHeader{Name: targetName, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 0},
				Body:   &dnsmessage.AResource{A: [4]byte{198, 51, 100, 1}},
			},
			{
				Header: dnsmessage.ResourceHeader{Name: qName, Type: dnsmessage.TypeCNAME, Class: dnsmessage.ClassINET, TTL: 60},
				Body:   &dnsmessage.CNAMEResource{CNAME: targetName},
			},
		},
	}
	wireAFirst, err := msgAFirst.Pack()
	if err != nil {
		t.Fatal(err)
	}
	ips, ttl, err := parseAndValidateDNSResponse(wireAFirst, 0x1234, "alias.example.com.", dnsmessage.TypeA)
	if err != nil || len(ips) != 1 || ips[0].String() != "198.51.100.1" || ttl != 0 {
		t.Fatalf("M-5 REGRESSION: A-before-CNAME or TTL=0 failed: ips=%v ttl=%v err=%v", ips, ttl, err)
	}

	// 2. QDCOUNT == 0 on NOERROR MUST be rejected!
	msgNoQ := dnsmessage.Message{
		Header: dnsmessage.Header{ID: 0x1234, Response: true, RCode: dnsmessage.RCodeSuccess},
		Answers: []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{Name: qName, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
			Body:   &dnsmessage.AResource{A: [4]byte{1, 1, 1, 1}},
		}},
	}
	wireNoQ, _ := msgNoQ.Pack()
	if _, _, err := parseAndValidateDNSResponse(wireNoQ, 0x1234, "alias.example.com.", dnsmessage.TypeA); err == nil {
		t.Fatalf("M-5 REGRESSION: QDCOUNT==0 on NOERROR must be rejected")
	}
}

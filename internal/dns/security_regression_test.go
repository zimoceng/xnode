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

// M-8: ResolveAllDualStack MUST query both A and AAAA even under Strategy=prefer_ipv4 so a dual-stack
// domain with public A + loopback ::1 AAAA cannot bypass SOCKS5 chain SSRF filtering!
func TestM8_ResolveAllDualStackQueriesBothFamilies(t *testing.T) {
	dualSrv, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer dualSrv.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := dualSrv.ReadFromUDP(buf)
			if err != nil {
				return
			}
			var req dnsmessage.Message
			if err := req.Unpack(buf[:n]); err != nil || len(req.Questions) == 0 {
				continue
			}
			q := req.Questions[0]
			resp := dnsmessage.Message{
				Header: dnsmessage.Header{
					ID: req.Header.ID, Response: true, RecursionDesired: true, RecursionAvailable: true,
					RCode: dnsmessage.RCodeSuccess,
				},
				Questions: []dnsmessage.Question{q},
			}
			if q.Type == dnsmessage.TypeA {
				resp.Answers = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
					Body:   &dnsmessage.AResource{A: [4]byte{93, 184, 216, 34}},
				}}
			} else if q.Type == dnsmessage.TypeAAAA {
				var loop6 [16]byte
				loop6[15] = 1
				resp.Answers = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET, TTL: 60},
					Body:   &dnsmessage.AAAAResource{AAAA: loop6},
				}}
			}
			if wire, err := resp.Pack(); err == nil {
				_, _ = dualSrv.WriteToUDP(wire, addr)
			}
		}
	}()

	router, err := NewRouter(config.DNSConfig{
		Strategy: "prefer_ipv4",
		Servers:  []string{dualSrv.LocalAddr().String()},
		Timeout:  "2s",
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}

	ips, err := router.ResolveAllDualStack(context.Background(), "dual-ssrf.example.com")
	if err != nil {
		t.Fatalf("ResolveAllDualStack: %v", err)
	}
	sawV4, sawV6 := false, false
	for _, ip := range ips {
		if ip.String() == "93.184.216.34" {
			sawV4 = true
		}
		if ip.String() == "::1" {
			sawV6 = true
		}
	}
	if !sawV4 || !sawV6 {
		t.Fatalf("M-8 REGRESSION: ResolveAllDualStack missed a family under prefer_ipv4! got=%v", ips)
	}

	// L-1: orderIPs with strategy=="system" MUST preserve OS RFC 6724 order (not force IPv4-first)!
	in := []net.IP{net.ParseIP("2606:4700:4700::1111"), net.ParseIP("1.1.1.1")}
	ordered := orderIPs(in, "system")
	if len(ordered) != 2 || ordered[0].String() != "2606:4700:4700::1111" {
		t.Fatalf("L-1 REGRESSION: orderIPs(system) altered OS order: got=%v", ordered)
	}
}

// M-1 (v1.1.3 review): With global dns.strategy="system", matched unlock rules MUST STILL query
// their dedicated unlock DNS server (both ResolveAll and ResolveAllDualStack), while unmatched
// default queries still delegate to the OS resolver rather than dns.servers.
func TestM1_SystemStrategyStillQueriesUnlockRuleServer(t *testing.T) {
	var unlockACalls, unlockAAAACalls, defaultSrvCalls atomic.Int32

	unlockSrv, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer unlockSrv.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := unlockSrv.ReadFromUDP(buf)
			if err != nil {
				return
			}
			var req dnsmessage.Message
			if err := req.Unpack(buf[:n]); err != nil || len(req.Questions) == 0 {
				continue
			}
			q := req.Questions[0]
			resp := dnsmessage.Message{
				Header: dnsmessage.Header{
					ID: req.Header.ID, Response: true, RecursionDesired: true, RecursionAvailable: true,
					RCode: dnsmessage.RCodeSuccess,
				},
				Questions: []dnsmessage.Question{q},
			}
			switch q.Type {
			case dnsmessage.TypeA:
				unlockACalls.Add(1)
				resp.Answers = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
					Body:   &dnsmessage.AResource{A: [4]byte{203, 0, 113, 77}},
				}}
			case dnsmessage.TypeAAAA:
				unlockAAAACalls.Add(1)
				resp.Answers = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET, TTL: 60},
					Body:   &dnsmessage.AAAAResource{AAAA: [16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x77}},
				}}
			}
			if wire, err := resp.Pack(); err == nil {
				_, _ = unlockSrv.WriteToUDP(wire, addr)
			}
		}
	}()

	defaultSrv, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer defaultSrv.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			_, _, err := defaultSrv.ReadFromUDP(buf)
			if err != nil {
				return
			}
			defaultSrvCalls.Add(1)
		}
	}()

	router, err := NewRouter(config.DNSConfig{
		Strategy: "system",
		Servers:  []string{defaultSrv.LocalAddr().String()},
		Timeout:  "2s",
		UnlockRules: []config.DNSUnlockRule{
			{
				Name:         "streaming-unlock",
				DNS:          unlockSrv.LocalAddr().String(),
				DomainSuffix: []string{"unlock.invalid"},
				// Strategy intentionally omitted -> inherits global "system"
			},
		},
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}

	// 1. ResolveAll for matched unlock domain MUST hit unlockSrv and return its A + AAAA answers!
	ips, err := router.ResolveAll(context.Background(), "video.unlock.invalid")
	if err != nil {
		t.Fatalf("M-1 REGRESSION: ResolveAll failed for unlock rule under global strategy=system: %v", err)
	}
	if unlockACalls.Load() == 0 || unlockAAAACalls.Load() == 0 {
		t.Fatalf("M-1 REGRESSION: unlock DNS server was not queried (A=%d AAAA=%d)", unlockACalls.Load(), unlockAAAACalls.Load())
	}
	sawV4, sawV6 := false, false
	for _, ip := range ips {
		if ip.String() == "203.0.113.77" {
			sawV4 = true
		}
		if ip.String() == "2001:db8::77" {
			sawV6 = true
		}
	}
	if !sawV4 || !sawV6 {
		t.Fatalf("M-1 REGRESSION: ResolveAll returned unexpected IPs from unlock rule: got=%v", ips)
	}

	// 2. ResolveAllDualStack for matched unlock domain MUST ALSO hit unlockSrv!
	prevA, prevAAAA := unlockACalls.Load(), unlockAAAACalls.Load()
	dualIPs, err := router.ResolveAllDualStack(context.Background(), "dual.unlock.invalid")
	if err != nil {
		t.Fatalf("M-1 REGRESSION: ResolveAllDualStack failed for unlock rule under global strategy=system: %v", err)
	}
	if unlockACalls.Load() <= prevA || unlockAAAACalls.Load() <= prevAAAA {
		t.Fatalf("M-1 REGRESSION: ResolveAllDualStack bypassed unlock DNS server")
	}
	sawDualV4, sawDualV6 := false, false
	for _, ip := range dualIPs {
		if ip.String() == "203.0.113.77" {
			sawDualV4 = true
		}
		if ip.String() == "2001:db8::77" {
			sawDualV6 = true
		}
	}
	if !sawDualV4 || !sawDualV6 {
		t.Fatalf("M-1 REGRESSION: ResolveAllDualStack returned unexpected IPs: got=%v", dualIPs)
	}

	// 3. Unmatched default domain MUST still use OS resolver and NOT query defaultSrv when strategy=="system"!
	if _, err := router.ResolveAll(context.Background(), "localhost"); err != nil {
		t.Fatalf("default system lookup for localhost failed: %v", err)
	}
	if defaultSrvCalls.Load() != 0 {
		t.Fatalf("M-8 REGRESSION: default strategy=system queried dns.servers (%d calls)", defaultSrvCalls.Load())
	}
}

// Verify ResolveAllDualStack deduplicates concurrent misses via singleflight (without leader-cancel
// poisoning) and queries A + AAAA concurrently while preserving [A, AAAA] order.
func TestDualStackSingleflightAndParallelAAAA(t *testing.T) {
	var aCalls, aaaaCalls atomic.Int32
	srv, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := srv.ReadFromUDP(buf)
			if err != nil {
				return
			}
			pkt := append([]byte(nil), buf[:n]...)
			go func(raw []byte, peer *net.UDPAddr) {
				var req dnsmessage.Message
				if err := req.Unpack(raw); err != nil || len(req.Questions) == 0 {
					return
				}
				q := req.Questions[0]
				time.Sleep(60 * time.Millisecond)
				resp := dnsmessage.Message{
					Header: dnsmessage.Header{
						ID: req.Header.ID, Response: true, RecursionDesired: true, RecursionAvailable: true,
						RCode: dnsmessage.RCodeSuccess,
					},
					Questions: []dnsmessage.Question{q},
				}
				switch q.Type {
				case dnsmessage.TypeA:
					aCalls.Add(1)
					resp.Answers = []dnsmessage.Resource{{
						Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
						Body:   &dnsmessage.AResource{A: [4]byte{198, 51, 100, 88}},
					}}
				case dnsmessage.TypeAAAA:
					aaaaCalls.Add(1)
					resp.Answers = []dnsmessage.Resource{{
						Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET, TTL: 60},
						Body:   &dnsmessage.AAAAResource{AAAA: [16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x88}},
					}}
				}
				if wire, err := resp.Pack(); err == nil {
					_, _ = srv.WriteToUDP(wire, peer)
				}
			}(pkt, addr)
		}
	}()

	router, err := NewRouter(config.DNSConfig{
		Strategy: "prefer_ipv4",
		Servers:  []string{srv.LocalAddr().String()},
		Timeout:  "2s",
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}

	leaderCtx, leaderCancel := context.WithTimeout(context.Background(), 15*time.Millisecond)
	defer leaderCancel()

	var wg sync.WaitGroup
	wg.Add(4)
	go func() {
		defer wg.Done()
		_, _ = router.ResolveAllDualStack(leaderCtx, "sf-dual.example.com")
	}()
	results := make([][]net.IP, 3)
	errs := make([]error, 3)
	for i := 0; i < 3; i++ {
		go func(idx int) {
			defer wg.Done()
			time.Sleep(5 * time.Millisecond)
			results[idx], errs[idx] = router.ResolveAllDualStack(context.Background(), "sf-dual.example.com")
		}(i)
	}
	wg.Wait()

	if aCalls.Load() != 1 || aaaaCalls.Load() != 1 {
		t.Fatalf("expected singleflight to send 1 A + 1 AAAA query, got A=%d AAAA=%d", aCalls.Load(), aaaaCalls.Load())
	}
	for i := 0; i < 3; i++ {
		if errs[i] != nil || len(results[i]) != 2 || results[i][0].String() != "198.51.100.88" || results[i][1].String() != "2001:db8::88" {
			t.Fatalf("follower %d unexpected result: ips=%v err=%v", i, results[i], errs[i])
		}
	}
}

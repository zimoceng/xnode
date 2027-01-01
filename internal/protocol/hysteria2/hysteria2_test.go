package hysteria2

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/apernet/quic-go"

	"xiaov2b-node/internal/limiter"
	"xiaov2b-node/internal/outbound"
	"xiaov2b-node/internal/protocol"
)

type noopCloser struct{ closed atomic.Bool }

func (n *noopCloser) Close() error { n.closed.Store(true); return nil }

// H-12: Authenticate MUST atomically enforce per-user QUIC cap, global QUIC cap, and device_limit!
func TestAuthenticateAtomicCapsAndDeviceLimit(t *testing.T) {
	lim := limiter.NewManager(limiter.Options{
		EnforceDeviceLimit: true,
		MaxConns:           20,
		MaxConnsPerUser:    64,
	})
	lim.SyncUsers([]limiter.UserSpec{
		{ID: 1, UUID: "user-1", DeviceLimit: 1},
		{ID: 2, UUID: "user-2", DeviceLimit: 0},
	})

	srv := New(protocol.Deps{Limiter: lim})

	// 1. Concurrent burst for user-1 from the same IP: AT MOST maxQUICSessionsPerUser (16) may succeed!
	var wg sync.WaitGroup
	var okCount atomic.Int32
	addr1 := &net.UDPAddr{IP: net.ParseIP("198.51.100.10"), Port: 12345}
	for i := 0; i < 40; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if ok, id := srv.Authenticate(addr1, "user-1", 0); ok && id == "user-1" {
				okCount.Add(1)
			}
		}()
	}
	wg.Wait()
	if got := okCount.Load(); got != maxQUICSessionsPerUser {
		t.Fatalf("expected exactly %d QUIC sessions for user-1 (zero TOCTOU bypass!), got %d", maxQUICSessionsPerUser, got)
	}

	// 2. Global cap (MaxConns=20): user-1 already holds 16, so user-2 can only take 4 more!
	var ok2 atomic.Int32
	addr2 := &net.UDPAddr{IP: net.ParseIP("198.51.100.20"), Port: 54321}
	for i := 0; i < 10; i++ {
		if ok, _ := srv.Authenticate(addr2, "user-2", 0); ok {
			ok2.Add(1)
		}
	}
	if got := ok2.Load(); got != 4 {
		t.Fatalf("expected global QUIC cap (20) to allow exactly 4 sessions for user-2, got %d", got)
	}

	// 3. LogOnlineState(true) must NOT double-count; LogOnlineState(false) frees slots cleanly!
	srv.LogOnlineState("user-1", true)
	for i := 0; i < maxQUICSessionsPerUser; i++ {
		srv.LogOnlineState("user-1", false)
	}
	for i := 0; i < 4; i++ {
		srv.LogOnlineState("user-2", false)
	}

	// 4. Device limit enforcement in Authenticate: active conn on IP1 blocks Authenticate from IP2!
	h, err := lim.RegisterConn("user-1", "198.51.100.10:1111", &noopCloser{})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Release()

	otherAddr := &net.UDPAddr{IP: net.ParseIP("198.51.100.99"), Port: 2222}
	if ok, _ := srv.Authenticate(otherAddr, "user-1", 0); ok {
		t.Fatalf("expected Authenticate from 2nd IP to be rejected by device_limit=1 (H-12)")
	}
	// Same IP as active connection is still permitted!
	if ok, _ := srv.Authenticate(addr1, "user-1", 0); !ok {
		t.Fatalf("expected Authenticate from same active IP to succeed")
	}
	srv.LogOnlineState("user-1", false)
}

func TestHyPreDialCloserLifecycle(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cl := &hyPreDialCloser{cancel: cancel}
	_ = cl.Close()
	if ctx.Err() == nil {
		t.Fatalf("expected Close() to cancel dial context")
	}
	c1, c2 := net.Pipe()
	defer c2.Close()
	if cl.attach(c1) {
		t.Fatalf("attach after Close() must return false")
	}
	_ = c1.Close()

	// Normal attach then close
	cl2 := &hyPreDialCloser{}
	p1, p2 := net.Pipe()
	defer p2.Close()
	if !cl2.attach(p1) {
		t.Fatalf("attach before Close() should succeed")
	}
	_ = cl2.Close()
	if _, err := p2.Write([]byte("x")); err == nil {
		t.Fatalf("expected attached conn to be closed by hyPreDialCloser.Close()")
	}
}

// M-13: MasqHandler respects FallbackAddr when configured and falls back cleanly to 404 for builtin/empty.
func TestBuildMasqHandlerFallbackAddr(t *testing.T) {
	// Empty / builtin -> 404
	rec := httptest.NewRecorder()
	buildMasqHandler("builtin").ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for builtin MasqHandler, got %d", rec.Code)
	}

	// Configured backend -> proxied decoy response
	decoy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Decoy", "hy2-ok")
		_, _ = io.WriteString(w, "HY2-FALLBACK-BODY")
	}))
	defer decoy.Close()

	rec2 := httptest.NewRecorder()
	buildMasqHandler(decoy.URL).ServeHTTP(rec2, httptest.NewRequest("GET", "/index", nil))
	if rec2.Code != http.StatusOK || rec2.Header().Get("X-Decoy") != "hy2-ok" || rec2.Body.String() != "HY2-FALLBACK-BODY" {
		t.Fatalf("expected MasqHandler to proxy FallbackAddr, got code=%d body=%q", rec2.Code, rec2.Body.String())
	}
}

type mockHyStream struct {
	net.Conn
}

func (m *mockHyStream) StreamID() quic.StreamID { return 1 }

// M-2: Sending 1 byte ('G' or 0x16) and pausing past HandshakeTimeout MUST fail closed in hy2Hook.TCP
// (blocking slow-drip BT/SNI bypass), while 0-byte server-speaks-first protocols (SSH/SMTP) stay allowed!
func TestM2_Hy2HookTCPFailsClosedOnSlowPartialSniffButAllowsSSH(t *testing.T) {
	srv := New(protocol.Deps{
		Dialer:           &outbound.Dialer{BlockBT: true, Sniff: true},
		HandshakeTimeout: 80 * time.Millisecond,
	})
	hook := &hy2Hook{s: srv}

	// 1. Slow 1-byte 'G' (incomplete HTTP prefix) -> MUST fail closed after extended HandshakeTimeout!
	c1, s1 := net.Pipe()
	defer c1.Close()
	defer s1.Close()
	go func() {
		_, _ = c1.Write([]byte("G"))
	}()
	reqAddr := "93.184.216.34:80"
	if _, err := hook.TCP(&mockHyStream{Conn: s1}, &reqAddr); err == nil {
		t.Fatalf("M-2 REGRESSION: slow 1-byte HTTP probe bypassed hy2Hook.TCP after timeout!")
	}

	// 2. Server-speaks-first (SSH/SMTP: 0 bytes from client) -> MUST be allowed cleanly!
	c2, s2 := net.Pipe()
	defer c2.Close()
	defer s2.Close()
	reqSSH := "93.184.216.34:22"
	got, err := hook.TCP(&mockHyStream{Conn: s2}, &reqSSH)
	if err != nil || len(got) != 0 {
		t.Fatalf("M-2: server-speaks-first (0 bytes) should pass cleanly, got len=%d err=%v", len(got), err)
	}
}

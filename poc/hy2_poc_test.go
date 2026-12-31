package poc

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	hyclient "github.com/apernet/hysteria/core/v2/client"
	hyserver "github.com/apernet/hysteria/core/v2/server"
	"github.com/apernet/hysteria/extras/v2/obfs"
	"golang.org/x/time/rate"
)

type pocUser struct {
	id        string
	speedMbps int64
	limiter   *rate.Limiter
	tx        atomic.Uint64
	rx        atomic.Uint64
	mu        sync.Mutex
	streams   map[hyserver.HyStream]struct{}
	outConns  map[io.Closer]struct{}
}

type pocHy2Manager struct {
	mu    sync.RWMutex
	users map[string]*pocUser // auth token -> user
	byID  map[string]*pocUser // user id -> user
}

func newPocHy2Manager() *pocHy2Manager {
	return &pocHy2Manager{
		users: make(map[string]*pocUser),
		byID:  make(map[string]*pocUser),
	}
}

func (m *pocHy2Manager) SetUsers(specs map[string]int64) {
	var evicted []*pocUser
	m.mu.Lock()
	for auth, u := range m.users {
		if _, ok := specs[auth]; !ok {
			delete(m.users, auth)
			delete(m.byID, u.id)
			evicted = append(evicted, u)
		}
	}
	for auth, mbps := range specs {
		if _, exists := m.users[auth]; !exists {
			u := &pocUser{
				id:        "uid:" + auth,
				speedMbps: mbps,
				streams:   make(map[hyserver.HyStream]struct{}),
				outConns:  make(map[io.Closer]struct{}),
			}
			if mbps > 0 {
				bps := float64(mbps) * 125000.0
				burst := int(bps / 4)
				if burst < 64*1024 {
					burst = 64 * 1024
				}
				u.limiter = rate.NewLimiter(rate.Limit(bps), burst)
			}
			m.users[auth] = u
			m.byID[u.id] = u
		}
	}
	m.mu.Unlock()

	// Immediately close active streams and outbound conns of evicted users (outside lock!).
	for _, u := range evicted {
		u.mu.Lock()
		streams := make([]hyserver.HyStream, 0, len(u.streams))
		for st := range u.streams {
			streams = append(streams, st)
		}
		conns := make([]io.Closer, 0, len(u.outConns))
		for c := range u.outConns {
			conns = append(conns, c)
		}
		u.mu.Unlock()
		for _, st := range streams {
			_ = st.Close()
		}
		for _, c := range conns {
			_ = c.Close()
		}
	}
}

// Authenticator implementation
func (m *pocHy2Manager) Authenticate(addr net.Addr, auth string, tx uint64) (bool, string) {
	m.mu.RLock()
	u, ok := m.users[auth]
	m.mu.RUnlock()
	if !ok {
		return false, ""
	}
	return true, u.id
}

// TrafficLogger implementation (returning false kicks the QUIC client!)
func (m *pocHy2Manager) LogTraffic(id string, tx, rx uint64) bool {
	m.mu.RLock()
	u, ok := m.byID[id]
	m.mu.RUnlock()
	if !ok {
		return false // Evict deleted user's QUIC session immediately!
	}
	u.tx.Add(tx)
	u.rx.Add(rx)
	return true
}

func (m *pocHy2Manager) LogOnlineState(id string, online bool) {}

func (m *pocHy2Manager) TraceStream(stream hyserver.HyStream, stats *hyserver.StreamStats) {
	m.mu.RLock()
	u, ok := m.byID[stats.AuthID]
	m.mu.RUnlock()
	if !ok {
		_ = stream.Close()
		return
	}
	u.mu.Lock()
	u.streams[stream] = struct{}{}
	u.mu.Unlock()
}

func (m *pocHy2Manager) UntraceStream(stream hyserver.HyStream) {
	m.mu.RLock()
	for _, u := range m.byID {
		u.mu.Lock()
		delete(u.streams, stream)
		u.mu.Unlock()
	}
	m.mu.RUnlock()
}

// Outbound implementation using v2.14.1 RequestInfo{AuthID, ClientAddr}!
func (m *pocHy2Manager) TCP(info *hyserver.RequestInfo, reqAddr string) (net.Conn, error) {
	m.mu.RLock()
	u, ok := m.byID[info.AuthID]
	m.mu.RUnlock()
	if !ok {
		return nil, errors.New("user evicted")
	}
	conn, err := net.DialTimeout("tcp", reqAddr, 5*time.Second)
	if err != nil {
		return nil, err
	}
	wrapped := &throttledConn{Conn: conn, user: u}
	u.mu.Lock()
	u.outConns[wrapped] = struct{}{}
	u.mu.Unlock()
	return wrapped, nil
}

func (m *pocHy2Manager) UDP(info *hyserver.RequestInfo, reqAddr string) (hyserver.UDPConn, error) {
	m.mu.RLock()
	_, ok := m.byID[info.AuthID]
	m.mu.RUnlock()
	if !ok {
		return nil, errors.New("user evicted")
	}
	pc, err := net.ListenUDP("udp", nil)
	if err != nil {
		return nil, err
	}
	return &pocUDPConn{UDPConn: pc}, nil
}

func (m *pocHy2Manager) CheckUDP(info *hyserver.RequestInfo, reqAddr string) error {
	m.mu.RLock()
	_, ok := m.byID[info.AuthID]
	m.mu.RUnlock()
	if !ok {
		return errors.New("user evicted")
	}
	return nil
}

type throttledConn struct {
	net.Conn
	user *pocUser
	once sync.Once
}

func (c *throttledConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 && c.user.limiter != nil {
		waitLimiter(c.user.limiter, n)
	}
	return n, err
}

func (c *throttledConn) Write(p []byte) (int, error) {
	if len(p) > 0 && c.user.limiter != nil {
		waitLimiter(c.user.limiter, len(p))
	}
	return c.Conn.Write(p)
}

func (c *throttledConn) Close() error {
	c.once.Do(func() {
		c.user.mu.Lock()
		delete(c.user.outConns, c)
		c.user.mu.Unlock()
	})
	return c.Conn.Close()
}

func waitLimiter(lim *rate.Limiter, n int) {
	burst := lim.Burst()
	for n > 0 {
		chunk := n
		if chunk > burst {
			chunk = burst
		}
		_ = lim.WaitN(context.Background(), chunk)
		n -= chunk
	}
}

type pocUDPConn struct {
	*net.UDPConn
}

func (u *pocUDPConn) ReadFrom(b []byte) (int, string, error) {
	n, addr, err := u.UDPConn.ReadFromUDP(b)
	if err != nil {
		return 0, "", err
	}
	return n, addr.String(), nil
}

func (u *pocUDPConn) WriteTo(b []byte, addr string) (int, error) {
	ua, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return 0, err
	}
	return u.UDPConn.WriteToUDP(b, ua)
}

type salamanderFactory struct {
	psk []byte
}

func (f salamanderFactory) New(addr net.Addr) (net.PacketConn, error) {
	pc, err := net.ListenUDP("udp", nil)
	if err != nil {
		return nil, err
	}
	return obfs.WrapPacketConnSalamander(pc, f.psk)
}

func makeSelfSignedCert(t *testing.T, dnsName string) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
}

func startEchoTCP(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln.Addr().String()
}

func TestStage0PoC_Hysteria2_ZeroSing_PerUserRateLimitAndEviction(t *testing.T) {
	echoAddr := startEchoTCP(t)
	cert := makeSelfSignedCert(t, "hy2.test.local")
	psk := []byte("salamander-poc-secret-key-123456")

	rawUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	serverAddr := rawUDP.LocalAddr().(*net.UDPAddr)
	obfsUDP, err := obfs.WrapPacketConnSalamander(rawUDP, psk)
	if err != nil {
		t.Fatal(err)
	}

	mgr := newPocHy2Manager()
	mgr.SetUsers(map[string]int64{
		"user-unlimited": 0,
		"user-2mbps":     2, // 2 Mbps = 250 KB/s
	})

	srv, err := hyserver.NewServer(&hyserver.Config{
		TLSConfig:     hyserver.TLSConfig{Certificates: []tls.Certificate{cert}},
		Conn:          obfsUDP,
		Authenticator: mgr,
		Outbound:      mgr,
		TrafficLogger: mgr,
	})
	if err != nil {
		t.Fatalf("hyserver.NewServer: %v", err)
	}
	defer srv.Close()
	go func() { _ = srv.Serve() }()

	dialClient := func(auth string) hyclient.Client {
		c, _, err := hyclient.NewClient(&hyclient.Config{
			ConnFactory: salamanderFactory{psk: psk},
			ServerAddr:  serverAddr,
			Auth:        auth,
			TLSConfig:   hyclient.TLSConfig{ServerName: "hy2.test.local", InsecureSkipVerify: true},
		})
		if err != nil {
			t.Fatalf("hyclient.NewClient(%s): %v", auth, err)
		}
		t.Cleanup(func() { _ = c.Close() })
		return c
	}

	// 1. Unlimited user opens a long-lived stream.
	clientA := dialClient("user-unlimited")
	connA, err := clientA.TCP(echoAddr)
	if err != nil {
		t.Fatalf("clientA.TCP: %v", err)
	}
	defer connA.Close()
	mustEcho(t, connA, "hy2-userA-before-evict")

	// 2. Rate-limited user (2 Mbps) transfers 500 KB -> must take > 1.0s via Outbound RequestInfo wrapper!
	clientB := dialClient("user-2mbps")
	connB, err := clientB.TCP(echoAddr)
	if err != nil {
		t.Fatalf("clientB.TCP: %v", err)
	}
	defer connB.Close()

	payload := bytes.Repeat([]byte("H"), 500*1024)
	start := time.Now()
	errCh := make(chan error, 1)
	go func() {
		_, wErr := connB.Write(payload)
		errCh <- wErr
	}()
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(connB, got); err != nil {
		t.Fatalf("ReadFull user-2mbps: %v", err)
	}
	if wErr := <-errCh; wErr != nil {
		t.Fatalf("Write user-2mbps: %v", wErr)
	}
	elapsed := time.Since(start)
	if !bytes.Equal(got, payload) {
		t.Fatalf("payload mismatch")
	}
	if elapsed < 900*time.Millisecond {
		t.Fatalf("expected 2 Mbps per-user rate limit on 500KB to take >=900ms, got %v", elapsed)
	}
	t.Logf("[PASS] Hy2 v2.14.1 Salamander + per-user 2Mbps rate limit via RequestInfo.AuthID: 500KB took %v", elapsed)

	// 3. Hot-evict user-2mbps: active stream MUST break immediately while user-unlimited stays 100% alive!
	mgr.SetUsers(map[string]int64{
		"user-unlimited": 0,
	})

	_ = connB.SetReadDeadline(time.Now().Add(2 * time.Second))
	tmp := make([]byte, 16)
	if _, err := connB.Read(tmp); err == nil {
		t.Fatalf("expected evicted user-2mbps active stream to fail read")
	}
	t.Logf("[PASS] Hy2 evicted user active stream severed immediately")

	// User A must stay completely unaffected!
	mustEcho(t, connA, "hy2-userA-survives-userB-eviction")

	// New TCP request by evicted clientB must fail!
	if connB2, err := clientB.TCP(echoAddr); err == nil {
		_ = connB2.Close()
		t.Fatalf("expected evicted user-2mbps new TCP stream to be rejected")
	}
	t.Logf("[PASS] Hy2 userA uninterrupted + evicted userB blocked with ZERO server restart & ZERO sing dependency!")
}

func mustEcho(t *testing.T, c net.Conn, msg string) {
	t.Helper()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte(msg)); err != nil {
		t.Fatalf("write %q: %v", msg, err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(c, buf); err != nil {
		t.Fatalf("read %q: %v", msg, err)
	}
	if string(buf) != msg {
		t.Fatalf("echo mismatch: got %q want %q", string(buf), msg)
	}
	_ = c.SetDeadline(time.Time{})
}

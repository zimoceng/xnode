package hysteria2

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	hyserver "github.com/apernet/hysteria/core/v2/server"
	"github.com/apernet/hysteria/extras/v2/obfs"

	"xiaov2b-node/internal/audit"
	"xiaov2b-node/internal/config"
	"xiaov2b-node/internal/limiter"
	"xiaov2b-node/internal/outbound"
	"xiaov2b-node/internal/panel"
	"xiaov2b-node/internal/protocol"
)

const maxQUICSessionsPerUser = 16

// Server wraps official apernet/hysteria/core/v2 (v2.14.1) + extras/v2/obfs (Salamander)
// with ZERO fork and ZERO sing dependency:
//   - Dynamic atomic Authenticator with per-user QUIC session cap & compact 1C1G QUIC windows
//   - Pre-dial Limiter admission via RequestInfo{AuthID, ClientAddr}
//   - Instant per-user stream & QUIC session eviction via TraceStream + TrafficLogger
//   - Multi-chunk first-packet BT & SNI/Host sniffing via RequestHook + per-packet UDP BT checks
type Server struct {
	deps protocol.Deps

	mu            sync.RWMutex
	srv           hyserver.Server
	rawConn       net.PacketConn
	listenIP      string
	listenPort    int
	tlsDomains    []string
	obfsMode      string
	obfsPass      string
	listenSummary string
	streams       map[hyserver.HyStream]string // active stream -> user UUID
	quicSessions  map[string]int               // user UUID -> active QUIC sessions
	totalQUIC     int                          // total active QUIC sessions across all users (H-12)
	cancel        context.CancelFunc
	ctx           context.Context
	wg            sync.WaitGroup
}

func New(deps protocol.Deps) *Server {
	return &Server{
		deps:         deps,
		streams:      make(map[hyserver.HyStream]string, 128),
		quicSessions: make(map[string]int, 128),
	}
}

func resolveHysteria2SNI(nc config.NodeConfig, pc *panel.NodeConfigResp) string {
	sni := strings.TrimSpace(nc.SNI)
	if sni == "" && pc != nil {
		sni = strings.TrimSpace(pc.ServerName)
	}
	if sni == "" && pc != nil {
		sni = strings.TrimSpace(pc.Host)
	}
	return sni
}

func (s *Server) Start(parentCtx context.Context, _ []panel.User) error {
	listenIP, port, err := protocol.ResolveListenAddr(s.deps.NodeConfig, s.deps.PanelConfig)
	if err != nil {
		return err
	}
	sni := resolveHysteria2SNI(s.deps.NodeConfig, s.deps.PanelConfig)

	ctx, cancel := context.WithCancel(parentCtx)
	tlsCfg, err := protocol.BuildTLSConfig(ctx, s.deps, sni, []string{"h3"})
	if err != nil {
		cancel()
		return fmt.Errorf("hysteria2 tls config: %w", err)
	}

	bindAddr := net.JoinHostPort(listenIP, strconv.Itoa(port))
	udpAddr, err := net.ResolveUDPAddr("udp", bindAddr)
	if err != nil {
		cancel()
		return err
	}
	rawUDP, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		cancel()
		return fmt.Errorf("hysteria2 listen %s: %w", bindAddr, err)
	}

	var pktConn net.PacketConn = rawUDP
	obfsMode := strings.ToLower(strings.TrimSpace(s.deps.PanelConfig.Obfs))
	localObfsPass := strings.TrimSpace(s.deps.NodeConfig.ObfsPassword)
	obfsPass := localObfsPass
	if obfsPass == "" {
		obfsPass = strings.TrimSpace(s.deps.PanelConfig.ObfsPassword)
	}
	obfsDesc := "plain-QUIC"
	if obfsMode != "" && obfsMode != "none" && obfsMode != "salamander" {
		cancel()
		_ = rawUDP.Close()
		return fmt.Errorf("unsupported hysteria2 obfs mode %q (supported: none, salamander)", obfsMode)
	}
	if obfsMode == "salamander" || localObfsPass != "" {
		if obfsPass == "" {
			cancel()
			_ = rawUDP.Close()
			return errors.New("hysteria2 obfs=salamander configured without obfs_password")
		}
		wrapped, err := obfs.WrapPacketConnSalamander(rawUDP, []byte(obfsPass))
		if err != nil {
			cancel()
			_ = rawUDP.Close()
			return fmt.Errorf("hysteria2 salamander obfs: %w", err)
		}
		pktConn = wrapped
		obfsDesc = "Salamander"
	}

	hyTLS := hyserver.TLSConfig{
		Certificates: tlsCfg.Certificates,
	}
	if tlsCfg.GetCertificate != nil {
		hyTLS.GetCertificate = func(info *tls.ClientHelloInfo) (*tls.Certificate, error) {
			return tlsCfg.GetCertificate(info)
		}
	}

	bwCfg := hyserver.BandwidthConfig{}
	if s.deps.PanelConfig.UpMbps > 0 {
		bwCfg.MaxTx = uint64(s.deps.PanelConfig.UpMbps) * 125000
	}
	if s.deps.PanelConfig.DownMbps > 0 {
		bwCfg.MaxRx = uint64(s.deps.PanelConfig.DownMbps) * 125000
	}

	// Clamp UDPIdleTimeout strictly to upstream apernet/hysteria's required [2s, 600s] bounds.
	udpIdle := s.deps.UDPIdleTimeout
	if udpIdle <= 0 {
		udpIdle = 2 * time.Minute
	}
	if udpIdle < 2*time.Second {
		udpIdle = 2 * time.Second
	}
	if udpIdle > 600*time.Second {
		udpIdle = 600 * time.Second
	}

	s.mu.Lock()
	s.ctx = ctx
	s.cancel = cancel
	s.rawConn = pktConn
	s.tlsDomains = protocol.EffectiveTLSDomains(s.deps.NodeConfig, sni)
	s.mu.Unlock()

	srv, err := hyserver.NewServer(&hyserver.Config{
		TLSConfig: hyTLS,
		QUICConfig: hyserver.QUICConfig{
			InitialStreamReceiveWindow:     1 << 20, // 1 MiB (compact for 1C1G VPS)
			MaxStreamReceiveWindow:         4 << 20, // 4 MiB
			InitialConnectionReceiveWindow: 2 << 20, // 2 MiB
			MaxConnectionReceiveWindow:     8 << 20, // 8 MiB
			MaxIdleTimeout:                 30 * time.Second,
			MaxIncomingStreams:             256,
		},
		Conn:                  pktConn,
		BandwidthConfig:       bwCfg,
		IgnoreClientBandwidth: bool(s.deps.PanelConfig.IgnoreCliBW),
		UDPIdleTimeout:        udpIdle,
		Authenticator:         s,
		Outbound:              s,
		TrafficLogger:         s,
		RequestHook:           &hy2Hook{s: s},
		MasqHandler:           buildMasqHandler(s.deps.NodeConfig.FallbackAddr),
	})
	if err != nil {
		cancel()
		_ = pktConn.Close()
		return fmt.Errorf("hysteria2 NewServer: %w", err)
	}

	hostDisp := listenIP
	if hostDisp == "" {
		hostDisp = "*"
	}
	s.mu.Lock()
	s.srv = srv
	s.listenIP = listenIP
	s.listenPort = port
	s.obfsMode = obfsMode
	s.obfsPass = obfsPass
	s.listenSummary = fmt.Sprintf("%s:%d/UDP (Hysteria2/%s)", hostDisp, port, obfsDesc)
	s.mu.Unlock()

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer protocol.RecoverConn(s.deps.Logger, "hysteria2-serve")
		_ = srv.Serve()
	}()
	return nil
}

func buildMasqHandler(fallbackAddr string) http.Handler {
	fb := strings.TrimSpace(fallbackAddr)
	if fb == "" || strings.EqualFold(fb, "builtin") {
		return http.NotFoundHandler()
	}
	var targetURL *url.URL
	if strings.HasPrefix(strings.ToLower(fb), "http://") || strings.HasPrefix(strings.ToLower(fb), "https://") {
		u, err := url.Parse(fb)
		if err != nil || u.Host == "" {
			return http.NotFoundHandler()
		}
		targetURL = u
	} else {
		host, port, err := net.SplitHostPort(fb)
		if err != nil || host == "" || port == "" {
			return http.NotFoundHandler()
		}
		scheme := "http"
		if port == "443" {
			scheme = "https"
		}
		targetURL = &url.URL{Scheme: scheme, Host: net.JoinHostPort(host, port)}
	}
	rp := httputil.NewSingleHostReverseProxy(targetURL)
	rp.Transport = &http.Transport{
		DialContext:           (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
		MaxIdleConns:          16,
		MaxIdleConnsPerHost:   8,
		IdleConnTimeout:       30 * time.Second,
		ResponseHeaderTimeout: 5 * time.Second,
	}
	rp.ErrorHandler = func(w http.ResponseWriter, r *http.Request, _ error) {
		http.NotFound(w, r)
	}
	return rp
}

// UpdateUsers evicts active QUIC streams belonging to users removed from Limiter.
func (s *Server) UpdateUsers(users []panel.User) error {
	allowed := make(map[string]struct{}, len(users))
	for _, u := range users {
		if uuid := strings.TrimSpace(u.UUID); uuid != "" {
			allowed[uuid] = struct{}{}
		}
	}
	var toClose []hyserver.HyStream
	s.mu.Lock()
	for st, uuid := range s.streams {
		if _, ok := allowed[uuid]; !ok {
			toClose = append(toClose, st)
			delete(s.streams, st)
		}
	}
	s.mu.Unlock()
	for _, st := range toClose {
		_ = st.Close()
	}
	return nil
}

func (s *Server) UpdateConfig(nodeCfg *panel.NodeConfigResp) error {
	if nodeCfg == nil {
		return nil
	}
	s.mu.RLock()
	curIP, curPort := s.listenIP, s.listenPort
	curObfs, curPass := s.obfsMode, s.obfsPass
	curDomains := append([]string(nil), s.tlsDomains...)
	s.mu.RUnlock()
	if err := protocol.CheckStaticListenUnchanged(s.deps.NodeConfig, curIP, curPort, nodeCfg); err != nil {
		return err
	}
	if err := protocol.CheckStaticTLSUnchanged(s.deps.NodeConfig, curDomains, resolveHysteria2SNI(s.deps.NodeConfig, nodeCfg)); err != nil {
		return err
	}
	nextObfs := strings.ToLower(strings.TrimSpace(nodeCfg.Obfs))
	nextPass := strings.TrimSpace(s.deps.NodeConfig.ObfsPassword)
	if nextPass == "" {
		nextPass = strings.TrimSpace(nodeCfg.ObfsPassword)
	}
	if curPort > 0 && (nextObfs != curObfs || nextPass != curPass) {
		return fmt.Errorf("%w: hysteria2 obfs changed", protocol.ErrRestartRequired)
	}
	return nil
}

func (s *Server) ListenSummary() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.listenSummary
}

func (s *Server) Close() error {
	s.mu.Lock()
	cancel := s.cancel
	srv := s.srv
	s.srv = nil
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	var err error
	if srv != nil {
		err = srv.Close()
	}
	s.wg.Wait()
	return err
}

func (s *Server) maxGlobalQUICSessions() int {
	if s.deps.Limiter != nil {
		if mc := s.deps.Limiter.MaxConns(); mc > 0 {
			return mc
		}
	}
	return 4096
}

// --- hyserver.Authenticator ---

// Authenticate atomically checks user status, cluster device_limit (by client addr),
// and reserves per-user + global QUIC session slots to eliminate TOCTOU burst bypasses (H-12).
func (s *Server) Authenticate(addr net.Addr, auth string, _ uint64) (ok bool, authID string) {
	defer protocol.RecoverConn(s.deps.Logger, "hysteria2-auth")
	uuid := strings.TrimSpace(auth)
	if uuid == "" || !s.deps.Limiter.IsActive(uuid) {
		return false, ""
	}
	clientIP := ""
	if addr != nil {
		clientIP = addr.String()
	}
	if err := s.deps.Limiter.CheckDeviceLimit(uuid, clientIP); err != nil {
		return false, ""
	}
	maxGlobal := s.maxGlobalQUICSessions()
	s.mu.Lock()
	if s.totalQUIC >= maxGlobal || s.quicSessions[uuid] >= maxQUICSessionsPerUser {
		s.mu.Unlock()
		return false, ""
	}
	s.quicSessions[uuid]++
	s.totalQUIC++
	s.mu.Unlock()
	return true, uuid
}

// --- hyserver.TrafficLogger (returning false kicks the QUIC client session!) ---

func (s *Server) LogTraffic(id string, _, _ uint64) bool {
	// Accounting is already performed accurately per-stream in Outbound wrapper;
	// returning false here immediately tears down evicted users' QUIC sessions.
	return s.deps.Limiter.IsActive(id)
}

func (s *Server) LogOnlineState(id string, online bool) {
	if online {
		// Session slot was already atomically reserved in Authenticate (H-12).
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if cur := s.quicSessions[id]; cur <= 1 {
		delete(s.quicSessions, id)
	} else {
		s.quicSessions[id] = cur - 1
	}
	if s.totalQUIC > 0 {
		s.totalQUIC--
	}
}

func (s *Server) TraceStream(stream hyserver.HyStream, stats *hyserver.StreamStats) {
	if stats == nil || !s.deps.Limiter.IsActive(stats.AuthID) {
		_ = stream.Close()
		return
	}
	s.mu.Lock()
	s.streams[stream] = stats.AuthID
	s.mu.Unlock()
}

func (s *Server) UntraceStream(stream hyserver.HyStream) {
	s.mu.Lock()
	delete(s.streams, stream)
	s.mu.Unlock()
}

// --- hyserver.RequestHook (first-packet BT & SNI/Host sniffing) ---

type hy2Hook struct {
	s *Server
}

func (h *hy2Hook) Check(_ bool, _ string) bool {
	return h.s.deps.Dialer.BlockBT || h.s.deps.Dialer.Sniff
}

func (h *hy2Hook) TCP(stream hyserver.HyStream, reqAddr *string) (first []byte, retErr error) {
	defer protocol.RecoverConn(h.s.deps.Logger, "hysteria2-hook-tcp")
	// Short 250ms initial deadline keeps server-speaks-first protocols (SSH/SMTP) responsive;
	// however, if the client HAS sent bytes that look like an incomplete TLS/HTTP/BT header,
	// extend up to HandshakeTimeout so 1-byte + 260ms pause cannot bypass BlockBT/Sniff (M-3)!
	_ = stream.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
	var err error
	first, err = audit.ReadSniffBuffer(stream)
	if len(first) > 0 && audit.NeedsMoreSniffBytes(first) {
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			hsTimeout := h.s.deps.HandshakeTimeout
			if hsTimeout <= 0 {
				hsTimeout = 5 * time.Second
			}
			_ = stream.SetReadDeadline(time.Now().Add(hsTimeout))
			first, err = audit.ReadSniffBufferWithPrefix(stream, first)
		}
	}
	_ = stream.SetReadDeadline(time.Time{})
	if len(first) == 0 {
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			return nil, nil
		}
		if err != nil {
			return nil, errors.New("connection closed")
		}
		return nil, nil
	}
	// Fail-closed: if the client sent partial TLS/HTTP/BT bytes that STILL remain incomplete after
	// HandshakeTimeout, reject instead of bypassing BlockBT/Sniff (M-2). Server-speaks-first protocols
	// (SSH/SMTP) arrive with len(first)==0 and remain unaffected.
	if audit.NeedsMoreSniffBytes(first) {
		return nil, errors.New("blocked by policy")
	}
	if err := h.s.deps.Dialer.InspectFirstPayload(first); err != nil {
		return nil, errors.New("blocked by policy")
	}
	if h.s.deps.Dialer.Sniff {
		if sniffed, _ := audit.SniffHost(first); sniffed != "" && reqAddr != nil {
			if host, p, sErr := net.SplitHostPort(*reqAddr); sErr == nil && net.ParseIP(host) != nil {
				*reqAddr = net.JoinHostPort(sniffed, p)
			}
		}
	}
	return first, nil
}

func (h *hy2Hook) UDP(packets [][]byte, _ *string) (bool, error) {
	defer protocol.RecoverConn(h.s.deps.Logger, "hysteria2-hook-udp")
	if h.s.deps.Dialer.BlockBT {
		for _, p := range packets {
			if audit.IsPlaintextBT(p) {
				return true, errors.New("blocked by policy")
			}
		}
	}
	return true, nil
}

// --- hyserver.Outbound (uses v2.14.1 RequestInfo{AuthID, ClientAddr}!) ---

// hyPreDialCloser allows registering a connection with Limiter BEFORE outbound dialing so
// evicted or over-limit users can never trigger outbound DNS/TCP scans, and mid-dial eviction cancels DialTCP!
type hyPreDialCloser struct {
	mu     sync.Mutex
	cancel context.CancelFunc
	conn   net.Conn
	closed bool
}

func (c *hyPreDialCloser) attach(conn net.Conn) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return false
	}
	c.conn = conn
	return true
}

func (c *hyPreDialCloser) Close() error {
	c.mu.Lock()
	c.closed = true
	cancel := c.cancel
	conn := c.conn
	c.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if conn != nil {
		return conn.Close()
	}
	return nil
}

func (s *Server) TCP(info *hyserver.RequestInfo, reqAddr string) (conn net.Conn, retErr error) {
	defer protocol.RecoverConn(s.deps.Logger, "hysteria2-tcp")
	if info == nil {
		return nil, errors.New("unauthorized")
	}
	host, portStr, err := net.SplitHostPort(reqAddr)
	if err != nil {
		return nil, errors.New("invalid destination")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return nil, errors.New("invalid destination port")
	}

	s.mu.RLock()
	baseCtx := s.ctx
	s.mu.RUnlock()
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	dialCtx, cancelDial := context.WithCancel(baseCtx)
	closer := &hyPreDialCloser{cancel: cancelDial}

	clientIP := ""
	if info.ClientAddr != nil {
		clientIP = info.ClientAddr.String()
	}
	// Admit & reserve Limiter quota BEFORE dialing outbound!
	handle, err := s.deps.Limiter.RegisterConn(info.AuthID, clientIP, closer)
	if err != nil {
		cancelDial()
		return nil, errors.New("connection limit exceeded")
	}

	targetConn, err := s.deps.Dialer.DialTCP(dialCtx, host, port)
	cancelDial()
	if err != nil {
		handle.Release()
		return nil, errors.New("connection failed")
	}
	if !closer.attach(targetConn) {
		_ = targetConn.Close()
		handle.Release()
		return nil, errors.New("connection closed")
	}

	return &hyOutboundTCPConn{
		Conn:        targetConn,
		handle:      handle,
		ctx:         baseCtx,
		idleTimeout: s.deps.TCPIdleTimeout,
	}, nil
}

func (s *Server) UDP(info *hyserver.RequestInfo, reqAddr string) (uconn hyserver.UDPConn, retErr error) {
	defer protocol.RecoverConn(s.deps.Logger, "hysteria2-udp")
	if info == nil {
		return nil, errors.New("unauthorized")
	}
	s.mu.RLock()
	ctx := s.ctx
	s.mu.RUnlock()
	if ctx == nil {
		ctx = context.Background()
	}

	// Admit & reserve Limiter + UDP session quota BEFORE outbound DNS lookup or socket allocation (M-3)!
	dialCtx, cancelDial := context.WithCancel(ctx)
	closer := &hyPreDialCloser{cancel: cancelDial}
	clientIP := ""
	if info.ClientAddr != nil {
		clientIP = info.ClientAddr.String()
	}
	handle, err := s.deps.Limiter.RegisterConn(info.AuthID, clientIP, closer)
	if err != nil {
		cancelDial()
		return nil, errors.New("connection limit exceeded")
	}
	if err := handle.AcquireUDPSession(); err != nil {
		cancelDial()
		handle.Release()
		return nil, errors.New("udp session limit exceeded")
	}

	// Pre-validate reqAddr (domain & SSRF) under cancelable dialCtx after admission.
	if reqAddr != "" {
		host, portStr, err := net.SplitHostPort(reqAddr)
		if err != nil {
			cancelDial()
			handle.ReleaseUDPSession()
			handle.Release()
			return nil, errors.New("invalid destination")
		}
		if port, err := strconv.Atoi(portStr); err != nil || port <= 0 || port > 65535 {
			cancelDial()
			handle.ReleaseUDPSession()
			handle.Release()
			return nil, errors.New("invalid destination port")
		}
		if _, err := s.deps.Dialer.ResolveAndCheckIP(dialCtx, host); err != nil {
			cancelDial()
			handle.ReleaseUDPSession()
			handle.Release()
			return nil, errors.New("blocked destination")
		}
	}
	cancelDial()

	pc, err := net.ListenUDP("udp", nil)
	if err != nil {
		handle.ReleaseUDPSession()
		handle.Release()
		return nil, errors.New("connection failed")
	}
	if !closer.attach(pc) {
		_ = pc.Close()
		handle.ReleaseUDPSession()
		handle.Release()
		return nil, errors.New("connection closed")
	}
	return &hyOutboundUDPConn{
		pc:     pc,
		handle: handle,
		dialer: s.deps.Dialer,
		ctx:    ctx,
	}, nil
}

func (s *Server) CheckUDP(info *hyserver.RequestInfo, reqAddr string) error {
	if info == nil || !s.deps.Limiter.IsActive(info.AuthID) {
		return errors.New("unauthorized")
	}
	host, _, err := net.SplitHostPort(reqAddr)
	if err != nil {
		return errors.New("invalid destination")
	}
	if err := s.deps.Dialer.CheckDomain(host); err != nil {
		return errors.New("blocked destination")
	}
	return nil
}

// hyOutboundTCPConn wraps the TARGET-facing net.Conn returned by Outbound.TCP:
//   - Write() sends client->target bytes => RecordUpload (post-write actual bytes!)
//   - Read() receives target->client bytes => RecordDownload
//   - Enforces node TCPIdleTimeout on target reads & writes.
type hyOutboundTCPConn struct {
	net.Conn
	handle      *limiter.UserHandle
	ctx         context.Context
	idleTimeout time.Duration
	once        sync.Once
}

func (c *hyOutboundTCPConn) Read(p []byte) (int, error) {
	if c.idleTimeout > 0 {
		_ = c.Conn.SetReadDeadline(time.Now().Add(c.idleTimeout))
	}
	n, err := c.Conn.Read(p)
	if n > 0 {
		if wErr := c.handle.RecordDownload(c.ctx, n); wErr != nil {
			return n, wErr
		}
	}
	return n, err
}

func (c *hyOutboundTCPConn) Write(p []byte) (int, error) {
	if c.idleTimeout > 0 {
		_ = c.Conn.SetWriteDeadline(time.Now().Add(c.idleTimeout))
	}
	n, err := c.Conn.Write(p)
	if n > 0 {
		if wErr := c.handle.RecordUpload(c.ctx, n); wErr != nil {
			return n, wErr
		}
	}
	return n, err
}

func (c *hyOutboundTCPConn) Close() error {
	c.once.Do(func() {
		c.handle.Release()
	})
	return c.Conn.Close()
}

type hyOutboundUDPConn struct {
	pc     *net.UDPConn
	handle *limiter.UserHandle
	dialer *outbound.Dialer
	ctx    context.Context
	once   sync.Once
}

func (u *hyOutboundUDPConn) ReadFrom(b []byte) (int, string, error) {
	n, addr, err := u.pc.ReadFromUDP(b)
	if err != nil {
		return 0, "", err
	}
	if wErr := u.handle.RecordDownload(u.ctx, n); wErr != nil {
		return 0, "", wErr
	}
	return n, addr.String(), nil
}

func (u *hyOutboundUDPConn) WriteTo(b []byte, addr string) (int, error) {
	// Enforce plaintext BT/DHT/Tracker check on EVERY UDP datagram (closing packet-2 bypass!).
	if u.dialer.BlockBT && audit.IsPlaintextBT(b) {
		return 0, errors.New("blocked by policy")
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return 0, errors.New("invalid destination")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return 0, errors.New("invalid destination port")
	}
	ip, err := u.dialer.ResolveAndCheckIP(u.ctx, host)
	if err != nil {
		return 0, errors.New("blocked destination")
	}
	if wErr := u.handle.RecordUpload(u.ctx, len(b)); wErr != nil {
		return 0, wErr
	}
	return u.pc.WriteToUDP(b, &net.UDPAddr{IP: ip, Port: port})
}

func (u *hyOutboundUDPConn) Close() error {
	u.once.Do(func() {
		u.handle.ReleaseUDPSession()
		u.handle.Release()
	})
	return u.pc.Close()
}

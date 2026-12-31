package hysteria2

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	hyserver "github.com/apernet/hysteria/core/v2/server"
	"github.com/apernet/hysteria/extras/v2/obfs"

	"xiaov2b-node/internal/audit"
	"xiaov2b-node/internal/limiter"
	"xiaov2b-node/internal/panel"
	"xiaov2b-node/internal/protocol"
)

// Server wraps official apernet/hysteria/core/v2 (v2.14.1) + extras/v2/obfs (Salamander)
// with ZERO fork and ZERO sing dependency:
//   - Dynamic atomic Authenticator
//   - Per-user Outbound via RequestInfo{AuthID, ClientAddr} (speed limit, device limit, DNS unlock, SSRF, SOCKS5 chain)
//   - Instant per-user stream & QUIC session eviction via TraceStream + TrafficLogger
//   - First-packet BT & SNI/Host sniffing via RequestHook
type Server struct {
	deps protocol.Deps

	mu            sync.RWMutex
	srv           hyserver.Server
	rawConn       net.PacketConn
	listenSummary string
	streams       map[hyserver.HyStream]string // active stream -> user UUID
	cancel        context.CancelFunc
	ctx           context.Context
}

func New(deps protocol.Deps) *Server {
	return &Server{
		deps:    deps,
		streams: make(map[hyserver.HyStream]string, 128),
	}
}

func (s *Server) Start(parentCtx context.Context, _ []panel.User) error {
	listenIP, port, err := protocol.ResolveListenAddr(s.deps.NodeConfig, s.deps.PanelConfig)
	if err != nil {
		return err
	}
	sni := s.deps.NodeConfig.SNI
	if sni == "" {
		sni = s.deps.PanelConfig.ServerName
	}
	if sni == "" {
		sni = s.deps.PanelConfig.Host
	}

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
	obfsPass := strings.TrimSpace(s.deps.NodeConfig.ObfsPassword)
	if obfsPass == "" {
		obfsPass = strings.TrimSpace(s.deps.PanelConfig.ObfsPassword)
	}
	obfsDesc := "plain-QUIC"
	if (obfsMode == "salamander" || obfsPass != "") && obfsPass != "" {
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

	udpIdle := s.deps.UDPIdleTimeout
	if udpIdle <= 0 {
		udpIdle = 2 * time.Minute
	}

	s.mu.Lock()
	s.ctx = ctx
	s.cancel = cancel
	s.rawConn = pktConn
	s.mu.Unlock()

	srv, err := hyserver.NewServer(&hyserver.Config{
		TLSConfig:             hyTLS,
		Conn:                  pktConn,
		BandwidthConfig:       bwCfg,
		IgnoreClientBandwidth: bool(s.deps.PanelConfig.IgnoreCliBW),
		UDPIdleTimeout:        udpIdle,
		Authenticator:         s,
		Outbound:              s,
		TrafficLogger:         s,
		RequestHook:           &hy2Hook{s: s},
		MasqHandler:           http.NotFoundHandler(),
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
	s.listenSummary = fmt.Sprintf("%s:%d/UDP (Hysteria2/%s)", hostDisp, port, obfsDesc)
	s.mu.Unlock()

	go func() {
		_ = srv.Serve()
	}()
	return nil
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

func (s *Server) UpdateConfig(_ *panel.NodeConfigResp) error { return nil }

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
	if srv != nil {
		return srv.Close()
	}
	return nil
}

// --- hyserver.Authenticator ---

func (s *Server) Authenticate(_ net.Addr, auth string, _ uint64) (bool, string) {
	uuid := strings.TrimSpace(auth)
	if uuid == "" || !s.deps.Limiter.IsActive(uuid) {
		return false, ""
	}
	return true, uuid
}

// --- hyserver.TrafficLogger (returning false kicks the QUIC client session!) ---

func (s *Server) LogTraffic(id string, _, _ uint64) bool {
	// Accounting is already performed accurately per-stream in Outbound wrapper;
	// returning false here immediately tears down evicted users' QUIC sessions.
	return s.deps.Limiter.IsActive(id)
}

func (s *Server) LogOnlineState(_ string, _ bool) {}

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

func (h *hy2Hook) TCP(stream hyserver.HyStream, reqAddr *string) ([]byte, error) {
	// Peek first chunk with short deadline so server-speaks-first protocols (SSH/SMTP) don't stall!
	_ = stream.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	buf := make([]byte, 2048)
	n, err := stream.Read(buf)
	_ = stream.SetReadDeadline(time.Time{})
	if n == 0 {
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		return nil, nil
	}
	first := buf[:n]
	if h.s.deps.Dialer.BlockBT && audit.IsPlaintextBT(first) {
		return nil, errors.New("blocked plaintext BitTorrent")
	}
	if h.s.deps.Dialer.Sniff {
		if sniffed, _ := audit.SniffHost(first); sniffed != "" {
			if err := h.s.deps.Dialer.CheckDomain(sniffed); err != nil {
				return nil, err
			}
			// Replace raw IP reqAddr with sniffed domain so DNS unlock & SOCKS5 chain apply!
			if reqAddr != nil {
				if host, p, sErr := net.SplitHostPort(*reqAddr); sErr == nil && net.ParseIP(host) != nil {
					*reqAddr = net.JoinHostPort(sniffed, p)
				}
			}
		}
	}
	return first, nil
}

func (h *hy2Hook) UDP(packets [][]byte, _ *string) (bool, error) {
	if h.s.deps.Dialer.BlockBT {
		for _, p := range packets {
			if audit.IsPlaintextBT(p) {
				return true, errors.New("blocked plaintext BitTorrent UDP/DHT")
			}
		}
	}
	return true, nil
}

// --- hyserver.Outbound (uses v2.14.1 RequestInfo{AuthID, ClientAddr}!) ---

func (s *Server) TCP(info *hyserver.RequestInfo, reqAddr string) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(reqAddr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return nil, fmt.Errorf("invalid port %q", portStr)
	}

	s.mu.RLock()
	ctx := s.ctx
	s.mu.RUnlock()
	if ctx == nil {
		ctx = context.Background()
	}

	targetConn, err := s.deps.Dialer.DialTCP(ctx, host, port)
	if err != nil {
		return nil, err
	}

	clientIP := ""
	if info != nil && info.ClientAddr != nil {
		clientIP = info.ClientAddr.String()
	}
	handle, err := s.deps.Limiter.RegisterConn(info.AuthID, clientIP, targetConn)
	if err != nil {
		_ = targetConn.Close()
		return nil, err
	}
	return &hyOutboundTCPConn{
		Conn:   targetConn,
		handle: handle,
		ctx:    ctx,
	}, nil
}

func (s *Server) UDP(info *hyserver.RequestInfo, _ string) (hyserver.UDPConn, error) {
	s.mu.RLock()
	ctx := s.ctx
	s.mu.RUnlock()
	if ctx == nil {
		ctx = context.Background()
	}

	pc, err := net.ListenUDP("udp", nil)
	if err != nil {
		return nil, err
	}
	clientIP := ""
	if info != nil && info.ClientAddr != nil {
		clientIP = info.ClientAddr.String()
	}
	handle, err := s.deps.Limiter.RegisterConn(info.AuthID, clientIP, pc)
	if err != nil {
		_ = pc.Close()
		return nil, err
	}
	if err := handle.AcquireUDPSession(); err != nil {
		handle.Release()
		_ = pc.Close()
		return nil, err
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
		return errors.New("user not active")
	}
	host, _, err := net.SplitHostPort(reqAddr)
	if err != nil {
		return err
	}
	return s.deps.Dialer.CheckDomain(host)
}

// hyOutboundTCPConn wraps the TARGET-facing net.Conn returned by Outbound.TCP:
//   - Write() sends client->target bytes => RecordUpload
//   - Read() receives target->client bytes => RecordDownload
type hyOutboundTCPConn struct {
	net.Conn
	handle *limiter.UserHandle
	ctx    context.Context
	once   sync.Once
}

func (c *hyOutboundTCPConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		if wErr := c.handle.RecordDownload(c.ctx, n); wErr != nil {
			return n, wErr
		}
	}
	return n, err
}

func (c *hyOutboundTCPConn) Write(p []byte) (int, error) {
	if len(p) > 0 {
		if wErr := c.handle.RecordUpload(c.ctx, len(p)); wErr != nil {
			return 0, wErr
		}
	}
	return c.Conn.Write(p)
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
	dialer interface {
		ResolveAndCheckIP(ctx context.Context, host string) (net.IP, error)
	}
	ctx  context.Context
	once sync.Once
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
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return 0, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return 0, fmt.Errorf("invalid udp port %q", portStr)
	}
	ip, err := u.dialer.ResolveAndCheckIP(u.ctx, host)
	if err != nil {
		return 0, err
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

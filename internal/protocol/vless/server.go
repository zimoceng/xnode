package vless

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/reality"

	"xiaov2b-node/internal/audit"
	"xiaov2b-node/internal/config"
	"xiaov2b-node/internal/limiter"
	"xiaov2b-node/internal/outbound"
	"xiaov2b-node/internal/panel"
	"xiaov2b-node/internal/protocol"
)

// Pure-Go VLESS + Vision (xtls-rprx-vision) + XUDP (CommandMux=0x03) + Official xtls/reality (e1986a4d31ca)
// ZERO sing-vmess / ZERO sing-box / ZERO full xray-core engine!

const (
	vlessCmdTCP = 0x01
	vlessCmdUDP = 0x02
	vlessCmdMux = 0x03
)

// Server implements VLESS over REALITY, standard TLS, or plain TCP.
type Server struct {
	deps       protocol.Deps
	mode       string // "reality", "tls", "plain"
	realityCfg atomic.Pointer[reality.Config]
	tlsCfg     *tls.Config

	mu            sync.RWMutex
	users         map[[16]byte]string // raw 16-byte UUID -> canonical string UUID
	ln            net.Listener
	listenIP      string
	listenPort    int
	tlsDomain     string // resolved TLS/ACME domain at Start() to detect restart-requiring changes
	listenSummary string
	cancel        context.CancelFunc
	wg            sync.WaitGroup
}

func validateVLESSPanelConfig(nc config.NodeConfig, pc *panel.NodeConfigResp) (string, error) {
	if pc == nil {
		return "", errors.New("nil panel config")
	}
	// Validate network transport explicitly so panels misconfigured with ws/grpc fail loudly
	// at BOTH startup and hot-update (preventing unbootable offline snapshots, P1-3).
	netMode := strings.ToLower(strings.TrimSpace(pc.Network))
	if netMode != "" && netMode != "tcp" && netMode != "raw" {
		return "", fmt.Errorf("vless currently supports network=tcp/raw only (VLESS+Vision+REALITY/TLS), panel configured network=%q", pc.Network)
	}
	useReality := nc.CertMode == "reality" || nc.Reality != nil || int(pc.TLS) == 2
	useTLS := !useReality && (nc.CertMode == "file" || nc.CertMode == "selfsigned" || nc.CertMode == "http" || nc.CertMode == "dns" || int(pc.TLS) == 1)
	if useReality {
		return "reality", nil
	}
	if useTLS {
		return "tls", nil
	}
	return "plain", nil
}

func New(deps protocol.Deps) (*Server, error) {
	mode, err := validateVLESSPanelConfig(deps.NodeConfig, deps.PanelConfig)
	if err != nil {
		return nil, err
	}

	s := &Server{
		deps:  deps,
		mode:  mode,
		users: make(map[[16]byte]string, 512),
	}

	if mode == "reality" {
		rc, err := buildRealityConfig(deps.NodeConfig.Reality, deps.PanelConfig, deps.Dialer)
		if err != nil {
			return nil, fmt.Errorf("vless reality config: %w", err)
		}
		s.realityCfg.Store(rc)
	}
	return s, nil
}

func buildRealityConfig(local *config.RealityConfig, pc *panel.NodeConfigResp, dialer *outbound.Dialer) (*reality.Config, error) {
	ts := pc.TLSSettings
	if ts == nil && local == nil {
		return nil, errors.New("REALITY requires panel tls_settings or local nodes[].reality block")
	}

	// PrivateKey: local override takes precedence, otherwise inherit from panel tls_settings.
	rawPriv := ""
	if local != nil && strings.TrimSpace(local.PrivateKey) != "" {
		rawPriv = strings.TrimSpace(local.PrivateKey)
	} else if ts != nil {
		rawPriv = strings.TrimSpace(string(ts.PrivateKey))
	}
	privBytes, err := decodeRealityPrivateKey(rawPriv)
	if err != nil {
		return nil, fmt.Errorf("decode reality private_key (tip: run `xnode reality-key`): %w", err)
	}

	// Dest: local override > panel dest > panel server_name > local server_names[0]
	dest := ""
	destFromLocal := false
	if local != nil && strings.TrimSpace(local.Dest) != "" {
		dest = strings.TrimSpace(local.Dest)
		destFromLocal = true
	} else if ts != nil && strings.TrimSpace(string(ts.Dest)) != "" {
		dest = strings.TrimSpace(string(ts.Dest))
	} else if ts != nil && strings.TrimSpace(string(ts.ServerName)) != "" {
		dest = strings.TrimSpace(strings.Split(string(ts.ServerName), ",")[0])
	} else if local != nil && len(local.ServerNames) > 0 {
		dest = strings.TrimSpace(local.ServerNames[0])
		destFromLocal = true
	}
	if dest == "" {
		return nil, errors.New("reality dest/server_name is empty")
	}
	if _, _, splitErr := net.SplitHostPort(dest); splitErr != nil {
		port := "443"
		if ts != nil && strings.TrimSpace(string(ts.ServerPort)) != "" {
			port = strings.TrimSpace(string(ts.ServerPort))
		}
		// Handle bare IPv6 (e.g. "2001:db8::1") or hostname cleanly without mangling colons.
		bare := strings.Trim(dest, "[]")
		if _, parseErr := netip.ParseAddr(bare); parseErr == nil {
			dest = net.JoinHostPort(bare, port)
		} else {
			dest = net.JoinHostPort(dest, port)
		}
	}

	// ServerNames: local override if non-empty, else panel server_name (comma-separated), else dest host.
	// Cap to 16 entries so panel cannot trigger goroutine storms in DetectPostHandshakeRecordsLens (CR-4).
	const maxRealityServerNames = 16
	serverNames := make(map[string]bool)
	if local != nil && len(local.ServerNames) > 0 {
		for _, sn := range local.ServerNames {
			if sn = strings.TrimSpace(sn); sn != "" && len(serverNames) < maxRealityServerNames {
				serverNames[sn] = true
			}
		}
	} else if ts != nil {
		for _, sn := range strings.Split(string(ts.ServerName), ",") {
			if sn = strings.TrimSpace(sn); sn != "" && len(serverNames) < maxRealityServerNames {
				serverNames[sn] = true
			}
		}
	}
	if len(serverNames) == 0 {
		h, _, _ := net.SplitHostPort(dest)
		if h != "" {
			serverNames[h] = true
		}
	}

	// ShortIDs: local override if non-empty, else panel short_id (comma-separated).
	// Ignore empty trailing tokens from inputs like "abcd," so an empty ShortID isn't accidentally opened!
	shortIDs := make(map[[8]byte]bool)
	if local != nil && len(local.ShortIDs) > 0 {
		for _, sidHex := range local.ShortIDs {
			sidHex = strings.TrimSpace(sidHex)
			if sidHex == "" {
				shortIDs[[8]byte{}] = true
				continue
			}
			b, err := hex.DecodeString(sidHex)
			if err != nil || len(b) > 8 {
				return nil, fmt.Errorf("invalid reality short_id %q", sidHex)
			}
			var sid [8]byte
			copy(sid[:], b)
			shortIDs[sid] = true
		}
	} else if ts != nil {
		rawSIDStr := strings.TrimSpace(string(ts.ShortID))
		if rawSIDStr == "" {
			shortIDs[[8]byte{}] = true
		} else {
			for _, sidHex := range strings.Split(rawSIDStr, ",") {
				sidHex = strings.TrimSpace(sidHex)
				if sidHex == "" {
					continue
				}
				b, err := hex.DecodeString(sidHex)
				if err != nil || len(b) > 8 {
					return nil, fmt.Errorf("invalid reality short_id %q", sidHex)
				}
				var sid [8]byte
				copy(sid[:], b)
				shortIDs[sid] = true
			}
		}
	}
	if len(shortIDs) == 0 {
		shortIDs[[8]byte{}] = true
	}

	var xver byte
	if local != nil && (local.Xver == 1 || local.Xver == 2) {
		xver = byte(local.Xver)
	} else if ts != nil {
		if v, err := strconv.Atoi(strings.TrimSpace(string(ts.Xver))); err == nil && (v == 1 || v == 2) {
			xver = byte(v)
		}
	}

	// Default 5m clock skew tolerance for mobile clients; honor local or panel max_time_diff (ms).
	maxTimeDiff := 5 * time.Minute
	if local != nil && local.MaxTimeDiff > 0 {
		maxTimeDiff = time.Duration(local.MaxTimeDiff) * time.Millisecond
	} else if ts != nil && int(ts.MaxTimeDiff) > 0 {
		maxTimeDiff = time.Duration(int(ts.MaxTimeDiff)) * time.Millisecond
	}

	// SSRF defense for panel-supplied REALITY dest (CR-4):
	// 1. Validate dest eagerly BEFORE returning rc so reality.DetectPostHandshakeRecordsLens(rc)
	//    (which bypasses rc.DialContext and calls net.Dial directly) can NEVER probe internal/metadata hosts!
	// 2. Also validate on every runtime DialContext call in case DNS changes.
	if !destFromLocal && dialer != nil && dialer.IPFilter != nil && dialer.IPFilter.BlockPrivate {
		h, p, splitErr := net.SplitHostPort(dest)
		if splitErr != nil {
			return nil, fmt.Errorf("invalid panel reality dest %q: %w", dest, splitErr)
		}
		checkCtx, cancelCheck := context.WithTimeout(context.Background(), 5*time.Second)
		checkedIP, ipErr := dialer.ResolveAndCheckIP(checkCtx, h)
		cancelCheck()
		if ipErr != nil {
			return nil, fmt.Errorf("blocked panel reality dest %q: %w", h, ipErr)
		}
		// Pin validated IP in dest so DetectPostHandshakeRecordsLens cannot re-resolve to a private IP (DNS rebinding)!
		dest = net.JoinHostPort(checkedIP.String(), p)
	}

	rawDialer := &net.Dialer{Timeout: 10 * time.Second}
	dialFn := func(ctx context.Context, network, address string) (net.Conn, error) {
		if !destFromLocal && dialer != nil && dialer.IPFilter != nil && dialer.IPFilter.BlockPrivate {
			h, p, splitErr := net.SplitHostPort(address)
			if splitErr != nil {
				return nil, fmt.Errorf("invalid reality dest %q: %w", address, splitErr)
			}
			ip, ipErr := dialer.ResolveAndCheckIP(ctx, h)
			if ipErr != nil {
				return nil, fmt.Errorf("blocked reality dest %q: %w", h, ipErr)
			}
			return rawDialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), p))
		}
		return rawDialer.DialContext(ctx, network, address)
	}

	return &reality.Config{
		Show:                   false, // NEVER spam stdout/journald in production!
		SessionTicketsDisabled: true,  // REQUIRED by xtls/reality!
		DialContext:            dialFn,
		Type:                   "tcp",
		Dest:                   dest,
		Xver:                   xver,
		ServerNames:            serverNames,
		PrivateKey:             privBytes,
		MaxTimeDiff:            maxTimeDiff,
		ShortIds:               shortIDs,
	}, nil
}

func decodeRealityPrivateKey(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, errors.New("empty private_key")
	}
	for _, enc := range []*base64.Encoding{base64.RawURLEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.StdEncoding} {
		if b, err := enc.DecodeString(s); err == nil && len(b) == 32 {
			return b, nil
		}
	}
	if b, err := hex.DecodeString(s); err == nil && len(b) == 32 {
		return b, nil
	}
	return nil, errors.New("private_key must decode to 32 bytes (base64url/base64/hex)")
}

// ParseUUID16 parses a canonical 36-char (or 32-hex) UUID into a 16-byte array.
func ParseUUID16(s string) ([16]byte, error) {
	var out [16]byte
	clean := strings.ReplaceAll(strings.TrimSpace(s), "-", "")
	if len(clean) != 32 {
		return out, fmt.Errorf("invalid uuid length %d", len(clean))
	}
	b, err := hex.DecodeString(clean)
	if err != nil || len(b) != 16 {
		return out, fmt.Errorf("invalid uuid hex: %w", err)
	}
	copy(out[:], b)
	return out, nil
}

func (s *Server) UpdateUsers(users []panel.User) error {
	next := make(map[[16]byte]string, len(users))
	for _, u := range users {
		uuidStr := strings.TrimSpace(u.UUID)
		if uuidStr == "" {
			continue
		}
		if id16, err := ParseUUID16(uuidStr); err == nil {
			next[id16] = uuidStr
		}
	}
	s.mu.Lock()
	s.users = next
	s.mu.Unlock()
	return nil
}

func resolveVLESSTLSDomain(nc config.NodeConfig, pc *panel.NodeConfigResp) string {
	sni := strings.TrimSpace(nc.SNI)
	if sni == "" && pc != nil && pc.TLSSettings != nil {
		sni = strings.TrimSpace(string(pc.TLSSettings.ServerName))
	}
	if sni == "" && pc != nil {
		sni = strings.TrimSpace(pc.ServerName)
	}
	if sni == "" && pc != nil {
		sni = strings.TrimSpace(pc.Host)
	}
	certDom := strings.TrimSpace(nc.CertDomain)
	if certDom != "" {
		return strings.ToLower(certDom)
	}
	return strings.ToLower(sni)
}

// UpdateConfig validates static listen address & transport compatibility and hot-reloads
// REALITY short_id / server_name / dest / private_key without dropping connections (#2, v1.1.7 P1-3).
func (s *Server) UpdateConfig(nodeCfg *panel.NodeConfigResp) error {
	if nodeCfg == nil {
		return nil
	}
	s.mu.RLock()
	curIP, curPort, curTLSDom := s.listenIP, s.listenPort, s.tlsDomain
	s.mu.RUnlock()
	if err := protocol.CheckStaticListenUnchanged(s.deps.NodeConfig, curIP, curPort, nodeCfg); err != nil {
		return err
	}
	nextMode, err := validateVLESSPanelConfig(s.deps.NodeConfig, nodeCfg)
	if err != nil {
		return err
	}
	if nextMode != s.mode {
		return fmt.Errorf("vless security mode changed %q -> %q (requires restart)", s.mode, nextMode)
	}
	if s.mode == "tls" {
		nextDom := resolveVLESSTLSDomain(s.deps.NodeConfig, nodeCfg)
		if curTLSDom != "" && nextDom != "" && nextDom != curTLSDom {
			return fmt.Errorf("vless tls domain changed %q -> %q (requires restart)", curTLSDom, nextDom)
		}
		return nil
	}
	if s.mode != "reality" {
		return nil
	}
	rc, err := buildRealityConfig(s.deps.NodeConfig.Reality, nodeCfg, s.deps.Dialer)
	if err != nil {
		return err
	}
	reality.DetectPostHandshakeRecordsLens(rc)
	s.realityCfg.Store(rc)
	return nil
}

func (s *Server) Start(parentCtx context.Context, users []panel.User) error {
	if err := s.UpdateUsers(users); err != nil {
		return err
	}
	listenIP, port, err := protocol.ResolveListenAddr(s.deps.NodeConfig, s.deps.PanelConfig)
	if err != nil {
		return err
	}
	bindAddr := net.JoinHostPort(listenIP, strconv.Itoa(port))

	ctx, cancel := context.WithCancel(parentCtx)

	if s.mode == "reality" {
		if rc := s.realityCfg.Load(); rc != nil {
			reality.DetectPostHandshakeRecordsLens(rc)
		}
	} else if s.mode == "tls" {
		sni := s.deps.NodeConfig.SNI
		if sni == "" && s.deps.PanelConfig.TLSSettings != nil {
			sni = string(s.deps.PanelConfig.TLSSettings.ServerName)
		}
		if sni == "" {
			sni = s.deps.PanelConfig.ServerName
		}
		if sni == "" {
			sni = s.deps.PanelConfig.Host
		}
		tc, err := protocol.BuildTLSConfig(ctx, s.deps, sni, []string{"h2", "http/1.1"})
		if err != nil {
			cancel()
			return fmt.Errorf("vless tls config: %w", err)
		}
		s.tlsCfg = tc
		s.mu.Lock()
		s.tlsDomain = resolveVLESSTLSDomain(s.deps.NodeConfig, s.deps.PanelConfig)
		s.mu.Unlock()
	}

	rawLn, err := net.Listen("tcp", bindAddr)
	if err != nil {
		cancel()
		return fmt.Errorf("vless listen %s: %w", bindAddr, err)
	}

	hostDisp := listenIP
	if hostDisp == "" {
		hostDisp = "*"
	}
	desc := "VLESS+" + strings.ToUpper(s.mode)
	if strings.Contains(strings.ToLower(s.deps.PanelConfig.Flow), "vision") || strings.Contains(strings.ToLower(s.deps.NodeConfig.Flow), "vision") {
		desc += "+Vision"
	}

	s.mu.Lock()
	s.ln = rawLn
	s.listenIP = listenIP
	s.listenPort = port
	s.cancel = cancel
	s.listenSummary = fmt.Sprintf("%s:%d/TCP (%s)", hostDisp, port, desc)
	s.mu.Unlock()

	s.wg.Add(1)
	go s.acceptLoop(ctx, rawLn)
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
	ln := s.ln
	s.ln = nil
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	var err error
	if ln != nil {
		err = ln.Close()
	}
	s.wg.Wait()
	return err
}

func (s *Server) acceptLoop(ctx context.Context, ln net.Listener) {
	defer s.wg.Done()
	for {
		c, err := protocol.AcceptWithBackoff(ctx, ln, s.deps.Logger, "vless")
		if err != nil {
			return
		}
		go s.handleConn(ctx, c)
	}
}

// realityGuardConn enforces handshake/fallback idle timeouts on raw TCP connections
// handed to xtls/reality (which does not set read/write deadlines on fallback mirroring).
// Once authentication succeeds, disable() removes the overhead while keeping NetConn() unwrappable.
type realityGuardConn struct {
	net.Conn
	active atomic.Bool
	idle   time.Duration
}

func (g *realityGuardConn) NetConn() net.Conn { return g.Conn }

func (g *realityGuardConn) CloseWrite() error {
	if cw, ok := g.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

var _ reality.CloseWriteConn = (*realityGuardConn)(nil)

func (g *realityGuardConn) disable() {
	g.active.Store(false)
	_ = g.Conn.SetDeadline(time.Time{})
}

func (g *realityGuardConn) Read(p []byte) (int, error) {
	if g.active.Load() && g.idle > 0 {
		_ = g.Conn.SetReadDeadline(time.Now().Add(g.idle))
	}
	return g.Conn.Read(p)
}

func (g *realityGuardConn) Write(p []byte) (int, error) {
	if g.active.Load() && g.idle > 0 {
		_ = g.Conn.SetWriteDeadline(time.Now().Add(g.idle))
	}
	return g.Conn.Write(p)
}

func (s *Server) handleConn(ctx context.Context, raw net.Conn) {
	defer protocol.RecoverConn(s.deps.Logger, "vless")
	defer raw.Close()

	releasePreAuth, ok := protocol.AcquirePreAuth(ctx, s.deps.PreAuthSem)
	if !ok {
		return
	}
	defer releasePreAuth()

	if tc, ok := raw.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}

	hsTimeout := s.deps.HandshakeTimeout
	if hsTimeout <= 0 {
		hsTimeout = 10 * time.Second
	}

	var conn net.Conn = raw
	if s.mode == "reality" {
		rcCfg := s.realityCfg.Load()
		if rcCfg == nil {
			return
		}
		guard := &realityGuardConn{Conn: raw, idle: hsTimeout}
		guard.active.Store(true)

		// Track any fallback dest connection dialed by reality.Server so maxFallbackTimer closes BOTH
		// raw and dest even if the prober sent FIN and dest hung (M-9)!
		var (
			fbMu    sync.Mutex
			fbConns []net.Conn
			fbDone  bool
		)
		baseDial := rcCfg.DialContext
		rcCopy := &reality.Config{
			Show:                   rcCfg.Show,
			SessionTicketsDisabled: rcCfg.SessionTicketsDisabled,
			Type:                   rcCfg.Type,
			Dest:                   rcCfg.Dest,
			Xver:                   rcCfg.Xver,
			ServerNames:            rcCfg.ServerNames,
			PrivateKey:             rcCfg.PrivateKey,
			MinClientVer:           rcCfg.MinClientVer,
			MaxClientVer:           rcCfg.MaxClientVer,
			MaxTimeDiff:            rcCfg.MaxTimeDiff,
			ShortIds:               rcCfg.ShortIds,
			DialContext: func(dctx context.Context, network, address string) (net.Conn, error) {
				c, err := baseDial(dctx, network, address)
				if err != nil {
					return nil, err
				}
				fbMu.Lock()
				if fbDone {
					fbMu.Unlock()
					_ = c.Close()
					return nil, net.ErrClosed
				}
				fbConns = append(fbConns, c)
				fbMu.Unlock()
				return c, nil
			},
		}
		closeFallback := func() {
			fbMu.Lock()
			fbDone = true
			conns := fbConns
			fbConns = nil
			fbMu.Unlock()
			if guard.active.Load() {
				_ = raw.Close()
				for _, c := range conns {
					_ = c.Close()
				}
			}
		}

		maxFallbackTimer := time.AfterFunc(2*time.Minute, closeFallback)
		stopCtxCancel := context.AfterFunc(ctx, closeFallback)
		hsCtx, cancel := context.WithTimeout(ctx, hsTimeout)
		rc, err := reality.Server(hsCtx, guard, rcCopy)
		cancel()
		stopCtxCancel()
		maxFallbackTimer.Stop()
		if err != nil {
			closeFallback()
			// Unauthorized probers are transparently mirrored to dest by reality.Server().
			return
		}
		guard.disable()
		conn = rc
	} else if s.mode == "tls" {
		_ = raw.SetDeadline(time.Now().Add(hsTimeout))
		tlsConn := tls.Server(raw, s.tlsCfg)
		hsCtx, cancel := context.WithTimeout(ctx, hsTimeout)
		err := tlsConn.HandshakeContext(hsCtx)
		cancel()
		if err != nil {
			return
		}
		conn = tlsConn
	}

	// Single-Read fast probe detection: eliminates 10s Peek(18) timing cliff and bufio.Reader timeout poisoning!
	// Check total >= 18 BEFORE rerr != nil so coalesced (n>0, io.EOF) never leaks user UUIDs to fallback (CR-5)!
	_ = conn.SetDeadline(time.Now().Add(hsTimeout))
	var initBuf [4096]byte
	total := 0
	eofAfterInit := false
	for total < 18 {
		n, rerr := conn.Read(initBuf[total:])
		if n > 0 {
			total += n
			// VLESS v0 MUST start with 0x00; any HTTP/1.1 ("GET ", "POST", ...) or HTTP/2 ("PRI ") fails on byte 0 in <1ms!
			if initBuf[0] != 0x00 {
				if s.mode == "tls" && s.deps.NodeConfig.FallbackAddr != "" {
					s.serveTLSFallback(ctx, conn, initBuf[:total])
				}
				return
			}
		}
		if total >= 18 {
			if errors.Is(rerr, io.EOF) {
				eofAfterInit = true
			}
			break
		}
		if rerr != nil {
			// NEVER forward a truncated VLESS v0 header (initBuf[0]==0x00 carrying UUID bytes) to FallbackAddr (M-6)!
			if total > 0 && initBuf[0] != 0x00 && s.mode == "tls" && s.deps.NodeConfig.FallbackAddr != "" {
				s.serveTLSFallback(ctx, conn, initBuf[:total])
			}
			return
		}
	}

	var id16 [16]byte
	copy(id16[:], initBuf[1:17])

	s.mu.RLock()
	userUUID, ok := s.users[id16]
	s.mu.RUnlock()
	if !ok {
		if s.mode == "tls" && s.deps.NodeConfig.FallbackAddr != "" {
			s.serveTLSFallback(ctx, conn, initBuf[:total])
		}
		return
	}

	addonsLen := int(initBuf[17])
	var bodyReader io.Reader
	if eofAfterInit {
		bodyReader = bytes.NewReader(initBuf[18:total])
	} else if total > 18 {
		bodyReader = io.MultiReader(bytes.NewReader(initBuf[18:total]), conn)
	} else {
		bodyReader = conn
	}
	br := bufio.NewReaderSize(bodyReader, 8192)

	flow := ""
	if addonsLen > 0 {
		addons := make([]byte, addonsLen)
		if _, err := io.ReadFull(br, addons); err != nil {
			return
		}
		flow = parseVLESSAddonsFlow(addons)
	}

	// Read command byte FIRST: CommandMux (0x03) carries NO port/addr in the VLESS header!
	cmd, err := br.ReadByte()
	if err != nil {
		return
	}

	var dstHost string
	var dstPort int
	if cmd == vlessCmdTCP || cmd == vlessCmdUDP {
		var portBuf [2]byte
		if _, err := io.ReadFull(br, portBuf[:]); err != nil {
			return
		}
		dstPort = int(binary.BigEndian.Uint16(portBuf[:]))
		dstHost, err = readVLESSAddr(br)
		if err != nil {
			return
		}
	}
	_ = conn.SetDeadline(time.Time{})

	// Authentication completed; release pre-auth slot before entering long-lived user session tracking.
	releasePreAuth()

	// Register the RAW *net.TCPConn closer so eviction/CloseAll NEVER emits an outer TLS close_notify into Direct streams!
	handle, err := s.deps.Limiter.RegisterConn(userUUID, raw.RemoteAddr().String(), raw)
	if err != nil {
		return
	}
	defer handle.Release()

	useVision := strings.HasPrefix(strings.ToLower(flow), "xtls-rprx-vision") && (s.mode == "reality" || s.mode == "tls")

	switch cmd {
	case vlessCmdTCP:
		targetConn, err := s.deps.Dialer.DialTCP(ctx, dstHost, dstPort)
		if err != nil {
			return
		}
		defer targetConn.Close()

		if useVision {
			visionRelay(ctx, conn, br, targetConn, id16, handle, s.deps.Dialer, s.deps.TCPIdleTimeout)
			return
		}

		vConn := &vlessStdConn{Conn: conn, br: br}
		s.deps.Dialer.CopyBidiTCP(ctx, vConn, targetConn, handle, s.deps.TCPIdleTimeout)

	case vlessCmdUDP:
		if err := handle.AcquireUDPSession(); err != nil {
			return
		}
		defer handle.ReleaseUDPSession()
		var stream net.Conn
		if useVision {
			stream = newVisionStreamConn(ctx, conn, br, id16, handle)
		} else {
			stream = &vlessStdConn{Conn: conn, br: br}
		}
		s.handleUDP(ctx, stream, dstHost, dstPort, handle)

	case vlessCmdMux:
		var stream net.Conn
		if useVision {
			stream = newVisionStreamConn(ctx, conn, br, id16, handle)
		} else {
			stream = &vlessStdConn{Conn: conn, br: br}
		}
		s.handleXUDP(ctx, stream, handle)
	}
}

func (s *Server) serveTLSFallback(ctx context.Context, clientConn net.Conn, initialBytes []byte) {
	protocol.ServeFallback(ctx, s.deps.NodeConfig.FallbackAddr, clientConn, initialBytes)
	_ = clientConn.Close()
}

func (s *Server) handleUDP(ctx context.Context, stream net.Conn, dstHost string, dstPort int, handle *limiter.UserHandle) {
	if dstPort <= 0 || dstPort > 65535 {
		return
	}
	dstIP, err := s.deps.Dialer.ResolveAndCheckIP(ctx, dstHost)
	if err != nil {
		return
	}
	udpConn, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: dstIP, Port: dstPort})
	if err != nil {
		return
	}
	defer udpConn.Close()

	idle := s.deps.UDPIdleTimeout
	if idle <= 0 {
		idle = 2 * time.Minute
	}

	var (
		writeMu    sync.Mutex
		wg         sync.WaitGroup
		lastActive atomic.Int64
	)
	lastActive.Store(time.Now().UnixNano())
	wg.Add(2)

	// Client -> Target UDP (length-prefixed uint16 packets)
	go func() {
		defer wg.Done()
		defer func() {
			_ = udpConn.Close()
			// Unblock any stalled reply Write on stream before wg.Wait()!
			_ = stream.SetWriteDeadline(time.Now())
			_ = stream.Close()
		}()
		var lenBuf [2]byte
		for {
			_ = stream.SetReadDeadline(time.Now().Add(idle))
			nLen, err := io.ReadFull(stream, lenBuf[:])
			if err != nil {
				if nLen == 0 {
					if ne, ok := err.(net.Error); ok && ne.Timeout() {
						clean := true
						if vs, ok := stream.(*visionStreamConn); ok && !vs.IsCleanBlockBoundary() {
							clean = false
						}
						if clean && time.Since(time.Unix(0, lastActive.Load())) < idle {
							continue
						}
					}
				}
				return
			}
			lastActive.Store(time.Now().UnixNano())
			pLen := int(binary.BigEndian.Uint16(lenBuf[:]))
			if pLen == 0 {
				continue
			}
			payload := make([]byte, pLen)
			if _, err := io.ReadFull(stream, payload); err != nil {
				return
			}
			// Account upload BEFORE BT drop so spam traffic hits speed limits & billing (M-4).
			if err := handle.RecordUpload(ctx, pLen); err != nil {
				return
			}
			if s.deps.Dialer.BlockBT && audit.IsPlaintextBT(payload) {
				continue
			}
			_ = udpConn.SetWriteDeadline(time.Now().Add(idle))
			_, _ = udpConn.Write(payload)
		}
	}()

	// Target UDP -> Client
	go func() {
		defer wg.Done()
		defer func() {
			_ = stream.SetWriteDeadline(time.Now())
			_ = stream.Close()
			_ = udpConn.Close()
		}()
		buf := make([]byte, 65536)
		for {
			_ = udpConn.SetReadDeadline(time.Now().Add(idle))
			n, err := udpConn.Read(buf)
			if err != nil {
				if ne, ok := err.(net.Error); ok && ne.Timeout() && time.Since(time.Unix(0, lastActive.Load())) < idle {
					continue
				}
				return
			}
			lastActive.Store(time.Now().UnixNano())
			if n > 65535 {
				continue
			}
			if err := handle.RecordDownload(ctx, n); err != nil {
				return
			}
			frame := make([]byte, 2+n)
			binary.BigEndian.PutUint16(frame[0:2], uint16(n))
			copy(frame[2:], buf[:n])
			writeMu.Lock()
			_ = stream.SetWriteDeadline(time.Now().Add(idle))
			_, wErr := stream.Write(frame)
			writeMu.Unlock()
			if wErr != nil {
				return
			}
		}
	}()

	wg.Wait()
}

// readVLESSAddr parses VLESS addrType (1=IPv4, 2=Domain, 3=IPv6).
func readVLESSAddr(r io.Reader) (string, error) {
	var atyp [1]byte
	if _, err := io.ReadFull(r, atyp[:]); err != nil {
		return "", err
	}
	switch atyp[0] {
	case 0x01:
		var ip [4]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", err
		}
		return net.IP(ip[:]).String(), nil
	case 0x02:
		var l [1]byte
		if _, err := io.ReadFull(r, l[:]); err != nil {
			return "", err
		}
		dom := make([]byte, l[0])
		if _, err := io.ReadFull(r, dom); err != nil {
			return "", err
		}
		return string(dom), nil
	case 0x03:
		var ip [16]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", err
		}
		return net.IP(ip[:]).String(), nil
	default:
		return "", fmt.Errorf("unsupported vless addrType 0x%02x", atyp[0])
	}
}

// parseVLESSAddonsFlow parses protobuf field 1 (string Flow) from VLESS Addons bytes
// using unsigned bounds checks to eliminate int64 overflow panics on crafted uvarints.
func parseVLESSAddonsFlow(b []byte) string {
	i := 0
	for i < len(b) {
		tag := b[i]
		i++
		wireType := tag & 0x07
		fieldNum := tag >> 3
		if wireType == 2 {
			ln, n := binary.Uvarint(b[i:])
			if n <= 0 || ln > uint64(len(b)-i-n) {
				return ""
			}
			i += n
			val := b[i : i+int(ln)]
			i += int(ln)
			if fieldNum == 1 {
				return string(val)
			}
		} else {
			return ""
		}
	}
	return ""
}

type vlessStdConn struct {
	net.Conn
	br       *bufio.Reader
	respMu   sync.Mutex
	respSent bool
}

func (c *vlessStdConn) Read(p []byte) (int, error) {
	return c.br.Read(p)
}

func (c *vlessStdConn) CloseWrite() error {
	// Flush mandatory 2-byte VLESS response header [0x00, 0x00] before half-closing an empty response stream (M-5)!
	c.respMu.Lock()
	needHdr := !c.respSent
	c.respSent = true
	c.respMu.Unlock()
	if needHdr {
		_, _ = c.Conn.Write([]byte{0x00, 0x00})
	}
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func (c *vlessStdConn) Write(p []byte) (int, error) {
	c.respMu.Lock()
	if !c.respSent {
		c.respSent = true
		c.respMu.Unlock()
		buf := make([]byte, 2+len(p))
		buf[0], buf[1] = 0x00, 0x00
		copy(buf[2:], p)
		n, err := c.Conn.Write(buf)
		if n >= 2 {
			return n - 2, err
		}
		return 0, err
	}
	c.respMu.Unlock()
	return c.Conn.Write(p)
}

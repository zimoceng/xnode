package mieru

import (
	"container/list"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	apicommon "github.com/enfein/mieru/v3/apis/common"
	"github.com/enfein/mieru/v3/apis/constant"
	"github.com/enfein/mieru/v3/apis/model"
	"github.com/enfein/mieru/v3/apis/trafficpattern"
	"github.com/enfein/mieru/v3/pkg/appctl/appctlcommon"
	"github.com/enfein/mieru/v3/pkg/appctl/appctlpb"
	"github.com/enfein/mieru/v3/pkg/common"
	mproto "github.com/enfein/mieru/v3/pkg/protocol"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"xiaov2b-node/internal/audit"
	"xiaov2b-node/internal/limiter"
	"xiaov2b-node/internal/outbound"
	"xiaov2b-node/internal/panel"
	"xiaov2b-node/internal/protocol"
)

const (
	socks5ReplyNotAllowed uint8 = 0x02
	maxMieruUDPAddrMap          = 1024
)

var udpBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, constant.Socks5MaxUDPHeaderLen+(1<<16))
		return &b
	},
}

// Server wraps official enfein/mieru v3.40.0 protocol.Mux with zero-downtime atomic user swaps.
type Server struct {
	deps protocol.Deps

	opMu               sync.Mutex // serializes Start / UpdateConfig / Close lifecycle transitions (H-4)
	mu                 sync.Mutex
	started            bool // tracks successful Start() so failed UpdateConfig can recover cleanly (H-3)
	closed             bool
	parentCtx          context.Context
	mux                *mproto.Mux
	lastUsers          []panel.User
	lastCommittedCfg   *panel.NodeConfigResp
	listenSummary      string
	lastTrafficPattern string
	cancel             context.CancelFunc
	wg                 sync.WaitGroup
}

func New(deps protocol.Deps) *Server {
	return &Server{deps: deps}
}

func (s *Server) Start(parentCtx context.Context, users []panel.User) error {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	if s.closed {
		return errors.New("mieru server already closed")
	}
	ctx, cancel := context.WithCancel(parentCtx)

	listenIP := s.deps.PanelConfig.ListenIP
	if s.deps.NodeConfig.ListenIP != "" {
		listenIP = s.deps.NodeConfig.ListenIP
	}
	if listenIP == "0.0.0.0" {
		listenIP = ""
	}
	bindings, err := s.buildPortBindings(s.deps.PanelConfig)
	if err != nil {
		cancel()
		return err
	}
	endpoints, err := appctlcommon.AddrPortToUnderlayProperties(listenIP, bindings, s.deps.NodeConfig.MTU)
	if err != nil {
		cancel()
		return err
	}
	tpCfg, tpKey, err := s.buildTrafficPattern(s.deps.PanelConfig)
	if err != nil {
		cancel()
		return err
	}

	mieruUsers := convertMieruUsers(users)
	if len(mieruUsers) == 0 {
		mieruUsers = placeholderUserMap()
	}

	mux := mproto.NewMux(false)
	mux.SetTrafficPattern(tpCfg).
		SetServerUsers(mieruUsers).
		SetServerUserHintIsMandatory(s.deps.NodeConfig.UserHintMandatory).
		SetServerTCPIdleTimeout(s.deps.TCPIdleTimeout).
		SetEndpoints(endpoints)

	if err := mux.Start(); err != nil {
		_ = mux.Close()
		cancel()
		return fmt.Errorf("start mieru mux: %w", err)
	}

	s.mu.Lock()
	s.started = true
	s.parentCtx = parentCtx
	s.cancel = cancel
	s.mux = mux
	s.lastUsers = append([]panel.User(nil), users...)
	s.lastCommittedCfg = s.deps.PanelConfig
	s.listenSummary = formatBindings(listenIP, bindings)
	s.lastTrafficPattern = tpKey
	s.mu.Unlock()

	s.wg.Add(1)
	go s.acceptLoop(ctx, mux)
	return nil
}

func (s *Server) UpdateUsers(users []panel.User) error {
	mieruUsers := convertMieruUsers(users)
	if len(mieruUsers) == 0 {
		mieruUsers = placeholderUserMap()
	}
	s.mu.Lock()
	s.lastUsers = append([]panel.User(nil), users...)
	mux := s.mux
	s.mu.Unlock()
	if mux != nil {
		mux.SetServerUsers(mieruUsers)
	}
	return nil
}

func (s *Server) UpdateConfig(nodeCfg *panel.NodeConfigResp) error {
	if nodeCfg == nil {
		return nil
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()

	s.mu.Lock()
	if s.closed || !s.started {
		s.mu.Unlock()
		return nil
	}
	oldMux := s.mux
	oldSummary := s.listenSummary
	oldPattern := s.lastTrafficPattern
	oldCommittedCfg := s.lastCommittedCfg
	oldCancel := s.cancel
	parentCtx := s.parentCtx
	usersCopy := append([]panel.User(nil), s.lastUsers...)
	s.mu.Unlock()

	listenIP := nodeCfg.ListenIP
	if s.deps.NodeConfig.ListenIP != "" {
		listenIP = s.deps.NodeConfig.ListenIP
	}
	if listenIP == "0.0.0.0" {
		listenIP = ""
	}
	bindings, err := s.buildPortBindings(nodeCfg)
	if err != nil {
		return err
	}
	newSummary := formatBindings(listenIP, bindings)
	tpCfg, newPattern, err := s.buildTrafficPattern(nodeCfg)
	if err != nil {
		return err
	}
	if oldMux != nil && newSummary == oldSummary && newPattern == oldPattern {
		return nil
	}
	endpoints, err := appctlcommon.AddrPortToUnderlayProperties(listenIP, bindings, s.deps.NodeConfig.MTU)
	if err != nil {
		return err
	}

	// Close old Mux & clear listenSummary so a failed restart can cleanly recover on next UpdateConfig (H-3/H-4)!
	if oldCancel != nil {
		oldCancel()
	}
	if oldMux != nil {
		_ = oldMux.Close()
	}
	s.mu.Lock()
	s.mux = nil
	s.cancel = nil
	s.listenSummary = ""
	s.lastTrafficPattern = ""
	s.mu.Unlock()

	if parentCtx == nil {
		parentCtx = context.Background()
	}
	ctx, cancel := context.WithCancel(parentCtx)
	mieruUsers := convertMieruUsers(usersCopy)
	if len(mieruUsers) == 0 {
		mieruUsers = placeholderUserMap()
	}

	newMux := mproto.NewMux(false)
	newMux.SetTrafficPattern(tpCfg).
		SetServerUsers(mieruUsers).
		SetServerUserHintIsMandatory(s.deps.NodeConfig.UserHintMandatory).
		SetServerTCPIdleTimeout(s.deps.TCPIdleTimeout).
		SetEndpoints(endpoints)
	if err := newMux.Start(); err != nil {
		_ = newMux.Close()
		cancel()
		// Best-effort restore of previous committed listener A so the node does not stay dark
		// when candidate B fails to bind, while still returning B's error to trigger ETag retry (P1-2)!
		if oldCommittedCfg != nil {
			s.restorePreviousMux(parentCtx, oldCommittedCfg, oldSummary, oldPattern)
		}
		return fmt.Errorf("restart mieru mux on config update: %w", err)
	}

	// Re-apply latest users after attaching newMux so concurrent UpdateUsers() is never lost (H-4)!
	s.mu.Lock()
	s.mux = newMux
	s.cancel = cancel
	s.lastCommittedCfg = nodeCfg
	s.listenSummary = newSummary
	s.lastTrafficPattern = newPattern
	latestUsers := append([]panel.User(nil), s.lastUsers...)
	s.mu.Unlock()
	latestMieru := convertMieruUsers(latestUsers)
	if len(latestMieru) == 0 {
		latestMieru = placeholderUserMap()
	}
	newMux.SetServerUsers(latestMieru)

	s.wg.Add(1)
	go s.acceptLoop(ctx, newMux)
	return nil
}

func (s *Server) restorePreviousMux(parentCtx context.Context, prevCfg *panel.NodeConfigResp, prevSummary, prevPattern string) {
	listenIP := prevCfg.ListenIP
	if s.deps.NodeConfig.ListenIP != "" {
		listenIP = s.deps.NodeConfig.ListenIP
	}
	if listenIP == "0.0.0.0" {
		listenIP = ""
	}
	bindings, err := s.buildPortBindings(prevCfg)
	if err != nil {
		return
	}
	endpoints, err := appctlcommon.AddrPortToUnderlayProperties(listenIP, bindings, s.deps.NodeConfig.MTU)
	if err != nil {
		return
	}
	tpCfg, _, err := s.buildTrafficPattern(prevCfg)
	if err != nil {
		return
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	latestUsers := append([]panel.User(nil), s.lastUsers...)
	s.mu.Unlock()

	mieruUsers := convertMieruUsers(latestUsers)
	if len(mieruUsers) == 0 {
		mieruUsers = placeholderUserMap()
	}
	ctx, cancel := context.WithCancel(parentCtx)
	restored := mproto.NewMux(false)
	restored.SetTrafficPattern(tpCfg).
		SetServerUsers(mieruUsers).
		SetServerUserHintIsMandatory(s.deps.NodeConfig.UserHintMandatory).
		SetServerTCPIdleTimeout(s.deps.TCPIdleTimeout).
		SetEndpoints(endpoints)
	if err := restored.Start(); err != nil {
		_ = restored.Close()
		cancel()
		return
	}
	s.mu.Lock()
	s.mux = restored
	s.cancel = cancel
	s.listenSummary = prevSummary
	s.lastTrafficPattern = prevPattern
	s.mu.Unlock()
	s.wg.Add(1)
	go s.acceptLoop(ctx, restored)
}

func (s *Server) ListenSummary() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.listenSummary
}

func (s *Server) Close() error {
	s.opMu.Lock()
	s.mu.Lock()
	s.closed = true
	cancel := s.cancel
	mux := s.mux
	s.cancel = nil
	s.mux = nil
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	var err error
	if mux != nil {
		err = mux.Close()
	}
	s.opMu.Unlock()
	s.wg.Wait()
	return err
}

// deadlineStickyConn wraps enfein/mieru's Session net.Conn so read/write deadlines persist across
// consecutive Read() calls (defeating upstream Session.Read's defer readDeadline.Store(0), H-5!).
type deadlineStickyConn struct {
	net.Conn
	readDL  atomic.Int64 // unix nanos; 0 = none
	writeDL atomic.Int64
}

func (c *deadlineStickyConn) SetDeadline(t time.Time) error {
	_ = c.SetReadDeadline(t)
	return c.SetWriteDeadline(t)
}

func (c *deadlineStickyConn) SetReadDeadline(t time.Time) error {
	if t.IsZero() {
		c.readDL.Store(0)
	} else {
		c.readDL.Store(t.UnixNano())
	}
	return c.Conn.SetReadDeadline(t)
}

func (c *deadlineStickyConn) SetWriteDeadline(t time.Time) error {
	if t.IsZero() {
		c.writeDL.Store(0)
	} else {
		c.writeDL.Store(t.UnixNano())
	}
	return c.Conn.SetWriteDeadline(t)
}

func (c *deadlineStickyConn) Read(p []byte) (int, error) {
	if dl := c.readDL.Load(); dl > 0 {
		_ = c.Conn.SetReadDeadline(time.Unix(0, dl))
	}
	return c.Conn.Read(p)
}

func (c *deadlineStickyConn) Write(p []byte) (int, error) {
	if dl := c.writeDL.Load(); dl > 0 {
		_ = c.Conn.SetWriteDeadline(time.Unix(0, dl))
	}
	return c.Conn.Write(p)
}

func (s *Server) acceptLoop(ctx context.Context, mux *mproto.Mux) {
	defer s.wg.Done()
	for {
		conn, err := mux.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, io.EOF) || errors.Is(err, io.ErrClosedPipe) {
				return
			}
			continue
		}
		go s.handleConn(ctx, conn)
	}
}

func (s *Server) handleConn(ctx context.Context, rawConn net.Conn) {
	defer protocol.RecoverConn(s.deps.Logger, "mieru")
	proxyConn := apicommon.WrapHierarchyConn(rawConn)
	defer proxyConn.Close()

	// Fast eviction check when upstream underlay already populated UserName BEFORE PreAuthSem / SOCKS5 read (M-10).
	userCtx, ok := proxyConn.(apicommon.UserContext)
	if !ok {
		return
	}
	if preUUID := userCtx.UserName(); preUUID != "" && !s.deps.Limiter.IsActive(preUUID) {
		return
	}

	releasePreAuth, ok := protocol.AcquirePreAuth(ctx, s.deps.PreAuthSem)
	if !ok {
		return
	}
	defer releasePreAuth()

	hsTimeout := s.deps.HandshakeTimeout
	if hsTimeout <= 0 {
		hsTimeout = 10 * time.Second
	}
	// External watchdog timer defeats upstream enfein/mieru Session.Read()'s readDeadline.Store(0) reset!
	// Even if a malicious client sends 3 bytes and stalls forever, watchdog closes proxyConn at hsTimeout.
	hsWatchdog := time.AfterFunc(hsTimeout, func() {
		_ = proxyConn.Close()
	})
	common.SetReadTimeout(proxyConn, hsTimeout)
	req := &model.Request{}
	err := req.ReadFromSocks5(proxyConn)
	hsWatchdog.Stop()
	common.SetReadTimeout(proxyConn, 0)
	if err != nil {
		if errors.Is(err, model.ErrUnrecognizedAddrType) {
			_ = model.WriteSocks5Response(proxyConn, constant.Socks5ReplyAddrTypeNotSupported, zeroBindAddr())
		}
		return
	}

	userUUID := userCtx.UserName()
	if userUUID == "" || !s.deps.Limiter.IsActive(userUUID) {
		return
	}

	releasePreAuth()

	clientIP := ""
	if ra := proxyConn.RemoteAddr(); ra != nil {
		clientIP = ra.String()
	}
	handle, err := s.deps.Limiter.RegisterConn(userUUID, clientIP, proxyConn)
	if err != nil {
		_ = model.WriteSocks5Response(proxyConn, socks5ReplyNotAllowed, zeroBindAddr())
		return
	}
	defer handle.Release()

	switch req.Command {
	case constant.Socks5ConnectCmd:
		host := req.DstAddr.FQDN
		if host == "" && req.DstAddr.IP != nil {
			host = req.DstAddr.IP.String()
		}
		targetConn, dErr := s.deps.Dialer.DialTCP(ctx, host, req.DstAddr.Port)
		if dErr != nil {
			reply := constant.Socks5ReplyHostUnreachable
			if errors.Is(dErr, outbound.ErrBlockedBySSRF) || errors.Is(dErr, outbound.ErrBlockedByAudit) {
				reply = socks5ReplyNotAllowed
			}
			_ = model.WriteSocks5Response(proxyConn, reply, zeroBindAddr())
			return
		}
		defer targetConn.Close()
		bind := zeroBindAddr()
		if la, ok := targetConn.LocalAddr().(*net.TCPAddr); ok {
			bind = model.AddrSpec{IP: la.IP, Port: la.Port}
		}
		if err := model.WriteSocks5Response(proxyConn, constant.Socks5ReplySuccess, bind); err != nil {
			return
		}
		// Wrap with deadlineStickyConn so ReadSniffBuffer & CopyBidiTCP timeouts survive Session.Read's reset (H-5).
		s.deps.Dialer.CopyBidiTCP(ctx, &deadlineStickyConn{Conn: proxyConn}, targetConn, handle, s.deps.TCPIdleTimeout)

	case constant.Socks5UDPAssociateCmd:
		if err := handle.AcquireUDPSession(); err != nil {
			_ = model.WriteSocks5Response(proxyConn, socks5ReplyNotAllowed, zeroBindAddr())
			return
		}
		defer handle.ReleaseUDPSession()
		s.handleUDPAssociate(ctx, proxyConn, handle)

	default:
		_ = model.WriteSocks5Response(proxyConn, constant.Socks5ReplyCommandNotSupported, zeroBindAddr())
	}
}

type udpAddrEntry struct {
	key string
	hdr []byte
}

// boundedAddrLRU caps per-UDP-associate SOCKS5 header cache to prevent OOM from random-destination floods.
type boundedAddrLRU struct {
	mu      sync.Mutex
	maxSize int
	items   map[string]*list.Element
	order   *list.List
}

func newBoundedAddrLRU(maxSize int) *boundedAddrLRU {
	return &boundedAddrLRU{
		maxSize: maxSize,
		items:   make(map[string]*list.Element, 32),
		order:   list.New(),
	}
}

func (l *boundedAddrLRU) Get(key string) ([]byte, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if el, ok := l.items[key]; ok {
		l.order.MoveToFront(el)
		return el.Value.(*udpAddrEntry).hdr, true
	}
	return nil, false
}

func (l *boundedAddrLRU) Put(key string, hdr []byte) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if el, ok := l.items[key]; ok {
		el.Value.(*udpAddrEntry).hdr = hdr
		l.order.MoveToFront(el)
		return
	}
	el := l.order.PushFront(&udpAddrEntry{key: key, hdr: hdr})
	l.items[key] = el
	for l.order.Len() > l.maxSize {
		back := l.order.Back()
		if back == nil {
			break
		}
		l.order.Remove(back)
		delete(l.items, back.Value.(*udpAddrEntry).key)
	}
}

func (s *Server) handleUDPAssociate(ctx context.Context, proxyConn net.Conn, handle *limiter.UserHandle) {
	udpConn, err := net.ListenUDP("udp", nil)
	if err != nil {
		_ = model.WriteSocks5Response(proxyConn, constant.Socks5ReplyHostUnreachable, zeroBindAddr())
		return
	}
	defer udpConn.Close()

	localUDP, ok := udpConn.LocalAddr().(*net.UDPAddr)
	if !ok {
		_ = model.WriteSocks5Response(proxyConn, constant.Socks5ReplyHostUnreachable, zeroBindAddr())
		return
	}
	bind := model.AddrSpec{IP: net.IP{0, 0, 0, 0}, Port: localUDP.Port}
	if err := model.WriteSocks5Response(proxyConn, constant.Socks5ReplySuccess, bind); err != nil {
		return
	}

	// Account actual UDP payload bytes explicitly instead of wrapping tunnel with TrackedConn,
	// avoiding billing SOCKS5 framing headers while still rate-limiting payload floods before drops (M-10).
	tunnel := apicommon.NewPacketOverStreamTunnel(proxyConn)
	idleTimeout := s.deps.UDPIdleTimeout
	if idleTimeout <= 0 {
		idleTimeout = 2 * time.Minute
	}
	addrCache := newBoundedAddrLRU(maxMieruUDPAddrMap)
	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		defer func() {
			_ = udpConn.Close()
			_ = tunnel.Close()
		}()
		bufPtr := udpBufPool.Get().(*[]byte)
		defer udpBufPool.Put(bufPtr)
		buf := (*bufPtr)[:1<<16]
		for {
			_ = udpConn.SetDeadline(time.Now().Add(idleTimeout))
			nr, err := tunnel.Read(buf)
			if err != nil {
				return
			}
			addr, header, payload, err := parseSocks5UDP(buf[:nr])
			if err != nil {
				return
			}
			if addr.Port <= 0 || addr.Port > 65535 {
				continue
			}
			if len(payload) > 0 {
				if err := handle.RecordUpload(ctx, len(payload)); err != nil {
					return
				}
			}
			if s.deps.Dialer.BlockBT && audit.IsPlaintextBT(payload) {
				continue
			}
			dstIP, err := s.deps.Dialer.ResolveAndCheckIP(ctx, addr.Host)
			if err != nil {
				continue
			}
			dstAddr := &net.UDPAddr{IP: dstIP, Port: addr.Port}
			hdrCopy := append([]byte(nil), header...)
			addrCache.Put(dstAddr.String(), hdrCopy)
			_, _ = udpConn.WriteToUDP(payload, dstAddr)
		}
	}()

	go func() {
		defer wg.Done()
		defer func() {
			_ = tunnel.Close()
			_ = udpConn.Close()
		}()
		bufPtr := udpBufPool.Get().(*[]byte)
		defer udpBufPool.Put(bufPtr)
		buf := *bufPtr
		payload := buf[constant.Socks5MaxUDPHeaderLen:]
		for {
			_ = udpConn.SetDeadline(time.Now().Add(idleTimeout))
			nr, fromAddr, err := udpConn.ReadFromUDP(payload)
			if err != nil {
				return
			}
			header, ok := addrCache.Get(fromAddr.String())
			if !ok {
				addrPart := protocol.EncodeUDPAddr(fromAddr)
				header = append([]byte{0, 0, 0}, addrPart...)
				addrCache.Put(fromAddr.String(), header)
			}
			// Drop oversized datagrams (>65535 with header) instead of crashing the whole UDP associate session (M-13).
			if len(header)+nr > 65535 {
				continue
			}
			// Apply download rate pacing BEFORE writing to tunnel, and account bytes ONLY AFTER
			// tunnel.Write succeeds so UDP downlink accounting matches TCP (TrackedConn.Write)!
			if nr > 0 {
				if err := handle.WaitDownload(ctx, nr); err != nil {
					return
				}
			}
			start := constant.Socks5MaxUDPHeaderLen - len(header)
			copy(buf[start:constant.Socks5MaxUDPHeaderLen], header)
			if _, err := tunnel.Write(buf[start : constant.Socks5MaxUDPHeaderLen+nr]); err != nil {
				return
			}
			if nr > 0 {
				handle.AddDownloadOnly(int64(nr))
			}
		}
	}()

	wg.Wait()
}

func (s *Server) buildPortBindings(nodeCfg *panel.NodeConfigResp) ([]*appctlpb.PortBinding, error) {
	transportStr := strings.ToUpper(strings.TrimSpace(nodeCfg.Transport))
	if s.deps.NodeConfig.TransportOverride != "" {
		transportStr = s.deps.NodeConfig.TransportOverride
	}
	if transportStr == "" {
		transportStr = "TCP"
	}

	var protos []appctlpb.TransportProtocol
	switch transportStr {
	case "TCP":
		protos = []appctlpb.TransportProtocol{appctlpb.TransportProtocol_TCP}
	case "UDP":
		protos = []appctlpb.TransportProtocol{appctlpb.TransportProtocol_UDP}
	case "BOTH", "TCP+UDP", "UDP+TCP":
		protos = []appctlpb.TransportProtocol{appctlpb.TransportProtocol_TCP, appctlpb.TransportProtocol_UDP}
	default:
		return nil, fmt.Errorf("unsupported mieru transport %q", transportStr)
	}

	portRange := strings.TrimSpace(nodeCfg.Ports)
	if s.deps.NodeConfig.PortRangeOverride != "" {
		portRange = strings.TrimSpace(s.deps.NodeConfig.PortRangeOverride)
	}
	singlePort := int(nodeCfg.ServerPort)
	if s.deps.NodeConfig.PortOverride > 0 {
		singlePort = s.deps.NodeConfig.PortOverride
		portRange = ""
	}

	var bindings []*appctlpb.PortBinding
	for _, p := range protos {
		tp := p
		if portRange != "" && strings.Contains(portRange, "-") {
			bindings = append(bindings, &appctlpb.PortBinding{
				PortRange: proto.String(portRange),
				Protocol:  &tp,
			})
		} else if singlePort > 0 && singlePort <= 65535 {
			bindings = append(bindings, &appctlpb.PortBinding{
				Port:     proto.Int32(int32(singlePort)),
				Protocol: &tp,
			})
		} else {
			return nil, fmt.Errorf("no valid server_port (%d) or ports (%q)", singlePort, portRange)
		}
	}
	return bindings, nil
}

func (s *Server) buildTrafficPattern(nodeCfg *panel.NodeConfigResp) (*trafficpattern.Config, string, error) {
	rawStr := strings.TrimSpace(s.deps.NodeConfig.TrafficPattern)
	if rawStr == "" && len(nodeCfg.TrafficPattern) > 0 {
		trimmed := strings.TrimSpace(string(nodeCfg.TrafficPattern))
		if trimmed != "" && trimmed != "null" && trimmed != `""` && trimmed != "{}" {
			var asString string
			if err := json.Unmarshal(nodeCfg.TrafficPattern, &asString); err == nil {
				rawStr = strings.TrimSpace(asString)
			} else {
				rawStr = trimmed
			}
		}
	}
	if rawStr == "" {
		cfg, err := trafficpattern.NewConfig(nil)
		return cfg, "", err
	}
	var pbTP appctlpb.TrafficPattern
	if strings.HasPrefix(rawStr, "{") {
		if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal([]byte(rawStr), &pbTP); err != nil {
			return nil, "", err
		}
		cfg, err := trafficpattern.NewConfig(&pbTP)
		if err != nil {
			return nil, "", err
		}
		canon, mErr := (proto.MarshalOptions{Deterministic: true}).Marshal(&pbTP)
		if mErr != nil {
			return cfg, rawStr, nil
		}
		return cfg, hex.EncodeToString(canon), nil
	}
	decoded, err := trafficpattern.Decode(rawStr)
	if err != nil {
		return nil, "", err
	}
	cfg, err := trafficpattern.NewConfig(decoded)
	if err != nil {
		return nil, "", err
	}
	canon, mErr := (proto.MarshalOptions{Deterministic: true}).Marshal(decoded)
	if mErr != nil {
		return cfg, rawStr, nil
	}
	return cfg, hex.EncodeToString(canon), nil
}

func convertMieruUsers(users []panel.User) map[string]*appctlpb.User {
	pbList := make([]*appctlpb.User, 0, len(users))
	for _, u := range users {
		uuid := strings.TrimSpace(u.UUID)
		if uuid == "" || len(uuid) > 64 {
			continue
		}
		pbUser := &appctlpb.User{
			Name:     proto.String(uuid),
			Password: proto.String(uuid),
		}
		appctlcommon.HashUserPassword(pbUser, false)
		pbList = append(pbList, pbUser)
	}
	return appctlcommon.UserListToMap(pbList)
}

func placeholderUserMap() map[string]*appctlpb.User {
	var rawName [16]byte
	var rawPass [32]byte
	_, _ = rand.Read(rawName[:])
	_, _ = rand.Read(rawPass[:])
	u := &appctlpb.User{
		Name:     proto.String("disabled-" + hex.EncodeToString(rawName[:])),
		Password: proto.String(hex.EncodeToString(rawPass[:])),
	}
	appctlcommon.HashUserPassword(u, false)
	return appctlcommon.UserListToMap([]*appctlpb.User{u})
}

func parseSocks5UDP(b []byte) (protocol.Addr, []byte, []byte, error) {
	if len(b) < 7 || b[0] != 0 || b[1] != 0 || b[2] != 0 {
		return protocol.Addr{}, nil, nil, errors.New("invalid socks5 udp datagram")
	}
	addr, consumed, err := protocol.ParseSocks5Addr(b[3:])
	if err != nil {
		return protocol.Addr{}, nil, nil, err
	}
	hdrLen := 3 + consumed
	return addr, b[:hdrLen], b[hdrLen:], nil
}

func formatBindings(listenIP string, bindings []*appctlpb.PortBinding) string {
	host := listenIP
	if host == "" {
		host = "*"
	}
	parts := make([]string, 0, len(bindings))
	for _, b := range bindings {
		p := b.GetProtocol().String()
		if b.GetPortRange() != "" {
			parts = append(parts, fmt.Sprintf("%s:%s/%s", host, b.GetPortRange(), p))
		} else {
			parts = append(parts, fmt.Sprintf("%s:%d/%s", host, b.GetPort(), p))
		}
	}
	return strings.Join(parts, ", ")
}

func zeroBindAddr() model.AddrSpec {
	return model.AddrSpec{IP: net.IP{0, 0, 0, 0}, Port: 0}
}

var _ = binary.BigEndian

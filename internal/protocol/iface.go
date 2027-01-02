package protocol

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/http2"

	"xiaov2b-node/internal/config"
	"xiaov2b-node/internal/limiter"
	"xiaov2b-node/internal/outbound"
	"xiaov2b-node/internal/panel"
	"xiaov2b-node/internal/tlsutil"
)

// Server is the unified lifecycle contract implemented by every zero-sing protocol module.
type Server interface {
	Start(ctx context.Context, users []panel.User) error
	UpdateUsers(users []panel.User) error
	UpdateConfig(nodeCfg *panel.NodeConfigResp) error
	ListenSummary() string
	Close() error
}

// Deps bundles per-node isolated dependencies passed into a protocol Server.
type Deps struct {
	NodeConfig       config.NodeConfig
	PanelConfig      *panel.NodeConfigResp
	Limiter          *limiter.Manager
	Dialer           *outbound.Dialer
	PreAuthSem       chan struct{} // process-wide cap on unauthenticated handshakes & fallback tunnels
	CertDir          string
	Logger           *slog.Logger
	HandshakeTimeout time.Duration
	TCPIdleTimeout   time.Duration
	UDPIdleTimeout   time.Duration
}

// AcquirePreAuth attempts to reserve a pre-auth/fallback concurrency slot without blocking forever.
// Returns (releaseFunc, true) on success, or (nil, false) when saturated or ctx canceled.
func AcquirePreAuth(ctx context.Context, sem chan struct{}) (func(), bool) {
	if sem == nil {
		return func() {}, true
	}
	select {
	case sem <- struct{}{}:
		var once sync.Once
		return func() {
			once.Do(func() { <-sem })
		}, true
	case <-ctx.Done():
		return nil, false
	default:
		return nil, false
	}
}

// RecoverConn guards per-connection goroutines so malformed client frames can never crash the daemon.
func RecoverConn(logger *slog.Logger, proto string) {
	if r := recover(); r != nil {
		if logger != nil {
			logger.Error("recovered panic in connection handler",
				"protocol", proto,
				"panic", fmt.Sprint(r),
				"stack", string(debug.Stack()))
		}
	}
}

// AcceptWithBackoff wraps ln.Accept with exponential backoff (5ms..1s) on transient/EMFILE errors,
// preventing 100% CPU tight-loop storms while exiting cleanly on context cancellation or listener close.
func AcceptWithBackoff(ctx context.Context, ln net.Listener, logger *slog.Logger, proto string) (net.Conn, error) {
	backoff := 5 * time.Millisecond
	for {
		conn, err := ln.Accept()
		if err == nil {
			return conn, nil
		}
		if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
			return nil, err
		}
		if logger != nil {
			logger.Warn("accept error, backing off", "protocol", proto, "backoff", backoff, "err", err)
		}
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
		backoff *= 2
		if backoff > time.Second {
			backoff = time.Second
		}
	}
}

// BuildTLSConfig builds a server TLS config (supporting file, selfsigned, http ACME, and dns ACME).
func BuildTLSConfig(ctx context.Context, deps Deps, sni string, nextProtos []string) (*tls.Config, error) {
	return tlsutil.BuildServerTLSConfig(ctx, tlsutil.ServerTLSOptions{
		CertMode:       deps.NodeConfig.CertMode,
		CertFile:       deps.NodeConfig.CertFile,
		KeyFile:        deps.NodeConfig.KeyFile,
		SNI:            sni,
		CertDomain:     deps.NodeConfig.CertDomain,
		CertKeyLength:  deps.NodeConfig.CertKeyLength,
		DNSProvider:    deps.NodeConfig.DNSProvider,
		DNSEnv:         deps.NodeConfig.DNSEnv,
		ACMEEmail:      deps.NodeConfig.ACMEEmail,
		ACMEHTTPListen: deps.NodeConfig.ACMEHTTPListen,
		CertDir:        deps.CertDir,
		NextProtos:     nextProtos,
		Logger:         deps.Logger,
	})
}

// Addr represents a parsed proxy target address (IP or FQDN + Port).
type Addr struct {
	Host string
	IP   net.IP
	Port int
}

func (a Addr) String() string {
	if a.Host != "" {
		return net.JoinHostPort(a.Host, strconv.Itoa(a.Port))
	}
	return net.JoinHostPort(a.IP.String(), strconv.Itoa(a.Port))
}

// ReadSocks5Addr reads a standard RFC 1928 ATYP + DST.ADDR + DST.PORT from r (requiring port 1..65535).
func ReadSocks5Addr(r io.Reader) (Addr, error) {
	addr, err := ReadSocks5AddrAllowZeroPort(r)
	if err != nil {
		return Addr{}, err
	}
	if addr.Port <= 0 || addr.Port > 65535 {
		return Addr{}, errors.New("invalid destination port")
	}
	return addr, nil
}

// ReadSocks5AddrAllowZeroPort reads RFC 1928 ATYP + DST.ADDR + DST.PORT allowing port 0
// (required for AnyTLS UoT v2 magic address sp.v2.udp-over-tcp.arpa:0 and Trojan UDP ASSOCIATE 0.0.0.0:0).
func ReadSocks5AddrAllowZeroPort(r io.Reader) (Addr, error) {
	var atyp [1]byte
	if _, err := io.ReadFull(r, atyp[:]); err != nil {
		return Addr{}, err
	}
	var addr Addr
	switch atyp[0] {
	case 0x01: // IPv4
		var b [4]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return Addr{}, err
		}
		addr.IP = net.IP(b[:])
		addr.Host = addr.IP.String()
	case 0x03: // Domain
		var l [1]byte
		if _, err := io.ReadFull(r, l[:]); err != nil {
			return Addr{}, err
		}
		dom := make([]byte, l[0])
		if _, err := io.ReadFull(r, dom); err != nil {
			return Addr{}, err
		}
		addr.Host = string(dom)
	case 0x04: // IPv6
		var b [16]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return Addr{}, err
		}
		addr.IP = net.IP(b[:])
		addr.Host = addr.IP.String()
	default:
		return Addr{}, fmt.Errorf("unsupported socks5 atyp 0x%02x", atyp[0])
	}

	var portBuf [2]byte
	if _, err := io.ReadFull(r, portBuf[:]); err != nil {
		return Addr{}, err
	}
	addr.Port = int(binary.BigEndian.Uint16(portBuf[:]))
	return addr, nil
}

// ParseSocks5Addr parses an in-memory ATYP + DST.ADDR + DST.PORT slice, returning addr and bytes consumed.
func ParseSocks5Addr(b []byte) (Addr, int, error) {
	if len(b) < 4 {
		return Addr{}, 0, io.ErrUnexpectedEOF
	}
	var addr Addr
	var hdrLen int
	switch b[0] {
	case 0x01:
		hdrLen = 1 + 4 + 2
		if len(b) < hdrLen {
			return Addr{}, 0, io.ErrUnexpectedEOF
		}
		ip := make(net.IP, 4)
		copy(ip, b[1:5])
		addr.IP = ip
		addr.Host = ip.String()
		addr.Port = int(binary.BigEndian.Uint16(b[5:7]))
	case 0x03:
		domLen := int(b[1])
		hdrLen = 2 + domLen + 2
		if len(b) < hdrLen {
			return Addr{}, 0, io.ErrUnexpectedEOF
		}
		addr.Host = string(b[2 : 2+domLen])
		addr.Port = int(binary.BigEndian.Uint16(b[2+domLen : hdrLen]))
	case 0x04:
		hdrLen = 1 + 16 + 2
		if len(b) < hdrLen {
			return Addr{}, 0, io.ErrUnexpectedEOF
		}
		ip := make(net.IP, 16)
		copy(ip, b[1:17])
		addr.IP = ip
		addr.Host = ip.String()
		addr.Port = int(binary.BigEndian.Uint16(b[17:19]))
	default:
		return Addr{}, 0, fmt.Errorf("unsupported socks5 atyp 0x%02x", b[0])
	}
	return addr, hdrLen, nil
}

// EncodeUDPAddr encodes a *net.UDPAddr into RFC 1928 ATYP + ADDR + PORT bytes.
func EncodeUDPAddr(ua *net.UDPAddr) []byte {
	if ip4 := ua.IP.To4(); ip4 != nil {
		out := make([]byte, 7)
		out[0] = 0x01
		copy(out[1:5], ip4)
		binary.BigEndian.PutUint16(out[5:7], uint16(ua.Port))
		return out
	}
	ip6 := ua.IP.To16()
	out := make([]byte, 19)
	out[0] = 0x04
	copy(out[1:17], ip6)
	binary.BigEndian.PutUint16(out[17:19], uint16(ua.Port))
	return out
}

// ErrRestartRequired indicates the panel changed a static listener parameter (e.g. port,
// cipher, or obfs) that requires a process/listener restart and MUST NOT overwrite the
// last known-good snapshot (#2).
var ErrRestartRequired = errors.New("listener config changed; restart required to apply")

// ResolveListenAddr computes the effective listen IP and single port from overrides + panel config.
func ResolveListenAddr(nc config.NodeConfig, pc *panel.NodeConfigResp) (listenIP string, port int, err error) {
	if pc == nil {
		return "", 0, errors.New("nil panel config")
	}
	listenIP = pc.ListenIP
	if nc.ListenIP != "" {
		listenIP = nc.ListenIP
	}
	if listenIP == "0.0.0.0" {
		listenIP = ""
	}
	port = int(pc.ServerPort)
	if nc.PortOverride > 0 {
		port = nc.PortOverride
	}
	if port <= 0 || port > 65535 {
		return "", 0, fmt.Errorf("invalid server_port %d", port)
	}
	return listenIP, port, nil
}

// CheckStaticListenUnchanged validates candidate panel config against the currently bound
// static listenIP/port (honoring local overrides). Rejects invalid ports or unapplied listen
// address changes so syncOnce never overwrites the working offline snapshot (#2).
func CheckStaticListenUnchanged(nc config.NodeConfig, curListenIP string, curPort int, nextCfg *panel.NodeConfigResp) error {
	if nextCfg == nil {
		return nil
	}
	nextIP, nextPort, err := ResolveListenAddr(nc, nextCfg)
	if err != nil {
		return err
	}
	if curPort > 0 && (nextIP != curListenIP || nextPort != curPort) {
		return fmt.Errorf("%w: listen %s:%d -> %s:%d", ErrRestartRequired, curListenIP, curPort, nextIP, nextPort)
	}
	return nil
}

// EffectiveTLSDomains resolves the normalized certificate domain list from local overrides
// and the protocol-resolved SNI, matching tlsutil.BuildServerTLSConfig's exact priority.
func EffectiveTLSDomains(nc config.NodeConfig, sni string) []string {
	domains := tlsutil.ParseDomains(nc.CertDomain)
	if len(domains) == 0 && strings.TrimSpace(sni) != "" {
		domains = tlsutil.ParseDomains(sni)
	}
	return domains
}

// CheckStaticTLSUnchanged rejects candidate panel configs that drop, invalidate, or change
// effective ACME certificate domains (cert_mode=http/dns), preventing hot-updates from
// writing unbootable offline snapshots (v1.1.8 P1-1). Non-ACME modes (file / selfsigned / auto)
// do not depend on panel-derived ACME domains and allow hot host updates cleanly.
func CheckStaticTLSUnchanged(nc config.NodeConfig, curDomains []string, nextSNI string) error {
	mode := strings.ToLower(strings.TrimSpace(nc.CertMode))
	if mode != "http" && mode != "dns" {
		return nil
	}
	nextDomains := EffectiveTLSDomains(nc, nextSNI)
	if len(nextDomains) == 0 {
		return fmt.Errorf("%w: ACME (%s) requires at least one domain (candidate config omitted domain)", ErrRestartRequired, mode)
	}
	for _, d := range nextDomains {
		if !tlsutil.IsValidACMEDomain(d) {
			return fmt.Errorf("%w: invalid ACME domain %q", ErrRestartRequired, d)
		}
		if mode == "http" && strings.HasPrefix(d, "*.") {
			return fmt.Errorf("%w: wildcard domain %q requires cert_mode=dns", ErrRestartRequired, d)
		}
	}
	if len(curDomains) > 0 && !slices.Equal(curDomains, nextDomains) {
		return fmt.Errorf("%w: ACME certificate domains changed %v -> %v", ErrRestartRequired, curDomains, nextDomains)
	}
	return nil
}

const (
	builtinNotFoundBody   = "404 page not found\n"
	builtinBadRequestBody = "400 Bad Request\n"
	fallbackIdleTimeout   = 30 * time.Second
	fallbackMaxDuration   = 2 * time.Minute
)

type prefixConn struct {
	net.Conn
	r io.Reader
}

func (c *prefixConn) Read(p []byte) (int, error) {
	return c.r.Read(p)
}

func (c *prefixConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

// ServeFallback handles unauthorized probes on Trojan / AnyTLS / VLESS-TLS ports.
//   - fallbackAddr == "": closes silently
//   - fallbackAddr == "builtin": serves a standards-compliant HTTP/2 (h2) or HTTP/1.1 404/400 response
//     matching negotiated TLS ALPN without forged Server headers or bufio.Reader error poisoning.
//   - fallbackAddr == "host:port": replays initialBytes and proxies bidirectionally with bounded idle/max timeouts.
func ServeFallback(ctx context.Context, fallbackAddr string, clientConn net.Conn, initialBytes []byte) {
	fbAddr := strings.TrimSpace(fallbackAddr)
	if fbAddr == "" {
		return
	}
	// Always clear prior handshake deadlines before entering fallback mode.
	_ = clientConn.SetDeadline(time.Time{})

	replayReader := io.Reader(clientConn)
	if len(initialBytes) > 0 {
		replayReader = io.MultiReader(bytes.NewReader(initialBytes), clientConn)
	}
	replay := &prefixConn{Conn: clientConn, r: replayReader}

	if strings.EqualFold(fbAddr, "builtin") {
		_ = clientConn.SetDeadline(time.Now().Add(10 * time.Second))
		isH2 := false
		if tc, ok := clientConn.(*tls.Conn); ok && tc.ConnectionState().NegotiatedProtocol == "h2" {
			isH2 = true
		}
		if isH2 {
			h2s := &http2.Server{
				IdleTimeout:          5 * time.Second,
				MaxConcurrentStreams: 8,
			}
			h2s.ServeConn(replay, &http2.ServeConnOpts{
				Handler: http.NotFoundHandler(),
			})
			return
		}
		// Standards-compliant HTTP/1.1 parsing bounded strictly to 16 KiB to prevent unauthenticated header OOM (CR-2).
		req, err := http.ReadRequest(bufio.NewReaderSize(io.LimitReader(replay, 16*1024), 4096))
		dateHdr := time.Now().UTC().Format(http.TimeFormat)
		if err != nil {
			resp := fmt.Sprintf(
				"HTTP/1.1 400 Bad Request\r\nDate: %s\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
				dateHdr, len(builtinBadRequestBody), builtinBadRequestBody,
			)
			_, _ = clientConn.Write([]byte(resp))
			return
		}
		if req.Body != nil {
			_ = req.Body.Close()
		}
		body := builtinNotFoundBody
		if req.Method == http.MethodHead {
			body = ""
		}
		resp := fmt.Sprintf(
			"HTTP/1.1 404 Not Found\r\nDate: %s\r\nContent-Type: text/plain; charset=utf-8\r\nX-Content-Type-Options: nosniff\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
			dateHdr, len(builtinNotFoundBody), body,
		)
		_, _ = clientConn.Write([]byte(resp))
		return
	}

	dialCtx, cancelDial := context.WithTimeout(ctx, 5*time.Second)
	fbConn, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(dialCtx, "tcp", fbAddr)
	cancelDial()
	if err != nil {
		return
	}
	defer fbConn.Close()

	// Hard overall cap + immediate shutdown cancellation on external fallback tunnels (H-13).
	closeBoth := func() {
		_ = clientConn.Close()
		_ = fbConn.Close()
	}
	stopCtxCancel := context.AfterFunc(ctx, closeBoth)
	defer stopCtxCancel()
	maxTimer := time.AfterFunc(fallbackMaxDuration, closeBoth)
	defer maxTimer.Stop()

	copyIdle := func(dst net.Conn, src io.Reader, srcDeadlineConn net.Conn) {
		buf := make([]byte, 16*1024)
		for {
			_ = srcDeadlineConn.SetReadDeadline(time.Now().Add(fallbackIdleTimeout))
			n, rerr := src.Read(buf)
			if n > 0 {
				_ = dst.SetWriteDeadline(time.Now().Add(fallbackIdleTimeout))
				if _, werr := dst.Write(buf[:n]); werr != nil {
					return
				}
			}
			if rerr != nil {
				return
			}
		}
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		copyIdle(fbConn, replay, clientConn)
		if tc, ok := fbConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		_ = fbConn.SetWriteDeadline(time.Now())
	}()
	go func() {
		defer wg.Done()
		copyIdle(clientConn, fbConn, fbConn)
		if cw, ok := clientConn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		_ = clientConn.SetReadDeadline(time.Now())
	}()
	wg.Wait()
}

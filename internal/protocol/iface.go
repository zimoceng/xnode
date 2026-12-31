package protocol

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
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
	CertDir          string
	Logger           *slog.Logger
	HandshakeTimeout time.Duration
	TCPIdleTimeout   time.Duration
	UDPIdleTimeout   time.Duration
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

// ResolveListenAddr computes the effective listen IP and single port from overrides + panel config.
func ResolveListenAddr(nc config.NodeConfig, pc *panel.NodeConfigResp) (listenIP string, port int, err error) {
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

const builtinDecoyHTML = "<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n<center><h1>404 Not Found</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n"

type replayConn struct {
	net.Conn
	br *bufio.Reader
}

func (c *replayConn) Read(p []byte) (int, error) {
	return c.br.Read(p)
}

// ServeFallback handles unauthorized probes on Trojan / AnyTLS / VLESS-TLS ports.
//   - fallbackAddr == "": closes silently
//   - fallbackAddr == "builtin": serves a spec-compliant HTTP/2 (h2) or HTTP/1.1 nginx-style 404 decoy
//     matching the negotiated TLS ALPN (eliminating h2 PROTOCOL_ERROR probing fingerprints!)
//   - fallbackAddr == "host:port": transparently replays peeked bytes and proxies bidirectionally to decoy server
func ServeFallback(ctx context.Context, fallbackAddr string, clientConn net.Conn, br *bufio.Reader) {
	fbAddr := strings.TrimSpace(fallbackAddr)
	if fbAddr == "" {
		return
	}
	if strings.EqualFold(fbAddr, "builtin") {
		_ = clientConn.SetDeadline(time.Now().Add(5 * time.Second))
		isH2 := false
		if tc, ok := clientConn.(*tls.Conn); ok && tc.ConnectionState().NegotiatedProtocol == "h2" {
			isH2 = true
		}
		if isH2 {
			h2s := &http2.Server{
				IdleTimeout: 3 * time.Second,
			}
			h2s.ServeConn(&replayConn{Conn: clientConn, br: br}, &http2.ServeConnOpts{
				Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Server", "nginx")
					w.Header().Set("Content-Type", "text/html")
					w.WriteHeader(http.StatusNotFound)
					_, _ = io.WriteString(w, builtinDecoyHTML)
				}),
			})
			return
		}
		// HTTP/1.1 fallback
		tmp := make([]byte, 2048)
		_, _ = br.Read(tmp)
		resp := fmt.Sprintf("HTTP/1.1 404 Not Found\r\nServer: nginx\r\nContent-Type: text/html\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
			len(builtinDecoyHTML), builtinDecoyHTML)
		_, _ = clientConn.Write([]byte(resp))
		return
	}
	_ = clientConn.SetReadDeadline(time.Time{})
	fbConn, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", fbAddr)
	if err != nil {
		return
	}
	defer fbConn.Close()
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(fbConn, br)
		if tc, ok := fbConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(clientConn, fbConn)
		_ = clientConn.SetReadDeadline(time.Now())
	}()
	wg.Wait()
}

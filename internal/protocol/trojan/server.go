package trojan

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"xiaov2b-node/internal/audit"
	"xiaov2b-node/internal/config"
	"xiaov2b-node/internal/limiter"
	"xiaov2b-node/internal/panel"
	"xiaov2b-node/internal/protocol"
)

// Pure-Go Trojan Server — ZERO sing / xray framework dependencies!
// Features:
//   - O(1) SHA224(uuid) atomic user lookup
//   - TCP CONNECT (0x01) + UDP ASSOCIATE (0x03) over Trojan framing
//   - Buffered first-packet transparent fallback to decoy target on invalid auth (anti-probing)
//   - Hot-reloading TLS certificates via tlsutil

const (
	cmdConnect      = 0x01
	cmdUDPAssociate = 0x03
	hashHexLen      = 56 // hex(sha224(password))
)

// Server implements a pure-Go Trojan server with transparent decoy fallback.
type Server struct {
	deps   protocol.Deps
	tlsCfg *tls.Config

	mu            sync.RWMutex
	users         map[string]string // hex(sha224(uuid)) -> uuid
	ln            net.Listener
	listenIP      string
	listenPort    int
	tlsDomains    []string
	listenSummary string
	cancel        context.CancelFunc
	wg            sync.WaitGroup
}

func New(deps protocol.Deps) *Server {
	return &Server{
		deps:  deps,
		users: make(map[string]string, 512),
	}
}

// HashPassword computes the standard 56-byte lowercase hex SHA-224 Trojan key.
func HashPassword(pw string) string {
	sum := sha256.Sum224([]byte(pw))
	return hex.EncodeToString(sum[:])
}

func (s *Server) UpdateUsers(users []panel.User) error {
	next := make(map[string]string, len(users))
	for _, u := range users {
		uuid := strings.TrimSpace(u.UUID)
		if uuid == "" {
			continue
		}
		next[HashPassword(uuid)] = uuid
	}
	s.mu.Lock()
	s.users = next
	s.mu.Unlock()
	return nil
}

func resolveTrojanSNI(nc config.NodeConfig, pc *panel.NodeConfigResp) string {
	sni := strings.TrimSpace(nc.SNI)
	if sni == "" && pc != nil {
		sni = strings.TrimSpace(pc.Host)
	}
	if sni == "" && pc != nil {
		sni = strings.TrimSpace(pc.ServerName)
	}
	return sni
}

func (s *Server) UpdateConfig(nodeCfg *panel.NodeConfigResp) error {
	if nodeCfg == nil {
		return nil
	}
	s.mu.RLock()
	curIP, curPort := s.listenIP, s.listenPort
	curDomains := append([]string(nil), s.tlsDomains...)
	s.mu.RUnlock()
	if err := protocol.CheckStaticListenUnchanged(s.deps.NodeConfig, curIP, curPort, nodeCfg); err != nil {
		return err
	}
	return protocol.CheckStaticTLSUnchanged(s.deps.NodeConfig, curDomains, resolveTrojanSNI(s.deps.NodeConfig, nodeCfg))
}

func (s *Server) Start(parentCtx context.Context, users []panel.User) error {
	if err := s.UpdateUsers(users); err != nil {
		return err
	}
	listenIP, port, err := protocol.ResolveListenAddr(s.deps.NodeConfig, s.deps.PanelConfig)
	if err != nil {
		return err
	}
	sni := resolveTrojanSNI(s.deps.NodeConfig, s.deps.PanelConfig)

	ctx, cancel := context.WithCancel(parentCtx)
	tlsCfg, err := protocol.BuildTLSConfig(ctx, s.deps, sni, []string{"http/1.1"})
	if err != nil {
		cancel()
		return fmt.Errorf("trojan tls config: %w", err)
	}

	bindAddr := net.JoinHostPort(listenIP, strconv.Itoa(port))
	rawLn, err := net.Listen("tcp", bindAddr)
	if err != nil {
		cancel()
		return fmt.Errorf("trojan listen %s: %w", bindAddr, err)
	}

	s.mu.Lock()
	s.tlsCfg = tlsCfg
	s.ln = rawLn
	s.listenIP = listenIP
	s.listenPort = port
	s.tlsDomains = protocol.EffectiveTLSDomains(s.deps.NodeConfig, sni)
	s.cancel = cancel
	hostDisp := listenIP
	if hostDisp == "" {
		hostDisp = "*"
	}
	s.listenSummary = fmt.Sprintf("%s:%d/TCP (Trojan+TLS)", hostDisp, port)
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
		c, err := protocol.AcceptWithBackoff(ctx, ln, s.deps.Logger, "trojan")
		if err != nil {
			return
		}
		go s.handleConn(ctx, c)
	}
}

func isLowerHexByte(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f')
}

func (s *Server) handleConn(ctx context.Context, raw net.Conn) {
	defer protocol.RecoverConn(s.deps.Logger, "trojan")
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

	_ = raw.SetDeadline(time.Now().Add(hsTimeout))
	tlsConn := tls.Server(raw, s.tlsCfg)
	hsCtx, cancelHS := context.WithTimeout(ctx, hsTimeout)
	err := tlsConn.HandshakeContext(hsCtx)
	cancelHS()
	if err != nil {
		return
	}
	defer tlsConn.Close()

	// Fast-path single Read: any non-hex byte in the first 56 bytes (e.g. HTTP "GET /", "POST ", "PRI *")
	// triggers immediate (<1ms) fallback without waiting 10s for 58 bytes and without bufio.Reader error poisoning!
	// Check total >= hashHexLen+2 BEFORE rerr != nil so coalesced (n>0, io.EOF) never leaks user password hashes (CR-5)!
	_ = tlsConn.SetDeadline(time.Now().Add(hsTimeout))
	var initBuf [4096]byte
	total := 0
	eofAfterInit := false
	for total < hashHexLen+2 {
		n, rerr := tlsConn.Read(initBuf[total:])
		if n > 0 {
			prev := total
			total += n
			checkEnd := total
			if checkEnd > hashHexLen {
				checkEnd = hashHexLen
			}
			for i := prev; i < checkEnd; i++ {
				if !isLowerHexByte(initBuf[i]) {
					s.serveFallback(ctx, tlsConn, initBuf[:total])
					return
				}
			}
			if total > hashHexLen && initBuf[hashHexLen] != '\r' {
				s.serveFallback(ctx, tlsConn, initBuf[:total])
				return
			}
			if total >= hashHexLen+2 && initBuf[hashHexLen+1] != '\n' {
				s.serveFallback(ctx, tlsConn, initBuf[:total])
				return
			}
		}
		if total >= hashHexLen+2 {
			if errors.Is(rerr, io.EOF) {
				eofAfterInit = true
			}
			break
		}
		if rerr != nil {
			// NEVER leak a valid user's 56-byte SHA-224 password hash to FallbackAddr on truncated read (M-6)!
			if total >= hashHexLen {
				s.mu.RLock()
				_, validHash := s.users[string(initBuf[:hashHexLen])]
				s.mu.RUnlock()
				if validHash {
					return
				}
			}
			if total > 0 && s.deps.NodeConfig.FallbackAddr != "" {
				s.serveFallback(ctx, tlsConn, initBuf[:total])
			}
			return
		}
	}

	hashKey := string(initBuf[:hashHexLen])
	s.mu.RLock()
	userUUID, ok := s.users[hashKey]
	s.mu.RUnlock()
	if !ok {
		s.serveFallback(ctx, tlsConn, initBuf[:total])
		return
	}

	// Valid Trojan user -> parse CMD + Socks5Addr + CRLF from clean non-poisoned reader
	var bodyReader io.Reader
	if eofAfterInit {
		bodyReader = bytes.NewReader(initBuf[hashHexLen+2 : total])
	} else if total > hashHexLen+2 {
		bodyReader = io.MultiReader(bytes.NewReader(initBuf[hashHexLen+2:total]), tlsConn)
	} else {
		bodyReader = tlsConn
	}
	br := bufio.NewReaderSize(bodyReader, 8192)
	cmdByte, err := br.ReadByte()
	if err != nil {
		return
	}
	dstAddr, err := protocol.ReadSocks5AddrAllowZeroPort(br)
	if err != nil {
		return
	}
	var crlf [2]byte
	if _, err := io.ReadFull(br, crlf[:]); err != nil || crlf[0] != '\r' || crlf[1] != '\n' {
		return
	}
	_ = tlsConn.SetDeadline(time.Time{})

	releasePreAuth()

	handle, err := s.deps.Limiter.RegisterConn(userUUID, raw.RemoteAddr().String(), raw)
	if err != nil {
		return
	}
	defer handle.Release()

	switch cmdByte {
	case cmdConnect:
		targetConn, err := s.deps.Dialer.DialTCP(ctx, dstAddr.Host, dstAddr.Port)
		if err != nil {
			return
		}
		defer targetConn.Close()
		clientConn := &bufferedConn{Conn: tlsConn, br: br}
		s.deps.Dialer.CopyBidiTCP(ctx, clientConn, targetConn, handle, s.deps.TCPIdleTimeout)

	case cmdUDPAssociate:
		if err := handle.AcquireUDPSession(); err != nil {
			return
		}
		defer handle.ReleaseUDPSession()
		s.handleUDP(ctx, tlsConn, br, handle)
	}
}

func (s *Server) serveFallback(ctx context.Context, clientConn net.Conn, initialBytes []byte) {
	protocol.ServeFallback(ctx, s.deps.NodeConfig.FallbackAddr, clientConn, initialBytes)
}

func (s *Server) handleUDP(ctx context.Context, clientConn net.Conn, br *bufio.Reader, handle *limiter.UserHandle) {
	udpConn, err := net.ListenUDP("udp", nil)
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

	// Client -> Target UDP (Trojan UDP frame: [ATYP+ADDR+PORT] [Len:2] [\r\n] [Payload])
	go func() {
		defer wg.Done()
		defer func() {
			_ = udpConn.Close()
			// Break any stalled reply Write on clientConn so wg.Wait() never deadlocks!
			_ = clientConn.SetWriteDeadline(time.Now())
			_ = clientConn.Close()
		}()
		for {
			_ = clientConn.SetReadDeadline(time.Now().Add(idle))
			// Peek 1 byte first so a read timeout when idle ONLY continues if zero bytes of a frame were consumed!
			if _, err := br.Peek(1); err != nil {
				if ne, ok := err.(net.Error); ok && ne.Timeout() && time.Since(time.Unix(0, lastActive.Load())) < idle {
					continue
				}
				return
			}
			addr, err := protocol.ReadSocks5Addr(br)
			if err != nil {
				return
			}
			lastActive.Store(time.Now().UnixNano())
			var hdr [4]byte
			if _, err := io.ReadFull(br, hdr[:]); err != nil {
				return
			}
			if hdr[2] != '\r' || hdr[3] != '\n' {
				return
			}
			pLen := int(binary.BigEndian.Uint16(hdr[:2]))
			if pLen == 0 {
				continue
			}
			payload := make([]byte, pLen)
			if _, err := io.ReadFull(br, payload); err != nil {
				return
			}
			if err := handle.RecordUpload(ctx, pLen); err != nil {
				return
			}
			if s.deps.Dialer.BlockBT && audit.IsPlaintextBT(payload) {
				continue
			}
			dstIP, err := s.deps.Dialer.ResolveAndCheckIP(ctx, addr.Host)
			if err != nil {
				continue
			}
			_ = udpConn.SetWriteDeadline(time.Now().Add(idle))
			_, _ = udpConn.WriteToUDP(payload, &net.UDPAddr{IP: dstIP, Port: addr.Port})
		}
	}()

	// Target UDP -> Client
	go func() {
		defer wg.Done()
		defer func() {
			_ = clientConn.SetWriteDeadline(time.Now())
			_ = clientConn.Close()
			_ = udpConn.Close()
		}()
		buf := make([]byte, 65536)
		for {
			_ = udpConn.SetReadDeadline(time.Now().Add(idle))
			n, fromAddr, err := udpConn.ReadFromUDP(buf)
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
			addrBytes := protocol.EncodeUDPAddr(fromAddr)
			var frame bytes.Buffer
			frame.Grow(len(addrBytes) + 4 + n)
			frame.Write(addrBytes)
			frame.WriteByte(byte(n >> 8))
			frame.WriteByte(byte(n))
			frame.WriteString("\r\n")
			frame.Write(buf[:n])

			writeMu.Lock()
			_ = clientConn.SetWriteDeadline(time.Now().Add(idle))
			_, wErr := clientConn.Write(frame.Bytes())
			writeMu.Unlock()
			if wErr != nil {
				return
			}
		}
	}()

	wg.Wait()
}

type bufferedConn struct {
	net.Conn
	br *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	return b.br.Read(p)
}

func (b *bufferedConn) CloseWrite() error {
	if cw, ok := b.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

var _ = errors.New

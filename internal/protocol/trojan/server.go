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
	"time"

	"xiaov2b-node/internal/audit"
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
	deps protocol.Deps

	mu            sync.RWMutex
	users         map[string]string // hex(sha224(uuid)) -> uuid
	ln            net.Listener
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

func (s *Server) UpdateConfig(_ *panel.NodeConfigResp) error { return nil }

func (s *Server) Start(parentCtx context.Context, users []panel.User) error {
	if err := s.UpdateUsers(users); err != nil {
		return err
	}
	listenIP, port, err := protocol.ResolveListenAddr(s.deps.NodeConfig, s.deps.PanelConfig)
	if err != nil {
		return err
	}
	sni := s.deps.NodeConfig.SNI
	if sni == "" {
		sni = s.deps.PanelConfig.Host
	}
	if sni == "" {
		sni = s.deps.PanelConfig.ServerName
	}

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
	tlsLn := tls.NewListener(rawLn, tlsCfg)

	s.mu.Lock()
	s.ln = tlsLn
	s.cancel = cancel
	hostDisp := listenIP
	if hostDisp == "" {
		hostDisp = "*"
	}
	s.listenSummary = fmt.Sprintf("%s:%d/TCP (Trojan+TLS)", hostDisp, port)
	s.mu.Unlock()

	s.wg.Add(1)
	go s.acceptLoop(ctx, tlsLn)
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
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			continue
		}
		go s.handleConn(ctx, c)
	}
}

func (s *Server) handleConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()

	hsTimeout := s.deps.HandshakeTimeout
	if hsTimeout <= 0 {
		hsTimeout = 10 * time.Second
	}
	_ = conn.SetReadDeadline(time.Now().Add(hsTimeout))

	br := bufio.NewReaderSize(conn, 8192)
	// Peek first 58 bytes without consuming so unauthorized probes can be replayed cleanly to fallback!
	peek, err := br.Peek(hashHexLen + 2)
	if err != nil {
		// Short HTTP request (e.g. "GET / HTTP/1.1\r\n\r\n" < 58 bytes): replay whatever buffered to fallback!
		if br.Buffered() > 0 && s.deps.NodeConfig.FallbackAddr != "" {
			s.serveFallback(ctx, conn, br)
		}
		return
	}

	if peek[hashHexLen] != '\r' || peek[hashHexLen+1] != '\n' {
		s.serveFallback(ctx, conn, br)
		return
	}
	hashKey := string(peek[:hashHexLen])
	s.mu.RLock()
	userUUID, ok := s.users[hashKey]
	s.mu.RUnlock()
	if !ok {
		s.serveFallback(ctx, conn, br)
		return
	}

	// Valid Trojan user -> consume 58-byte hash+CRLF, read CMD + Socks5Addr + CRLF
	_, _ = br.Discard(hashHexLen + 2)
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
	_ = conn.SetReadDeadline(time.Time{})

	handle, err := s.deps.Limiter.RegisterConn(userUUID, conn.RemoteAddr().String(), conn)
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
		clientConn := &bufferedConn{Conn: conn, br: br}
		s.deps.Dialer.CopyBidiTCP(ctx, clientConn, targetConn, handle, s.deps.TCPIdleTimeout)

	case cmdUDPAssociate:
		if err := handle.AcquireUDPSession(); err != nil {
			return
		}
		defer handle.ReleaseUDPSession()
		s.handleUDP(ctx, conn, br, handle)
	}
}

func (s *Server) serveFallback(ctx context.Context, clientConn net.Conn, br *bufio.Reader) {
	protocol.ServeFallback(ctx, s.deps.NodeConfig.FallbackAddr, clientConn, br)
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

	var writeMu sync.Mutex
	var wg sync.WaitGroup
	wg.Add(2)

	// Client -> Target UDP (Trojan UDP frame: [ATYP+ADDR+PORT] [Len:2] [\r\n] [Payload])
	go func() {
		defer wg.Done()
		defer udpConn.Close()
		for {
			_ = clientConn.SetReadDeadline(time.Now().Add(idle))
			addr, err := protocol.ReadSocks5Addr(br)
			if err != nil {
				return
			}
			var hdr [4]byte
			if _, err := io.ReadFull(br, hdr[:]); err != nil {
				return
			}
			if hdr[2] != '\r' || hdr[3] != '\n' {
				return
			}
			pLen := int(binary.BigEndian.Uint16(hdr[:2]))
			payload := make([]byte, pLen)
			if _, err := io.ReadFull(br, payload); err != nil {
				return
			}
			if s.deps.Dialer.BlockBT && audit.IsPlaintextBT(payload) {
				continue
			}
			dstIP, err := s.deps.Dialer.ResolveAndCheckIP(ctx, addr.Host)
			if err != nil {
				continue
			}
			if err := handle.RecordUpload(ctx, pLen); err != nil {
				return
			}
			_, _ = udpConn.WriteToUDP(payload, &net.UDPAddr{IP: dstIP, Port: addr.Port})
		}
	}()

	// Target UDP -> Client
	go func() {
		defer wg.Done()
		defer clientConn.Close()
		buf := make([]byte, 65536)
		for {
			_ = udpConn.SetReadDeadline(time.Now().Add(idle))
			n, fromAddr, err := udpConn.ReadFromUDP(buf)
			if err != nil {
				return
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

var _ = errors.New

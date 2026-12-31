package anytls

import (
	"bufio"
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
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

// Pure-Go Multi-User AnyTLS v2 Server — ZERO sing-anytls dependency!
// Implements official anytls-go/docs/protocol.md:
//   - sha256(uuid) O(1) multi-user auth + padding0 discard + optional decoy fallback
//   - v1 & v2 negotiation (cmdSettings, cmdServerSettings, cmdUpdatePaddingScheme, cmdSYNACK, heartbeat)
//   - Single-TLS session multiplexing (cmdSYN / cmdPSH / cmdFIN / cmdWaste)
//   - TCP proxy + UDP-over-TCP v2 (sp.v2.udp-over-tcp.arpa)
//   - Instant per-user session eviction on UpdateUsers()

const (
	cmdWaste               uint8 = 0
	cmdSYN                 uint8 = 1
	cmdPSH                 uint8 = 2
	cmdFIN                 uint8 = 3
	cmdSettings            uint8 = 4
	cmdAlert               uint8 = 5
	cmdUpdatePaddingScheme uint8 = 6
	cmdSYNACK              uint8 = 7
	cmdHeartRequest        uint8 = 8
	cmdHeartResponse       uint8 = 9
	cmdServerSettings      uint8 = 10

	uotV2MagicHost = "sp.v2.udp-over-tcp.arpa"
)

const defaultPaddingScheme = "stop=8\n0=30-30\n1=100-400\n2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000\n3=9-9,500-1000\n4=500-1000\n5=500-1000\n6=500-1000\n7=500-1000"

// Server implements a pure-Go multi-user AnyTLS v2 server.
type Server struct {
	deps          protocol.Deps
	paddingScheme string
	paddingMD5    string

	mu            sync.RWMutex
	users         map[[32]byte]string // sha256(uuid) -> uuid
	ln            net.Listener
	listenSummary string
	cancel        context.CancelFunc
	wg            sync.WaitGroup
}

func New(deps protocol.Deps) *Server {
	scheme := parsePaddingScheme(deps.PanelConfig.PaddingScheme)
	sum := md5.Sum([]byte(scheme))
	return &Server{
		deps:          deps,
		paddingScheme: scheme,
		paddingMD5:    hex.EncodeToString(sum[:]),
		users:         make(map[[32]byte]string, 512),
	}
}

func parsePaddingScheme(raw json.RawMessage) string {
	if len(raw) == 0 {
		return defaultPaddingScheme
	}
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" || trimmed == `""` || trimmed == "[]" {
		return defaultPaddingScheme
	}
	var asStr string
	if err := json.Unmarshal(raw, &asStr); err == nil && strings.TrimSpace(asStr) != "" {
		return strings.TrimSpace(asStr)
	}
	var asLines []string
	if err := json.Unmarshal(raw, &asLines); err == nil && len(asLines) > 0 {
		return strings.Join(asLines, "\n")
	}
	return defaultPaddingScheme
}

func (s *Server) UpdateUsers(users []panel.User) error {
	next := make(map[[32]byte]string, len(users))
	for _, u := range users {
		uuid := strings.TrimSpace(u.UUID)
		if uuid == "" {
			continue
		}
		next[sha256.Sum256([]byte(uuid))] = uuid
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
		sni = s.deps.PanelConfig.ServerName
	}
	if sni == "" {
		sni = s.deps.PanelConfig.Host
	}

	ctx, cancel := context.WithCancel(parentCtx)
	tlsCfg, err := protocol.BuildTLSConfig(ctx, s.deps, sni, []string{"h2", "http/1.1"})
	if err != nil {
		cancel()
		return fmt.Errorf("anytls tls config: %w", err)
	}

	bindAddr := net.JoinHostPort(listenIP, strconv.Itoa(port))
	rawLn, err := net.Listen("tcp", bindAddr)
	if err != nil {
		cancel()
		return fmt.Errorf("anytls listen %s: %w", bindAddr, err)
	}
	tlsLn := tls.NewListener(rawLn, tlsCfg)

	s.mu.Lock()
	s.ln = tlsLn
	s.cancel = cancel
	hostDisp := listenIP
	if hostDisp == "" {
		hostDisp = "*"
	}
	s.listenSummary = fmt.Sprintf("%s:%d/TCP (AnyTLS v2)", hostDisp, port)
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
		go s.handleSession(ctx, c)
	}
}

func (s *Server) handleSession(ctx context.Context, conn net.Conn) {
	defer conn.Close()

	hsTimeout := s.deps.HandshakeTimeout
	if hsTimeout <= 0 {
		hsTimeout = 10 * time.Second
	}
	_ = conn.SetReadDeadline(time.Now().Add(hsTimeout))

	br := bufio.NewReaderSize(conn, 8192)
	// Peek first 34 bytes (32B sha256 + 2B padding0 len) so unauthorized probes can fall back cleanly.
	peek, err := br.Peek(34)
	if err != nil {
		if br.Buffered() > 0 && s.deps.NodeConfig.FallbackAddr != "" {
			s.serveFallback(ctx, conn, br)
		}
		return
	}

	var authHash [32]byte
	copy(authHash[:], peek[:32])
	s.mu.RLock()
	userUUID, ok := s.users[authHash]
	s.mu.RUnlock()
	if !ok {
		s.serveFallback(ctx, conn, br)
		return
	}

	_, _ = br.Discard(34)
	pad0Len := int(binary.BigEndian.Uint16(peek[32:34]))
	if pad0Len > 0 {
		if _, err := io.CopyN(io.Discard, br, int64(pad0Len)); err != nil {
			return
		}
	}
	_ = conn.SetReadDeadline(time.Time{})

	// Register session-level handle so evicting userUUID closes the entire multiplexed TLS session!
	sessHandle, err := s.deps.Limiter.RegisterConn(userUUID, conn.RemoteAddr().String(), conn)
	if err != nil {
		return
	}
	defer sessHandle.Release()

	var writeMu sync.Mutex
	var streamsMu sync.Mutex
	streams := make(map[uint32]*io.PipeWriter)
	defer func() {
		streamsMu.Lock()
		for _, pw := range streams {
			_ = pw.Close()
		}
		streamsMu.Unlock()
	}()

	gotSettings := false
	clientVer := 1
	idleTimeout := s.deps.TCPIdleTimeout

	for {
		if idleTimeout > 0 {
			_ = conn.SetReadDeadline(time.Now().Add(idleTimeout))
		}
		cmd, sid, data, err := readFrame(br)
		if err != nil {
			return
		}
		switch cmd {
		case cmdWaste:
			continue

		case cmdHeartRequest:
			if err := writeFrame(conn, &writeMu, cmdHeartResponse, 0, nil); err != nil {
				return
			}

		case cmdSettings:
			gotSettings = true
			kv := parseSettingsKV(string(data))
			if v, err := strconv.Atoi(kv["v"]); err == nil && v > 0 {
				clientVer = v
			}
			if clientVer >= 2 {
				if err := writeFrame(conn, &writeMu, cmdServerSettings, 0, []byte("v=2")); err != nil {
					return
				}
			}
			if kv["padding-md5"] != s.paddingMD5 {
				if err := writeFrame(conn, &writeMu, cmdUpdatePaddingScheme, 0, []byte(s.paddingScheme)); err != nil {
					return
				}
			}

		case cmdSYN:
			if !gotSettings {
				_ = writeFrame(conn, &writeMu, cmdAlert, 0, []byte("cmdSYN received before cmdSettings"))
				return
			}
			pr, pw := io.Pipe()
			streamsMu.Lock()
			streams[sid] = pw
			streamsMu.Unlock()

			go s.handleStream(ctx, conn, &writeMu, sid, pr, pw, &streamsMu, streams, sessHandle, clientVer)

		case cmdPSH:
			streamsMu.Lock()
			pw := streams[sid]
			streamsMu.Unlock()
			if pw != nil && len(data) > 0 {
				if _, wErr := pw.Write(data); wErr != nil {
					streamsMu.Lock()
					delete(streams, sid)
					streamsMu.Unlock()
					_ = pw.Close()
				}
			}

		case cmdFIN:
			streamsMu.Lock()
			pw := streams[sid]
			delete(streams, sid)
			streamsMu.Unlock()
			if pw != nil {
				_ = pw.Close()
			}
		}
	}
}

func (s *Server) handleStream(
	ctx context.Context,
	sessConn net.Conn,
	writeMu *sync.Mutex,
	sid uint32,
	pr *io.PipeReader,
	pw *io.PipeWriter,
	streamsMu *sync.Mutex,
	streams map[uint32]*io.PipeWriter,
	handle *limiter.UserHandle,
	clientVer int,
) {
	defer pr.Close()
	defer func() {
		streamsMu.Lock()
		delete(streams, sid)
		streamsMu.Unlock()
		_ = pw.Close()
		_ = writeFrame(sessConn, writeMu, cmdFIN, sid, nil)
	}()

	dstAddr, err := protocol.ReadSocks5AddrAllowZeroPort(pr)
	if err != nil {
		if clientVer >= 2 {
			_ = writeFrame(sessConn, writeMu, cmdSYNACK, sid, []byte(err.Error()))
		}
		return
	}

	// UDP-over-TCP v2 magic domain (sp.v2.udp-over-tcp.arpa:0)
	if strings.EqualFold(dstAddr.Host, uotV2MagicHost) {
		if err := handle.AcquireUDPSession(); err != nil {
			if clientVer >= 2 {
				_ = writeFrame(sessConn, writeMu, cmdSYNACK, sid, []byte(err.Error()))
			}
			return
		}
		defer handle.ReleaseUDPSession()
		if clientVer >= 2 {
			if err := writeFrame(sessConn, writeMu, cmdSYNACK, sid, nil); err != nil {
				return
			}
		}
		s.handleUoTV2(ctx, sessConn, writeMu, sid, pr, handle)
		return
	}

	if dstAddr.Port <= 0 || dstAddr.Port > 65535 {
		if clientVer >= 2 {
			_ = writeFrame(sessConn, writeMu, cmdSYNACK, sid, []byte("invalid destination port"))
		}
		return
	}

	targetConn, err := s.deps.Dialer.DialTCP(ctx, dstAddr.Host, dstAddr.Port)
	if err != nil {
		if clientVer >= 2 {
			_ = writeFrame(sessConn, writeMu, cmdSYNACK, sid, []byte(err.Error()))
		}
		return
	}
	defer targetConn.Close()

	if clientVer >= 2 {
		if err := writeFrame(sessConn, writeMu, cmdSYNACK, sid, nil); err != nil {
			return
		}
	}

	var wg sync.WaitGroup
	wg.Add(2)

	// Client stream -> Target TCP
	go func() {
		defer wg.Done()
		buf := make([]byte, 32*1024)
		first := true
		for {
			n, rErr := pr.Read(buf)
			if n > 0 {
				if first {
					if s.deps.Dialer.BlockBT && audit.IsPlaintextBT(buf[:n]) {
						_ = targetConn.Close()
						return
					}
					if s.deps.Dialer.Sniff {
						if sniffed, _ := audit.SniffHost(buf[:n]); sniffed != "" {
							if s.deps.Dialer.CheckDomain(sniffed) != nil {
								_ = targetConn.Close()
								return
							}
						}
					}
					first = false
				}
				if wErr := handle.RecordUpload(ctx, n); wErr != nil {
					_ = targetConn.Close()
					return
				}
				if _, wErr := targetConn.Write(buf[:n]); wErr != nil {
					return
				}
			}
			if rErr != nil {
				break
			}
		}
		if tc, ok := targetConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()

	// Target TCP -> Client stream
	go func() {
		defer wg.Done()
		buf := make([]byte, 16*1024)
		for {
			if s.deps.TCPIdleTimeout > 0 {
				_ = targetConn.SetReadDeadline(time.Now().Add(s.deps.TCPIdleTimeout))
			}
			n, rErr := targetConn.Read(buf)
			if n > 0 {
				if wErr := handle.RecordDownload(ctx, n); wErr != nil {
					return
				}
				if wErr := writeFrame(sessConn, writeMu, cmdPSH, sid, buf[:n]); wErr != nil {
					return
				}
			}
			if rErr != nil {
				return
			}
		}
	}()

	wg.Wait()
}

// handleUoTV2 implements UDP-over-TCP v2 framing:
// Header: isConnect(1B) + Socks5Addr; if isConnect==1, packets are [len:2][payload],
// else each packet is [Socks5Addr][len:2][payload].
func (s *Server) handleUoTV2(
	ctx context.Context,
	sessConn net.Conn,
	writeMu *sync.Mutex,
	sid uint32,
	pr *io.PipeReader,
	handle *limiter.UserHandle,
) {
	var isConnByte [1]byte
	if _, err := io.ReadFull(pr, isConnByte[:]); err != nil {
		return
	}
	isConnect := isConnByte[0] != 0
	var fixedDst protocol.Addr
	if isConnect {
		a, err := protocol.ReadSocks5Addr(pr)
		if err != nil {
			return
		}
		fixedDst = a
	}

	udpConn, err := net.ListenUDP("udp", nil)
	if err != nil {
		return
	}
	defer udpConn.Close()

	idle := s.deps.UDPIdleTimeout
	if idle <= 0 {
		idle = 2 * time.Minute
	}

	var wg sync.WaitGroup
	wg.Add(2)

	// Client -> Target UDP
	go func() {
		defer wg.Done()
		defer udpConn.Close()
		for {
			dst := fixedDst
			if !isConnect {
				a, err := protocol.ReadSocks5Addr(pr)
				if err != nil {
					return
				}
				dst = a
			}
			var lenBuf [2]byte
			if _, err := io.ReadFull(pr, lenBuf[:]); err != nil {
				return
			}
			pLen := int(binary.BigEndian.Uint16(lenBuf[:]))
			payload := make([]byte, pLen)
			if _, err := io.ReadFull(pr, payload); err != nil {
				return
			}
			if s.deps.Dialer.BlockBT && audit.IsPlaintextBT(payload) {
				continue
			}
			ip, err := s.deps.Dialer.ResolveAndCheckIP(ctx, dst.Host)
			if err != nil {
				continue
			}
			if err := handle.RecordUpload(ctx, pLen); err != nil {
				return
			}
			_, _ = udpConn.WriteToUDP(payload, &net.UDPAddr{IP: ip, Port: dst.Port})
		}
	}()

	// Target UDP -> Client
	go func() {
		defer wg.Done()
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
			var frame bytes.Buffer
			if !isConnect {
				frame.Write(protocol.EncodeUDPAddr(fromAddr))
			}
			frame.WriteByte(byte(n >> 8))
			frame.WriteByte(byte(n))
			frame.Write(buf[:n])
			// Chunk into <=65535B AnyTLS PSH frames
			raw := frame.Bytes()
			for len(raw) > 0 {
				chunk := raw
				if len(chunk) > 32768 {
					chunk = raw[:32768]
				}
				raw = raw[len(chunk):]
				if err := writeFrame(sessConn, writeMu, cmdPSH, sid, chunk); err != nil {
					return
				}
			}
		}
	}()

	wg.Wait()
}

func (s *Server) serveFallback(ctx context.Context, clientConn net.Conn, br *bufio.Reader) {
	protocol.ServeFallback(ctx, s.deps.NodeConfig.FallbackAddr, clientConn, br)
}

func writeFrame(w io.Writer, mu *sync.Mutex, cmd uint8, sid uint32, data []byte) error {
	var hdr [7]byte
	hdr[0] = cmd
	binary.BigEndian.PutUint32(hdr[1:5], sid)
	binary.BigEndian.PutUint16(hdr[5:7], uint16(len(data)))
	mu.Lock()
	defer mu.Unlock()
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if len(data) > 0 {
		_, err := w.Write(data)
		return err
	}
	return nil
}

func readFrame(r io.Reader) (uint8, uint32, []byte, error) {
	var hdr [7]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, 0, nil, err
	}
	cmd := hdr[0]
	sid := binary.BigEndian.Uint32(hdr[1:5])
	dlen := binary.BigEndian.Uint16(hdr[5:7])
	var data []byte
	if dlen > 0 {
		data = make([]byte, dlen)
		if _, err := io.ReadFull(r, data); err != nil {
			return 0, 0, nil, err
		}
	}
	return cmd, sid, data, nil
}

func parseSettingsKV(s string) map[string]string {
	m := make(map[string]string)
	for _, line := range strings.Split(s, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			m[k] = v
		}
	}
	return m
}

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

// Pure-Go Multi-User AnyTLS v2 Server — ZERO sing-anytls dependency!
// Implements official anytls-go/docs/protocol.md:
//   - sha256(uuid) O(1) multi-user auth + padding0 discard + zero-cliff decoy fallback
//   - v1 & v2 negotiation (cmdSettings, cmdServerSettings, cmdUpdatePaddingScheme, cmdSYNACK, heartbeat)
//   - Single-TLS session multiplexing (cmdSYN / cmdPSH / cmdFIN / cmdWaste) with coalesced frames & bounded async stream queues
//   - TCP proxy + spec-compliant UDP-over-TCP v2 (sp.v2.udp-over-tcp.arpa, ATYP 0x00/0x01/0x02)
//   - Instant per-user session eviction & per-stream Limiter quota enforcement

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

	uotV2MagicHost         = "sp.v2.udp-over-tcp.arpa"
	maxStreamsPerSession   = 256
	streamQueueCap         = 256
	streamMaxBufferedBytes = 1 << 20                // 1 MiB per-stream byte budget
	streamPushBackpressure = 500 * time.Millisecond // accommodates <=5Mbps speed-limited uploads (M-2)
	frameWriteTimeout      = 30 * time.Second

	// UoT v2 per-packet Socksaddr ATYP values (SagerNet/sing uot.AddrParser; distinct from stream header RFC 1928!)
	uotAtypIPv4   byte = 0x00
	uotAtypIPv6   byte = 0x01
	uotAtypDomain byte = 0x02
)

var errStreamAborted = errors.New("anytls stream aborted")

const defaultPaddingScheme = "stop=8\n0=30-30\n1=100-400\n2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000\n3=9-9,500-1000\n4=500-1000\n5=500-1000\n6=500-1000\n7=500-1000"

// Server implements a pure-Go multi-user AnyTLS v2 server.
type Server struct {
	deps          protocol.Deps
	tlsCfg        *tls.Config
	paddingScheme string
	paddingMD5    string

	mu            sync.RWMutex
	users         map[[32]byte]string // sha256(uuid) -> uuid
	ln            net.Listener
	listenIP      string
	listenPort    int
	tlsDomains    []string
	listenSummary string
	cancel        context.CancelFunc
	wg            sync.WaitGroup
}

func New(deps protocol.Deps) *Server {
	var rawScheme json.RawMessage
	if deps.PanelConfig != nil {
		rawScheme = deps.PanelConfig.PaddingScheme
	}
	scheme := parsePaddingScheme(rawScheme)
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

func resolveAnyTLSSNI(nc config.NodeConfig, pc *panel.NodeConfigResp) string {
	sni := strings.TrimSpace(nc.SNI)
	if sni == "" && pc != nil {
		sni = strings.TrimSpace(pc.ServerName)
	}
	if sni == "" && pc != nil {
		sni = strings.TrimSpace(pc.Host)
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
	return protocol.CheckStaticTLSUnchanged(s.deps.NodeConfig, curDomains, resolveAnyTLSSNI(s.deps.NodeConfig, nodeCfg))
}

func (s *Server) Start(parentCtx context.Context, users []panel.User) error {
	if err := s.UpdateUsers(users); err != nil {
		return err
	}
	listenIP, port, err := protocol.ResolveListenAddr(s.deps.NodeConfig, s.deps.PanelConfig)
	if err != nil {
		return err
	}
	sni := resolveAnyTLSSNI(s.deps.NodeConfig, s.deps.PanelConfig)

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
	s.listenSummary = fmt.Sprintf("%s:%d/TCP (AnyTLS v2)", hostDisp, port)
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
		c, err := protocol.AcceptWithBackoff(ctx, ln, s.deps.Logger, "anytls")
		if err != nil {
			return
		}
		go s.handleSession(ctx, c)
	}
}

// looksLikeHTTPOrH2 detects common HTTP/1.x or HTTP/2 client prefaces in the first 4+ bytes
// so unauthorized short probes (e.g. "GET / HTTP/1.1\r\n\r\n" or "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
// fall back in <1ms instead of waiting 10s for 34 AnyTLS auth bytes!
func looksLikeHTTPOrH2(b []byte) bool {
	prefixes := [][]byte{
		[]byte("GET "),
		[]byte("POST"),
		[]byte("HEAD"),
		[]byte("PUT "),
		[]byte("DELE"),
		[]byte("OPTI"),
		[]byte("PATC"),
		[]byte("CONN"),
		[]byte("TRAC"),
		[]byte("PRI "),
	}
	for _, p := range prefixes {
		if len(b) >= len(p) && bytes.Equal(b[:len(p)], p) {
			return true
		}
	}
	return false
}

// anytlsStream is a byte-budgeted, deadline-aware async stream queue replacing synchronous io.Pipe().
// Strictly distinguishes clean client CloseEOF() (drains queued bytes -> io.EOF) from Abort(err)
// (drops residual bytes -> returns non-EOF error immediately, never faking clean TCP FIN on truncation, CR-3).
type anytlsStream struct {
	ch           chan []byte
	eofCh        chan struct{}
	eofOnce      sync.Once
	abortCh      chan struct{}
	abortOnce    sync.Once
	abortErrMu   sync.Mutex
	abortErr     error
	onAbortFn    func()
	buffered     atomic.Int64
	pending      []byte
	deadlineMu   sync.Mutex
	deadlineCap  int64        // optional monotonic upper bound on readDeadline (unix nanos)
	readDeadline atomic.Int64 // unix nanos; 0 = no deadline
	deadlineWake chan struct{}
	spaceWake    chan struct{} // event-driven backpressure wakeup (eliminates 1ms busy-sleep, M-2)
}

func newAnytlsStream() *anytlsStream {
	return &anytlsStream{
		ch:           make(chan []byte, streamQueueCap),
		eofCh:        make(chan struct{}),
		abortCh:      make(chan struct{}),
		deadlineWake: make(chan struct{}, 1),
		spaceWake:    make(chan struct{}, 1),
	}
}

func (st *anytlsStream) SetOnAbort(fn func()) {
	st.abortErrMu.Lock()
	alreadyAborted := false
	select {
	case <-st.abortCh:
		alreadyAborted = true
	default:
		st.onAbortFn = fn
	}
	st.abortErrMu.Unlock()
	if alreadyAborted && fn != nil {
		fn()
	}
}

func (st *anytlsStream) signalSpace() {
	select {
	case st.spaceWake <- struct{}{}:
	default:
	}
}

func (st *anytlsStream) Push(data []byte) bool {
	if len(data) == 0 {
		return true
	}
	select {
	case <-st.abortCh:
		return false
	case <-st.eofCh:
		return false
	default:
	}

	// Fast path when within byte budget & channel capacity
	if st.buffered.Load()+int64(len(data)) <= streamMaxBufferedBytes {
		select {
		case st.ch <- data:
			st.buffered.Add(int64(len(data)))
			return true
		case <-st.abortCh:
			return false
		case <-st.eofCh:
			return false
		default:
		}
	}

	// Event-driven bounded backpressure (no 1ms sleep spinning!) so rate-limited uploads
	// during DialTCP / RecordUpload / DNS never prematurely abort (M-2).
	timer := time.NewTimer(streamPushBackpressure)
	defer timer.Stop()
	for {
		if st.buffered.Load()+int64(len(data)) <= streamMaxBufferedBytes {
			select {
			case st.ch <- data:
				st.buffered.Add(int64(len(data)))
				return true
			case <-st.abortCh:
				return false
			case <-st.eofCh:
				return false
			case <-st.spaceWake:
			case <-timer.C:
				st.Abort(errStreamAborted)
				return false
			}
			continue
		}
		select {
		case <-st.abortCh:
			return false
		case <-st.eofCh:
			return false
		case <-st.spaceWake:
		case <-timer.C:
			st.Abort(errStreamAborted)
			return false
		}
	}
}

func (st *anytlsStream) SetReadDeadline(t time.Time) error {
	var ns int64
	if !t.IsZero() {
		ns = t.UnixNano()
	}
	st.deadlineMu.Lock()
	if st.deadlineCap > 0 && (ns == 0 || ns > st.deadlineCap) {
		ns = st.deadlineCap
	}
	st.readDeadline.Store(ns)
	st.deadlineMu.Unlock()
	select {
	case st.deadlineWake <- struct{}{}:
	default:
	}
	return nil
}

// CapReadDeadline enforces an immutable upper bound on readDeadline so concurrent SetReadDeadline(now+5m)
// calls can NEVER extend the deadline past a target-closed grace period regardless of goroutine scheduling!
func (st *anytlsStream) CapReadDeadline(t time.Time) {
	ns := t.UnixNano()
	st.deadlineMu.Lock()
	if st.deadlineCap == 0 || ns < st.deadlineCap {
		st.deadlineCap = ns
	}
	cur := st.readDeadline.Load()
	if cur == 0 || cur > st.deadlineCap {
		st.readDeadline.Store(st.deadlineCap)
	}
	st.deadlineMu.Unlock()
	select {
	case st.deadlineWake <- struct{}{}:
	default:
	}
}

func (st *anytlsStream) getAbortErr() error {
	st.abortErrMu.Lock()
	err := st.abortErr
	st.abortErrMu.Unlock()
	if err == nil {
		return errStreamAborted
	}
	return err
}

func (st *anytlsStream) Read(p []byte) (int, error) {
	// Abort takes immediate precedence over buffered data so truncated streams NEVER masquerade as clean EOF!
	select {
	case <-st.abortCh:
		return 0, st.getAbortErr()
	default:
	}

	if len(st.pending) > 0 {
		n := copy(p, st.pending)
		st.pending = st.pending[n:]
		st.buffered.Add(-int64(n))
		st.signalSpace()
		return n, nil
	}
	for {
		select {
		case <-st.abortCh:
			return 0, st.getAbortErr()
		default:
		}

		// Drain buffered data before returning clean EOF so FIN after PSH delivers all queued bytes!
		select {
		case chunk := <-st.ch:
			n := copy(p, chunk)
			st.buffered.Add(-int64(n))
			if n < len(chunk) {
				st.pending = chunk[n:]
			}
			st.signalSpace()
			return n, nil
		default:
		}

		dl := st.readDeadline.Load()
		var timer *time.Timer
		var timerCh <-chan time.Time
		if dl > 0 {
			rem := time.Until(time.Unix(0, dl))
			if rem <= 0 {
				return 0, timeoutError{}
			}
			timer = time.NewTimer(rem)
			timerCh = timer.C
		}

		select {
		case <-st.abortCh:
			if timer != nil {
				timer.Stop()
			}
			return 0, st.getAbortErr()
		case chunk := <-st.ch:
			if timer != nil {
				timer.Stop()
			}
			n := copy(p, chunk)
			st.buffered.Add(-int64(n))
			if n < len(chunk) {
				st.pending = chunk[n:]
			}
			st.signalSpace()
			return n, nil
		case <-st.eofCh:
			if timer != nil {
				timer.Stop()
			}
			select {
			case <-st.abortCh:
				return 0, st.getAbortErr()
			case chunk := <-st.ch:
				n := copy(p, chunk)
				st.buffered.Add(-int64(n))
				if n < len(chunk) {
					st.pending = chunk[n:]
				}
				st.signalSpace()
				return n, nil
			default:
				return 0, io.EOF
			}
		case <-timerCh:
			return 0, timeoutError{}
		case <-st.deadlineWake:
			if timer != nil {
				timer.Stop()
			}
		}
	}
}

// CloseEOF signals a normal client-initiated cmdFIN; queued bytes are still delivered before io.EOF.
func (st *anytlsStream) CloseEOF() {
	st.eofOnce.Do(func() {
		close(st.eofCh)
	})
}

// Abort immediately terminates the stream with a non-EOF error (overflow, eviction, target error).
func (st *anytlsStream) Abort(err error) {
	if err == nil {
		err = errStreamAborted
	}
	var cb func()
	st.abortOnce.Do(func() {
		st.abortErrMu.Lock()
		st.abortErr = err
		cb = st.onAbortFn
		st.onAbortFn = nil
		close(st.abortCh)
		st.abortErrMu.Unlock()
		if cb != nil {
			cb()
		}
	})
}

// Close satisfies io.Closer for Limiter eviction -> hard Abort so targetConn closes immediately.
func (st *anytlsStream) Close() error {
	st.Abort(net.ErrClosed)
	return nil
}

type timeoutError struct{}

func (timeoutError) Error() string   { return "i/o timeout" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }

func (s *Server) handleSession(ctx context.Context, raw net.Conn) {
	defer protocol.RecoverConn(s.deps.Logger, "anytls")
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

	// Single-Read fast HTTP/H2 fallback: eliminates 10s Peek(34) cliff & bufio.Reader timeout poisoning!
	// Check total >= 34 BEFORE rerr != nil so coalesced (n>0, io.EOF) never leaks valid hashes to fallback (CR-5)!
	_ = tlsConn.SetDeadline(time.Now().Add(hsTimeout))
	var initBuf [4096]byte
	total := 0
	eofAfterInit := false
	for total < 34 {
		n, rerr := tlsConn.Read(initBuf[total:])
		if n > 0 {
			total += n
			if total >= 4 && looksLikeHTTPOrH2(initBuf[:total]) {
				s.serveFallback(ctx, tlsConn, initBuf[:total])
				return
			}
		}
		if total >= 34 {
			if errors.Is(rerr, io.EOF) {
				eofAfterInit = true
			}
			break
		}
		if rerr != nil {
			if total > 0 && s.deps.NodeConfig.FallbackAddr != "" {
				s.serveFallback(ctx, tlsConn, initBuf[:total])
			}
			return
		}
	}

	var authHash [32]byte
	copy(authHash[:], initBuf[:32])
	s.mu.RLock()
	userUUID, ok := s.users[authHash]
	s.mu.RUnlock()
	if !ok {
		s.serveFallback(ctx, tlsConn, initBuf[:total])
		return
	}

	pad0Len := int(binary.BigEndian.Uint16(initBuf[32:34]))
	var bodyReader io.Reader
	if eofAfterInit {
		bodyReader = bytes.NewReader(initBuf[34:total])
	} else if total > 34 {
		bodyReader = io.MultiReader(bytes.NewReader(initBuf[34:total]), tlsConn)
	} else {
		bodyReader = tlsConn
	}
	br := bufio.NewReaderSize(bodyReader, 8192)
	if pad0Len > 0 {
		if _, err := io.CopyN(io.Discard, br, int64(pad0Len)); err != nil {
			return
		}
	}
	_ = tlsConn.SetDeadline(time.Time{})

	releasePreAuth()

	// Register session-level handle on raw TCP socket so evicting userUUID closes the entire TLS session!
	sessHandle, err := s.deps.Limiter.RegisterConn(userUUID, raw.RemoteAddr().String(), raw)
	if err != nil {
		return
	}
	defer sessHandle.Release()

	clientIP := raw.RemoteAddr().String()
	var writeMu sync.Mutex
	var streamsMu sync.Mutex
	streams := make(map[uint32]*anytlsStream)
	defer func() {
		streamsMu.Lock()
		for sid, st := range streams {
			_ = st.Close()
			delete(streams, sid)
		}
		streamsMu.Unlock()
	}()

	gotSettings := false
	clientVer := 1
	idleTimeout := s.deps.TCPIdleTimeout

	for {
		if idleTimeout > 0 {
			_ = tlsConn.SetReadDeadline(time.Now().Add(idleTimeout))
		}
		cmd, sid, data, err := readFrame(br)
		if err != nil {
			return
		}
		switch cmd {
		case cmdWaste:
			continue

		case cmdHeartRequest:
			if err := writeFrame(tlsConn, &writeMu, cmdHeartResponse, 0, nil); err != nil {
				return
			}

		case cmdSettings:
			gotSettings = true
			kv := parseSettingsKV(string(data))
			if v, err := strconv.Atoi(kv["v"]); err == nil && v > 0 {
				clientVer = v
			}
			if clientVer >= 2 {
				if err := writeFrame(tlsConn, &writeMu, cmdServerSettings, 0, []byte("v=2")); err != nil {
					return
				}
			}
			if kv["padding-md5"] != s.paddingMD5 {
				if err := writeFrame(tlsConn, &writeMu, cmdUpdatePaddingScheme, 0, []byte(s.paddingScheme)); err != nil {
					return
				}
			}

		case cmdSYN:
			if !gotSettings {
				_ = writeFrame(tlsConn, &writeMu, cmdAlert, 0, []byte("protocol error"))
				return
			}
			st := newAnytlsStream()
			streamsMu.Lock()
			if _, dup := streams[sid]; dup {
				streamsMu.Unlock()
				// Reject duplicate sid cleanly without overwriting or leaking existing stream!
				if clientVer >= 2 {
					_ = writeFrame(tlsConn, &writeMu, cmdSYNACK, sid, []byte("duplicate stream"))
				}
				continue
			}
			if len(streams) >= maxStreamsPerSession {
				streamsMu.Unlock()
				if clientVer >= 2 {
					_ = writeFrame(tlsConn, &writeMu, cmdSYNACK, sid, []byte("stream limit exceeded"))
				}
				_ = writeFrame(tlsConn, &writeMu, cmdFIN, sid, nil)
				continue
			}
			streams[sid] = st
			streamsMu.Unlock()

			// Enforce process-wide & per-user max_conns quota on EVERY multiplexed substream!
			streamHandle, lErr := s.deps.Limiter.RegisterConn(userUUID, clientIP, st)
			if lErr != nil {
				streamsMu.Lock()
				if cur, ok := streams[sid]; ok && cur == st {
					delete(streams, sid)
				}
				streamsMu.Unlock()
				_ = st.Close()
				if clientVer >= 2 {
					_ = writeFrame(tlsConn, &writeMu, cmdSYNACK, sid, []byte("connection limit exceeded"))
				}
				_ = writeFrame(tlsConn, &writeMu, cmdFIN, sid, nil)
				continue
			}

			go s.handleStream(ctx, tlsConn, &writeMu, sid, st, &streamsMu, streams, streamHandle, clientVer)

		case cmdPSH:
			streamsMu.Lock()
			st := streams[sid]
			streamsMu.Unlock()
			if st != nil && len(data) > 0 {
				if !st.Push(data) {
					streamsMu.Lock()
					if cur, ok := streams[sid]; ok && cur == st {
						delete(streams, sid)
					}
					streamsMu.Unlock()
				}
			}

		case cmdFIN:
			streamsMu.Lock()
			st := streams[sid]
			if st != nil {
				delete(streams, sid)
			}
			streamsMu.Unlock()
			if st != nil {
				st.CloseEOF()
			}
		}
	}
}

func (s *Server) handleStream(
	ctx context.Context,
	sessConn net.Conn,
	writeMu *sync.Mutex,
	sid uint32,
	st *anytlsStream,
	streamsMu *sync.Mutex,
	streams map[uint32]*anytlsStream,
	handle *limiter.UserHandle,
	clientVer int,
) {
	var finOnce sync.Once
	sendFIN := func() {
		finOnce.Do(func() {
			_ = writeFrame(sessConn, writeMu, cmdFIN, sid, nil)
		})
	}
	defer protocol.RecoverConn(s.deps.Logger, "anytls-stream")
	defer handle.Release()
	defer func() {
		streamsMu.Lock()
		if cur, ok := streams[sid]; ok && cur == st {
			delete(streams, sid)
		}
		streamsMu.Unlock()
		st.Abort(io.ErrClosedPipe)
		sendFIN()
	}()

	hsTimeout := s.deps.HandshakeTimeout
	if hsTimeout <= 0 {
		hsTimeout = 10 * time.Second
	}
	_ = st.SetReadDeadline(time.Now().Add(hsTimeout))
	dstAddr, err := protocol.ReadSocks5AddrAllowZeroPort(st)
	_ = st.SetReadDeadline(time.Time{})
	if err != nil {
		if clientVer >= 2 {
			_ = writeFrame(sessConn, writeMu, cmdSYNACK, sid, []byte("invalid request"))
		}
		return
	}

	// UDP-over-TCP v2 magic domain (sp.v2.udp-over-tcp.arpa:0)
	if strings.EqualFold(dstAddr.Host, uotV2MagicHost) {
		if err := handle.AcquireUDPSession(); err != nil {
			if clientVer >= 2 {
				_ = writeFrame(sessConn, writeMu, cmdSYNACK, sid, []byte("limit exceeded"))
			}
			return
		}
		defer handle.ReleaseUDPSession()
		if clientVer >= 2 {
			if err := writeFrame(sessConn, writeMu, cmdSYNACK, sid, nil); err != nil {
				return
			}
		}
		s.handleUoTV2(ctx, sessConn, writeMu, sid, st, handle)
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
			_ = writeFrame(sessConn, writeMu, cmdSYNACK, sid, []byte("connection failed"))
		}
		return
	}
	defer targetConn.Close()
	// Close targetConn immediately if stream aborts (overflow/eviction) so stalled targetConn.Write unblocks (M-2).
	st.SetOnAbort(func() { _ = targetConn.Close() })

	if clientVer >= 2 {
		if err := writeFrame(sessConn, writeMu, cmdSYNACK, sid, nil); err != nil {
			return
		}
	}

	idle := s.deps.TCPIdleTimeout
	writeTimeout := idle
	if writeTimeout <= 0 {
		writeTimeout = 60 * time.Second
	}

	var (
		wg                sync.WaitGroup
		tgtReadDLMu       sync.Mutex
		clientFIN         atomic.Bool
		targetFIN         atomic.Bool
		targetFINDeadline atomic.Int64
	)
	wg.Add(2)

	// Client stream -> Target TCP (with multi-chunk reassembly first-payload sniffing)
	go func() {
		defer wg.Done()
		buf := make([]byte, 32*1024)
		sniffDone := !(s.deps.Dialer.BlockBT || s.deps.Dialer.Sniff)
		var sniffAcc []byte
		for {
			if targetFIN.Load() {
				// Target already closed: NEVER overwrite the 2s grace deadline with 5m idle!
				if dl := targetFINDeadline.Load(); dl > 0 {
					_ = st.SetReadDeadline(time.Unix(0, dl))
				}
			} else if idle > 0 {
				_ = st.SetReadDeadline(time.Now().Add(idle))
			}
			n, rErr := st.Read(buf)
			if n > 0 {
				if !sniffDone {
					rem := audit.MaxSniffBytes - len(sniffAcc)
					if rem > 0 {
						if n > rem {
							sniffAcc = append(sniffAcc, buf[:rem]...)
						} else {
							sniffAcc = append(sniffAcc, buf[:n]...)
						}
					}
					if err := s.deps.Dialer.InspectFirstPayload(sniffAcc); err != nil {
						_ = targetConn.Close()
						st.Abort(err)
						return
					}
					if len(sniffAcc) >= audit.MaxSniffBytes || !audit.NeedsMoreSniffBytes(sniffAcc) {
						sniffDone = true
						sniffAcc = nil
					}
				}
				if wErr := handle.RecordUpload(ctx, n); wErr != nil {
					_ = targetConn.Close()
					st.Abort(wErr)
					return
				}
				_ = targetConn.SetWriteDeadline(time.Now().Add(writeTimeout))
				if _, wErr := targetConn.Write(buf[:n]); wErr != nil {
					_ = targetConn.Close()
					st.Abort(wErr)
					return
				}
			}
			if rErr != nil {
				// ONLY half-close TCP cleanly on genuine client cmdFIN (io.EOF); abort hard on overflow/eviction (CR-3)!
				if errors.Is(rErr, io.EOF) {
					finIdle := 15 * time.Second
					if idle > 0 && idle < finIdle {
						finIdle = idle
					}
					// Use sliding 15s idle timeout (not fixed wall-clock cutoff) so active half-closed downloads survive (M-1)!
					tgtReadDLMu.Lock()
					clientFIN.Store(true)
					_ = targetConn.SetReadDeadline(time.Now().Add(finIdle))
					tgtReadDLMu.Unlock()
					if tc, ok := targetConn.(*net.TCPConn); ok {
						_ = tc.CloseWrite()
					}
				} else {
					_ = targetConn.Close()
				}
				return
			}
		}
	}()

	// Target TCP -> Client stream
	go func() {
		defer wg.Done()
		buf := make([]byte, 16*1024)
		for {
			tgtReadDLMu.Lock()
			rdIdle := idle
			if clientFIN.Load() && (rdIdle == 0 || rdIdle > 15*time.Second) {
				rdIdle = 15 * time.Second
			}
			if rdIdle > 0 {
				_ = targetConn.SetReadDeadline(time.Now().Add(rdIdle))
			}
			tgtReadDLMu.Unlock()
			n, rErr := targetConn.Read(buf)
			if n > 0 {
				if wErr := handle.RecordDownload(ctx, n); wErr != nil {
					_ = targetConn.Close()
					st.Abort(wErr)
					sendFIN()
					return
				}
				if wErr := writeFrame(sessConn, writeMu, cmdPSH, sid, buf[:n]); wErr != nil {
					_ = targetConn.Close()
					st.Abort(wErr)
					sendFIN()
					return
				}
			}
			if rErr != nil {
				// Immediately emit cmdFIN when target closes so client sees EOF instead of hanging 5 minutes (CR-3)!
				sendFIN()
				if errors.Is(rErr, io.EOF) {
					// Monotonically cap stream read deadline to 2s so Client->Target goroutine can NEVER
					// overwrite it back to 5m idle under any scheduling order (CR-3).
					grace := time.Now().Add(2 * time.Second)
					targetFINDeadline.Store(grace.UnixNano())
					targetFIN.Store(true)
					st.CapReadDeadline(grace)
				} else {
					st.Abort(rErr)
				}
				return
			}
		}
	}()

	wg.Wait()
}

// ReadUoTV2Addr parses sing-box/mihomo UoT v2 Socksaddr:
// ATYP: 0x00 = IPv4 (4B), 0x01 = IPv6 (16B), 0x02 = Domain (1B len + bytes), followed by uint16 BE port.
func ReadUoTV2Addr(r io.Reader) (protocol.Addr, error) {
	var atyp [1]byte
	if _, err := io.ReadFull(r, atyp[:]); err != nil {
		return protocol.Addr{}, err
	}
	var addr protocol.Addr
	switch atyp[0] {
	case uotAtypIPv4:
		var ip [4]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return protocol.Addr{}, err
		}
		addr.IP = net.IP(ip[:])
		addr.Host = addr.IP.String()
	case uotAtypIPv6:
		var ip [16]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return protocol.Addr{}, err
		}
		addr.IP = net.IP(ip[:])
		addr.Host = addr.IP.String()
	case uotAtypDomain:
		var l [1]byte
		if _, err := io.ReadFull(r, l[:]); err != nil {
			return protocol.Addr{}, err
		}
		dom := make([]byte, l[0])
		if _, err := io.ReadFull(r, dom); err != nil {
			return protocol.Addr{}, err
		}
		addr.Host = string(dom)
	default:
		return protocol.Addr{}, fmt.Errorf("unsupported uot v2 atyp 0x%02x", atyp[0])
	}
	var portBuf [2]byte
	if _, err := io.ReadFull(r, portBuf[:]); err != nil {
		return protocol.Addr{}, err
	}
	addr.Port = int(binary.BigEndian.Uint16(portBuf[:]))
	return addr, nil
}

// EncodeUoTV2Addr encodes a *net.UDPAddr into UoT v2 wire format (0x00=IPv4, 0x01=IPv6).
func EncodeUoTV2Addr(ua *net.UDPAddr) []byte {
	if ip4 := ua.IP.To4(); ip4 != nil {
		out := make([]byte, 7)
		out[0] = uotAtypIPv4
		copy(out[1:5], ip4)
		binary.BigEndian.PutUint16(out[5:7], uint16(ua.Port))
		return out
	}
	ip6 := ua.IP.To16()
	out := make([]byte, 19)
	out[0] = uotAtypIPv6
	copy(out[1:17], ip6)
	binary.BigEndian.PutUint16(out[17:19], uint16(ua.Port))
	return out
}

// handleUoTV2 implements spec-compliant UDP-over-TCP v2 framing:
// Stream Header: [isConnect: 1B] [Initial Destination: UoTV2Addr] (ALWAYS present even when isConnect==0!).
//   - isConnect == 1: packets are [len:2B BE][payload] bound to Initial Destination (connected UDP socket).
//   - isConnect == 0: packets are [UoTV2Addr][len:2B BE][payload] over an unconnected UDP socket.
func (s *Server) handleUoTV2(
	ctx context.Context,
	sessConn net.Conn,
	writeMu *sync.Mutex,
	sid uint32,
	st *anytlsStream,
	handle *limiter.UserHandle,
) {
	idle := s.deps.UDPIdleTimeout
	if idle <= 0 {
		idle = 2 * time.Minute
	}
	hsTimeout := s.deps.HandshakeTimeout
	if hsTimeout <= 0 {
		hsTimeout = 10 * time.Second
	}

	_ = st.SetReadDeadline(time.Now().Add(hsTimeout))
	var isConnByte [1]byte
	if _, err := io.ReadFull(st, isConnByte[:]); err != nil {
		return
	}
	isConnect := isConnByte[0] != 0
	// Per official SagerNet/sing uot/protocol.go ReadRequest: the stream header's Initial Destination
	// ALWAYS uses RFC 1928 SocksaddrSerializer (0x01=IPv4, 0x03=Domain, 0x04=IPv6), whereas per-packet
	// addresses below use uot.AddrParser (0x00=IPv4, 0x01=IPv6, 0x02=Domain) (CR-1)!
	initialDst, err := protocol.ReadSocks5AddrAllowZeroPort(st)
	_ = st.SetReadDeadline(time.Time{})
	if err != nil {
		return
	}

	var udpConn *net.UDPConn
	if isConnect {
		if initialDst.Port <= 0 || initialDst.Port > 65535 {
			return
		}
		dstIP, rErr := s.deps.Dialer.ResolveAndCheckIP(ctx, initialDst.Host)
		if rErr != nil {
			return
		}
		// Connected UDP socket enforces remote source IP/port matching natively in kernel!
		udpConn, err = net.DialUDP("udp", nil, &net.UDPAddr{IP: dstIP, Port: initialDst.Port})
	} else {
		udpConn, err = net.ListenUDP("udp", nil)
	}
	if err != nil {
		return
	}
	defer udpConn.Close()

	var wg sync.WaitGroup
	wg.Add(2)

	// Client -> Target UDP
	go func() {
		defer wg.Done()
		defer udpConn.Close()
		for {
			_ = st.SetReadDeadline(time.Now().Add(idle))
			var dst protocol.Addr
			if !isConnect {
				a, err := ReadUoTV2Addr(st)
				if err != nil {
					return
				}
				dst = a
			}
			var lenBuf [2]byte
			if _, err := io.ReadFull(st, lenBuf[:]); err != nil {
				return
			}
			pLen := int(binary.BigEndian.Uint16(lenBuf[:]))
			if pLen == 0 {
				continue
			}
			payload := make([]byte, pLen)
			if _, err := io.ReadFull(st, payload); err != nil {
				return
			}
			if s.deps.Dialer.BlockBT && audit.IsPlaintextBT(payload) {
				continue
			}
			if err := handle.RecordUpload(ctx, pLen); err != nil {
				return
			}
			_ = udpConn.SetWriteDeadline(time.Now().Add(idle))
			if isConnect {
				_, _ = udpConn.Write(payload)
			} else {
				if dst.Port <= 0 || dst.Port > 65535 {
					continue
				}
				ip, rErr := s.deps.Dialer.ResolveAndCheckIP(ctx, dst.Host)
				if rErr != nil {
					continue
				}
				_, _ = udpConn.WriteToUDP(payload, &net.UDPAddr{IP: ip, Port: dst.Port})
			}
		}
	}()

	// Target UDP -> Client
	go func() {
		defer wg.Done()
		defer st.Close()
		buf := make([]byte, 65536)
		for {
			_ = udpConn.SetReadDeadline(time.Now().Add(idle))
			var n int
			var fromAddr *net.UDPAddr
			var err error
			if isConnect {
				n, err = udpConn.Read(buf)
			} else {
				n, fromAddr, err = udpConn.ReadFromUDP(buf)
			}
			if err != nil {
				return
			}
			if n > 65535 {
				continue
			}
			if err := handle.RecordDownload(ctx, n); err != nil {
				return
			}
			var frame bytes.Buffer
			if !isConnect {
				frame.Write(EncodeUoTV2Addr(fromAddr))
			}
			frame.WriteByte(byte(n >> 8))
			frame.WriteByte(byte(n))
			frame.Write(buf[:n])
			// Chunk into <=32768B AnyTLS PSH frames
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

func (s *Server) serveFallback(ctx context.Context, clientConn net.Conn, initialBytes []byte) {
	protocol.ServeFallback(ctx, s.deps.NodeConfig.FallbackAddr, clientConn, initialBytes)
}

// writeFrame coalesces [7B header || payload] into a SINGLE Write call so TLS never emits
// a fingerprintable standalone 7-byte Application Data record before every payload frame!
func writeFrame(w net.Conn, mu *sync.Mutex, cmd uint8, sid uint32, data []byte) error {
	if len(data) > 65535 {
		return errors.New("anytls frame exceeds uint16 max length")
	}
	frame := make([]byte, 7+len(data))
	frame[0] = cmd
	binary.BigEndian.PutUint32(frame[1:5], sid)
	binary.BigEndian.PutUint16(frame[5:7], uint16(len(data)))
	if len(data) > 0 {
		copy(frame[7:], data)
	}
	mu.Lock()
	defer mu.Unlock()
	_ = w.SetWriteDeadline(time.Now().Add(frameWriteTimeout))
	_, err := w.Write(frame)
	return err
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

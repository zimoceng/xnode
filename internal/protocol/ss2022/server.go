package ss2022

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"lukechampine.com/blake3"

	"xiaov2b-node/internal/audit"
	"xiaov2b-node/internal/limiter"
	"xiaov2b-node/internal/panel"
	"xiaov2b-node/internal/protocol"
)

// Pure-Go SIP022 / SIP023 (Shadowsocks 2022) Multi-User EIH Server — ZERO sing-shadowsocks!
// Supports:
//   - 2022-blake3-aes-128-gcm (16-byte PSK, TCP + UDP)
//   - 2022-blake3-aes-256-gcm (32-byte PSK, TCP + UDP)

const (
	subkeyContext         = "shadowsocks 2022 session subkey"
	identitySubkeyContext = "shadowsocks 2022 identity subkey"
	typeClientStream      = 0
	typeServerStream      = 1
	maxTimeDiffSeconds    = 30
	maxChunkPayload       = 0xffff // 65535 bytes per SIP022 spec
	tagSize               = 16
	maxPaddingLen         = 900
	saltBucketDuration    = 45 * time.Second // 3 rotating buckets >= 90s retention (> 2 * 30s clock window)
	saltMaxBucketEntries  = 262144
	udpOutQueueSize       = 64
	udpMinReplayHold      = 65 * time.Second
)

type cipherKind int

const (
	cipherAES128GCM cipherKind = iota + 1
	cipherAES256GCM
)

type ssUser struct {
	uuid string
	upsk []byte
	hash [16]byte
}

// saltFilter rejects replayed authenticated salts using time-based rotating buckets
// (retaining every authenticated salt for >= 90s, strictly exceeding the +/-30s timestamp window).
type saltFilter struct {
	mu           sync.Mutex
	buckets      [3]map[string]struct{}
	bucketStart  time.Time
	bucketDur    time.Duration
	maxPerBucket int
}

func newSaltFilter(bucketDur time.Duration, maxPerBucket int) *saltFilter {
	if bucketDur <= 0 {
		bucketDur = saltBucketDuration
	}
	if maxPerBucket <= 0 {
		maxPerBucket = saltMaxBucketEntries
	}
	return &saltFilter{
		buckets: [3]map[string]struct{}{
			make(map[string]struct{}, 1024),
			make(map[string]struct{}, 1024),
			make(map[string]struct{}, 1024),
		},
		bucketStart:  time.Now(),
		bucketDur:    bucketDur,
		maxPerBucket: maxPerBucket,
	}
}

func (f *saltFilter) rotateLocked(now time.Time) {
	elapsed := now.Sub(f.bucketStart)
	if elapsed < f.bucketDur {
		return
	}
	steps := int(elapsed / f.bucketDur)
	if steps >= 3 {
		for i := range f.buckets {
			f.buckets[i] = make(map[string]struct{}, 1024)
		}
		f.bucketStart = now
		return
	}
	for s := 0; s < steps; s++ {
		f.buckets[2] = f.buckets[1]
		f.buckets[1] = f.buckets[0]
		f.buckets[0] = make(map[string]struct{}, 1024)
		f.bucketStart = f.bucketStart.Add(f.bucketDur)
	}
}

func (f *saltFilter) AddIfNew(salt []byte) bool {
	return f.addIfNewAt(salt, time.Now())
}

func (f *saltFilter) addIfNewAt(salt []byte, now time.Time) bool {
	k := string(salt)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rotateLocked(now)
	for i := range f.buckets {
		if _, ok := f.buckets[i][k]; ok {
			return false
		}
	}
	if len(f.buckets[0]) >= f.maxPerBucket {
		// Fail closed against memory-exhaustion flooding once bucket hits hard cap.
		return false
	}
	f.buckets[0][k] = struct{}{}
	return true
}

// udpReplayWindow implements a 2048-bit sliding anti-replay window for 64-bit UDP packet IDs.
type udpReplayWindow struct {
	initialized bool
	maxID       uint64
	bits        [32]uint64 // 32 * 64 = 2048 packets
}

const udpReplayWindowSize = 2048

// CheckAndAccept returns true if packetID has not been seen and lies within the sliding window,
// and marks packetID as accepted. Must be called ONLY AFTER AEAD authentication succeeds.
func (w *udpReplayWindow) CheckAndAccept(id uint64) bool {
	if !w.initialized {
		w.initialized = true
		w.maxID = id
		w.bits[0] = 1
		return true
	}
	if id > w.maxID {
		shift := id - w.maxID
		if shift >= udpReplayWindowSize {
			w.bits = [32]uint64{}
		} else {
			wordShift := int(shift / 64)
			bitShift := uint(shift % 64)
			for i := len(w.bits) - 1; i >= 0; i-- {
				var v uint64
				if i-wordShift >= 0 {
					v = w.bits[i-wordShift] << bitShift
					if bitShift > 0 && i-wordShift-1 >= 0 {
						v |= w.bits[i-wordShift-1] >> (64 - bitShift)
					}
				}
				w.bits[i] = v
			}
		}
		w.maxID = id
		w.bits[0] |= 1
		return true
	}
	diff := w.maxID - id
	if diff >= udpReplayWindowSize {
		return false
	}
	word := int(diff / 64)
	bit := uint(diff % 64)
	mask := uint64(1) << bit
	if (w.bits[word] & mask) != 0 {
		return false
	}
	w.bits[word] |= mask
	return true
}

// Server implements a zero-sing pure-Go SS-2022 multi-user TCP + UDP proxy.
type Server struct {
	deps    protocol.Deps
	kind    cipherKind
	keySize int
	ipsk    []byte
	ipskAES cipher.Block
	salts   *saltFilter

	mu            sync.RWMutex
	users         map[[16]byte]*ssUser // O(1) lookup by blake3(uPSK)[:16]
	tcpLn         net.Listener
	udpConn       *net.UDPConn
	listenIP      string
	listenPort    int
	listenSummary string
	cancel        context.CancelFunc
	wg            sync.WaitGroup
}

func New(deps protocol.Deps) (*Server, error) {
	kind, keySize, err := parseCipher(deps.PanelConfig.Cipher)
	if err != nil {
		return nil, err
	}
	ipsk, err := DeriveKey(deps.PanelConfig.ServerKey, keySize)
	if err != nil {
		return nil, fmt.Errorf("derive server_key: %w", err)
	}
	ipskAES, err := aes.NewCipher(ipsk)
	if err != nil {
		return nil, err
	}
	return &Server{
		deps:    deps,
		kind:    kind,
		keySize: keySize,
		ipsk:    ipsk,
		ipskAES: ipskAES,
		salts:   newSaltFilter(saltBucketDuration, saltMaxBucketEntries),
		users:   make(map[[16]byte]*ssUser, 512),
	}, nil
}

func parseCipher(name string) (cipherKind, int, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "2022-blake3-aes-128-gcm":
		return cipherAES128GCM, 16, nil
	case "2022-blake3-aes-256-gcm":
		return cipherAES256GCM, 32, nil
	case "2022-blake3-chacha20-poly1305":
		return 0, 0, errors.New("2022-blake3-chacha20-poly1305 does not support SIP023 multi-user EIH; configure 2022-blake3-aes-256-gcm or 2022-blake3-aes-128-gcm")
	default:
		return 0, 0, fmt.Errorf("unsupported ss2022 cipher %q (supported: 2022-blake3-aes-128-gcm, 2022-blake3-aes-256-gcm)", name)
	}
}

// DeriveKey decodes either a base64 key of exact keySize or Xboard/xiaoV2b UUID-prefix UTF-8 bytes.
// Never echoes raw secret bytes in error messages.
func DeriveKey(secret string, keySize int) ([]byte, error) {
	secret = strings.TrimSpace(secret)
	if secret == "" {
		return nil, errors.New("empty key")
	}
	if dec, err := base64.StdEncoding.DecodeString(secret); err == nil && len(dec) == keySize {
		return dec, nil
	}
	if len(secret) < keySize {
		return nil, fmt.Errorf("key length %d shorter than required %d bytes", len(secret), keySize)
	}
	key := make([]byte, keySize)
	copy(key, secret[:keySize])
	return key, nil
}

func (s *Server) newAEAD(key []byte) (cipher.AEAD, error) {
	switch s.kind {
	case cipherAES128GCM, cipherAES256GCM:
		blk, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		return cipher.NewGCM(blk)
	default:
		return nil, errors.New("unknown cipher kind")
	}
}

func (s *Server) deriveSubkey(psk, salt []byte) []byte {
	return deriveContextKey(subkeyContext, psk, salt, s.keySize)
}

func deriveContextKey(ctxStr string, psk, salt []byte, keySize int) []byte {
	mat := make([]byte, len(psk)+len(salt))
	copy(mat, psk)
	copy(mat[len(psk):], salt)
	out := make([]byte, keySize)
	blake3.DeriveKey(out, ctxStr, mat)
	return out
}

// ComputeTCPClientEIH derives the SIP023 TCP Extensible Identity Header:
// identity_subkey = blake3.DeriveKey("shadowsocks 2022 identity subkey", iPSK || clientSalt)
// EIH = AES_ECB_Encrypt(identity_subkey, blake3(uPSK)[:16])
func ComputeTCPClientEIH(ipsk, clientSalt []byte, upskHash [16]byte) ([16]byte, error) {
	var eih [16]byte
	idSubkey := deriveContextKey(identitySubkeyContext, ipsk, clientSalt, len(ipsk))
	blk, err := aes.NewCipher(idSubkey)
	if err != nil {
		return eih, err
	}
	blk.Encrypt(eih[:], upskHash[:])
	return eih, nil
}

func computeUPSKHash(upsk []byte) [16]byte {
	sum := blake3.Sum256(upsk)
	var h [16]byte
	copy(h[:], sum[:16])
	return h
}

func (s *Server) UpdateUsers(users []panel.User) error {
	next := make(map[[16]byte]*ssUser, len(users))
	for _, u := range users {
		uuid := strings.TrimSpace(u.UUID)
		if uuid == "" {
			continue
		}
		upsk, err := DeriveKey(uuid, s.keySize)
		if err != nil {
			continue
		}
		h := computeUPSKHash(upsk)
		next[h] = &ssUser{uuid: uuid, upsk: upsk, hash: h}
	}
	s.mu.Lock()
	s.users = next
	s.mu.Unlock()
	return nil
}

func (s *Server) UpdateConfig(nodeCfg *panel.NodeConfigResp) error {
	if nodeCfg == nil {
		return nil
	}
	s.mu.RLock()
	curIP, curPort := s.listenIP, s.listenPort
	s.mu.RUnlock()
	if err := protocol.CheckStaticListenUnchanged(s.deps.NodeConfig, curIP, curPort, nodeCfg); err != nil {
		return err
	}
	if curPort > 0 && s.deps.PanelConfig != nil {
		if !strings.EqualFold(strings.TrimSpace(nodeCfg.Cipher), strings.TrimSpace(s.deps.PanelConfig.Cipher)) ||
			strings.TrimSpace(nodeCfg.ServerKey) != strings.TrimSpace(s.deps.PanelConfig.ServerKey) {
			return fmt.Errorf("%w: ss2022 cipher/server_key changed", protocol.ErrRestartRequired)
		}
	}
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

	tcpLn, err := net.Listen("tcp", bindAddr)
	if err != nil {
		return fmt.Errorf("ss2022 tcp listen %s: %w", bindAddr, err)
	}
	udpAddr, err := net.ResolveUDPAddr("udp", bindAddr)
	if err != nil {
		_ = tcpLn.Close()
		return err
	}
	udpConn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		_ = tcpLn.Close()
		return fmt.Errorf("ss2022 udp listen %s: %w", bindAddr, err)
	}

	ctx, cancel := context.WithCancel(parentCtx)
	s.mu.Lock()
	s.tcpLn = tcpLn
	s.udpConn = udpConn
	s.listenIP = listenIP
	s.listenPort = port
	s.cancel = cancel
	hostDisp := listenIP
	if hostDisp == "" {
		hostDisp = "*"
	}
	s.listenSummary = fmt.Sprintf("%s:%d/TCP+UDP (%s)", hostDisp, port, s.deps.PanelConfig.Cipher)
	s.mu.Unlock()

	s.wg.Add(2)
	go s.tcpAcceptLoop(ctx, tcpLn)
	go s.udpServeLoop(ctx, udpConn)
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
	tcpLn := s.tcpLn
	udpConn := s.udpConn
	s.tcpLn = nil
	s.udpConn = nil
	s.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if tcpLn != nil {
		_ = tcpLn.Close()
	}
	if udpConn != nil {
		_ = udpConn.Close()
	}
	s.wg.Wait()
	return nil
}

func (s *Server) tcpAcceptLoop(ctx context.Context, ln net.Listener) {
	defer s.wg.Done()
	for {
		c, err := protocol.AcceptWithBackoff(ctx, ln, s.deps.Logger, "ss2022")
		if err != nil {
			return
		}
		go s.handleTCPConn(ctx, c)
	}
}

// lookupUserByEIH implements SIP023 TCP EIH strictly per spec:
// identity_subkey = blake3.DeriveKey("shadowsocks 2022 identity subkey", iPSK || clientSalt)
// uHash = AES_ECB_Decrypt(identity_subkey, eih)  (NO XOR with salt in TCP mode!)
func (s *Server) lookupUserByEIH(salt, eih []byte) (*ssUser, error) {
	idSubkey := deriveContextKey(identitySubkeyContext, s.ipsk, salt, s.keySize)
	blk, err := aes.NewCipher(idSubkey)
	if err != nil {
		return nil, err
	}
	var uHash [16]byte
	blk.Decrypt(uHash[:], eih)
	s.mu.RLock()
	u, ok := s.users[uHash]
	s.mu.RUnlock()
	if !ok {
		return nil, errors.New("unknown ss2022 user")
	}
	return u, nil
}

// drainAuthFail mitigates active-probing length/timing oracles by reading a randomized
// bounded amount of data with a short randomized timeout before closing the TCP socket.
func drainAuthFail(ctx context.Context, conn net.Conn) {
	nRand, _ := rand.Int(rand.Reader, big.NewInt(700))
	delay := time.Duration(150+nRand.Int64()) * time.Millisecond
	bytesRand, _ := rand.Int(rand.Reader, big.NewInt(4096))
	maxDrain := int64(512 + bytesRand.Int64())

	_ = conn.SetReadDeadline(time.Now().Add(delay))
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = io.CopyN(io.Discard, conn, maxDrain)
	}()
	select {
	case <-done:
	case <-ctx.Done():
		_ = conn.SetReadDeadline(time.Now())
		<-done
	}
}

func (s *Server) handleTCPConn(ctx context.Context, raw net.Conn) {
	defer protocol.RecoverConn(s.deps.Logger, "ss2022")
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

	// 1. Read client salt (keySize bytes) — DO NOT insert into saltFilter before authentication!
	clientSalt := make([]byte, s.keySize)
	if _, err := io.ReadFull(raw, clientSalt); err != nil {
		return
	}

	// 2. Authenticate user via SIP023 TCP EIH
	var eih [16]byte
	if _, err := io.ReadFull(raw, eih[:]); err != nil {
		return
	}
	user, err := s.lookupUserByEIH(clientSalt, eih[:])
	if err != nil {
		drainAuthFail(ctx, raw)
		return
	}

	// 3. Derive request AEAD subkey from uPSK + clientSalt
	reqAEAD, err := s.newAEAD(s.deriveSubkey(user.upsk, clientSalt))
	if err != nil {
		return
	}

	var rNonce [12]byte
	// 4. Read & authenticate Fixed Header (type:1 + timestamp:8 + varLen:2 + tag:16 = 27 bytes)
	encFixed := make([]byte, 11+tagSize)
	if _, err := io.ReadFull(raw, encFixed); err != nil {
		return
	}
	fixed, err := reqAEAD.Open(nil, rNonce[:], encFixed, nil)
	if err != nil || len(fixed) != 11 || fixed[0] != typeClientStream {
		drainAuthFail(ctx, raw)
		return
	}
	incNonce(&rNonce)
	ts := int64(binary.BigEndian.Uint64(fixed[1:9]))
	if math.Abs(float64(time.Now().Unix()-ts)) > maxTimeDiffSeconds {
		drainAuthFail(ctx, raw)
		return
	}
	varLen := int(binary.BigEndian.Uint16(fixed[9:11]))
	if varLen < 4 || varLen > maxChunkPayload {
		drainAuthFail(ctx, raw)
		return
	}

	// Insert salt ONLY AFTER cryptographic AEAD + timestamp verification succeeded!
	if !s.salts.AddIfNew(clientSalt) {
		drainAuthFail(ctx, raw)
		return
	}

	// 5. Read Variable Header: [ATYP+ADDR+PORT] [padLen:2] [padding] [initialPayload]
	encVar := make([]byte, varLen+tagSize)
	if _, err := io.ReadFull(raw, encVar); err != nil {
		return
	}
	varPlain, err := reqAEAD.Open(nil, rNonce[:], encVar, nil)
	if err != nil {
		drainAuthFail(ctx, raw)
		return
	}
	incNonce(&rNonce)
	_ = raw.SetDeadline(time.Time{})

	dstAddr, consumed, err := protocol.ParseSocks5Addr(varPlain)
	if err != nil {
		return
	}
	rest := varPlain[consumed:]
	if len(rest) < 2 {
		return
	}
	padLen := int(binary.BigEndian.Uint16(rest[:2]))
	if padLen > maxPaddingLen || 2+padLen > len(rest) {
		return
	}
	initialPayload := rest[2+padLen:]
	// Per SIP022 spec, padding must be non-empty when initial payload is empty.
	if padLen == 0 && len(initialPayload) == 0 {
		return
	}

	releasePreAuth()

	// 6. Register connection with per-node limiter (enforces max_conns + device_limit + eviction)
	handle, err := s.deps.Limiter.RegisterConn(user.uuid, raw.RemoteAddr().String(), raw)
	if err != nil {
		return
	}
	defer handle.Release()

	// 7. Full first-packet audit (BT + SNI/HTTP Host) on 0-RTT initialPayload BEFORE dialing target!
	// If client dialed a literal IP, rewrite dstHost to sniffed SNI/HTTP Host so DNS unlock & SOCKS5 chains match (M-12).
	dstHost := dstAddr.Host
	if len(initialPayload) > 0 {
		if err := s.deps.Dialer.InspectFirstPayload(initialPayload); err != nil {
			return
		}
		if s.deps.Dialer.Sniff && net.ParseIP(dstHost) != nil {
			if sniffed, _ := audit.SniffHost(initialPayload); sniffed != "" {
				dstHost = sniffed
			}
		}
	}

	// 8. Dial target (DNS unlock -> post-DNS SSRF -> TCP connect)
	targetConn, err := s.deps.Dialer.DialTCP(ctx, dstHost, dstAddr.Port)
	if err != nil {
		return
	}
	defer targetConn.Close()

	// 9. Seed initialPayload into ssConn.readBuf so CopyBidiTCP reassembles partial 0-RTT
	//    TLS ClientHello / HTTP headers across subsequent chunks, bills Upload, and forwards cleanly!
	var initCopy []byte
	if len(initialPayload) > 0 {
		initCopy = append([]byte(nil), initialPayload...)
	}
	ssConn := &ss2022StreamConn{
		Conn:       raw,
		readAEAD:   reqAEAD,
		readNonce:  rNonce,
		readBuf:    initCopy,
		server:     s,
		userPSK:    user.upsk,
		clientSalt: clientSalt,
	}
	s.deps.Dialer.CopyBidiTCP(ctx, ssConn, targetConn, handle, s.deps.TCPIdleTimeout)
}

// ss2022StreamConn speaks SIP022 encrypted chunk framing over raw TCP.
type ss2022StreamConn struct {
	net.Conn
	readAEAD   cipher.AEAD
	readNonce  [12]byte
	readBuf    []byte
	server     *Server
	userPSK    []byte
	clientSalt []byte

	writeMu     sync.Mutex
	writeInited bool
	writeAEAD   cipher.AEAD
	writeNonce  [12]byte
}

func (c *ss2022StreamConn) Read(p []byte) (int, error) {
	if len(c.readBuf) > 0 {
		n := copy(p, c.readBuf)
		c.readBuf = c.readBuf[n:]
		return n, nil
	}
	var encLen [2 + tagSize]byte
	if _, err := io.ReadFull(c.Conn, encLen[:]); err != nil {
		return 0, err
	}
	lenPlain, err := c.readAEAD.Open(nil, c.readNonce[:], encLen[:], nil)
	if err != nil {
		return 0, err
	}
	incNonce(&c.readNonce)
	chunkLen := int(binary.BigEndian.Uint16(lenPlain))
	if chunkLen == 0 || chunkLen > maxChunkPayload {
		return 0, fmt.Errorf("invalid ss2022 chunk length %d", chunkLen)
	}
	encChunk := make([]byte, chunkLen+tagSize)
	if _, err := io.ReadFull(c.Conn, encChunk); err != nil {
		return 0, err
	}
	plain, err := c.readAEAD.Open(nil, c.readNonce[:], encChunk, nil)
	if err != nil {
		return 0, err
	}
	incNonce(&c.readNonce)

	n := copy(p, plain)
	if n < len(plain) {
		c.readBuf = append(c.readBuf[:0], plain[n:]...)
	}
	return n, nil
}

func (c *ss2022StreamConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	total := len(p)
	for len(p) > 0 {
		chunk := p
		if len(chunk) > maxChunkPayload {
			chunk = p[:maxChunkPayload]
		}
		p = p[len(chunk):]

		if !c.writeInited {
			srvSalt := make([]byte, c.server.keySize)
			if _, err := rand.Read(srvSalt); err != nil {
				return 0, err
			}
			aead, err := c.server.newAEAD(c.server.deriveSubkey(c.userPSK, srvSalt))
			if err != nil {
				return 0, err
			}
			c.writeAEAD = aead
			c.writeInited = true

			// SIP022 Server Response Fixed Header:
			// [srvSalt(keySize)] [AEAD(type:1=1 | ts:8 | clientSalt(keySize) | firstChunkLen:2)] [AEAD(firstChunk)]
			fixed := make([]byte, 1+8+c.server.keySize+2)
			fixed[0] = typeServerStream
			binary.BigEndian.PutUint64(fixed[1:9], uint64(time.Now().Unix()))
			copy(fixed[9:9+c.server.keySize], c.clientSalt)
			binary.BigEndian.PutUint16(fixed[9+c.server.keySize:], uint16(len(chunk)))

			encFixed := c.writeAEAD.Seal(nil, c.writeNonce[:], fixed, nil)
			incNonce(&c.writeNonce)
			encChunk := c.writeAEAD.Seal(nil, c.writeNonce[:], chunk, nil)
			incNonce(&c.writeNonce)

			var out bytes.Buffer
			out.Grow(len(srvSalt) + len(encFixed) + len(encChunk))
			out.Write(srvSalt)
			out.Write(encFixed)
			out.Write(encChunk)
			if _, err := c.Conn.Write(out.Bytes()); err != nil {
				return 0, err
			}
			continue
		}

		var lenBuf [2]byte
		binary.BigEndian.PutUint16(lenBuf[:], uint16(len(chunk)))
		encLen := c.writeAEAD.Seal(nil, c.writeNonce[:], lenBuf[:], nil)
		incNonce(&c.writeNonce)
		encChunk := c.writeAEAD.Seal(nil, c.writeNonce[:], chunk, nil)
		incNonce(&c.writeNonce)

		var out bytes.Buffer
		out.Grow(len(encLen) + len(encChunk))
		out.Write(encLen)
		out.Write(encChunk)
		if _, err := c.Conn.Write(out.Bytes()); err != nil {
			return 0, err
		}
	}
	return total, nil
}

func (c *ss2022StreamConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

// --- SS-2022 Multi-User UDP (SIP022 AES-GCM Separate Header + EIH + 2048-bit Anti-Replay + Async Dispatch) ---

type udpOutPkt struct {
	host    string
	port    int
	payload []byte
}

type udpSession struct {
	sessionID  uint64
	clientAddr *net.UDPAddr
	user       *ssUser
	handle     *limiter.UserHandle
	remoteConn *net.UDPConn
	aead       cipher.AEAD
	pktID      uint64
	replay     udpReplayWindow
	lastActive time.Time
	outCh      chan udpOutPkt
	doneCh     chan struct{}
	closeOnce  sync.Once
	mu         sync.Mutex
}

func (sess *udpSession) close(sessions *sync.Map, sessKey string) {
	sess.closeOnce.Do(func() {
		if sessions != nil {
			if cur, ok := sessions.Load(sessKey); ok && cur == sess {
				sessions.Delete(sessKey)
			}
		}
		close(sess.doneCh)
		_ = sess.remoteConn.Close()
		sess.handle.ReleaseUDPSession()
		sess.handle.Release()
	})
}

func (s *Server) udpServeLoop(ctx context.Context, pc *net.UDPConn) {
	defer s.wg.Done()
	if s.ipskAES == nil {
		return
	}
	var sessions sync.Map // key: clientAddr|sessionID -> *udpSession

	// Periodic idle UDP session GC (enforces >= 65s minimum hold so replay window covers +/-30s clock window).
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		idle := s.deps.UDPIdleTimeout
		if idle < udpMinReplayHold {
			idle = udpMinReplayHold
		}
		for {
			select {
			case <-ctx.Done():
				sessions.Range(func(k, v any) bool {
					sess := v.(*udpSession)
					sess.close(&sessions, k.(string))
					return true
				})
				return
			case <-ticker.C:
				now := time.Now()
				sessions.Range(func(k, v any) bool {
					sess := v.(*udpSession)
					sess.mu.Lock()
					expired := now.Sub(sess.lastActive) > idle || !s.deps.Limiter.IsActive(sess.user.uuid)
					sess.mu.Unlock()
					if expired {
						sess.close(&sessions, k.(string))
					}
					return true
				})
			}
		}
	}()

	buf := make([]byte, 65536)
	for {
		n, clientAddr, err := pc.ReadFromUDP(buf)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			continue
		}
		// Minimum SS-2022 multi-user UDP packet: 16B sepHdr + 16B EIH + 11B bodyHdr + 16B tag
		if n < 16+16+11+tagSize {
			continue
		}
		// 1. Decrypt separate header (sessionID:8 + packetID:8) with AES-ECB(iPSK)
		var sepHdr [16]byte
		s.ipskAES.Decrypt(sepHdr[:], buf[:16])
		sessionID := binary.BigEndian.Uint64(sepHdr[:8])
		clientPktID := binary.BigEndian.Uint64(sepHdr[8:16])

		// 2. Decrypt UDP EIH with AES-ECB(iPSK) XOR sepHdr (per SIP023 UDP spec)
		var eihDec [16]byte
		s.ipskAES.Decrypt(eihDec[:], buf[16:32])
		var uHash [16]byte
		for i := 0; i < 16; i++ {
			uHash[i] = eihDec[i] ^ sepHdr[i]
		}
		s.mu.RLock()
		user, ok := s.users[uHash]
		s.mu.RUnlock()
		if !ok {
			continue
		}

		// 3. Look up existing session FIRST to reuse cached AEAD cipher (zero redundant BLAKE3+AES per packet, H-13)!
		// Key includes user.uuid to prevent cross-user session collision.
		sessKey := fmt.Sprintf("%s|%s|%d", user.uuid, clientAddr.String(), sessionID)
		var (
			sess     *udpSession
			aead     cipher.AEAD
			existing bool
		)
		if v, loaded := sessions.Load(sessKey); loaded {
			sess = v.(*udpSession)
			aead = sess.aead
			existing = true
		} else {
			bodyKey := s.deriveSubkey(user.upsk, sepHdr[:8])
			var aErr error
			aead, aErr = s.newAEAD(bodyKey)
			if aErr != nil {
				continue
			}
		}

		body, err := aead.Open(nil, sepHdr[4:16], buf[32:n], nil)
		if err != nil || len(body) < 11 || body[0] != typeClientStream {
			continue
		}
		ts := int64(binary.BigEndian.Uint64(body[1:9]))
		if math.Abs(float64(time.Now().Unix()-ts)) > maxTimeDiffSeconds {
			continue
		}
		padLen := int(binary.BigEndian.Uint16(body[9:11]))
		if padLen > maxPaddingLen || 11+padLen >= len(body) {
			continue
		}
		addr, consumed, err := protocol.ParseSocks5Addr(body[11+padLen:])
		if err != nil || addr.Port <= 0 || addr.Port > 65535 {
			continue
		}
		rawPayload := body[11+padLen+consumed:]
		if s.deps.Dialer.BlockBT && audit.IsPlaintextBT(rawPayload) {
			continue
		}

		if existing {
			sess.mu.Lock()
			if !sess.replay.CheckAndAccept(clientPktID) {
				sess.mu.Unlock()
				continue // UDP packet replay rejected!
			}
			sess.lastActive = time.Now()
			sess.mu.Unlock()
		} else {
			remoteUDP, err := net.ListenUDP("udp", nil)
			if err != nil {
				continue
			}
			handle, err := s.deps.Limiter.RegisterConn(user.uuid, clientAddr.String(), remoteUDP)
			if err != nil {
				_ = remoteUDP.Close()
				continue
			}
			if err := handle.AcquireUDPSession(); err != nil {
				handle.Release()
				_ = remoteUDP.Close()
				continue
			}
			sess = &udpSession{
				sessionID:  sessionID,
				clientAddr: clientAddr,
				user:       user,
				handle:     handle,
				remoteConn: remoteUDP,
				aead:       aead,
				lastActive: time.Now(),
				outCh:      make(chan udpOutPkt, udpOutQueueSize),
				doneCh:     make(chan struct{}),
			}
			sess.replay.CheckAndAccept(clientPktID)
			sessions.Store(sessKey, sess)
			s.wg.Add(2)
			go func() { defer s.wg.Done(); s.udpSenderLoop(ctx, sess, &sessions, sessKey) }()
			go func() { defer s.wg.Done(); s.udpReplyLoop(ctx, pc, sess, &sessions, sessKey) }()
		}

		// Non-blocking enqueue to per-session sender goroutine so DNS/rate-limit never stalls udpServeLoop!
		pktCopy := append([]byte(nil), rawPayload...)
		select {
		case sess.outCh <- udpOutPkt{host: addr.Host, port: addr.Port, payload: pktCopy}:
		case <-sess.doneCh:
		default:
			// Drop overflow packet for this session instead of head-of-line blocking other users.
		}
	}
}

func (s *Server) udpSenderLoop(ctx context.Context, sess *udpSession, sessions *sync.Map, sessKey string) {
	defer protocol.RecoverConn(s.deps.Logger, "ss2022-udp-send")
	for {
		select {
		case <-ctx.Done():
			return
		case <-sess.doneCh:
			return
		case pkt := <-sess.outCh:
			dstIP, err := s.deps.Dialer.ResolveAndCheckIP(ctx, pkt.host)
			if err != nil {
				continue
			}
			if err := sess.handle.RecordUpload(ctx, len(pkt.payload)); err != nil {
				sess.close(sessions, sessKey)
				return
			}
			_, _ = sess.remoteConn.WriteToUDP(pkt.payload, &net.UDPAddr{IP: dstIP, Port: pkt.port})
		}
	}
}

func (s *Server) udpReplyLoop(ctx context.Context, srvPC *net.UDPConn, sess *udpSession, sessions *sync.Map, sessKey string) {
	defer protocol.RecoverConn(s.deps.Logger, "ss2022-udp-recv")
	defer sess.close(sessions, sessKey)

	// Generate random server session ID and derive server reply AEAD key.
	var srvSessBytes [8]byte
	_, _ = rand.Read(srvSessBytes[:])
	srvAEAD, err := s.newAEAD(s.deriveSubkey(sess.user.upsk, srvSessBytes[:]))
	if err != nil {
		return
	}
	userAES, err := aes.NewCipher(sess.user.upsk)
	if err != nil {
		return
	}

	buf := make([]byte, 65536)
	for {
		n, fromAddr, err := sess.remoteConn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if err := sess.handle.RecordDownload(ctx, n); err != nil {
			return
		}
		sess.mu.Lock()
		if sess.pktID == math.MaxUint64 {
			sess.mu.Unlock()
			return // prevent 64-bit UDP packetID wraparound / AES-GCM nonce reuse (M-12)
		}
		sess.lastActive = time.Now()
		pktID := sess.pktID
		sess.pktID++
		sess.mu.Unlock()

		var sepPlain [16]byte
		copy(sepPlain[:8], srvSessBytes[:])
		binary.BigEndian.PutUint64(sepPlain[8:16], pktID)

		var sepEnc [16]byte
		userAES.Encrypt(sepEnc[:], sepPlain[:])

		addrEnc := protocol.EncodeUDPAddr(fromAddr)
		body := make([]byte, 1+8+8+2+len(addrEnc)+n)
		body[0] = typeServerStream
		binary.BigEndian.PutUint64(body[1:9], uint64(time.Now().Unix()))
		binary.BigEndian.PutUint64(body[9:17], sess.sessionID)
		binary.BigEndian.PutUint16(body[17:19], 0) // padLen=0
		copy(body[19:], addrEnc)
		copy(body[19+len(addrEnc):], buf[:n])

		encBody := srvAEAD.Seal(nil, sepPlain[4:16], body, nil)
		pkt := make([]byte, 16+len(encBody))
		copy(pkt[:16], sepEnc[:])
		copy(pkt[16:], encBody)
		_, _ = srvPC.WriteToUDP(pkt, sess.clientAddr)
	}
}

func incNonce(b *[12]byte) {
	for i := 0; i < len(b); i++ {
		b[i]++
		if b[i] != 0 {
			return
		}
	}
}

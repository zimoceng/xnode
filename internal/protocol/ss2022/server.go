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
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"lukechampine.com/blake3"

	"xiaov2b-node/internal/audit"
	"xiaov2b-node/internal/limiter"
	"xiaov2b-node/internal/panel"
	"xiaov2b-node/internal/protocol"
)

// Pure-Go SIP022 (Shadowsocks 2022) Multi-User EIH Server — ZERO sing-shadowsocks!
// Supports:
//   - 2022-blake3-aes-128-gcm (16-byte PSK, TCP + UDP)
//   - 2022-blake3-aes-256-gcm (32-byte PSK, TCP + UDP)
//   - 2022-blake3-chacha20-poly1305 (32-byte PSK, TCP + UDP)

const (
	subkeyContext      = "shadowsocks 2022 session subkey"
	typeClientStream   = 0
	typeServerStream   = 1
	maxTimeDiffSeconds = 30
	maxChunkPayload    = 0x3fff // 16383 bytes per SIP022 spec
	tagSize            = 16
	maxPaddingLen      = 900
)

type cipherKind int

const (
	cipherAES128GCM cipherKind = iota + 1
	cipherAES256GCM
	cipherChaCha20Poly1305
)

type ssUser struct {
	uuid string
	upsk []byte
	hash [16]byte
}

// saltFilter rejects replayed salts within bounded memory.
type saltFilter struct {
	mu      sync.Mutex
	current map[string]struct{}
	prev    map[string]struct{}
	maxSize int
}

func newSaltFilter(maxSize int) *saltFilter {
	return &saltFilter{
		current: make(map[string]struct{}, 4096),
		prev:    make(map[string]struct{}, 4096),
		maxSize: maxSize,
	}
}

func (f *saltFilter) AddIfNew(salt []byte) bool {
	k := string(salt)
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.current[k]; ok {
		return false
	}
	if _, ok := f.prev[k]; ok {
		return false
	}
	if len(f.current) >= f.maxSize {
		f.prev = f.current
		f.current = make(map[string]struct{}, 4096)
	}
	f.current[k] = struct{}{}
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
	var ipskAES cipher.Block
	if kind == cipherAES128GCM || kind == cipherAES256GCM {
		ipskAES, err = aes.NewCipher(ipsk)
		if err != nil {
			return nil, err
		}
	}
	return &Server{
		deps:    deps,
		kind:    kind,
		keySize: keySize,
		ipsk:    ipsk,
		ipskAES: ipskAES,
		salts:   newSaltFilter(65536),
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
		return cipherChaCha20Poly1305, 32, nil
	default:
		return 0, 0, fmt.Errorf("unsupported ss2022 cipher %q (supported: 2022-blake3-aes-128-gcm, 2022-blake3-aes-256-gcm, 2022-blake3-chacha20-poly1305)", name)
	}
}

// DeriveKey decodes either a base64 key of exact keySize or Xboard/xiaoV2b UUID-prefix UTF-8 bytes.
func DeriveKey(secret string, keySize int) ([]byte, error) {
	secret = strings.TrimSpace(secret)
	if secret == "" {
		return nil, errors.New("empty key")
	}
	if dec, err := base64.StdEncoding.DecodeString(secret); err == nil && len(dec) == keySize {
		return dec, nil
	}
	if len(secret) < keySize {
		return nil, fmt.Errorf("key %q shorter than %d bytes", secret, keySize)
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
	case cipherChaCha20Poly1305:
		return chacha20poly1305.New(key)
	default:
		return nil, errors.New("unknown cipher kind")
	}
}

func (s *Server) deriveSubkey(psk, salt []byte) []byte {
	mat := make([]byte, len(psk)+len(salt))
	copy(mat, psk)
	copy(mat[len(psk):], salt)
	out := make([]byte, s.keySize)
	blake3.DeriveKey(out, subkeyContext, mat)
	return out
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

func (s *Server) UpdateConfig(_ *panel.NodeConfigResp) error { return nil }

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
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			continue
		}
		go s.handleTCPConn(ctx, c)
	}
}

func (s *Server) lookupUserByEIH(salt, eih []byte) (*ssUser, error) {
	if s.ipskAES == nil {
		return nil, errors.New("multi-user EIH requires AES-128/256-GCM cipher")
	}
	var dec [16]byte
	s.ipskAES.Decrypt(dec[:], eih)
	var uHash [16]byte
	for i := 0; i < 16; i++ {
		uHash[i] = dec[i] ^ salt[i]
	}
	s.mu.RLock()
	u, ok := s.users[uHash]
	s.mu.RUnlock()
	if !ok {
		return nil, errors.New("unknown ss2022 user")
	}
	return u, nil
}

func (s *Server) handleTCPConn(ctx context.Context, raw net.Conn) {
	defer raw.Close()
	if tc, ok := raw.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}

	hsTimeout := s.deps.HandshakeTimeout
	if hsTimeout <= 0 {
		hsTimeout = 10 * time.Second
	}
	_ = raw.SetReadDeadline(time.Now().Add(hsTimeout))

	// 1. Read client salt (keySize bytes)
	clientSalt := make([]byte, s.keySize)
	if _, err := io.ReadFull(raw, clientSalt); err != nil {
		return
	}
	if !s.salts.AddIfNew(clientSalt) {
		return // replay detected
	}

	// 2. Authenticate user via EIH (for AES-128/256 multi-user) or single-user fallback
	var user *ssUser
	if s.ipskAES != nil {
		var eih [16]byte
		if _, err := io.ReadFull(raw, eih[:]); err != nil {
			return
		}
		u, err := s.lookupUserByEIH(clientSalt, eih[:])
		if err != nil {
			return
		}
		user = u
	} else {
		// ChaCha20-Poly1305 SIP022 is single-user iPSK per spec (no EIH).
		return
	}

	// 3. Derive request AEAD subkey from uPSK + clientSalt
	reqAEAD, err := s.newAEAD(s.deriveSubkey(user.upsk, clientSalt))
	if err != nil {
		return
	}

	var rNonce [12]byte
	// 4. Read Fixed Header (type:1 + timestamp:8 + varLen:2 + tag:16 = 27 bytes)
	encFixed := make([]byte, 11+tagSize)
	if _, err := io.ReadFull(raw, encFixed); err != nil {
		return
	}
	fixed, err := reqAEAD.Open(nil, rNonce[:], encFixed, nil)
	if err != nil || len(fixed) != 11 || fixed[0] != typeClientStream {
		return
	}
	incNonce(&rNonce)
	ts := int64(binary.BigEndian.Uint64(fixed[1:9]))
	if math.Abs(float64(time.Now().Unix()-ts)) > maxTimeDiffSeconds {
		return
	}
	varLen := int(binary.BigEndian.Uint16(fixed[9:11]))
	if varLen < 4 || varLen > maxChunkPayload {
		return
	}

	// 5. Read Variable Header: [ATYP+ADDR+PORT] [padLen:2] [padding] [initialPayload]
	encVar := make([]byte, varLen+tagSize)
	if _, err := io.ReadFull(raw, encVar); err != nil {
		return
	}
	varPlain, err := reqAEAD.Open(nil, rNonce[:], encVar, nil)
	if err != nil {
		return
	}
	incNonce(&rNonce)
	_ = raw.SetReadDeadline(time.Time{})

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

	// 6. Register connection with per-node limiter (enforces max_conns + device_limit + eviction)
	handle, err := s.deps.Limiter.RegisterConn(user.uuid, raw.RemoteAddr().String(), raw)
	if err != nil {
		return
	}
	defer handle.Release()

	// 7. BT first-packet check on initial payload
	if len(initialPayload) > 0 && s.deps.Dialer.BlockBT && audit.IsPlaintextBT(initialPayload) {
		return
	}

	// 8. Dial target (DNS unlock -> post-DNS SSRF -> TCP connect)
	targetConn, err := s.deps.Dialer.DialTCP(ctx, dstAddr.Host, dstAddr.Port)
	if err != nil {
		return
	}
	defer targetConn.Close()

	if len(initialPayload) > 0 {
		if err := handle.RecordUpload(ctx, len(initialPayload)); err != nil {
			return
		}
		if _, err := targetConn.Write(initialPayload); err != nil {
			return
		}
	}

	// 9. Wrap raw conn in SIP022 AEAD chunk stream conn and relay!
	ssConn := &ss2022StreamConn{
		Conn:       raw,
		readAEAD:   reqAEAD,
		readNonce:  rNonce,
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

// --- SS-2022 Multi-User UDP (SIP022 AES-GCM Separate Header + EIH) ---

type udpSession struct {
	sessionID  uint64
	clientAddr *net.UDPAddr
	user       *ssUser
	handle     *limiter.UserHandle
	remoteConn *net.UDPConn
	aead       cipher.AEAD
	pktID      uint64
	lastActive time.Time
	mu         sync.Mutex
}

func (s *Server) udpServeLoop(ctx context.Context, pc *net.UDPConn) {
	defer s.wg.Done()
	if s.ipskAES == nil {
		return
	}
	var sessions sync.Map // key: clientAddr|sessionID -> *udpSession

	// Periodic idle UDP session GC
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		idle := s.deps.UDPIdleTimeout
		if idle <= 0 {
			idle = 2 * time.Minute
		}
		for {
			select {
			case <-ctx.Done():
				sessions.Range(func(k, v any) bool {
					sess := v.(*udpSession)
					_ = sess.remoteConn.Close()
					sess.handle.ReleaseUDPSession()
					sess.handle.Release()
					sessions.Delete(k)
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
						_ = sess.remoteConn.Close()
						sess.handle.ReleaseUDPSession()
						sess.handle.Release()
						sessions.Delete(k)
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

		// 2. Decrypt EIH with AES-ECB(iPSK) XOR sepHdr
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

		// 3. Decrypt body with AEAD(uPSK_subkey(sessionID), nonce=sepHdr[4:16])
		bodyKey := s.deriveSubkey(user.upsk, sepHdr[:8])
		aead, err := s.newAEAD(bodyKey)
		if err != nil {
			continue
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
		if 11+padLen >= len(body) {
			continue
		}
		addr, consumed, err := protocol.ParseSocks5Addr(body[11+padLen:])
		if err != nil {
			continue
		}
		payload := body[11+padLen+consumed:]
		if s.deps.Dialer.BlockBT && audit.IsPlaintextBT(payload) {
			continue
		}
		dstIP, err := s.deps.Dialer.ResolveAndCheckIP(ctx, addr.Host)
		if err != nil {
			continue
		}

		sessKey := fmt.Sprintf("%s|%d", clientAddr.String(), sessionID)
		var sess *udpSession
		if v, loaded := sessions.Load(sessKey); loaded {
			sess = v.(*udpSession)
			sess.mu.Lock()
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
			}
			sessions.Store(sessKey, sess)
			go s.udpReplyLoop(ctx, pc, sess, &sessions, sessKey)
		}

		if err := sess.handle.RecordUpload(ctx, len(payload)); err == nil {
			_, _ = sess.remoteConn.WriteToUDP(payload, &net.UDPAddr{IP: dstIP, Port: addr.Port})
		}
	}
}

func (s *Server) udpReplyLoop(ctx context.Context, srvPC *net.UDPConn, sess *udpSession, sessions *sync.Map, sessKey string) {
	defer func() {
		_ = sess.remoteConn.Close()
		sess.handle.ReleaseUDPSession()
		sess.handle.Release()
		sessions.Delete(sessKey)
	}()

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

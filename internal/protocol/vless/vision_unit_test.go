package vless

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"xiaov2b-node/internal/audit"
	"xiaov2b-node/internal/limiter"
	"xiaov2b-node/internal/outbound"
	"xiaov2b-node/internal/panel"
)

func TestTLSRecordTracker_BoundariesCoalescedAndSplitHeader(t *testing.T) {
	makeRec := func(typ byte, bodyLen int) []byte {
		b := make([]byte, 5+bodyLen)
		b[0], b[1], b[2] = typ, 0x03, 0x03
		binary.BigEndian.PutUint16(b[3:5], uint16(bodyLen))
		return b
	}

	// 1. Coalesced ServerHello (0x16) + CCS (0x14) + EncryptedExtensions (0x17) -> end MUST be 0 (contains handshake!)
	coalesced := append(makeRec(0x16, 80), makeRec(0x14, 1)...)
	coalesced = append(coalesced, makeRec(0x17, 200)...)
	var tr1 tlsRecordTracker
	if end := tr1.feed(coalesced); end != 0 || tr1.skip != 0 {
		t.Fatalf("expected end=0 skip=0 for coalesced handshake+appdata, got end=%d skip=%d", end, tr1.skip)
	}

	// 2. Complete 0x17 (100B payload = 105B) + trailing partial 0x17 (declares 200B, only 50B arrived)
	rec1 := makeRec(0x17, 100)
	rec2Full := makeRec(0x17, 200)
	combined := append(rec1, rec2Full[:55]...)
	var tr2 tlsRecordTracker
	if end := tr2.feed(combined); end != 105 || tr2.skip != 150 || tr2.typ != 0x17 {
		t.Fatalf("expected end=105 skip=150 typ=0x17, got end=%d skip=%d typ=0x%02x", end, tr2.skip, tr2.typ)
	}

	// 3. Split RIGHT INSIDE the 5-byte TLS record header (P1-6 regression!)
	full := makeRec(0x17, 64)
	var tr3 tlsRecordTracker
	if end := tr3.feed(full[:2]); end != 0 || tr3.hdrCarryLen != 2 {
		t.Fatalf("expected end=0 hdrCarryLen=2 on 2-byte split, got end=%d carry=%d", end, tr3.hdrCarryLen)
	}
	if end := tr3.feed(full[2:]); end != len(full)-2 || tr3.skip != 0 {
		t.Fatalf("expected complete record after header carry completion, got end=%d skip=%d", end, tr3.skip)
	}
}

func TestParseVLESSAddonsFlow_UvarintOverflowNoPanic(t *testing.T) {
	// P0-1 regression: wireType=2 (tag 0x0a) followed by math.MaxUint64 uvarint MUST NOT panic!
	malicious := []byte{0x0a, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01, 'A', 'B'}
	if got := parseVLESSAddonsFlow(malicious); got != "" {
		t.Fatalf("expected empty flow on overflow uvarint, got %q", got)
	}
	// Another bit-63-set uvarint: 0x80..0x80 0x01 (1<<63)
	malicious2 := []byte{0x0a, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01}
	if got := parseVLESSAddonsFlow(malicious2); got != "" {
		t.Fatalf("expected empty flow on int64 min overflow uvarint, got %q", got)
	}
	// Valid flow must still parse cleanly
	flow := "xtls-rprx-vision"
	valid := append([]byte{0x0a, byte(len(flow))}, []byte(flow)...)
	if got := parseVLESSAddonsFlow(valid); got != flow {
		t.Fatalf("expected %q, got %q", flow, got)
	}
}

func TestTLSFilter_TLS13_CipherExclusion_And_TLS12(t *testing.T) {
	buildServerHello := func(cipher uint16, tls13 bool) []byte {
		var sh bytes.Buffer
		sh.Write([]byte{0x16, 0x03, 0x03, 0x00, 0x00}) // TLS record hdr
		sh.Write([]byte{0x02, 0x00, 0x00, 0x00})       // ServerHello hdr
		sh.Write([]byte{0x03, 0x03})                   // legacy version
		sh.Write(make([]byte, 32))                     // random
		sh.WriteByte(32)                               // session_id len
		sh.Write(make([]byte, 32))                     // session_id
		sh.WriteByte(byte(cipher >> 8))
		sh.WriteByte(byte(cipher))
		sh.WriteByte(0x00) // compression
		if tls13 {
			sh.Write([]byte{0x00, 0x06})
			sh.Write(tls13SupportedVerExt)
		} else {
			sh.Write([]byte{0x00, 0x00})
		}
		out := sh.Bytes()
		binary.BigEndian.PutUint16(out[3:5], uint16(len(out)-5))
		return out
	}

	// TLS 1.3 with TLS_AES_128_GCM_SHA256 (0x1301) -> enableXTLS=true
	f1 := newTLSFilter()
	f1.inspect(buildServerHello(0x1301, true))
	if !f1.isTLS || !f1.isTLS12orAbove || !f1.enableXTLS {
		t.Fatalf("expected TLS 1.3 0x1301 to enable XTLS, got %+v", f1)
	}

	// TLS 1.3 with TLS_AES_128_CCM_8_SHA256 (0x1305) -> MUST NOT enable XTLS!
	f2 := newTLSFilter()
	f2.inspect(buildServerHello(0x1305, true))
	if f2.enableXTLS {
		t.Fatalf("expected 0x1305 CCM_8 to NOT enable XTLS")
	}

	// TLS 1.2 -> isTLS12orAbove=true, enableXTLS=false
	f3 := newTLSFilter()
	f3.inspect(buildServerHello(0xc02f, false))
	if !f3.isTLS12orAbove || f3.enableXTLS {
		t.Fatalf("expected TLS 1.2 to disable XTLS, got %+v", f3)
	}
}

func TestVisionReshapeAndMaxBlockSize8192(t *testing.T) {
	var uuid [16]byte
	big := bytes.Repeat([]byte("A"), 32*1024)
	pieces := reshapeVisionChunks(big)
	if len(pieces) < 4 {
		t.Fatalf("expected >=4 pieces for 32KB, got %d", len(pieces))
	}
	for i, p := range pieces {
		framed := encodeVisionPacket(p, uuid, false, i == 0, visionCmdContinue, true)
		if len(framed) > visionMaxBlockSize {
			t.Fatalf("piece %d exceeded max Vision block size 8192: got %d bytes", i, len(framed))
		}
	}
}

// M-9: TLS 1.3 ServerHello with session_id_len == 0 MUST still be recognized!
func TestM9_TLSFilterServerHelloZeroSessionID(t *testing.T) {
	var sh bytes.Buffer
	sh.Write([]byte{0x16, 0x03, 0x03, 0x00, 0x00}) // TLS record hdr
	sh.Write([]byte{0x02, 0x00, 0x00, 0x00})       // ServerHello hdr
	sh.Write([]byte{0x03, 0x03})                   // legacy version
	sh.Write(make([]byte, 32))                     // random
	sh.WriteByte(0)                                // session_id_len == 0!
	sh.Write([]byte{0x13, 0x01})                   // TLS_AES_128_GCM_SHA256
	sh.WriteByte(0x00)                             // compression
	sh.Write([]byte{0x00, 0x06})                   // extensions len
	sh.Write(tls13SupportedVerExt)                 // supported_versions TLS 1.3
	out := sh.Bytes()
	binary.BigEndian.PutUint16(out[3:5], uint16(len(out)-5))

	f := newTLSFilter()
	f.inspect(out)
	if !f.isTLS || !f.isTLS12orAbove || !f.enableXTLS {
		t.Fatalf("M-9 REGRESSION: sidLen==0 TLS 1.3 ServerHello failed detection: %+v", f)
	}
}

// CR-4: buildRealityConfig MUST eagerly block panel-sourced private/metadata dest BEFORE DetectPostHandshakeRecordsLens!
func TestCR4_BuildRealityConfigBlocksPanelPrivateDest(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	panelCfg := &panel.NodeConfigResp{
		TLSSettings: &panel.TLSSettings{
			Dest:       panel.FlexString("169.254.169.254:80"),
			ServerName: panel.FlexString("metadata.internal"),
			PrivateKey: panel.FlexString(base64.RawURLEncoding.EncodeToString(priv.Bytes())),
			ShortID:    panel.FlexString("a1b2c3d4"),
		},
	}
	dialer := &outbound.Dialer{IPFilter: audit.NewIPFilter(true)}
	if _, err := buildRealityConfig(nil, panelCfg, dialer); err == nil {
		t.Fatalf("CR-4 REGRESSION: panel-sourced metadata dest 169.254.169.254:80 MUST be rejected eagerly!")
	}
}

// H-11: Vision MUST bill ALL padLen>0 even when contentLen==1, and MUST reject padLen > visionMaxPadLen (16384)!
func TestH11_VisionPaddingBillingAndMaxPadCap(t *testing.T) {
	lim := limiter.NewManager(limiter.Options{MaxConns: 16, MaxConnsPerUser: 16})
	lim.SyncUsers([]limiter.UserSpec{{ID: 77, UUID: "77777777-1111-2222-3333-444444444444"}})
	id16, _ := ParseUUID16("77777777-1111-2222-3333-444444444444")

	// 1. contentLen=1 with padLen=2000 MUST bill all 2000 padding bytes inside visionStreamConn.Read (H-11)!
	c1, s1 := net.Pipe()
	h1, err := lim.RegisterConn("77777777-1111-2222-3333-444444444444", "198.51.100.1:1000", s1)
	if err != nil {
		t.Fatal(err)
	}
	vs1 := newVisionStreamConn(context.Background(), s1, s1, id16, h1)

	go func() {
		var pkt bytes.Buffer
		pkt.Write(id16[:])
		pkt.WriteByte(visionCmdEnd)
		pkt.Write([]byte{0x00, 0x01}) // contentLen = 1
		pkt.Write([]byte{0x07, 0xd0}) // padLen = 2000
		pkt.WriteByte('X')
		pkt.Write(bytes.Repeat([]byte{0}, 2000))
		_, _ = c1.Write(pkt.Bytes())
		_ = c1.Close()
	}()

	buf := make([]byte, 16)
	n, err := vs1.Read(buf)
	h1.Release()
	_ = s1.Close()
	if err != nil || n != 1 || buf[0] != 'X' {
		t.Fatalf("expected 1-byte content 'X', got n=%d err=%v", n, err)
	}
	drained := lim.DrainTraffic()
	if up := drained[77][0]; up < 2000 {
		t.Fatalf("H-11 REGRESSION: contentLen=1 + padLen=2000 billed only %d padding upload bytes (expected >=2000)!", up)
	}

	// 2. Oversized padLen=20000 (> visionMaxPadLen=16384) MUST be rejected!
	c2, s2 := net.Pipe()
	h2, err := lim.RegisterConn("77777777-1111-2222-3333-444444444444", "198.51.100.1:1001", s2)
	if err != nil {
		t.Fatal(err)
	}
	vs2 := newVisionStreamConn(context.Background(), s2, s2, id16, h2)
	go func() {
		var pkt bytes.Buffer
		pkt.Write(id16[:])
		pkt.WriteByte(visionCmdContinue)
		pkt.Write([]byte{0x00, 0x01}) // contentLen = 1
		pkt.Write([]byte{0x4e, 0x20}) // padLen = 20000 (> 16384!)
		pkt.WriteByte('Y')
		_, _ = c2.Write(pkt.Bytes())
		_ = c2.Close()
	}()
	if _, err := vs2.Read(buf); err == nil {
		t.Fatalf("H-11 REGRESSION: padLen=20000 (>16384) MUST be rejected!")
	}
	h2.Release()
	_ = s2.Close()
}

// H-2: directStreamHalf with idleTimeout == 0 MUST clear stale write deadlines so idle long connections survive!
func TestH2_DirectStreamHalfZeroIdleTimeoutClearsDeadlines(t *testing.T) {
	lim := limiter.NewManager(limiter.Options{MaxConns: 16, MaxConnsPerUser: 16})
	lim.SyncUsers([]limiter.UserSpec{{ID: 88, UUID: "88888888-1111-2222-3333-444444444444"}})

	srcC, srcS := net.Pipe()
	dstC, dstS := net.Pipe()
	defer srcC.Close()
	defer dstC.Close()

	h, err := lim.RegisterConn("88888888-1111-2222-3333-444444444444", "198.51.100.1:2000", srcS)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Release()

	// Pre-set an already-expired write deadline on dstS to prove directStreamHalf clears it when idleTimeout == 0!
	_ = dstS.SetWriteDeadline(time.Now().Add(-time.Second))

	done := make(chan error, 1)
	go func() {
		defer dstS.Close()
		done <- directStreamHalf(context.Background(), dstS, srcS, h, true, 0, nil)
	}()

	go func() {
		time.Sleep(30 * time.Millisecond)
		_, _ = srcC.Write([]byte("after-idle"))
		_ = srcC.Close()
	}()

	got, err := io.ReadAll(dstC)
	if err != nil || string(got) != "after-idle" {
		t.Fatalf("H-2 REGRESSION: directStreamHalf(idleTimeout=0) failed: got=%q err=%v", string(got), err)
	}
	if rErr := <-done; rErr != nil && rErr != io.EOF {
		t.Fatalf("directStreamHalf returned unexpected error: %v", rErr)
	}
}

// H-2 & M-5: visionStreamConn handles <21B unpadded first packets immediately, poisons cleanly
// on mid-block read timeout so XUDP cannot desync framing, and vlessStdConn.CloseWrite flushes [0x00,0x00]!
func TestH2AndM5_VisionStreamConnUnpaddedShortAndMidBlockTimeout(t *testing.T) {
	id16, _ := ParseUUID16("77777777-1111-2222-3333-444444444444")

	// 1. M-5: <21B unpadded first packet MUST return immediately without deadlocking for 21 bytes!
	c1, s1 := net.Pipe()
	defer c1.Close()
	defer s1.Close()
	vs1 := newVisionStreamConn(context.Background(), s1, s1, id16, nil)
	go func() {
		_, _ = c1.Write([]byte("short"))
	}()
	_ = s1.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	buf := make([]byte, 16)
	n, err := vs1.Read(buf)
	if err != nil || string(buf[:n]) != "short" {
		t.Fatalf("M-5 REGRESSION: <21B unpadded packet failed: n=%d got=%q err=%v", n, string(buf[:n]), err)
	}

	// 2. H-2: Timeout mid-Vision-block MUST set IsCleanBlockBoundary()=false and prevent corrupted continuation!
	c2, s2 := net.Pipe()
	defer c2.Close()
	defer s2.Close()
	vs2 := newVisionStreamConn(context.Background(), s2, s2, id16, nil)
	go func() {
		// Send UUID + Vision header declaring contentLen=100, then ONLY 5 bytes -> forces mid-block timeout!
		var partial bytes.Buffer
		partial.Write(id16[:])
		partial.WriteByte(visionCmdContinue)
		partial.Write([]byte{0x00, 0x64}) // contentLen = 100
		partial.Write([]byte{0x00, 0x00}) // padLen = 0
		partial.Write([]byte("12345"))
		_, _ = c2.Write(partial.Bytes())
	}()
	_ = s2.SetReadDeadline(time.Now().Add(80 * time.Millisecond))
	if _, err := vs2.Read(buf); err == nil {
		t.Fatalf("expected timeout error on incomplete Vision block")
	}
	if vs2.IsCleanBlockBoundary() {
		t.Fatalf("H-2 REGRESSION: mid-block timeout MUST mark visionStreamConn boundary dirty!")
	}
	_ = s2.SetReadDeadline(time.Time{})
	if _, err := vs2.Read(buf); err != io.ErrUnexpectedEOF {
		t.Fatalf("H-2 REGRESSION: subsequent Read on poisoned visionStreamConn must return io.ErrUnexpectedEOF, got %v", err)
	}

	// 3. M-5: vlessStdConn.CloseWrite() MUST flush [0x00, 0x00] when no payload was written yet!
	c3, s3 := net.Pipe()
	defer c3.Close()
	vc := &vlessStdConn{Conn: s3}
	go func() {
		_ = vc.CloseWrite()
		_ = s3.Close()
	}()
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(c3, hdr); err != nil || hdr[0] != 0 || hdr[1] != 0 {
		t.Fatalf("M-5 REGRESSION: vlessStdConn.CloseWrite did not flush [0x00,0x00]: hdr=%x err=%v", hdr, err)
	}
}

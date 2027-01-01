package anytls

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"sync"
	"testing"
	"time"

	"xiaov2b-node/internal/audit"
	"xiaov2b-node/internal/limiter"
	"xiaov2b-node/internal/outbound"
	"xiaov2b-node/internal/protocol"
)

type writeCountingConn struct {
	net.Conn
	writes [][]byte
}

func (c *writeCountingConn) Write(p []byte) (int, error) {
	cp := append([]byte(nil), p...)
	c.writes = append(c.writes, cp)
	return len(p), nil
}
func (c *writeCountingConn) SetWriteDeadline(_ time.Time) error { return nil }

// P0-5: writeFrame MUST coalesce [7B hdr || payload] into a SINGLE Write() call (no 7-byte TLS record fingerprint!).
func TestWriteFrameCoalescesSingleWrite(t *testing.T) {
	wc := &writeCountingConn{}
	var mu sync.Mutex
	payload := []byte("hello-anytls-coalesced")
	if err := writeFrame(wc, &mu, cmdPSH, 42, payload); err != nil {
		t.Fatal(err)
	}
	if len(wc.writes) != 1 {
		t.Fatalf("expected exactly 1 coalesced Write call, got %d", len(wc.writes))
	}
	if len(wc.writes[0]) != 7+len(payload) {
		t.Fatalf("expected %d bytes in single write, got %d", 7+len(payload), len(wc.writes[0]))
	}
}

// P0-5: Fast HTTP/1.1 & HTTP/2 probe detector avoids 10s Peek(34) cliff.
func TestLooksLikeHTTPOrH2(t *testing.T) {
	for _, probe := range []string{
		"GET / HTTP/1.1\r\n\r\n",
		"POST /api HTTP/1.1\r\n",
		"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
		"HEAD / HTTP/1.1\r\n",
	} {
		if !looksLikeHTTPOrH2([]byte(probe)) {
			t.Fatalf("expected %q to trigger instant HTTP/H2 fallback", probe)
		}
	}
	if looksLikeHTTPOrH2([]byte{0xde, 0xad, 0xbe, 0xef, 0x01, 0x02}) {
		t.Fatalf("random sha256 bytes should not match HTTP/H2")
	}
}

// P0-4: UoT v2 wire codec uses ATYP 0x00=IPv4, 0x01=IPv6, 0x02=Domain (NOT RFC 1928!).
func TestUoTV2AddrCodec(t *testing.T) {
	v4 := EncodeUoTV2Addr(&net.UDPAddr{IP: net.ParseIP("8.8.8.8"), Port: 53})
	if len(v4) != 7 || v4[0] != 0x00 {
		t.Fatalf("expected UoT v2 IPv4 atyp 0x00 (len 7), got %x", v4)
	}
	a4, err := ReadUoTV2Addr(bytes.NewReader(v4))
	if err != nil || a4.Host != "8.8.8.8" || a4.Port != 53 {
		t.Fatalf("ReadUoTV2Addr IPv4 mismatch: %+v err=%v", a4, err)
	}

	v6 := EncodeUoTV2Addr(&net.UDPAddr{IP: net.ParseIP("2001:4860:4860::8888"), Port: 443})
	if len(v6) != 19 || v6[0] != 0x01 {
		t.Fatalf("expected UoT v2 IPv6 atyp 0x01 (len 19), got %x", v6)
	}
	a6, err := ReadUoTV2Addr(bytes.NewReader(v6))
	if err != nil || a6.Port != 443 {
		t.Fatalf("ReadUoTV2Addr IPv6 mismatch: %+v err=%v", a6, err)
	}

	// Domain ATYP = 0x02
	domWire := append([]byte{0x02, 11}, []byte("example.com")...)
	domWire = append(domWire, 0x01, 0xbb) // 443
	ad, err := ReadUoTV2Addr(bytes.NewReader(domWire))
	if err != nil || ad.Host != "example.com" || ad.Port != 443 {
		t.Fatalf("ReadUoTV2Addr Domain mismatch: %+v err=%v", ad, err)
	}
}

// CR-3: Byte-budgeted stream queue distinguishes CloseEOF() (drain + io.EOF) vs Abort(err) (immediate non-EOF error),
// allows large bursts up to streamQueueMaxBytes without killing healthy uploads, and honors ReadDeadline!
func TestAnytlsStreamBoundedQueueAndDeadline(t *testing.T) {
	st := newAnytlsStream()
	// Verify ReadDeadline unblocks stalled handshake Read
	_ = st.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
	buf := make([]byte, 8)
	_, err := st.Read(buf)
	if err == nil {
		t.Fatalf("expected deadline timeout error on stalled stream Read")
	}
	_ = st.SetReadDeadline(time.Time{})

	// 1. CloseEOF drains queued bytes first and then returns io.EOF (normal cmdFIN).
	stEOF := newAnytlsStream()
	if !stEOF.Push([]byte("hello")) {
		t.Fatalf("push within budget failed")
	}
	stEOF.CloseEOF()
	got, err := io.ReadAll(stEOF)
	if err != nil || string(got) != "hello" {
		t.Fatalf("CloseEOF should drain 'hello' then EOF, got %q err=%v", string(got), err)
	}

	// 2. Abort(err) discards residual bytes and returns non-EOF error immediately (never silently triggers CloseWrite!).
	stAbort := newAnytlsStream()
	if !stAbort.Push([]byte("partial-data")) {
		t.Fatalf("push failed")
	}
	stAbort.Abort(errors.New("stream queue overflow"))
	n, err := stAbort.Read(buf)
	if n != 0 || err == nil || errors.Is(err, io.EOF) {
		t.Fatalf("Abort must return non-EOF error immediately with 0 bytes, got n=%d err=%v", n, err)
	}

	// 3. Burst > 32 small chunks succeeds cleanly (CR-3: no premature kill on 33rd frame!).
	stBurst := newAnytlsStream()
	for i := 0; i < 64; i++ {
		if !stBurst.Push([]byte("chunk-ok")) {
			t.Fatalf("push %d within 1 MiB / 256 chunk budget should succeed", i)
		}
	}
	stBurst.CloseEOF()
	all, err := io.ReadAll(stBurst)
	if err != nil || len(all) != 64*8 {
		t.Fatalf("expected all 64 chunks drained cleanly, got len=%d err=%v", len(all), err)
	}

	// 4. Exceeding streamQueueMaxBytes without reader MUST abort with non-EOF error (NOT io.EOF!).
	stOver := newAnytlsStream()
	bigChunk := bytes.Repeat([]byte("A"), 32*1024)
	overflowed := false
	for i := 0; i < 64; i++ {
		if !stOver.Push(bigChunk) {
			overflowed = true
			break
		}
	}
	if !overflowed {
		t.Fatalf("expected pushing >1MiB without reader to overflow")
	}
	if _, err := stOver.Read(buf); err == nil || errors.Is(err, io.EOF) {
		t.Fatalf("overflowed stream MUST return non-EOF abort error (never io.EOF!), got %v", err)
	}

	// 5. M-2: SetOnAbort triggers callback immediately when Abort fires (unblocks stalled targetConn.Write)!
	stCb := newAnytlsStream()
	aborted := false
	stCb.SetOnAbort(func() { aborted = true })
	stCb.Abort(errors.New("evicted"))
	if !aborted {
		t.Fatalf("M-2: expected SetOnAbort callback to execute immediately on Abort")
	}
}

// CR-3: When upstream target sends data and immediately closes TCP (e.g. HTTP/1.0 Connection: close),
// handleStream MUST emit cmdFIN immediately (<1s) instead of hanging for TCPIdleTimeout (5 minutes)!
func TestCR3_TargetEarlyCloseEmitsFINImmediately(t *testing.T) {
	// Target writes one short HTTP response and immediately closes its connection.
	tgtLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tgtLn.Close()
	go func() {
		for {
			c, err := tgtLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = conn.Write([]byte("HTTP/1.0 200 OK\r\n\r\nbye"))
			}(c)
		}
	}()
	tgtAddr := tgtLn.Addr().(*net.TCPAddr)

	lim := limiter.NewManager(limiter.Options{MaxConns: 32, MaxConnsPerUser: 16})
	lim.SyncUsers([]limiter.UserSpec{{ID: 1, UUID: "u-cr3"}})
	ipf := audit.NewIPFilter(true)
	ipf.AllowLoopback = true

	srv := New(protocol.Deps{
		Limiter:          lim,
		Dialer:           &outbound.Dialer{IPFilter: ipf, BlockBT: true, Sniff: true, DialTimeout: 3 * time.Second},
		Logger:           slog.New(slog.NewTextHandler(io.Discard, nil)),
		HandshakeTimeout: 3 * time.Second,
		TCPIdleTimeout:   5 * time.Minute, // intentionally huge to catch 5m hang regression!
	})

	sessClient, sessServer := net.Pipe()
	defer sessClient.Close()
	defer sessServer.Close()

	st := newAnytlsStream()
	// Push target Socks5 address (client intentionally does NOT send cmdFIN!)
	var dstWire bytes.Buffer
	dstWire.WriteByte(0x01)
	dstWire.Write(tgtAddr.IP.To4())
	dstWire.WriteByte(byte(tgtAddr.Port >> 8))
	dstWire.WriteByte(byte(tgtAddr.Port))
	st.Push(dstWire.Bytes())

	var writeMu, streamsMu sync.Mutex
	streams := map[uint32]*anytlsStream{7: st}
	h, err := lim.RegisterConn("u-cr3", "198.51.100.1:1000", st)
	if err != nil {
		t.Fatal(err)
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		srv.handleStream(context.Background(), sessServer, &writeMu, 7, st, &streamsMu, streams, h, 2)
	}()

	// Read frames from sessClient until we see cmdFIN (3) — MUST arrive immediately (<1s)!
	_ = sessClient.SetReadDeadline(time.Now().Add(2 * time.Second))
	gotData := false
	gotFIN := false
	start := time.Now()
	for !gotFIN {
		var hdr [7]byte
		if _, err := io.ReadFull(sessClient, hdr[:]); err != nil {
			t.Fatalf("CR-3 REGRESSION: failed reading cmdFIN after target close: %v", err)
		}
		cmd := hdr[0]
		dLen := int(binary.BigEndian.Uint16(hdr[5:7]))
		var data []byte
		if dLen > 0 {
			data = make([]byte, dLen)
			if _, err := io.ReadFull(sessClient, data); err != nil {
				t.Fatal(err)
			}
		}
		if cmd == cmdPSH && bytes.Contains(data, []byte("bye")) {
			gotData = true
		}
		if cmd == cmdFIN {
			gotFIN = true
		}
	}
	if !gotData || time.Since(start) > time.Second {
		t.Fatalf("CR-3 REGRESSION: gotData=%v elapsed=%v (expected immediate cmdFIN)", gotData, time.Since(start))
	}
	// Stream goroutine MUST also unwind within grace window (<= 3s), NEVER 5 minutes!
	select {
	case <-done:
	case <-time.After(4 * time.Second):
		t.Fatalf("CR-3 REGRESSION: handleStream leaked goroutine after target close!")
	}
}

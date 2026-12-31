package anytls

import (
	"bytes"
	"net"
	"sync"
	"testing"
	"time"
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

// P0-4: Bounded async stream queue closes stalled stream cleanly without blocking sender & honors ReadDeadline!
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

	// Pushing > streamQueueCap chunks without reading MUST NOT block, and must tear down the stalled stream!
	for i := 0; i < streamQueueCap; i++ {
		if !st.Push([]byte("x")) {
			t.Fatalf("push %d within cap should succeed", i)
		}
	}
	if st.Push([]byte("overflow")) {
		t.Fatalf("push beyond streamQueueCap should fail and close stalled stream instead of deadlocking session")
	}
}

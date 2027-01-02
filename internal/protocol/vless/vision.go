package vless

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"reflect"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/xtls/reality"

	"xiaov2b-node/internal/audit"
	"xiaov2b-node/internal/limiter"
	"xiaov2b-node/internal/outbound"
)

// xtls-rprx-vision constants aligned with official XTLS/Xray-core & MetaCubeX/mihomo.
const (
	visionCmdContinue uint8 = 0x00
	visionCmdEnd      uint8 = 0x01
	visionCmdDirect   uint8 = 0x02

	visionMaxBlockSize        = 8192
	visionHeaderMaxLen        = 21 // 16B UUID + 1B cmd + 2B contentLen + 2B padLen
	visionMaxContent          = visionMaxBlockSize - visionHeaderMaxLen
	visionSpliceChunk         = 128 * 1024
	visionMaxZeroContentPacks = 16
	visionMaxPadLen           = 16384 // reject abusive 65535B padding blocks (H-11)
	visionMaxPaddedBlocks     = 64    // cap total padded blocks per connection (H-11)
)

var (
	tls13SupportedVerExt = []byte{0x00, 0x2b, 0x00, 0x02, 0x03, 0x04}
	tlsAppDataPrefix     = []byte{0x17, 0x03, 0x03}
	bytesReaderType      = reflect.TypeOf(bytes.Reader{})
	bytesBufferType      = reflect.TypeOf(bytes.Buffer{})
	bytesBufferPtrType   = reflect.TypeOf((*bytes.Buffer)(nil))
)

func unwrapRawConn(c net.Conn) net.Conn {
	for {
		if u, ok := c.(interface{ NetConn() net.Conn }); ok {
			next := u.NetConn()
			if next == nil || next == c {
				return c
			}
			c = next
			continue
		}
		return c
	}
}

// drainTLSConnBuffers safely extracts any buffered unread bytes from *reality.Conn or *tls.Conn
// across Go <=1.26 (rawInput bytes.Buffer) and Go 1.27+ (rawInput *bytes.Buffer + smallInput *bytes.Buffer).
// Strictly validates reflect.Type before any unsafe pointer conversion.
func drainTLSConnBuffers(c net.Conn) ([]byte, net.Conn) {
	raw := unwrapRawConn(c)
	switch c.(type) {
	case *reality.Conn, *tls.Conn:
	default:
		return nil, raw
	}

	v := reflect.ValueOf(c).Elem()
	var out []byte

	if f := v.FieldByName("input"); f.IsValid() && f.CanAddr() && f.Type() == bytesReaderType {
		r := (*bytes.Reader)(unsafe.Pointer(f.UnsafeAddr()))
		if r.Len() > 0 {
			if b, err := io.ReadAll(r); err == nil {
				out = append(out, b...)
			}
		}
	}
	drainField := func(name string) {
		f := v.FieldByName(name)
		if !f.IsValid() || !f.CanAddr() {
			return
		}
		switch f.Type() {
		case bytesBufferPtrType:
			ptr := *(**bytes.Buffer)(unsafe.Pointer(f.UnsafeAddr()))
			if ptr != nil && ptr.Len() > 0 {
				out = append(out, ptr.Next(ptr.Len())...)
			}
		case bytesBufferType:
			buf := (*bytes.Buffer)(unsafe.Pointer(f.UnsafeAddr()))
			if buf.Len() > 0 {
				out = append(out, buf.Next(buf.Len())...)
			}
		}
	}
	drainField("rawInput")
	drainField("smallInput")
	return out, raw
}

// tlsFilter tracks inner TLS 1.3 ServerHello detection matching Xray-core XtlsFilterTls & Mihomo FilterTLS.
type tlsFilter struct {
	packetsLeft          int
	isTLS                bool
	isTLS12orAbove       bool
	enableXTLS           bool
	cipher               uint16
	remainingServerHello int
}

func newTLSFilter() *tlsFilter {
	return &tlsFilter{packetsLeft: 8}
}

func (f *tlsFilter) inspect(buf []byte) {
	if f.packetsLeft <= 0 || len(buf) == 0 {
		return
	}
	f.packetsLeft--

	if len(buf) >= 6 {
		// ServerHello: 0x16 0x03 0x03 <len:2> 0x02
		if buf[0] == 0x16 && buf[1] == 0x03 && buf[2] == 0x03 {
			f.isTLS = true
			if buf[5] == 0x02 {
				f.remainingServerHello = (int(buf[3])<<8 | int(buf[4])) + 5
				f.isTLS12orAbove = true
				// Support sidLen == 0 ServerHello (min 46 bytes up to cipher suite, M-9).
				if len(buf) >= 44 && f.remainingServerHello >= 46 {
					sidLen := int(buf[43])
					cOff := 43 + sidLen + 1
					if cOff+2 <= len(buf) {
						f.cipher = binary.BigEndian.Uint16(buf[cOff : cOff+2])
					}
				}
			}
		} else if buf[0] == 0x16 && buf[1] == 0x03 && buf[5] == 0x01 {
			// ClientHello
			f.isTLS = true
		}
	}

	if f.remainingServerHello > 0 {
		end := f.remainingServerHello
		if end > len(buf) {
			end = len(buf)
		}
		f.remainingServerHello -= end
		if bytes.Contains(buf[:end], tls13SupportedVerExt) {
			// TLS 1.3 confirmed; exclude TLS_AES_128_CCM_8_SHA256 (0x1305) per Xray-core / Mihomo spec!
			switch f.cipher {
			case 0x1301, 0x1302, 0x1303, 0x1304:
				f.enableXTLS = true
			}
			f.packetsLeft = 0
			return
		}
		if f.remainingServerHello <= 0 {
			// Finished ServerHello without TLS 1.3 supported_versions -> TLS 1.2
			f.packetsLeft = 0
			return
		}
	}
}

// tlsRecordTracker tracks inner TLS record boundaries cleanly across arbitrary TCP chunk splits,
// including chunks split inside the 5-byte TLS record header.
type tlsRecordTracker struct {
	skip        int
	typ         byte
	hdrCarry    [5]byte
	hdrCarryLen int
}

// feed advances the tracker over chunk and returns the offset inside chunk immediately after the
// last complete 0x17 Application Data record (0 if none, or if chunk contains/finishes a 0x16 Handshake record).
func (t *tlsRecordTracker) feed(chunk []byte) int {
	if len(chunk) == 0 {
		return 0
	}
	i := 0
	end := 0
	handshake := false

	// First finish any carried 1..4 byte partial TLS record header from the previous chunk.
	if t.hdrCarryLen > 0 {
		need := 5 - t.hdrCarryLen
		if len(chunk) < need {
			copy(t.hdrCarry[t.hdrCarryLen:], chunk)
			t.hdrCarryLen += len(chunk)
			return 0
		}
		copy(t.hdrCarry[t.hdrCarryLen:], chunk[:need])
		t.hdrCarryLen = 0
		typ := t.hdrCarry[0]
		if typ < 0x14 || typ > 0x17 || t.hdrCarry[1] != 0x03 {
			t.skip = 0
			t.typ = 0
			return 0
		}
		recLen := int(t.hdrCarry[3])<<8 | int(t.hdrCarry[4])
		t.typ = typ
		handshake = typ == 0x16
		next := need + recLen
		if next <= len(chunk) {
			if typ == 0x17 {
				end = next
			}
			i = next
		} else {
			t.skip = next - len(chunk)
			return 0
		}
	} else if t.skip > 0 {
		handshake = t.typ == 0x16
		if t.skip > len(chunk) {
			t.skip -= len(chunk)
			return 0
		}
		i = t.skip
		t.skip = 0
		if t.typ == 0x17 {
			end = i
		}
	}

	for i+5 <= len(chunk) {
		typ := chunk[i]
		if typ < 0x14 || typ > 0x17 || chunk[i+1] != 0x03 {
			t.skip = 0
			t.typ = 0
			return 0
		}
		handshake = handshake || typ == 0x16
		recLen := int(chunk[i+3])<<8 | int(chunk[i+4])
		next := i + 5 + recLen
		if next > len(chunk) {
			t.skip = next - len(chunk)
			t.typ = typ
			if handshake {
				return 0
			}
			return end
		}
		if typ == 0x17 {
			end = next
		}
		t.typ = typ
		i = next
	}

	// Preserve 1..4 trailing bytes of a split 5-byte TLS record header for the next chunk!
	if i < len(chunk) {
		t.hdrCarryLen = copy(t.hdrCarry[:], chunk[i:])
	}
	if handshake {
		return 0
	}
	return end
}

// reshapeVisionChunks splits data into sub-slices <= visionMaxContent (8171 bytes),
// preferring to split right before a 0x17 0x03 0x03 record boundary (matching Xray-core ReshapeMultiBuffer).
func reshapeVisionChunks(data []byte) [][]byte {
	if len(data) <= visionMaxContent {
		return [][]byte{data}
	}
	var out [][]byte
	for len(data) > visionMaxContent {
		cut := bytes.LastIndex(data[:visionMaxContent], tlsAppDataPrefix)
		if cut < visionHeaderMaxLen {
			cut = visionMaxBlockSize / 2
		}
		out = append(out, data[:cut])
		data = data[cut:]
	}
	if len(data) > 0 {
		out = append(out, data)
	}
	return out
}

// visionRelay executes the server-side xtls-rprx-vision state machine over a REALITY/TLS connection.
//
// Aligned with official XTLS/Xray-core & MetaCubeX/mihomo:
//   - Independent half-duplex switching (zero deadlock under any TCP coalescing)
//   - Strict XtlsFilterTls + tlsRecordEnd boundary alignment + <=8192 byte Vision block cap
//   - Suppresses outer TLS close_notify once EITHER direction enters Direct Raw TCP (zero bad record MAC!)
//   - Dynamic HasSpeedLimit() re-check per 128 KiB chunk (seamless Linux splice(2) <-> rate-limit switching!)
func visionRelay(
	ctx context.Context,
	clientTLS net.Conn,
	clientBufReader io.Reader,
	targetConn net.Conn,
	userUUID [16]byte,
	handle *limiter.UserHandle,
	dialer *outbound.Dialer,
	idleTimeout time.Duration,
) {
	rawClient := unwrapRawConn(clientTLS)
	var (
		c2sDirect atomic.Bool // once either direction is direct, NEVER call clientTLS.Close()!
		s2cDirect atomic.Bool
		abortOnce sync.Once
		wg        sync.WaitGroup
	)
	anyDirect := func() bool {
		return c2sDirect.Load() || s2cDirect.Load()
	}
	abortBoth := func() {
		abortOnce.Do(func() {
			if anyDirect() {
				// CRITICAL: never send outer TLS close_notify alert into a direct raw stream!
				_ = rawClient.Close()
			} else {
				_ = clientTLS.Close()
			}
			_ = targetConn.Close()
		})
	}
	writeTimeout := idleTimeout
	if writeTimeout <= 0 {
		writeTimeout = 60 * time.Second
	}

	// Share bidirectional last-activity timestamp so one-way downloads/uploads (e.g. continuous
	// download with silent uplink) are NEVER killed by idleTimeout while genuine bidirectional
	// idle still closes promptly (#3)!
	var lastActivity atomic.Int64
	lastActivity.Store(time.Now().UnixNano())
	touchActivity := func() {
		lastActivity.Store(time.Now().UnixNano())
	}
	nextReadDeadline := func() time.Time {
		rem := idleTimeout - time.Since(time.Unix(0, lastActivity.Load()))
		if rem < 50*time.Millisecond {
			rem = 50 * time.Millisecond
		}
		if rem > idleTimeout {
			rem = idleTimeout
		}
		return time.Now().Add(rem)
	}
	isTimeoutWhilePeerActive := func(err error) bool {
		if idleTimeout <= 0 || err == nil {
			return false
		}
		return isTimeoutErr(err) && time.Since(time.Unix(0, lastActivity.Load())) < idleTimeout
	}
	// readFullKeepAlive preserves partial frame reads across read-deadline timeouts when the
	// peer direction is still active (#3).
	readFullKeepAlive := func(rd io.Reader, conn net.Conn, dst []byte) error {
		off := 0
		for off < len(dst) {
			if idleTimeout > 0 {
				_ = conn.SetReadDeadline(nextReadDeadline())
			}
			n, rErr := rd.Read(dst[off:])
			if n > 0 {
				off += n
				touchActivity()
			}
			if off >= len(dst) {
				return nil
			}
			if rErr != nil {
				if isTimeoutWhilePeerActive(rErr) {
					continue
				}
				if off > 0 && errors.Is(rErr, io.EOF) {
					return io.ErrUnexpectedEOF
				}
				return rErr
			}
		}
		return nil
	}
	var discardScratch [4096]byte
	discardNKeepAlive := func(rd io.Reader, conn net.Conn, total int) error {
		rem := total
		for rem > 0 {
			if idleTimeout > 0 {
				_ = conn.SetReadDeadline(nextReadDeadline())
			}
			chunk := rem
			if chunk > len(discardScratch) {
				chunk = len(discardScratch)
			}
			n, rErr := rd.Read(discardScratch[:chunk])
			if n > 0 {
				rem -= n
				touchActivity()
			}
			if rem <= 0 {
				return nil
			}
			if rErr != nil {
				if isTimeoutWhilePeerActive(rErr) {
					continue
				}
				if errors.Is(rErr, io.EOF) {
					return io.ErrUnexpectedEOF
				}
				return rErr
			}
		}
		return nil
	}

	wg.Add(2)

	// Goroutine 1: Client -> Target (Vision unpadding -> optional raw direct splice/copy)
	go func() {
		defer wg.Done()
		firstBlock := true
		unpadding := true
		r := clientBufReader
		plainBuf := make([]byte, 32*1024) // allocated ONCE outside loop
		zeroContentRun := 0
		paddedBlocks := 0

		// Unified first-payload reassembly buffer for SNI/HTTP Host/BT inspection across
		// Vision padding, End, Direct, and unpadded fallback transitions.
		sniffDone := !(dialer.BlockBT || dialer.Sniff)
		var sniffAcc []byte
		inspectChunk := func(data []byte) bool {
			if sniffDone || len(data) == 0 {
				return true
			}
			rem := audit.MaxSniffBytes - len(sniffAcc)
			if rem > 0 {
				if len(data) > rem {
					sniffAcc = append(sniffAcc, data[:rem]...)
				} else {
					sniffAcc = append(sniffAcc, data...)
				}
			}
			if err := dialer.InspectFirstPayload(sniffAcc); err != nil {
				return false
			}
			if len(sniffAcc) >= audit.MaxSniffBytes || !audit.NeedsMoreSniffBytes(sniffAcc) {
				sniffDone = true
				sniffAcc = nil
			}
			return true
		}

		for {
			if idleTimeout > 0 {
				_ = clientTLS.SetReadDeadline(nextReadDeadline())
			}
			if !unpadding {
				n, err := r.Read(plainBuf)
				if n > 0 {
					touchActivity()
					if !inspectChunk(plainBuf[:n]) {
						abortBoth()
						return
					}
					if err := handle.RecordUpload(ctx, n); err != nil {
						abortBoth()
						return
					}
					_ = targetConn.SetWriteDeadline(time.Now().Add(writeTimeout))
					if _, wErr := targetConn.Write(plainBuf[:n]); wErr != nil {
						abortBoth()
						return
					}
				}
				if err != nil {
					if isTimeoutWhilePeerActive(err) {
						continue
					}
					if errors.Is(err, io.EOF) {
						halfCloseWrite(targetConn)
					} else {
						abortBoth()
					}
					return
				}
				continue
			}

			// Vision padded block: [optional UUID(16) on first block] [cmd:1] [contentLen:2] [paddingLen:2] [content] [padding]
			var hdr [5]byte
			if firstBlock {
				// Read incrementally so non-Vision clients sending <21B first payload never deadlock (M-9)
				// and preserve partial bytes across peer-active timeouts (#3)!
				var peek [21]byte
				got := 0
				isVisionPrefix := true
				for got < 21 {
					if idleTimeout > 0 {
						_ = clientTLS.SetReadDeadline(nextReadDeadline())
					}
					n, rerr := r.Read(peek[got:])
					if n > 0 {
						got += n
						touchActivity()
						chk := got
						if chk > 16 {
							chk = 16
						}
						if !bytes.Equal(peek[:chk], userUUID[:chk]) {
							isVisionPrefix = false
							break
						}
					}
					if got >= 21 {
						break
					}
					if rerr != nil {
						if isTimeoutWhilePeerActive(rerr) {
							continue
						}
						if got > 0 && !bytes.Equal(peek[:min(got, 16)], userUUID[:min(got, 16)]) {
							isVisionPrefix = false
							break
						}
						abortBoth()
						return
					}
				}
				firstBlock = false
				if isVisionPrefix && got == 21 {
					copy(hdr[:], peek[16:21])
				} else {
					// Graceful fallback if client sent unpadded raw bytes (even <21 bytes!).
					unpadding = false
					if !inspectChunk(peek[:got]) {
						abortBoth()
						return
					}
					if err := handle.RecordUpload(ctx, got); err != nil {
						abortBoth()
						return
					}
					_ = targetConn.SetWriteDeadline(time.Now().Add(writeTimeout))
					if _, err := targetConn.Write(peek[:got]); err != nil {
						abortBoth()
						return
					}
					continue
				}
			} else {
				if err := readFullKeepAlive(r, clientTLS, hdr[:]); err != nil {
					if errors.Is(err, io.EOF) {
						halfCloseWrite(targetConn)
					} else {
						abortBoth()
					}
					return
				}
			}

			paddedBlocks++
			if paddedBlocks > visionMaxPaddedBlocks {
				abortBoth()
				return
			}

			cmd := hdr[0]
			contentLen := int(binary.BigEndian.Uint16(hdr[1:3]))
			padLen := int(binary.BigEndian.Uint16(hdr[3:5]))
			if padLen > visionMaxPadLen {
				abortBoth()
				return
			}

			var content []byte
			if contentLen > 0 {
				zeroContentRun = 0
				content = make([]byte, contentLen)
				if err := readFullKeepAlive(r, clientTLS, content); err != nil {
					abortBoth()
					return
				}
			} else {
				zeroContentRun++
				if zeroContentRun > visionMaxZeroContentPacks {
					abortBoth()
					return
				}
			}
			if padLen > 0 {
				if err := discardNKeepAlive(r, clientTLS, padLen); err != nil {
					abortBoth()
					return
				}
				// Unconditionally bill ALL Vision padding bytes (defeats contentLen=1 + padLen=65535 CPU/BW abuse, H-11).
				if err := handle.RecordUpload(ctx, padLen); err != nil {
					abortBoth()
					return
				}
			}

			if len(content) > 0 {
				if !inspectChunk(content) {
					abortBoth()
					return
				}
				if err := handle.RecordUpload(ctx, len(content)); err != nil {
					abortBoth()
					return
				}
				_ = targetConn.SetWriteDeadline(time.Now().Add(writeTimeout))
				if _, err := targetConn.Write(content); err != nil {
					abortBoth()
					return
				}
			}

			switch cmd {
			case visionCmdContinue:
				continue
			case visionCmdEnd:
				unpadding = false
			case visionCmdDirect:
				c2sDirect.Store(true)
				// Drain bufio + TLS read-side buffers in exact wire order, inspect, flush to target, then direct-stream!
				var brExtra []byte
				if br, ok := r.(interface{ Buffered() int }); ok && br.Buffered() > 0 {
					brExtra = make([]byte, br.Buffered())
					_, _ = io.ReadFull(r, brExtra)
				}
				tlsLeftover, raw := drainTLSConnBuffers(clientTLS)
				if len(brExtra) > 0 {
					if !inspectChunk(brExtra) {
						abortBoth()
						return
					}
					if err := handle.RecordUpload(ctx, len(brExtra)); err != nil {
						abortBoth()
						return
					}
					_ = targetConn.SetWriteDeadline(time.Now().Add(writeTimeout))
					if _, err := targetConn.Write(brExtra); err != nil {
						abortBoth()
						return
					}
				}
				if len(tlsLeftover) > 0 {
					if !inspectChunk(tlsLeftover) {
						abortBoth()
						return
					}
					if err := handle.RecordUpload(ctx, len(tlsLeftover)); err != nil {
						abortBoth()
						return
					}
					_ = targetConn.SetWriteDeadline(time.Now().Add(writeTimeout))
					if _, err := targetConn.Write(tlsLeftover); err != nil {
						abortBoth()
						return
					}
				}
				// CR-4: NEVER abandon audit sniffing on a 500ms sleep! Keep inspecting user-space reads
				// until sniffDone becomes true (or connection closes) BEFORE entering kernel splice(2)!
				for !sniffDone {
					if idleTimeout > 0 {
						_ = raw.SetReadDeadline(nextReadDeadline())
					} else {
						_ = raw.SetReadDeadline(time.Time{})
					}
					n, rErr := raw.Read(plainBuf)
					if n > 0 {
						touchActivity()
						if !inspectChunk(plainBuf[:n]) {
							abortBoth()
							return
						}
						if err := handle.RecordUpload(ctx, n); err != nil {
							abortBoth()
							return
						}
						_ = targetConn.SetWriteDeadline(time.Now().Add(writeTimeout))
						if _, wErr := targetConn.Write(plainBuf[:n]); wErr != nil {
							abortBoth()
							return
						}
					}
					if rErr != nil {
						if isTimeoutWhilePeerActive(rErr) {
							continue
						}
						if errors.Is(rErr, io.EOF) {
							halfCloseWrite(targetConn)
						} else {
							abortBoth()
						}
						return
					}
				}
				if dErr := directStreamHalf(ctx, targetConn, raw, handle, true, idleTimeout, &lastActivity); errors.Is(dErr, io.EOF) {
					halfCloseWrite(targetConn)
				} else {
					abortBoth()
				}
				return
			default:
				abortBoth()
				return
			}
		}
	}()

	// Goroutine 2: Target -> Client (VLESS resp header + Vision padding -> optional raw direct splice/copy)
	go func() {
		defer wg.Done()
		respHeaderSent := false
		uuidPrefixSent := false
		paddingMode := true
		filter := newTLSFilter()
		var recTracker tlsRecordTracker
		buf := make([]byte, 32*1024)

		for {
			if idleTimeout > 0 {
				_ = targetConn.SetReadDeadline(nextReadDeadline())
			}
			n, err := targetConn.Read(buf)
			if n > 0 {
				touchActivity()
				chunk := buf[:n]
				if err := handle.RecordDownload(ctx, n); err != nil {
					abortBoth()
					return
				}

				if !paddingMode {
					if !respHeaderSent {
						respHeaderSent = true
						chunk = append([]byte{0x00, 0x00}, chunk...)
					}
					_ = clientTLS.SetWriteDeadline(time.Now().Add(writeTimeout))
					if _, wErr := clientTLS.Write(chunk); wErr != nil {
						abortBoth()
						return
					}
				} else {
					filter.inspect(chunk)

					end := recTracker.feed(chunk)
					isCompleteAppData := filter.isTLS && end > 0

					var head, rest []byte
					if isCompleteAppData && end < len(chunk) {
						head = chunk[:end]
						rest = chunk[end:]
					} else {
						head = chunk
					}

					pieces := reshapeVisionChunks(head)
					switchDirectNow := false
					longPad := filter.isTLS

					for i, piece := range pieces {
						isLast := i == len(pieces)-1
						cmd := visionCmdContinue

						if isCompleteAppData {
							if isLast {
								if filter.enableXTLS {
									cmd = visionCmdDirect
									switchDirectNow = true
								} else {
									cmd = visionCmdEnd
								}
							}
							paddingMode = false
						} else if !filter.isTLS12orAbove && filter.packetsLeft <= 1 {
							if isLast {
								cmd = visionCmdEnd
								paddingMode = false
							}
						}

						framed := encodeVisionPacket(piece, userUUID, !respHeaderSent, !uuidPrefixSent, cmd, longPad)
						respHeaderSent = true
						uuidPrefixSent = true
						// Publish s2cDirect BEFORE emitting visionCmdDirect so peer responses never race (M-5).
						if switchDirectNow {
							s2cDirect.Store(true)
						}
						_ = clientTLS.SetWriteDeadline(time.Now().Add(writeTimeout))
						if _, wErr := clientTLS.Write(framed); wErr != nil {
							abortBoth()
							return
						}
					}

					if switchDirectNow {
						if len(rest) > 0 {
							_ = rawClient.SetWriteDeadline(time.Now().Add(writeTimeout))
							if _, wErr := rawClient.Write(rest); wErr != nil {
								abortBoth()
								return
							}
						}
						if dErr := directStreamHalf(ctx, rawClient, targetConn, handle, false, idleTimeout, &lastActivity); errors.Is(dErr, io.EOF) {
							halfCloseWrite(rawClient)
						} else {
							abortBoth()
						}
						return
					}
					if len(rest) > 0 {
						// TLS 1.2 ended padding on record boundary; write trailing bytes over outer TLS unpadded.
						_ = clientTLS.SetWriteDeadline(time.Now().Add(writeTimeout))
						if _, wErr := clientTLS.Write(rest); wErr != nil {
							abortBoth()
							return
						}
					}
				}
			}
			if err != nil {
				if isTimeoutWhilePeerActive(err) {
					continue
				}
				if !errors.Is(err, io.EOF) {
					abortBoth()
					return
				}
				if !respHeaderSent && !s2cDirect.Load() {
					_ = clientTLS.SetWriteDeadline(time.Now().Add(writeTimeout))
					_, _ = clientTLS.Write([]byte{0x00, 0x00})
				}
				if s2cDirect.Load() || c2sDirect.Load() {
					halfCloseWrite(rawClient)
				} else {
					halfCloseWrite(clientTLS)
				}
				return
			}
		}
	}()

	wg.Wait()
}

func isTimeoutErr(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// directStreamHalf streams one half-duplex direction directly between two raw TCP sockets.
// Re-evaluates handle.HasSpeedLimit() every chunk so dynamic panel speed-limit changes take
// effect on active Vision Direct streams without disconnecting the user:
//   - Unlimited users: 128 KiB chunked io.CopyN -> Linux kernel splice(2) zero-copy!
//   - When idleTimeout == 0, clears both read & write deadlines so idle long connections are NEVER
//     falsely killed on their first write after 60s (H-2); when idleTimeout > 0, sets dst write
//     deadline to idleTimeout + 60s so write deadline never expires while waiting for src reads.
func directStreamHalf(ctx context.Context, dst, src net.Conn, handle *limiter.UserHandle, isUpload bool, idleTimeout time.Duration, lastActivity *atomic.Int64) error {
	touch := func() {
		if lastActivity != nil {
			lastActivity.Store(time.Now().UnixNano())
		}
	}
	peerActive := func() bool {
		return lastActivity != nil && idleTimeout > 0 && time.Since(time.Unix(0, lastActivity.Load())) < idleTimeout
	}
	// Bound each unlimited io.CopyN read deadline to a progress-check step strictly shorter than
	// idleTimeout so low-rate one-way streams (< 128 KiB per idleTimeout) surface partial progress
	// and refresh lastActivity well before the quiet peer's idle deadline expires (v1.1.7 P1-4).
	// High-throughput transfers fill 128 KiB in milliseconds and stay on Linux splice(2) zero-copy!
	readStep := idleTimeout
	if idleTimeout > 0 {
		step := idleTimeout / 4
		if step > 15*time.Second {
			step = 15 * time.Second
		}
		if step < 50*time.Millisecond {
			step = 50 * time.Millisecond
		}
		if step < readStep {
			readStep = step
		}
	}

	var copyBuf []byte
	for {
		hasSpeedLimit := handle.HasSpeedLimit()
		var rem time.Duration
		if idleTimeout > 0 {
			now := time.Now()
			rem = idleTimeout
			if lastActivity != nil {
				rem = idleTimeout - now.Sub(time.Unix(0, lastActivity.Load()))
				if rem < 50*time.Millisecond {
					rem = 50 * time.Millisecond
				}
				if rem > idleTimeout {
					rem = idleTimeout
				}
			}
			wait := rem
			if !hasSpeedLimit && rem > 2*readStep && wait > readStep {
				wait = readStep
			}
			_ = src.SetReadDeadline(now.Add(wait))
			_ = dst.SetWriteDeadline(now.Add(idleTimeout + 60*time.Second))
		} else {
			_ = src.SetReadDeadline(time.Time{})
			_ = dst.SetWriteDeadline(time.Time{})
		}
		// Active unlimited streams stay on 128 KiB io.CopyN (Linux splice(2) zero-copy).
		// Only after idleTimeout - 2*readStep of silence (final idle window, rem <= 2*readStep)
		// do we switch to per-read src.Read so any last-moment small packet immediately refreshes
		// lastActivity BEFORE the quiet peer's idle deadline expires (v1.1.8 P2-1).
		useDirectSplice := !hasSpeedLimit && (idleTimeout <= 0 || rem > 2*readStep)
		if useDirectSplice {
			n, err := io.CopyN(dst, src, visionSpliceChunk)
			if n > 0 {
				touch()
				if isUpload {
					handle.AddUploadOnly(n)
				} else {
					handle.AddDownloadOnly(n)
				}
			}
			if err != nil {
				if isTimeoutErr(err) && (n > 0 || peerActive()) {
					continue
				}
				return err
			}
			continue
		}

		if copyBuf == nil {
			copyBuf = make([]byte, 32*1024)
		}
		n, rErr := src.Read(copyBuf)
		if n > 0 {
			touch()
			if handle.HasSpeedLimit() {
				var limErr error
				if isUpload {
					limErr = handle.RecordUpload(ctx, n)
				} else {
					limErr = handle.RecordDownload(ctx, n)
				}
				if limErr != nil {
					return limErr
				}
				// Refresh activity after rate-limiter pacing WaitN so heavily throttled transfers
				// are never falsely killed by the quiet peer's idle check.
				touch()
			} else {
				if isUpload {
					handle.AddUploadOnly(int64(n))
				} else {
					handle.AddDownloadOnly(int64(n))
				}
			}
			if idleTimeout > 0 {
				_ = dst.SetWriteDeadline(time.Now().Add(idleTimeout))
			} else {
				_ = dst.SetWriteDeadline(time.Time{})
			}
			if _, wErr := dst.Write(copyBuf[:n]); wErr != nil {
				return wErr
			}
			touch()
		}
		if rErr != nil {
			if isTimeoutErr(rErr) && (n > 0 || peerActive()) {
				continue
			}
			return rErr
		}
	}
}

// encodeVisionPacket frames one Vision padded block guaranteed <= visionMaxBlockSize (8192) bytes.
func encodeVisionPacket(content []byte, uuid [16]byte, includeVLESSResp, includeUUID bool, cmd uint8, longPad bool) []byte {
	padLen := randomVisionPad(len(content), longPad)
	maxPad := visionMaxBlockSize - visionHeaderMaxLen - len(content)
	if maxPad < 0 {
		maxPad = 0
	}
	if padLen > maxPad {
		padLen = maxPad
	}

	var out bytes.Buffer
	extra := 5 + padLen
	if includeVLESSResp {
		extra += 2
	}
	if includeUUID {
		extra += 16
	}
	out.Grow(len(content) + extra)
	if includeVLESSResp {
		out.Write([]byte{0x00, 0x00})
	}
	if includeUUID {
		out.Write(uuid[:])
	}
	out.WriteByte(cmd)
	out.WriteByte(byte(len(content) >> 8))
	out.WriteByte(byte(len(content)))
	out.WriteByte(byte(padLen >> 8))
	out.WriteByte(byte(padLen))
	out.Write(content)
	if padLen > 0 {
		pad := make([]byte, padLen)
		_, _ = rand.Read(pad)
		out.Write(pad)
	}
	return out.Bytes()
}

func randomVisionPad(contentLen int, longPad bool) int {
	if longPad && contentLen < 900 {
		n, _ := rand.Int(rand.Reader, big.NewInt(500))
		return 900 - contentLen + int(n.Int64())
	}
	n, _ := rand.Int(rand.Reader, big.NewInt(256))
	return int(n.Int64())
}

// visionStreamConn provides thread-safe Vision framing (without Direct raw TCP switch — equivalent
// to Xray-core CanSpliceCopy=3) for VLESS+Vision XUDP (cmd=0x03) and UDP (cmd=0x02) connections.
type visionStreamConn struct {
	net.Conn
	ctx    context.Context
	r      io.Reader
	uuid   [16]byte
	handle *limiter.UserHandle

	readMu         sync.Mutex
	readFirst      bool
	unpadding      bool
	corrupted      atomic.Bool // set if a partial Vision block read failed/timed out mid-frame (H-2)
	zeroContentRun int
	paddedBlocks   int
	readBuf        bytes.Buffer

	writeMu        sync.Mutex
	respHeaderSent bool
	uuidPrefixSent bool
	paddingMode    bool
	writePackets   int
}

func newVisionStreamConn(ctx context.Context, conn net.Conn, r io.Reader, uuid [16]byte, handle *limiter.UserHandle) *visionStreamConn {
	return &visionStreamConn{
		Conn:        conn,
		ctx:         ctx,
		r:           r,
		uuid:        uuid,
		handle:      handle,
		readFirst:   true,
		unpadding:   true,
		paddingMode: true,
	}
}

// IsCleanBlockBoundary reports whether no partial Vision padding frame was discarded by an earlier read error (H-2).
func (v *visionStreamConn) IsCleanBlockBoundary() bool {
	return !v.corrupted.Load()
}

func (v *visionStreamConn) Read(p []byte) (int, error) {
	v.readMu.Lock()
	defer v.readMu.Unlock()

	if v.corrupted.Load() {
		return 0, io.ErrUnexpectedEOF
	}

	for {
		if v.readBuf.Len() > 0 {
			return v.readBuf.Read(p)
		}
		if !v.unpadding {
			return v.r.Read(p)
		}

		var hdr [5]byte
		if v.readFirst {
			// Incremental first-block read: if client sends an unpadded packet <21B that does not start
			// with uuid, fall back immediately instead of deadlocking waiting for 21 bytes (M-5)!
			var peek [21]byte
			got := 0
			for got < 21 {
				n, err := v.r.Read(peek[got:])
				if n > 0 {
					got += n
					cmpLen := got
					if cmpLen > 16 {
						cmpLen = 16
					}
					if !bytes.Equal(peek[:cmpLen], v.uuid[:cmpLen]) {
						v.readFirst = false
						v.unpadding = false
						v.readBuf.Write(peek[:got])
						return v.readBuf.Read(p)
					}
				}
				if got >= 21 {
					break
				}
				if err != nil {
					if got > 0 {
						v.corrupted.Store(true)
					}
					return 0, err
				}
			}
			v.readFirst = false
			copy(hdr[:], peek[16:21])
		} else {
			n, err := io.ReadFull(v.r, hdr[:])
			if err != nil {
				if n > 0 {
					v.corrupted.Store(true)
				}
				return 0, err
			}
		}

		v.paddedBlocks++
		if v.paddedBlocks > visionMaxPaddedBlocks {
			v.corrupted.Store(true)
			return 0, errors.New("excessive vision padded blocks on mux/udp stream")
		}
		cmd := hdr[0]
		cLen := int(binary.BigEndian.Uint16(hdr[1:3]))
		pLen := int(binary.BigEndian.Uint16(hdr[3:5]))
		if pLen > visionMaxPadLen {
			v.corrupted.Store(true)
			return 0, errors.New("excessive vision padding length on mux/udp stream")
		}
		if cLen > 0 {
			v.zeroContentRun = 0
			content := make([]byte, cLen)
			if _, err := io.ReadFull(v.r, content); err != nil {
				v.corrupted.Store(true)
				return 0, err
			}
			v.readBuf.Write(content)
		} else {
			v.zeroContentRun++
			if v.zeroContentRun > visionMaxZeroContentPacks {
				v.corrupted.Store(true)
				return 0, errors.New("excessive consecutive empty vision padding blocks")
			}
		}
		if pLen > 0 {
			if _, err := io.CopyN(io.Discard, v.r, int64(pLen)); err != nil {
				v.corrupted.Store(true)
				return 0, err
			}
			// Unconditionally bill and rate-limit Vision padding on UDP/XUDP streams (H-11).
			if v.handle != nil {
				if err := v.handle.RecordUpload(v.ctx, pLen); err != nil {
					v.corrupted.Store(true)
					return 0, err
				}
			}
		}
		switch cmd {
		case visionCmdContinue:
		case visionCmdEnd:
			v.unpadding = false
		default:
			v.corrupted.Store(true)
			return 0, errors.New("unexpected vision command on mux/udp stream")
		}
		if v.readBuf.Len() > 0 {
			return v.readBuf.Read(p)
		}
	}
}

func (v *visionStreamConn) Write(p []byte) (int, error) {
	v.writeMu.Lock()
	defer v.writeMu.Unlock()

	if len(p) == 0 {
		return 0, nil
	}
	if !v.paddingMode {
		if !v.respHeaderSent {
			v.respHeaderSent = true
			buf := make([]byte, 2+len(p))
			buf[0], buf[1] = 0x00, 0x00
			copy(buf[2:], p)
			_, err := v.Conn.Write(buf)
			if err != nil {
				return 0, err
			}
			return len(p), nil
		}
		return v.Conn.Write(p)
	}

	v.writePackets++
	pieces := reshapeVisionChunks(p)
	for i, piece := range pieces {
		cmd := visionCmdContinue
		// Non-TLS mux/UDP stream: terminate padding cleanly with CommandPaddingEnd on packet 1!
		if i == len(pieces)-1 {
			cmd = visionCmdEnd
			v.paddingMode = false
		}
		framed := encodeVisionPacket(piece, v.uuid, !v.respHeaderSent, !v.uuidPrefixSent, cmd, false)
		v.respHeaderSent = true
		v.uuidPrefixSent = true
		if _, err := v.Conn.Write(framed); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

func (v *visionStreamConn) CloseWrite() error {
	if cw, ok := v.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func halfCloseWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	} else {
		_ = c.SetReadDeadline(time.Now())
	}
}

var _ = outbound.SpliceBidiTCP

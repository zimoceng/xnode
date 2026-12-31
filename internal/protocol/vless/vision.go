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

	visionMaxBlockSize = 8192
	visionHeaderMaxLen = 21 // 16B UUID + 1B cmd + 2B contentLen + 2B padLen
	visionMaxContent   = visionMaxBlockSize - visionHeaderMaxLen
	visionSpliceChunk  = 128 * 1024
)

var (
	tls13SupportedVerExt = []byte{0x00, 0x2b, 0x00, 0x02, 0x03, 0x04}
	tlsAppDataPrefix     = []byte{0x17, 0x03, 0x03}
)

func unwrapRawConn(c net.Conn) net.Conn {
	switch tc := c.(type) {
	case *reality.Conn:
		return tc.NetConn()
	case *tls.Conn:
		return tc.NetConn()
	default:
		return c
	}
}

// drainTLSConnBuffers safely extracts any buffered unread bytes from *reality.Conn or *tls.Conn
// across Go <=1.26 (rawInput bytes.Buffer) and Go 1.27+ (rawInput *bytes.Buffer + smallInput *bytes.Buffer).
// Only touches read-side buffers, so it is safe to call from the sole reader goroutine once it
// stops calling clientTLS.Read().
func drainTLSConnBuffers(c net.Conn) ([]byte, net.Conn) {
	raw := unwrapRawConn(c)
	switch c.(type) {
	case *reality.Conn, *tls.Conn:
	default:
		return nil, raw
	}

	v := reflect.ValueOf(c).Elem()
	var out []byte

	if f := v.FieldByName("input"); f.IsValid() && f.CanAddr() {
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
		if f.Kind() == reflect.Ptr {
			ptr := *(**bytes.Buffer)(unsafe.Pointer(f.UnsafeAddr()))
			if ptr != nil && ptr.Len() > 0 {
				out = append(out, ptr.Next(ptr.Len())...)
			}
		} else {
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
				if len(buf) >= 79 && f.remainingServerHello >= 79 {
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

// tlsRecordEnd mirrors Xray-core's tlsRecordEnd exactly:
// Walks b as TLS records starting after skip bytes of a previous record of type typ.
// Returns:
//   - end: byte offset right after the last COMPLETE 0x17 Application Data record (0 if none, or if b contains a 0x16 Handshake record)
//   - remaining: remaining bytes of the trailing TLS record (-1 if not TLS records or split inside 5-byte header)
//   - lastType: record type of the trailing TLS record
func tlsRecordEnd(b []byte, skip int, typ byte) (end int, remaining int, lastType byte) {
	i := skip
	handshake := skip > 0 && typ == 0x16
	if skip > 0 && typ == 0x17 && i <= len(b) {
		end = skip
	}
	for i+5 <= len(b) {
		typ = b[i]
		if typ < 0x14 || typ > 0x17 || b[i+1] != 0x03 {
			return 0, -1, 0
		}
		handshake = handshake || typ == 0x16
		next := i + 5 + (int(b[i+3])<<8 | int(b[i+4]))
		if typ == 0x17 && next <= len(b) {
			end = next
		}
		i = next
	}
	if handshake {
		end = 0
	}
	if i < len(b) {
		return end, -1, 0
	}
	return end, i - len(b), typ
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
		anyDirect atomic.Bool // once true, NEVER call clientTLS.Close() or clientTLS.CloseWrite()!
		abortOnce sync.Once
		wg        sync.WaitGroup
	)
	abortBoth := func() {
		abortOnce.Do(func() {
			if anyDirect.Load() {
				// CRITICAL: never send outer TLS close_notify alert into a direct raw stream!
				_ = rawClient.Close()
			} else {
				_ = clientTLS.Close()
			}
			_ = targetConn.Close()
		})
	}

	wg.Add(2)

	// Goroutine 1: Client -> Target (Vision unpadding -> optional raw direct splice/copy)
	go func() {
		defer wg.Done()
		firstBlock := true
		unpadding := true
		firstApp := true
		r := clientBufReader

		for {
			if idleTimeout > 0 {
				_ = clientTLS.SetReadDeadline(time.Now().Add(idleTimeout))
			}
			if !unpadding {
				buf := make([]byte, 32*1024)
				n, err := r.Read(buf)
				if n > 0 {
					if err := handle.RecordUpload(ctx, n); err != nil {
						abortBoth()
						return
					}
					if _, wErr := targetConn.Write(buf[:n]); wErr != nil {
						abortBoth()
						return
					}
				}
				if err != nil {
					halfCloseWrite(targetConn)
					return
				}
				continue
			}

			// Vision padded block: [optional UUID(16) on first block] [cmd:1] [contentLen:2] [paddingLen:2] [content] [padding]
			var hdr [5]byte
			if firstBlock {
				var peek [21]byte
				if _, err := io.ReadFull(r, peek[:]); err != nil {
					abortBoth()
					return
				}
				if bytes.Equal(peek[:16], userUUID[:]) {
					copy(hdr[:], peek[16:21])
				} else {
					// Graceful fallback if client sent unpadded raw bytes.
					unpadding = false
					if dialer.BlockBT && audit.IsPlaintextBT(peek[:]) {
						abortBoth()
						return
					}
					if err := handle.RecordUpload(ctx, len(peek)); err != nil {
						abortBoth()
						return
					}
					if _, err := targetConn.Write(peek[:]); err != nil {
						abortBoth()
						return
					}
					firstBlock = false
					continue
				}
				firstBlock = false
			} else {
				if _, err := io.ReadFull(r, hdr[:]); err != nil {
					halfCloseWrite(targetConn)
					return
				}
			}

			cmd := hdr[0]
			contentLen := int(binary.BigEndian.Uint16(hdr[1:3]))
			padLen := int(binary.BigEndian.Uint16(hdr[3:5]))

			var content []byte
			if contentLen > 0 {
				content = make([]byte, contentLen)
				if _, err := io.ReadFull(r, content); err != nil {
					abortBoth()
					return
				}
			}
			if padLen > 0 {
				if _, err := io.CopyN(io.Discard, r, int64(padLen)); err != nil {
					abortBoth()
					return
				}
			}

			if len(content) > 0 {
				if firstApp {
					if dialer.BlockBT && audit.IsPlaintextBT(content) {
						abortBoth()
						return
					}
					if dialer.Sniff {
						if sniffed, _ := audit.SniffHost(content); sniffed != "" {
							if dialer.CheckDomain(sniffed) != nil {
								abortBoth()
								return
							}
						}
					}
					firstApp = false
				}
				if err := handle.RecordUpload(ctx, len(content)); err != nil {
					abortBoth()
					return
				}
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
				anyDirect.Store(true)
				// Drain bufio + TLS read-side buffers in exact wire order, flush to target, then direct-stream!
				var brExtra []byte
				if br, ok := r.(interface{ Buffered() int }); ok && br.Buffered() > 0 {
					brExtra = make([]byte, br.Buffered())
					_, _ = io.ReadFull(r, brExtra)
				}
				tlsLeftover, raw := drainTLSConnBuffers(clientTLS)
				if len(brExtra) > 0 {
					if err := handle.RecordUpload(ctx, len(brExtra)); err != nil {
						abortBoth()
						return
					}
					if _, err := targetConn.Write(brExtra); err != nil {
						abortBoth()
						return
					}
				}
				if len(tlsLeftover) > 0 {
					if err := handle.RecordUpload(ctx, len(tlsLeftover)); err != nil {
						abortBoth()
						return
					}
					if _, err := targetConn.Write(tlsLeftover); err != nil {
						abortBoth()
						return
					}
				}
				directStreamHalf(ctx, targetConn, raw, handle, true, idleTimeout)
				halfCloseWrite(targetConn)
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
		recordRemaining := 0
		var recordType byte
		buf := make([]byte, 32*1024)

		for {
			if idleTimeout > 0 {
				_ = targetConn.SetReadDeadline(time.Now().Add(idleTimeout))
			}
			n, err := targetConn.Read(buf)
			if n > 0 {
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
					if _, wErr := clientTLS.Write(chunk); wErr != nil {
						abortBoth()
						return
					}
				} else {
					filter.inspect(chunk)

					skip := recordRemaining
					if skip < 0 {
						skip = 0
					}
					var end int
					end, recordRemaining, recordType = tlsRecordEnd(chunk, skip, recordType)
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
						if _, wErr := clientTLS.Write(framed); wErr != nil {
							abortBoth()
							return
						}
					}

					if switchDirectNow {
						anyDirect.Store(true)
						if len(rest) > 0 {
							if _, wErr := rawClient.Write(rest); wErr != nil {
								abortBoth()
								return
							}
						}
						directStreamHalf(ctx, rawClient, targetConn, handle, false, idleTimeout)
						halfCloseWrite(rawClient)
						return
					}
					if len(rest) > 0 {
						// TLS 1.2 ended padding on record boundary; write trailing bytes over outer TLS unpadded.
						if _, wErr := clientTLS.Write(rest); wErr != nil {
							abortBoth()
							return
						}
					}
				}
			}
			if err != nil {
				if !respHeaderSent && !anyDirect.Load() {
					_, _ = clientTLS.Write([]byte{0x00, 0x00})
				}
				if anyDirect.Load() {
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

// directStreamHalf streams one half-duplex direction directly between two raw TCP sockets.
// Re-evaluates handle.HasSpeedLimit() every chunk so dynamic panel speed-limit changes take
// effect on active Vision Direct streams without disconnecting the user:
//   - Unlimited users: 128 KiB chunked io.CopyN -> Linux kernel splice(2) zero-copy!
//   - Speed-limited users: 32 KiB user-space copy with token-bucket enforcement.
func directStreamHalf(ctx context.Context, dst, src net.Conn, handle *limiter.UserHandle, isUpload bool, idleTimeout time.Duration) {
	var copyBuf []byte
	for {
		if idleTimeout > 0 {
			_ = src.SetReadDeadline(time.Now().Add(idleTimeout))
		}
		if !handle.HasSpeedLimit() {
			n, err := io.CopyN(dst, src, visionSpliceChunk)
			if n > 0 {
				if isUpload {
					handle.AddUploadOnly(n)
				} else {
					handle.AddDownloadOnly(n)
				}
			}
			if err != nil {
				return
			}
			continue
		}

		if copyBuf == nil {
			copyBuf = make([]byte, 32*1024)
		}
		n, rErr := src.Read(copyBuf)
		if n > 0 {
			var limErr error
			if isUpload {
				limErr = handle.RecordUpload(ctx, n)
			} else {
				limErr = handle.RecordDownload(ctx, n)
			}
			if limErr != nil {
				return
			}
			if _, wErr := dst.Write(copyBuf[:n]); wErr != nil {
				return
			}
		}
		if rErr != nil {
			return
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
	r      io.Reader
	uuid   [16]byte

	readMu    sync.Mutex
	readFirst bool
	unpadding bool
	readBuf   bytes.Buffer

	writeMu        sync.Mutex
	respHeaderSent bool
	uuidPrefixSent bool
	paddingMode    bool
	writePackets   int
}

func newVisionStreamConn(conn net.Conn, r io.Reader, uuid [16]byte) *visionStreamConn {
	return &visionStreamConn{
		Conn:        conn,
		r:           r,
		uuid:        uuid,
		readFirst:   true,
		unpadding:   true,
		paddingMode: true,
	}
}

func (v *visionStreamConn) Read(p []byte) (int, error) {
	v.readMu.Lock()
	defer v.readMu.Unlock()

	for {
		if v.readBuf.Len() > 0 {
			return v.readBuf.Read(p)
		}
		if !v.unpadding {
			return v.r.Read(p)
		}

		var hdr [5]byte
		if v.readFirst {
			var peek [21]byte
			if _, err := io.ReadFull(v.r, peek[:]); err != nil {
				return 0, err
			}
			v.readFirst = false
			if bytes.Equal(peek[:16], v.uuid[:]) {
				copy(hdr[:], peek[16:21])
			} else {
				// Fallback gracefully if client sent unpadded bytes.
				v.unpadding = false
				v.readBuf.Write(peek[:])
				return v.readBuf.Read(p)
			}
		} else {
			if _, err := io.ReadFull(v.r, hdr[:]); err != nil {
				return 0, err
			}
		}

		cmd := hdr[0]
		cLen := int(binary.BigEndian.Uint16(hdr[1:3]))
		pLen := int(binary.BigEndian.Uint16(hdr[3:5]))
		if cLen > 0 {
			content := make([]byte, cLen)
			if _, err := io.ReadFull(v.r, content); err != nil {
				return 0, err
			}
			v.readBuf.Write(content)
		}
		if pLen > 0 {
			if _, err := io.CopyN(io.Discard, v.r, int64(pLen)); err != nil {
				return 0, err
			}
		}
		switch cmd {
		case visionCmdContinue:
		case visionCmdEnd:
			v.unpadding = false
		default:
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

func halfCloseWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	} else {
		_ = c.SetReadDeadline(time.Now())
	}
}

var _ = outbound.SpliceBidiTCP

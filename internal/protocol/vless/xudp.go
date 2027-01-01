package vless

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"xiaov2b-node/internal/audit"
	"xiaov2b-node/internal/limiter"
)

// Pure-Go XUDP / Mux.Cool (VLESS CommandMux = 0x03) implementation matching
// official XTLS/Xray-core (common/xudp/xudp.go) and MetaCubeX/mihomo (sing-vmess XUDP).
//
// Wire format per frame:
//   [metaLen: uint16 BE] [meta: metaLen bytes] [optional: payloadLen: uint16 BE + payload]
//   meta[0:2] = sessionID (uint16 BE)
//   meta[2]   = status: 1=New, 2=Keep, 3=End, 4=KeepAlive
//   meta[3]   = opt: bit 0 (0x01) = OptionData (payload follows)
//   meta[4..] (when status==New, or status==Keep with metaLen>4):
//     [network: 1B (1=TCP, 2=UDP)] [port: 2B BE] [vlessAddrType: 1=IPv4, 2=Domain, 3=IPv6] [addr] [optional globalID: 8B]

const (
	xudpStatusNew       byte = 1
	xudpStatusKeep      byte = 2
	xudpStatusEnd       byte = 3
	xudpStatusKeepAlive byte = 4

	xudpOptData byte = 0x01

	xudpNetTCP byte = 1
	xudpNetUDP byte = 2
)

type xudpSession struct {
	id         uint16
	pc         *net.UDPConn
	defaultDst string
	defaultPt  int
	lastActive atomic.Int64 // unix nanos for bidirectional idle tracking (M-10)
	closed     sync.Once
}

func (xs *xudpSession) close() {
	xs.closed.Do(func() {
		_ = xs.pc.Close()
	})
}

// handleXUDP serves VLESS CommandMux (0x03) XUDP sessions over either a Vision-wrapped
// stream (*visionStreamConn) or a standard VLESS stream (*vlessStdConn).
func (s *Server) handleXUDP(ctx context.Context, stream net.Conn, handle *limiter.UserHandle) {
	idle := s.deps.UDPIdleTimeout
	if idle <= 0 {
		idle = 2 * time.Minute
	}

	var (
		writeMu         sync.Mutex
		sessMu          sync.Mutex
		sessions        = make(map[uint16]*xudpSession, 8)
		wg              sync.WaitGroup
		streamLastTouch atomic.Int64
	)
	streamLastTouch.Store(time.Now().UnixNano())

	closeSession := func(sid uint16) {
		sessMu.Lock()
		xs, ok := sessions[sid]
		if ok {
			delete(sessions, sid)
		}
		sessMu.Unlock()
		if ok {
			xs.close()
			handle.ReleaseUDPSession()
		}
	}

	// closeSessionIfMatch only removes and releases quota if xs is STILL the active entry for xs.id,
	// preventing stale reader goroutines from killing a replacement session reusing the same sid!
	closeSessionIfMatch := func(target *xudpSession) bool {
		sessMu.Lock()
		cur, ok := sessions[target.id]
		if ok && cur == target {
			delete(sessions, target.id)
		} else {
			ok = false
		}
		sessMu.Unlock()
		if ok {
			target.close()
			handle.ReleaseUDPSession()
		}
		return ok
	}

	defer func() {
		// Unblock any stalled stream.Write inside reply goroutines BEFORE wg.Wait()!
		_ = stream.SetWriteDeadline(time.Now())
		_ = stream.Close()

		sessMu.Lock()
		all := make([]*xudpSession, 0, len(sessions))
		for sid, xs := range sessions {
			all = append(all, xs)
			delete(sessions, sid)
		}
		sessMu.Unlock()
		for _, xs := range all {
			xs.close()
			handle.ReleaseUDPSession()
		}
		wg.Wait()
	}()

	sendReply := func(sid uint16, from *net.UDPAddr, payload []byte) error {
		frame := encodeXUDPReplyFrame(sid, from, payload)
		writeMu.Lock()
		_ = stream.SetWriteDeadline(time.Now().Add(idle))
		_, err := stream.Write(frame)
		writeMu.Unlock()
		return err
	}

	sendEnd := func(sid uint16) {
		var endFrame [6]byte
		binary.BigEndian.PutUint16(endFrame[0:2], 4)
		binary.BigEndian.PutUint16(endFrame[2:4], sid)
		endFrame[4] = xudpStatusEnd
		endFrame[5] = 0
		writeMu.Lock()
		_ = stream.SetWriteDeadline(time.Now().Add(10 * time.Second))
		_, _ = stream.Write(endFrame[:])
		writeMu.Unlock()
	}

	startSessionReader := func(xs *xudpSession) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() {
				if closeSessionIfMatch(xs) {
					sendEnd(xs.id)
				}
			}()
			buf := make([]byte, 65536)
			for {
				_ = xs.pc.SetReadDeadline(time.Now().Add(idle))
				n, fromAddr, err := xs.pc.ReadFromUDP(buf)
				if err != nil {
					if ne, ok := err.(net.Error); ok && ne.Timeout() {
						// Only expire if BOTH upload and download have been idle for >= idle (M-10).
						if time.Since(time.Unix(0, xs.lastActive.Load())) < idle {
							continue
						}
					}
					return
				}
				nowNs := time.Now().UnixNano()
				xs.lastActive.Store(nowNs)
				streamLastTouch.Store(nowNs)
				if n > 65535 {
					continue
				}
				if wErr := handle.RecordDownload(ctx, n); wErr != nil {
					return
				}
				if wErr := sendReply(xs.id, fromAddr, buf[:n]); wErr != nil {
					_ = stream.SetWriteDeadline(time.Now())
					_ = stream.Close()
					return
				}
			}
		}()
	}

	var lenBuf [2]byte
	for {
		_ = stream.SetReadDeadline(time.Now().Add(idle))
		nLen, err := io.ReadFull(stream, lenBuf[:])
		if err != nil {
			// ONLY continue across idle read timeouts when ZERO bytes of lenBuf were consumed AND
			// the underlying visionStreamConn did not suffer a mid-block timeout (H-2)!
			if nLen == 0 {
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					cleanBoundary := true
					if vs, ok := stream.(*visionStreamConn); ok && !vs.IsCleanBlockBoundary() {
						cleanBoundary = false
					}
					if cleanBoundary && time.Since(time.Unix(0, streamLastTouch.Load())) < idle {
						continue
					}
				}
			}
			return
		}
		streamLastTouch.Store(time.Now().UnixNano())
		metaLen := int(binary.BigEndian.Uint16(lenBuf[:]))
		if metaLen < 4 || metaLen > 1024 {
			return
		}
		meta := make([]byte, metaLen)
		if _, err := io.ReadFull(stream, meta); err != nil {
			return
		}

		sid := binary.BigEndian.Uint16(meta[0:2])
		status := meta[2]
		opt := meta[3]

		var payload []byte
		if (opt & xudpOptData) != 0 {
			if _, err := io.ReadFull(stream, lenBuf[:]); err != nil {
				return
			}
			pLen := int(binary.BigEndian.Uint16(lenBuf[:]))
			if pLen > 0 {
				payload = make([]byte, pLen)
				if _, err := io.ReadFull(stream, payload); err != nil {
					return
				}
				// Bill and rate-limit ALL received XUDP payloads immediately before status/policy drops (M-4).
				if err := handle.RecordUpload(ctx, pLen); err != nil {
					return
				}
			}
		}

		switch status {
		case xudpStatusKeepAlive:
			continue

		case xudpStatusEnd:
			closeSession(sid)
			continue

		case xudpStatusNew:
			netType, host, port, err := parseXUDPTarget(meta[4:])
			if err != nil || netType != xudpNetUDP || port <= 0 || port > 65535 {
				// Reject TCP over XUDP/Vision (matching Xray-core security policy) or malformed target.
				sendEnd(sid)
				continue
			}
			// Replace any stale session reusing the same sid.
			closeSession(sid)
			if err := handle.AcquireUDPSession(); err != nil {
				sendEnd(sid)
				continue
			}
			pc, err := net.ListenUDP("udp", nil)
			if err != nil {
				handle.ReleaseUDPSession()
				sendEnd(sid)
				continue
			}
			xs := &xudpSession{
				id:         sid,
				pc:         pc,
				defaultDst: host,
				defaultPt:  port,
			}
			xs.lastActive.Store(time.Now().UnixNano())
			sessMu.Lock()
			sessions[sid] = xs
			sessMu.Unlock()
			startSessionReader(xs)

			if len(payload) > 0 {
				if err := s.sendXUDPPacket(ctx, xs, host, port, payload, handle); err != nil {
					closeSession(sid)
					sendEnd(sid)
				}
			}

		case xudpStatusKeep:
			sessMu.Lock()
			xs := sessions[sid]
			sessMu.Unlock()
			if xs == nil {
				continue
			}
			dstHost, dstPort := xs.defaultDst, xs.defaultPt
			if len(meta) > 4 {
				netType, h, p, err := parseXUDPTarget(meta[4:])
				if err != nil || netType != xudpNetUDP || p <= 0 || p > 65535 {
					// Malformed explicit target in Keep frame MUST be dropped, never routed to defaultDst (M-10).
					continue
				}
				dstHost, dstPort = h, p
			}
			if len(payload) > 0 {
				if err := s.sendXUDPPacket(ctx, xs, dstHost, dstPort, payload, handle); err != nil {
					return
				}
			}

		default:
			return
		}
	}
}

func (s *Server) sendXUDPPacket(ctx context.Context, xs *xudpSession, host string, port int, payload []byte, _ *limiter.UserHandle) error {
	xs.lastActive.Store(time.Now().UnixNano())
	if s.deps.Dialer.BlockBT && audit.IsPlaintextBT(payload) {
		return nil
	}
	// Bound per-packet DNS lookup to avoid long head-of-line stalls on the mux stream (M-10).
	dnsCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	dstIP, err := s.deps.Dialer.ResolveAndCheckIP(dnsCtx, host)
	cancel()
	if err != nil {
		return nil // drop blocked/unresolvable packet without tearing down the entire mux session
	}
	_, _ = xs.pc.WriteToUDP(payload, &net.UDPAddr{IP: dstIP, Port: port})
	return nil
}

// parseXUDPTarget parses XUDP target metadata: [network:1B] [port:2B BE] [vlessAddrType:1B] [addr] [optional globalID:8B].
func parseXUDPTarget(b []byte) (netType byte, host string, port int, err error) {
	if len(b) < 4 {
		return 0, "", 0, io.ErrUnexpectedEOF
	}
	netType = b[0]
	port = int(binary.BigEndian.Uint16(b[1:3]))
	atyp := b[3]
	rest := b[4:]
	switch atyp {
	case 0x01: // IPv4
		if len(rest) < 4 {
			return 0, "", 0, io.ErrUnexpectedEOF
		}
		host = net.IP(rest[:4]).String()
	case 0x02: // Domain
		if len(rest) < 1 {
			return 0, "", 0, io.ErrUnexpectedEOF
		}
		dLen := int(rest[0])
		if dLen == 0 || len(rest) < 1+dLen {
			return 0, "", 0, io.ErrUnexpectedEOF
		}
		host = string(rest[1 : 1+dLen])
	case 0x03: // IPv6
		if len(rest) < 16 {
			return 0, "", 0, io.ErrUnexpectedEOF
		}
		host = net.IP(rest[:16]).String()
	default:
		return 0, "", 0, errors.New("unsupported xudp addrType")
	}
	return netType, host, port, nil
}

// encodeXUDPReplyFrame encodes a FullCone XUDP server->client reply matching Xray-core PacketReader:
//   [metaLen:2] [sid:2] [status=Keep(2)] [opt=Data(1)] [net=UDP(2)] [port:2] [atyp(1=IPv4,3=IPv6)] [ip] [payloadLen:2] [payload]
func encodeXUDPReplyFrame(sid uint16, from *net.UDPAddr, payload []byte) []byte {
	var addrBuf [19]byte
	addrLen := 0
	binary.BigEndian.PutUint16(addrBuf[0:2], uint16(from.Port))
	if ip4 := from.IP.To4(); ip4 != nil {
		addrBuf[2] = 0x01
		copy(addrBuf[3:7], ip4)
		addrLen = 7
	} else {
		addrBuf[2] = 0x03
		copy(addrBuf[3:19], from.IP.To16())
		addrLen = 19
	}

	metaLen := 2 + 1 + 1 + 1 + addrLen // sid + status + opt + net + port+atyp+ip
	var out bytes.Buffer
	out.Grow(2 + metaLen + 2 + len(payload))
	out.WriteByte(byte(metaLen >> 8))
	out.WriteByte(byte(metaLen))
	out.WriteByte(byte(sid >> 8))
	out.WriteByte(byte(sid))
	out.WriteByte(xudpStatusKeep)
	out.WriteByte(xudpOptData)
	out.WriteByte(xudpNetUDP)
	out.Write(addrBuf[:addrLen])
	out.WriteByte(byte(len(payload) >> 8))
	out.WriteByte(byte(len(payload)))
	out.Write(payload)
	return out.Bytes()
}

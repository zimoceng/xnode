package audit

import (
	"bytes"
	"encoding/binary"
	"io"
	"net/url"
	"strings"
)

const (
	MaxSniffBytes = 8192 // covers PQ X25519MLKEM768 ClientHello (~1600-2200B) + full HTTP headers
)

// SniffHost inspects an initial TCP payload buffer (without modifying it) to extract
// the real domain name from a TLS ClientHello SNI (including multi-record fragmented TLS 0x16)
// or HTTP request line / Host header (supporting both CRLF and bare LF, CONNECT, and absolute URIs).
func SniffHost(data []byte) (host string, proto string) {
	if sni := sniffTLSSNI(data); sni != "" {
		return sni, "tls"
	}
	if h := sniffHTTPHost(data); h != "" {
		return h, "http"
	}
	return "", ""
}

// NeedsMoreSniffBytes reports whether data looks like an incomplete TLS ClientHello,
// incomplete HTTP request headers, or incomplete BitTorrent handshake that warrants reading
// additional chunks (up to MaxSniffBytes) to defeat 1-byte TCP fragmentation bypass (P0-9).
func NeedsMoreSniffBytes(data []byte) bool {
	if len(data) == 0 || len(data) >= MaxSniffBytes {
		return false
	}
	if IsPlaintextBT(data) {
		return false
	}
	if h, _ := SniffHost(data); h != "" {
		return false
	}

	// Could be fragmented BitTorrent handshake: prefix of "\x13BitTorrent protocol"
	const btMagic = "\x13BitTorrent protocol"
	if len(data) < len(btMagic) && bytes.HasPrefix([]byte(btMagic), data) {
		return true
	}

	// Could be fragmented TLS ClientHello (handles multi-record 0x16 including recLen <= 3!).
	// Non-TLS binary streams starting with 0x16 return complete=true, trailingPartial=false immediately (H-1).
	if data[0] == 0x16 {
		_, complete, trailingPartial := reassembleTLSHandshake(data)
		return trailingPartial || !complete
	}

	// Could be fragmented HTTP request (prefix of an HTTP method or incomplete header block)
	for _, m := range httpMethods {
		if len(data) < len(m) && bytes.HasPrefix(m, data) {
			return true
		}
		if bytes.HasPrefix(data, m) {
			if !bytes.Contains(data, []byte("\r\n\r\n")) && !bytes.Contains(data, []byte("\n\n")) {
				return true
			}
			return false
		}
	}
	return false
}

// ReadSniffBuffer reads one or more chunks from r up to MaxSniffBytes while NeedsMoreSniffBytes
// indicates an incomplete TLS/HTTP/BT header, defeating 1-byte fragmentation bypasses (P0-9).
func ReadSniffBuffer(r io.Reader) ([]byte, error) {
	return ReadSniffBufferWithPrefix(r, nil)
}

// ReadSniffBufferWithPrefix continues reading into a copy of prefix up to MaxSniffBytes
// until NeedsMoreSniffBytes returns false or r returns an error.
func ReadSniffBufferWithPrefix(r io.Reader, prefix []byte) ([]byte, error) {
	buf := make([]byte, len(prefix), max(2048, len(prefix)))
	copy(buf, prefix)
	if len(buf) > 0 && !NeedsMoreSniffBytes(buf) {
		return buf, nil
	}
	tmp := make([]byte, 2048)
	for len(buf) < MaxSniffBytes {
		rem := MaxSniffBytes - len(buf)
		if rem > len(tmp) {
			rem = len(tmp)
		}
		n, err := r.Read(tmp[:rem])
		if n > 0 {
			buf = append(buf, tmp[:n]...)
		}
		if err != nil {
			return buf, err
		}
		if !NeedsMoreSniffBytes(buf) {
			return buf, nil
		}
	}
	return buf, nil
}

// reassembleTLSHandshake extracts and concatenates payload bytes from consecutive TLS
// handshake (0x16) records, reporting whether inspection is complete (either full ClientHello
// received OR definitively non-TLS/invalid framing that must NOT block, H-1) and whether a
// trailing valid record header or body is still incomplete.
func reassembleTLSHandshake(b []byte) (hs []byte, complete bool, trailingPartial bool) {
	if len(b) == 0 || b[0] != 0x16 {
		return nil, true, false
	}
	// Reject non-TLS streams (byte 1 != 0x03) as early as 2 bytes so random binary protocols never stall (H-1)!
	if len(b) >= 2 && b[1] != 0x03 {
		return nil, true, false
	}
	if len(b) < 5 {
		return nil, false, true
	}

	offset := 0
	for offset < len(b) {
		if len(b)-offset < 5 {
			if b[offset] == 0x16 && (len(b)-offset < 2 || b[offset+1] == 0x03) {
				trailingPartial = true
			} else {
				// Trailing non-TLS bytes: stop buffering immediately.
				complete = true
			}
			break
		}
		if b[offset] != 0x16 || b[offset+1] != 0x03 {
			// Encountered non-handshake or non-TLS record header: stop buffering immediately (H-1).
			complete = true
			break
		}
		recLen := int(binary.BigEndian.Uint16(b[offset+3 : offset+5]))
		if recLen <= 0 || recLen > 16384 {
			// Invalid TLS record length: definitively non-TLS, do not stall (H-1).
			complete = true
			break
		}
		start := offset + 5
		end := start + recLen
		if end > len(b) {
			hs = append(hs, b[start:]...)
			trailingPartial = true
			break
		}
		hs = append(hs, b[start:end]...)
		offset = end
		if len(hs) >= MaxSniffBytes {
			complete = true
			break
		}
	}

	if !complete && !trailingPartial && len(hs) >= 4 {
		if hs[0] == 0x01 {
			hsLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
			if len(hs) >= 4+hsLen {
				complete = true
			}
		} else {
			// Non-ClientHello handshake message: no need to keep buffering.
			complete = true
		}
	}
	return hs, complete, trailingPartial
}

// sniffTLSSNI reassembles consecutive TLS handshake (0x16) records and extracts extension 0x0000 (SNI).
func sniffTLSSNI(b []byte) string {
	if len(b) < 9 || b[0] != 0x16 || b[1] != 0x03 {
		return ""
	}
	hs, _, _ := reassembleTLSHandshake(b)

	if len(hs) < 39 || hs[0] != 0x01 { // HandshakeType ClientHello = 1
		return ""
	}
	pos := 4 + 2 + 32 // hs hdr(4) + client_version(2) + random(32)
	if pos >= len(hs) {
		return ""
	}
	// Session ID
	sidLen := int(hs[pos])
	pos += 1 + sidLen
	if pos+2 > len(hs) {
		return ""
	}
	// Cipher Suites
	csLen := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
	pos += 2 + csLen
	if pos+1 > len(hs) {
		return ""
	}
	// Compression Methods
	compLen := int(hs[pos])
	pos += 1 + compLen
	if pos+2 > len(hs) {
		return ""
	}
	// Extensions
	extTotal := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
	pos += 2
	extEnd := pos + extTotal
	if extEnd > len(hs) {
		extEnd = len(hs)
	}
	for pos+4 <= extEnd {
		extType := binary.BigEndian.Uint16(hs[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(hs[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > extEnd {
			return ""
		}
		if extType == 0x0000 { // server_name extension
			ext := hs[pos : pos+extLen]
			if len(ext) < 5 {
				return ""
			}
			listLen := int(binary.BigEndian.Uint16(ext[0:2]))
			ep := 2
			if ep+listLen > len(ext) {
				listLen = len(ext) - ep
			}
			for ep+3 <= 2+listLen {
				nameType := ext[ep]
				nameLen := int(binary.BigEndian.Uint16(ext[ep+1 : ep+3]))
				ep += 3
				if ep+nameLen > len(ext) {
					return ""
				}
				if nameType == 0x00 && nameLen > 0 {
					return normalizeDomain(string(ext[ep : ep+nameLen]))
				}
				ep += nameLen
			}
		}
		pos += extLen
	}
	return ""
}

var httpMethods = [][]byte{
	[]byte("GET "), []byte("POST "), []byte("HEAD "),
	[]byte("PUT "), []byte("DELETE "), []byte("OPTIONS "),
	[]byte("PATCH "), []byte("CONNECT "),
}

func sniffHTTPHost(b []byte) string {
	matched := false
	for _, m := range httpMethods {
		if bytes.HasPrefix(b, m) {
			matched = true
			break
		}
	}
	if !matched {
		return ""
	}
	limit := len(b)
	if limit > MaxSniffBytes {
		limit = MaxSniffBytes
	}
	raw := strings.ReplaceAll(string(b[:limit]), "\r\n", "\n")
	// Ignore any incomplete trailing line not yet terminated by '\n' (unless buffer hit MaxSniffBytes),
	// preventing 1-byte HTTP splits like "Host: s" from prematurely terminating ReadSniffBuffer (CR-6)!
	if len(b) < MaxSniffBytes {
		lastNL := strings.LastIndexByte(raw, '\n')
		if lastNL < 0 {
			return ""
		}
		raw = raw[:lastNL]
	}
	lines := strings.Split(raw, "\n")
	if len(lines) == 0 {
		return ""
	}

	// 1. Check request line for CONNECT host:port or absolute URI (GET http://host/path HTTP/1.1)
	if parts := strings.Fields(lines[0]); len(parts) >= 2 {
		method := strings.ToUpper(parts[0])
		target := parts[1]
		if method == "CONNECT" {
			h := stripHostPort(target)
			if h != "" {
				return normalizeDomain(h)
			}
		} else if strings.HasPrefix(strings.ToLower(target), "http://") || strings.HasPrefix(strings.ToLower(target), "https://") {
			if u, err := url.Parse(target); err == nil && u.Hostname() != "" {
				return normalizeDomain(u.Hostname())
			}
		}
	}

	// 2. Scan headers for Host:
	for _, line := range lines[1:] {
		if line == "" {
			break
		}
		if len(line) > 5 && strings.EqualFold(line[:5], "host:") {
			h := stripHostPort(strings.TrimSpace(line[5:]))
			if h != "" {
				return normalizeDomain(h)
			}
		}
	}
	return ""
}

func stripHostPort(h string) string {
	h = strings.TrimSpace(h)
	if h == "" {
		return ""
	}
	if strings.HasPrefix(h, "[") {
		if end := strings.IndexByte(h, ']'); end > 1 {
			return h[1:end]
		}
		return ""
	}
	if idx := strings.LastIndexByte(h, ':'); idx > 0 {
		return h[:idx]
	}
	return h
}

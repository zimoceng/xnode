package audit

import (
	"bytes"
	"encoding/binary"
	"strings"
)

// SniffHost inspects the first payload chunk of a TCP stream (without modifying it)
// to extract the real domain name from a TLS ClientHello SNI or HTTP Host header.
// Useful when clients resolve DNS locally and send only raw IP addresses.
func SniffHost(data []byte) (host string, proto string) {
	if sni := sniffTLSSNI(data); sni != "" {
		return sni, "tls"
	}
	if h := sniffHTTPHost(data); h != "" {
		return h, "http"
	}
	return "", ""
}

// sniffTLSSNI parses a TLS ClientHello record (RFC 5246 / RFC 8446) to extract extension 0x0000 (SNI).
func sniffTLSSNI(b []byte) string {
	// Minimum TLS record header (5) + handshake header (4) + version (2) + random (32) + sessionID len (1)
	if len(b) < 44 || b[0] != 0x16 || b[1] != 0x03 {
		return ""
	}
	recLen := int(binary.BigEndian.Uint16(b[3:5]))
	if recLen <= 0 || 5+recLen > len(b) {
		// Allow partial packet sniffing up to available bytes
		if len(b) < 48 {
			return ""
		}
	}
	end := 5 + recLen
	if end > len(b) {
		end = len(b)
	}
	hs := b[5:end]
	if len(hs) < 39 || hs[0] != 0x01 { // HandshakeType ClientHello = 1
		return ""
	}
	pos := 4 + 2 + 32 // skip hs hdr(4) + client_version(2) + random(32)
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
	if limit > 2048 {
		limit = 2048
	}
	lines := strings.Split(string(b[:limit]), "\r\n")
	for _, line := range lines[1:] {
		if line == "" {
			break
		}
		if len(line) > 5 && strings.EqualFold(line[:5], "host:") {
			h := strings.TrimSpace(line[5:])
			// Strip optional :port
			if idx := strings.LastIndexByte(h, ':'); idx > 0 && !strings.Contains(h, "]") {
				h = h[:idx]
			}
			return normalizeDomain(h)
		}
	}
	return ""
}

package audit

import (
	"bytes"
	"net"
	"strings"
)

// IPFilter enforces post-DNS SSRF / bogon IP blocking covering all RFC reserved ranges
// (including IPv4-mapped IPv6 bypass defense).
type IPFilter struct {
	BlockPrivate  bool
	AllowLoopback bool // strictly for unit/integration tests
	blockedNets   []*net.IPNet
}

var defaultBogonCIDRs = []string{
	"0.0.0.0/8",          // RFC 1122 "this network"
	"10.0.0.0/8",         // RFC 1918 private
	"100.64.0.0/10",      // RFC 6598 CGNAT
	"127.0.0.0/8",        // Loopback
	"169.254.0.0/16",     // Link-local & cloud metadata (AWS/GCP/Azure/Alibaba)
	"172.16.0.0/12",      // RFC 1918 private
	"192.0.0.0/24",       // IETF protocol assignments
	"192.168.0.0/16",     // RFC 1918 private
	"198.18.0.0/15",      // RFC 2544 benchmark / Clash fake-ip range
	"224.0.0.0/4",        // Multicast
	"240.0.0.0/4",        // Reserved / broadcast
	"::1/128",            // IPv6 loopback
	"::/128",             // IPv6 unspecified
	"fc00::/7",           // IPv6 unique local (ULA)
	"fe80::/10",          // IPv6 link-local
	"ff00::/8",           // IPv6 multicast
	"64:ff9b::/96",       // NAT64 well-known prefix (anti-bypass)
	"100::/64",           // Discard-only prefix
}

// NewIPFilter constructs a post-DNS SSRF IP filter.
func NewIPFilter(blockPrivate bool) *IPFilter {
	nets := make([]*net.IPNet, 0, len(defaultBogonCIDRs))
	for _, cidr := range defaultBogonCIDRs {
		_, ipNet, err := net.ParseCIDR(cidr)
		if err == nil {
			nets = append(nets, ipNet)
		}
	}
	return &IPFilter{
		BlockPrivate: blockPrivate,
		blockedNets:  nets,
	}
}

// IsBlocked returns true when ip falls inside any blocked private/bogon range.
func (f *IPFilter) IsBlocked(ip net.IP) bool {
	if !f.BlockPrivate || ip == nil {
		return false
	}
	// Normalize IPv4-mapped IPv6 (e.g. ::ffff:127.0.0.1) to 4-byte IPv4.
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	if f.AllowLoopback && ip.IsLoopback() {
		return false
	}
	if ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsPrivate() {
		return true
	}
	for _, n := range f.blockedNets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

var btHandshakeMagic = []byte("\x13BitTorrent protocol")

// IsPlaintextBT inspects the first payload chunk of a TCP/UDP stream for plaintext
// BitTorrent protocol handshake, HTTP Tracker requests, or UDP DHT Bencode traffic.
// Note: MSE/PE encrypted BitTorrent handshakes have no plaintext magic and are not matched here.
func IsPlaintextBT(firstPacket []byte) bool {
	if len(firstPacket) == 0 {
		return false
	}
	// 1. Standard BitTorrent TCP handshake: 0x13 "BitTorrent protocol"
	if len(firstPacket) >= len(btHandshakeMagic) && bytes.HasPrefix(firstPacket, btHandshakeMagic) {
		return true
	}
	// 2. HTTP BitTorrent tracker announce/scrape GET request
	if len(firstPacket) >= 16 && bytes.HasPrefix(firstPacket, []byte("GET ")) {
		lineEnd := bytes.IndexByte(firstPacket, '\n')
		if lineEnd < 0 || lineEnd > 256 {
			lineEnd = len(firstPacket)
			if lineEnd > 256 {
				lineEnd = 256
			}
		}
		line := strings.ToLower(string(firstPacket[:lineEnd]))
		if strings.Contains(line, "/announce") && strings.Contains(line, "info_hash=") {
			return true
		}
		if strings.Contains(line, "/scrape") && strings.Contains(line, "info_hash=") {
			return true
		}
	}
	// 3. BitTorrent Mainline DHT UDP bencode query/response: d1:ad2:id20:... or d1:rd2:id20:...
	if len(firstPacket) >= 12 && firstPacket[0] == 'd' && firstPacket[len(firstPacket)-1] == 'e' {
		if bytes.Contains(firstPacket[:min(len(firstPacket), 64)], []byte("1:ad2:id20:")) ||
			bytes.Contains(firstPacket[:min(len(firstPacket), 64)], []byte("1:rd2:id20:")) ||
			bytes.Contains(firstPacket[:min(len(firstPacket), 64)], []byte("9:info_hash20:")) {
			return true
		}
	}
	return false
}

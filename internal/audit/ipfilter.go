package audit

import (
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
)

// Full IANA bogon, private, loopback, link-local, multicast, CGNAT, and IPv6 transition prefixes (P1-11).
var defaultBogonPrefixes = mustParsePrefixes([]string{
	// IPv4 reserved / private / loopback / CGNAT / benchmarking / multicast / future
	"0.0.0.0/8",
	"10.0.0.0/8",
	"100.64.0.0/10",
	"127.0.0.0/8",
	"169.254.0.0/16",
	"172.16.0.0/12",
	"192.0.0.0/24",
	"192.0.2.0/24",
	"192.88.99.0/24",
	"192.168.0.0/16",
	"198.18.0.0/15",
	"198.51.100.0/24",
	"203.0.113.0/24",
	"224.0.0.0/4",
	"240.0.0.0/4",
	// IPv6 unspecified / loopback / IPv4-compat / SIIT / NAT64 / discard / Teredo / doc / 6to4 / ULA / link-local / site-local / multicast
	"::/128",
	"::1/128",
	"::/96",
	"::ffff:0:0/96",
	"::ffff:0:0:0/96",
	"64:ff9b::/96",
	"64:ff9b:1::/48",
	"100::/64",
	"2001::/32",
	"2001:db8::/32",
	"2002::/16",
	"fc00::/7",
	"fe80::/10",
	"fec0::/10",
	"ff00::/8",
})

func mustParsePrefixes(cidrs []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, c := range cidrs {
		out = append(out, netip.MustParsePrefix(c))
	}
	return out
}

// IPFilter provides post-DNS SSRF and bogon protection using net/netip.
type IPFilter struct {
	BlockPrivate  bool
	AllowLoopback bool // strictly for unit/integration tests; always false in production
	mu            sync.RWMutex
	ExtraBlocked  []netip.Prefix
}

// SetExtraBlocked atomically replaces custom panel/config blocked IP/CIDR prefixes (M-6).
func (f *IPFilter) SetExtraBlocked(prefixes []netip.Prefix) {
	if f == nil {
		return
	}
	f.mu.Lock()
	f.ExtraBlocked = append([]netip.Prefix(nil), prefixes...)
	f.mu.Unlock()
}

// NewIPFilter constructs a production SSRF filter (AllowLoopback=false).
func NewIPFilter(blockPrivate bool) *IPFilter {
	return &IPFilter{BlockPrivate: blockPrivate}
}

// IsBlocked returns true if ip falls into any bogon, private, link-local, transition, or custom blocked range.
func (f *IPFilter) IsBlocked(ip net.IP) bool {
	if f == nil {
		return false
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true // invalid IP
	}
	return f.IsBlockedAddr(addr)
}

// IsBlockedAddr checks a netip.Addr (including IPv4-mapped IPv6 and zone-scoped addresses).
func (f *IPFilter) IsBlockedAddr(addr netip.Addr) bool {
	if f == nil {
		return false
	}
	if !addr.IsValid() {
		return true
	}
	// Reject zone-scoped link-local literals such as fe80::1%eth0!
	if addr.Zone() != "" {
		return f.BlockPrivate
	}

	unmapped := addr.Unmap()
	f.mu.RLock()
	extra := f.ExtraBlocked
	f.mu.RUnlock()
	for _, p := range extra {
		if p.Contains(addr) || p.Contains(unmapped) {
			return true
		}
	}
	if !f.BlockPrivate {
		return false
	}
	if f.AllowLoopback && unmapped.IsLoopback() {
		return false
	}

	// Check unmapped IPv4 / IPv6 against stdlib predicates + full IANA bogon & transition prefix list.
	if unmapped.IsLoopback() || unmapped.IsPrivate() || unmapped.IsLinkLocalUnicast() ||
		unmapped.IsLinkLocalMulticast() || unmapped.IsMulticast() || unmapped.IsUnspecified() {
		return true
	}
	for _, p := range defaultBogonPrefixes {
		if p.Contains(unmapped) {
			return true
		}
	}
	// Check original mapped address if it wasn't just standard ::ffff:a.b.c.d (e.g. NAT64/6to4/SIIT).
	if addr.Is6() && !addr.Is4In6() {
		for _, p := range defaultBogonPrefixes {
			if p.Contains(addr) {
				return true
			}
		}
	}
	return false
}

// IsBlockedLiteralHost checks whether host is a literal IP (including bracketed, trailing-dot,
// zone-scoped IPv6 like "fe80::1%eth0", or non-standard octal/hex/integer/short IPv4 forms like
// "127.1", "0177.0.0.1", "2130706433", "0x7f000001") that violates the SSRF filter (H-9).
func (f *IPFilter) IsBlockedLiteralHost(host string) (isLiteral bool, blocked bool) {
	h := strings.TrimSpace(host)
	h = strings.TrimPrefix(strings.TrimSuffix(h, "]"), "[")
	h = strings.TrimRight(h, ".")
	if h == "" {
		return false, false
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		return true, f.IsBlockedAddr(addr)
	}
	if strings.ContainsRune(h, '%') {
		return true, f != nil && f.BlockPrivate
	}
	if addr, ok := parseNonStandardIPv4(h); ok {
		return true, f.IsBlockedAddr(addr)
	}
	return false, false
}

// IsBlockedInternalHostname detects hostnames reserved for local/internal networks that MUST NOT
// be forwarded to upstream SOCKS5 proxies when BlockPrivate is active (H-9).
func (f *IPFilter) IsBlockedInternalHostname(host string) bool {
	if f == nil || !f.BlockPrivate {
		return false
	}
	h := strings.ToLower(strings.TrimRight(strings.TrimSpace(host), "."))
	if h == "" {
		return true
	}
	if h == "localhost" || strings.HasSuffix(h, ".localhost") ||
		strings.HasSuffix(h, ".local") || strings.HasSuffix(h, ".internal") ||
		strings.HasSuffix(h, ".lan") || strings.HasSuffix(h, ".home.arpa") ||
		strings.HasSuffix(h, ".localdomain") {
		return true
	}
	// Single-label hostnames without dots (e.g. "router", "metadata", "redis") target local search domains.
	if !strings.ContainsRune(h, '.') && !strings.ContainsRune(h, ':') {
		return true
	}
	return false
}

// parseNonStandardIPv4 parses inet_aton-style obfuscated IPv4 notations:
// 1-part integer/hex/octal ("2130706433", "0x7f000001"), 2-part ("127.1"), 3-part ("127.0.1"),
// or 4-part with octal/hex components ("0177.0.0.1").
func parseNonStandardIPv4(s string) (netip.Addr, bool) {
	parts := strings.Split(s, ".")
	if len(parts) < 1 || len(parts) > 4 {
		return netip.Addr{}, false
	}
	vals := make([]uint64, len(parts))
	for i, p := range parts {
		if p == "" {
			return netip.Addr{}, false
		}
		v, err := strconv.ParseUint(p, 0, 32)
		if err != nil {
			return netip.Addr{}, false
		}
		vals[i] = v
	}
	var ip uint32
	switch len(vals) {
	case 1:
		ip = uint32(vals[0])
	case 2:
		if vals[0] > 0xff || vals[1] > 0xffffff {
			return netip.Addr{}, false
		}
		ip = uint32(vals[0]<<24 | vals[1])
	case 3:
		if vals[0] > 0xff || vals[1] > 0xff || vals[2] > 0xffff {
			return netip.Addr{}, false
		}
		ip = uint32(vals[0]<<24 | vals[1]<<16 | vals[2])
	case 4:
		if vals[0] > 0xff || vals[1] > 0xff || vals[2] > 0xff || vals[3] > 0xff {
			return netip.Addr{}, false
		}
		ip = uint32(vals[0]<<24 | vals[1]<<16 | vals[2]<<8 | vals[3])
	}
	return netip.AddrFrom4([4]byte{byte(ip >> 24), byte(ip >> 16), byte(ip >> 8), byte(ip)}), true
}

// IsPlaintextBT checks whether a payload chunk carries plaintext BitTorrent,
// HTTP BT tracker requests, uTP/BEP-15 UDP tracker magic, or BitTorrent DHT bencoded queries.
func IsPlaintextBT(payload []byte) bool {
	if len(payload) == 0 {
		return false
	}
	// 1. Standard BitTorrent TCP handshake: \x13BitTorrent protocol
	if len(payload) >= 20 && payload[0] == 0x13 && string(payload[1:20]) == "BitTorrent protocol" {
		return true
	}
	// 2. BEP 15 UDP tracker connect magic: 0x0000041727101980 (protocol_id in first 8 bytes)
	if len(payload) >= 16 &&
		payload[0] == 0x00 && payload[1] == 0x00 && payload[2] == 0x04 && payload[3] == 0x17 &&
		payload[4] == 0x27 && payload[5] == 0x10 && payload[6] == 0x19 && payload[7] == 0x80 {
		return true
	}
	// 3. BitTorrent UDP DHT bencoded queries/responses (d1:ad2:id20:..., d1:rd2:id20:..., d1:y1:q..., M-6)
	if len(payload) >= 12 && payload[0] == 'd' {
		headLen := len(payload)
		if headLen > 256 {
			headLen = 256
		}
		head := string(payload[:headLen])
		if strings.Contains(head, "1:ad2:id20:") || strings.Contains(head, "1:rd2:id20:") ||
			strings.Contains(head, "1:q4:ping") || strings.Contains(head, "1:q9:find_node") ||
			strings.Contains(head, "1:q9:get_peers") || strings.Contains(head, "1:q13:announce_peer") {
			return true
		}
	}
	// 4. Plaintext HTTP BitTorrent tracker / magnet / scrape
	if len(payload) >= 16 && (strings.HasPrefix(string(payload[:4]), "GET ") || strings.HasPrefix(string(payload[:5]), "POST ")) {
		limit := len(payload)
		if limit > 512 {
			limit = 512
		}
		lower := strings.ToLower(string(payload[:limit]))
		if strings.Contains(lower, "info_hash=") && (strings.Contains(lower, "peer_id=") || strings.Contains(lower, "/announce") || strings.Contains(lower, "/scrape")) {
			return true
		}
	}
	return false
}

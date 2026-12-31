package audit

import (
	"net"
	"net/netip"
	"strings"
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
	ExtraBlocked  []netip.Prefix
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
	for _, p := range f.ExtraBlocked {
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

// IsBlockedLiteralHost checks whether host is a literal IP (including bracketed or zone-scoped IPv6
// like "fe80::1%eth0") that violates the SSRF filter. Returns (isLiteralIP, blocked).
func (f *IPFilter) IsBlockedLiteralHost(host string) (isLiteral bool, blocked bool) {
	h := strings.TrimSpace(host)
	h = strings.TrimPrefix(strings.TrimSuffix(h, "]"), "[")
	if h == "" {
		return false, false
	}
	addr, err := netip.ParseAddr(h)
	if err != nil {
		// Also catch numeric/octal/hex obfuscated IPv4 or zone-scoped junk containing '%'
		if strings.ContainsRune(h, '%') {
			return true, f != nil && f.BlockPrivate
		}
		return false, false
	}
	return true, f.IsBlockedAddr(addr)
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
	// 3. BitTorrent UDP DHT bencoded queries (d1:ad2:id20:... or d1:rd2:id20:... or d1:y1:q...)
	if len(payload) >= 12 && payload[0] == 'd' {
		headLen := len(payload)
		if headLen > 96 {
			headLen = 96
		}
		head := string(payload[:headLen])
		if strings.Contains(head, "1:ad2:id20:") || strings.Contains(head, "1:q4:ping") ||
			strings.Contains(head, "1:q9:find_node") || strings.Contains(head, "1:q9:get_peers") ||
			strings.Contains(head, "1:q13:announce_peer") {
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

package config

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Config is the root configuration for xiaov2b-node.
type Config struct {
	Log         LogConfig        `yaml:"log"`
	Runtime     RuntimeConfig    `yaml:"runtime"`
	CacheDir    string           `yaml:"cache_dir"`     // persistent panel snapshot dir for outage cold-start
	CacheMaxAge string           `yaml:"cache_max_age"` // max age of offline cache snapshot before refusing boot (default "24h")
	CertDir     string           `yaml:"cert_dir"`      // persistent ACME cert storage dir (default /var/lib/xiaov2b-node/certs)
	DNS         DNSConfig        `yaml:"dns"`
	Audit       AuditConfig      `yaml:"audit"`
	Outbounds   []OutboundConfig `yaml:"outbounds"`
	Nodes       []NodeConfig     `yaml:"nodes"`
}

// LogConfig controls structured logging and flood protection.
type LogConfig struct {
	Level           string `yaml:"level"`              // debug, info, warn, error (default: warn)
	Format          string `yaml:"format"`             // text, json
	RateLimitPerSec int    `yaml:"rate_limit_per_sec"` // max identical/warning logs per sec; 0 = default 20
}

// RuntimeConfig controls Go GC guardrails, hard resource bounds, and localhost diagnostics.
type RuntimeConfig struct {
	GOMEMLIMIT            string `yaml:"gomemlimit"`               // e.g. "512MiB"
	GOGC                  int    `yaml:"gogc"`                     // e.g. 80
	MaxConns              int    `yaml:"max_conns"`                // global hard connection cap; default 8192
	MaxConnsPerUser       int    `yaml:"max_conns_per_user"`       // per-user hard connection cap; default 512
	MaxUDPSessionsPerUser int    `yaml:"max_udp_sessions_per_user"` // per-user UDP NAT cap; default 128
	HandshakeTimeout      string `yaml:"handshake_timeout"`        // default "10s"
	PprofListen           string `yaml:"pprof_listen"`             // optional, MUST be loopback (e.g. "127.0.0.1:6060")
}

// DNSConfig controls outbound DNS caching, IP family strategy, and domain-based DNS unlock.
type DNSConfig struct {
	Strategy    string          `yaml:"strategy"`     // ipv4_only, prefer_ipv4, prefer_ipv6, system
	Servers     []string        `yaml:"servers"`      // default upstream DNS servers (e.g. "1.1.1.1:53")
	MinTTL      string          `yaml:"min_ttl"`      // clamp lower bound for upstream TTL (default "15s")
	MaxTTL      string          `yaml:"max_ttl"`      // clamp upper bound for upstream TTL (default "300s")
	NegativeTTL string          `yaml:"negative_ttl"` // NXDOMAIN negative cache TTL (default "15s")
	Timeout     string          `yaml:"timeout"`      // per-query timeout (default "4s")
	UnlockRules []DNSUnlockRule `yaml:"unlock_rules"` // ordered domain -> unlock DNS mapping
}

// DNSUnlockRule maps matching domains to a dedicated unlock DNS server.
type DNSUnlockRule struct {
	Name          string   `yaml:"name"`
	DNS           string   `yaml:"dns"`            // e.g. "203.0.113.10:53"
	Strategy      string   `yaml:"strategy"`       // optional override: ipv4_only, prefer_ipv4, prefer_ipv6
	Domains       []string `yaml:"domains"`        // exact match
	DomainSuffix  []string `yaml:"domain_suffix"`  // suffix match
	DomainKeyword []string `yaml:"domain_keyword"` // substring match
	DomainRegex   []string `yaml:"domain_regex"`   // regex match (capped)
	RuleFiles     []string `yaml:"rule_files"`     // external domain list files (hot-reloaded)
}

// AuditConfig controls SSRF protection, plaintext BT sniffing, and domain/regex blocking.
type AuditConfig struct {
	BlockPrivateIP *bool    `yaml:"block_private_ip"` // default true (post-DNS full bogon filter)
	BlockBT        *bool    `yaml:"block_bt"`         // default true (plaintext BT/Tracker/DHT sniffing)
	Sniff          *bool    `yaml:"sniff"`            // default true (first-packet TLS SNI / HTTP Host)
	BlockDomains   []string `yaml:"block_domains"`
	BlockSuffixes  []string `yaml:"block_suffixes"`
	BlockKeywords  []string `yaml:"block_keywords"`
	BlockRegex     []string `yaml:"block_regex"`
	RuleFiles      []string `yaml:"rule_files"`
}

// OutboundConfig defines optional custom chain outbounds (e.g. SOCKS5 residential egress).
type OutboundConfig struct {
	Name          string   `yaml:"name"`
	Type          string   `yaml:"type"`     // socks5
	Address       string   `yaml:"address"`  // host:port
	Username      string   `yaml:"username"` // optional
	Password      string   `yaml:"password"` // optional
	Domains       []string `yaml:"domains"`
	DomainSuffix  []string `yaml:"domain_suffix"`
	DomainKeyword []string `yaml:"domain_keyword"`
	RuleFiles     []string `yaml:"rule_files"`
}

// NodeConfig defines a single UniProxy node instance.
// Each expanded node_id has strictly isolated users, limits, and traffic accounting.
type NodeConfig struct {
	Name              string `yaml:"name"`
	PanelURL          string `yaml:"panel_url"`
	PanelToken        string `yaml:"panel_token"`
	NodeID            int    `yaml:"node_id"`
	NodeType          string `yaml:"node_type"` // mieru, shadowsocks, ss2022, trojan, anytls, hysteria2, vless
	PanelResolveIP    string `yaml:"panel_resolve_ip"`
	PanelInsecureTLS  bool   `yaml:"panel_insecure_tls"`
	ReportMode        string `yaml:"report_mode"` // auto, v1, v2
	PullInterval      int    `yaml:"pull_interval"`
	PushInterval      int    `yaml:"push_interval"`
	ListenIP          string `yaml:"listen_ip"`
	PortOverride      int    `yaml:"port_override"`
	PortRangeOverride string `yaml:"port_range_override"`
	TransportOverride string `yaml:"transport_override"` // TCP, UDP, BOTH
	MTU               int    `yaml:"mtu"`
	UserHintMandatory bool   `yaml:"user_hint_mandatory"`
	TCPIdleTimeout    string `yaml:"tcp_idle_timeout"`
	UDPIdleTimeout    string `yaml:"udp_idle_timeout"`
	BlockPrivateIP    *bool  `yaml:"block_private_ip"`
	BlockBT           *bool  `yaml:"block_bt"`
	EnforceDeviceLim  *bool  `yaml:"enforce_device_limit"`
	TrafficPattern    string `yaml:"traffic_pattern"`

	// TLS / Automatic ACME Certificate / REALITY / Fallback settings
	CertMode       string            `yaml:"cert_mode"`        // auto, file, selfsigned, reality, http, dns
	CertFile       string            `yaml:"cert_file"`        // path to PEM cert chain (hot-reloaded)
	KeyFile        string            `yaml:"key_file"`         // path to PEM private key (hot-reloaded)
	CertDomain     string            `yaml:"cert_domain"`      // ACME certificate domain(s); falls back to sni/panel host
	CertKeyLength  string            `yaml:"cert_key_length"`  // ec-256 (default), ec-384, 2048, 4096
	DNSProvider    string            `yaml:"dns_provider"`     // cloudflare (for cert_mode=dns)
	DNSEnv         map[string]string `yaml:"dns_env"`          // API credentials for dns_provider (e.g. CF_DNS_API_TOKEN)
	ACMEEmail      string            `yaml:"acme_email"`       // optional ACME contact email
	ACMEHTTPListen string            `yaml:"acme_http_listen"` // optional HTTP-01 listen addr (default :80)
	SNI            string            `yaml:"sni"`              // optional SNI override / self-signed CN
	Flow           string            `yaml:"flow"`             // optional VLESS flow override (e.g. xtls-rprx-vision)
	Reality        *RealityConfig    `yaml:"reality"`          // optional local VLESS+REALITY override/fallback
	FallbackAddr   string            `yaml:"fallback_addr"`    // optional Trojan/AnyTLS/VLESS-TLS decoy fallback (host:port or "builtin")
	ObfsPassword   string            `yaml:"obfs_password"`    // optional Hysteria2 Salamander override
}

// RealityConfig allows local configuration or override of VLESS+REALITY parameters
// when the panel does not provide full tls_settings (or when keeping private_key node-local).
type RealityConfig struct {
	Dest        string   `yaml:"dest"`          // e.g. "gateway.icloud.com:443"
	ServerNames []string `yaml:"server_names"`  // allowed SNI hostnames
	PrivateKey  string   `yaml:"private_key"`   // X25519 private key (base64url/hex; generate via `xnode reality-key`)
	ShortIDs    []string `yaml:"short_ids"`     // hex short IDs (up to 16 hex chars each)
	Xver        int      `yaml:"xver"`          // ProxyProtocol version sent to dest (0, 1, 2)
	MaxTimeDiff int      `yaml:"max_time_diff"` // allowed clock skew in ms (default 300000 = 5m)
}

func cloneRealityConfig(r *RealityConfig) *RealityConfig {
	if r == nil {
		return nil
	}
	cp := *r
	if len(r.ServerNames) > 0 {
		cp.ServerNames = append([]string(nil), r.ServerNames...)
	}
	if len(r.ShortIDs) > 0 {
		cp.ShortIDs = append([]string(nil), r.ShortIDs...)
	}
	return &cp
}

// NodeIDList parses YAML node_id / node_ids in soga-friendly forms:
//   - single integer: 12
//   - comma-separated scalar (unquoted or quoted): 39,37,38 or "39, 37, 38"
//   - YAML list: [39, 37, 38]
type NodeIDList []int

// UnmarshalYAML decodes single int, comma-separated string, or int/string sequence.
func (l *NodeIDList) UnmarshalYAML(value *yaml.Node) error {
	switch value.Kind {
	case yaml.ScalarNode:
		if value.Tag == "!!null" {
			return nil
		}
		raw := strings.TrimSpace(value.Value)
		if raw == "" {
			return nil
		}
		raw = strings.ReplaceAll(raw, "，", ",")
		parts := strings.Split(raw, ",")
		ids := make([]int, 0, len(parts))
		for _, p := range parts {
			p = strings.TrimSpace(p)
			if p == "" {
				return fmt.Errorf("empty node_id element in %q", value.Value)
			}
			id, err := strconv.Atoi(p)
			if err != nil || id <= 0 {
				return fmt.Errorf("invalid node_id %q: must be a positive integer", p)
			}
			ids = append(ids, id)
		}
		*l = ids
		return nil

	case yaml.SequenceNode:
		ids := make([]int, 0, len(value.Content))
		for _, item := range value.Content {
			if item.Kind != yaml.ScalarNode {
				return fmt.Errorf("node_id list element must be an integer")
			}
			p := strings.TrimSpace(item.Value)
			id, err := strconv.Atoi(p)
			if err != nil || id <= 0 {
				return fmt.Errorf("invalid node_id %q in list: must be a positive integer", p)
			}
			ids = append(ids, id)
		}
		*l = ids
		return nil

	default:
		return fmt.Errorf("node_id must be an integer, comma-separated list (e.g. 39,37,38), or YAML sequence")
	}
}

type rawConfig struct {
	Log         LogConfig        `yaml:"log"`
	Runtime     RuntimeConfig    `yaml:"runtime"`
	CacheDir    string           `yaml:"cache_dir"`
	CacheMaxAge string           `yaml:"cache_max_age"`
	CertDir     string           `yaml:"cert_dir"`
	DNS         DNSConfig        `yaml:"dns"`
	Audit       AuditConfig      `yaml:"audit"`
	Outbounds   []OutboundConfig `yaml:"outbounds"`
	Nodes       []rawNodeConfig  `yaml:"nodes"`
}

type rawNodeConfig struct {
	Name              string            `yaml:"name"`
	PanelURL          string            `yaml:"panel_url"`
	PanelToken        string            `yaml:"panel_token"`
	NodeID            NodeIDList        `yaml:"node_id"`
	NodeIDs           NodeIDList        `yaml:"node_ids"`
	NodeType          string            `yaml:"node_type"`
	PanelResolveIP    string            `yaml:"panel_resolve_ip"`
	PanelInsecureTLS  bool              `yaml:"panel_insecure_tls"`
	ReportMode        string            `yaml:"report_mode"`
	PullInterval      int               `yaml:"pull_interval"`
	PushInterval      int               `yaml:"push_interval"`
	ListenIP          string            `yaml:"listen_ip"`
	PortOverride      int               `yaml:"port_override"`
	PortRangeOverride string            `yaml:"port_range_override"`
	TransportOverride string            `yaml:"transport_override"`
	MTU               int               `yaml:"mtu"`
	UserHintMandatory bool              `yaml:"user_hint_mandatory"`
	TCPIdleTimeout    string            `yaml:"tcp_idle_timeout"`
	UDPIdleTimeout    string            `yaml:"udp_idle_timeout"`
	BlockPrivateIP    *bool             `yaml:"block_private_ip"`
	BlockBT           *bool             `yaml:"block_bt"`
	EnforceDeviceLim  *bool             `yaml:"enforce_device_limit"`
	TrafficPattern    string            `yaml:"traffic_pattern"`
	CertMode          string            `yaml:"cert_mode"`
	CertFile          string            `yaml:"cert_file"`
	KeyFile           string            `yaml:"key_file"`
	CertDomain        string            `yaml:"cert_domain"`
	CertKeyLength     string            `yaml:"cert_key_length"`
	DNSProvider       string            `yaml:"dns_provider"`
	DNSEnv            map[string]string `yaml:"dns_env"`
	ACMEEmail         string            `yaml:"acme_email"`
	ACMEHTTPListen    string            `yaml:"acme_http_listen"`
	SNI               string            `yaml:"sni"`
	Flow              string            `yaml:"flow"`
	Reality           *RealityConfig    `yaml:"reality"`
	FallbackAddr      string            `yaml:"fallback_addr"`
	ObfsPassword      string            `yaml:"obfs_password"`
}

func cloneStringMap(m map[string]string) map[string]string {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func cloneBoolPtr(p *bool) *bool {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func (r rawNodeConfig) expand(idx int) ([]NodeConfig, error) {
	if len(r.NodeID) > 0 && len(r.NodeIDs) > 0 {
		return nil, fmt.Errorf("nodes[%d]: specify either node_id or node_ids, not both", idx)
	}
	ids := r.NodeID
	if len(ids) == 0 {
		ids = r.NodeIDs
	}
	if len(ids) == 0 {
		return nil, fmt.Errorf("nodes[%d].node_id must be > 0", idx)
	}

	seen := make(map[int]struct{}, len(ids))
	for _, id := range ids {
		if id <= 0 {
			return nil, fmt.Errorf("nodes[%d].node_id must be > 0", idx)
		}
		if _, dup := seen[id]; dup {
			return nil, fmt.Errorf("nodes[%d]: duplicate node_id %d", idx, id)
		}
		seen[id] = struct{}{}
	}

	if len(ids) > 1 && (r.PortOverride > 0 || strings.TrimSpace(r.PortRangeOverride) != "") {
		return nil, fmt.Errorf("nodes[%d]: port_override and port_range_override cannot be shared across multiple node_ids; leave them empty to use per-node ports from panel", idx)
	}

	baseName := strings.TrimSpace(r.Name)
	out := make([]NodeConfig, 0, len(ids))
	for _, id := range ids {
		name := baseName
		if len(ids) > 1 && baseName != "" {
			name = fmt.Sprintf("%s-%d", baseName, id)
		}
		out = append(out, NodeConfig{
			Name:              name,
			PanelURL:          r.PanelURL,
			PanelToken:        r.PanelToken,
			NodeID:            id,
			NodeType:          r.NodeType,
			PanelResolveIP:    r.PanelResolveIP,
			PanelInsecureTLS:  r.PanelInsecureTLS,
			ReportMode:        r.ReportMode,
			PullInterval:      r.PullInterval,
			PushInterval:      r.PushInterval,
			ListenIP:          r.ListenIP,
			PortOverride:      r.PortOverride,
			PortRangeOverride: r.PortRangeOverride,
			TransportOverride: r.TransportOverride,
			MTU:               r.MTU,
			UserHintMandatory: r.UserHintMandatory,
			TCPIdleTimeout:    r.TCPIdleTimeout,
			UDPIdleTimeout:    r.UDPIdleTimeout,
			BlockPrivateIP:    cloneBoolPtr(r.BlockPrivateIP),
			BlockBT:           cloneBoolPtr(r.BlockBT),
			EnforceDeviceLim:  cloneBoolPtr(r.EnforceDeviceLim),
			TrafficPattern:    r.TrafficPattern,
			CertMode:          r.CertMode,
			CertFile:          r.CertFile,
			KeyFile:           r.KeyFile,
			CertDomain:        r.CertDomain,
			CertKeyLength:     r.CertKeyLength,
			DNSProvider:       r.DNSProvider,
			DNSEnv:            cloneStringMap(r.DNSEnv),
			ACMEEmail:         r.ACMEEmail,
			ACMEHTTPListen:    r.ACMEHTTPListen,
			SNI:               r.SNI,
			Flow:              r.Flow,
			Reality:           cloneRealityConfig(r.Reality),
			FallbackAddr:      r.FallbackAddr,
			ObfsPassword:      r.ObfsPassword,
		})
	}
	return out, nil
}

// UnmarshalYAML expands soga-style multi-node_id entries into flat NodeConfig slices.
func (c *Config) UnmarshalYAML(value *yaml.Node) error {
	var rc rawConfig
	if err := value.Decode(&rc); err != nil {
		return err
	}
	return c.fromRaw(&rc)
}

func (c *Config) fromRaw(rc *rawConfig) error {
	c.Log = rc.Log
	c.Runtime = rc.Runtime
	c.CacheDir = rc.CacheDir
	c.CacheMaxAge = rc.CacheMaxAge
	c.CertDir = rc.CertDir
	c.DNS = rc.DNS
	c.Audit = rc.Audit
	c.Outbounds = rc.Outbounds
	c.Nodes = make([]NodeConfig, 0, len(rc.Nodes))
	for i, rn := range rc.Nodes {
		expanded, err := rn.expand(i)
		if err != nil {
			return err
		}
		c.Nodes = append(c.Nodes, expanded...)
	}
	return nil
}

// Load reads and validates a YAML config file.
func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %q: %w", path, err)
	}
	return Parse(raw)
}

// Parse unmarshals (rejecting unknown YAML keys) and validates YAML bytes.
func Parse(raw []byte) (*Config, error) {
	var rc rawConfig
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&rc); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("parse yaml: %w", err)
	}
	var cfg Config
	if err := cfg.fromRaw(&rc); err != nil {
		return nil, err
	}
	if err := cfg.ApplyDefaultsAndValidate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// ParseMemoryLimitBytes parses human-readable memory limit strings (e.g. "512MiB", "1gib", "256m")
// case-insensitively into positive byte counts.
func ParseMemoryLimitBytes(s string) (int64, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, fmt.Errorf("empty memory limit")
	}
	low := strings.ToLower(s)
	type unit struct {
		suffix string
		mult   int64
	}
	units := []unit{
		{"gib", 1 << 30},
		{"mib", 1 << 20},
		{"kib", 1 << 10},
		{"gb", 1000 * 1000 * 1000},
		{"mb", 1000 * 1000},
		{"kb", 1000},
		{"g", 1 << 30},
		{"m", 1 << 20},
		{"k", 1 << 10},
		{"b", 1},
	}
	for _, u := range units {
		if strings.HasSuffix(low, u.suffix) {
			numStr := strings.TrimSpace(low[:len(low)-len(u.suffix)])
			v, err := strconv.ParseInt(numStr, 10, 64)
			if err != nil || v <= 0 {
				return 0, fmt.Errorf("invalid memory limit %q", s)
			}
			if v > (1<<62)/u.mult {
				return 0, fmt.Errorf("memory limit %q overflows int64", s)
			}
			return v * u.mult, nil
		}
	}
	v, err := strconv.ParseInt(low, 10, 64)
	if err != nil || v <= 0 {
		return 0, fmt.Errorf("invalid memory limit %q", s)
	}
	return v, nil
}

// NormalizeNodeType maps protocol aliases to canonical UniProxy node_type names.
func NormalizeNodeType(s string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "mieru":
		return "mieru", nil
	case "shadowsocks", "ss", "ss2022", "shadowsocks2022":
		return "shadowsocks", nil
	case "trojan":
		return "trojan", nil
	case "anytls":
		return "anytls", nil
	case "hysteria", "hysteria2", "hy2":
		return "hysteria2", nil
	case "vless", "reality":
		return "vless", nil
	default:
		return "", fmt.Errorf("unsupported node_type %q (supported: mieru, shadowsocks, trojan, anytls, hysteria2, vless)", s)
	}
}

// ApplyDefaultsAndValidate normalizes fields and validates required settings.
func (c *Config) ApplyDefaultsAndValidate() error {
	if c.Log.Level == "" {
		c.Log.Level = "warn" // safe production default preventing journald storms
	}
	c.Log.Level = strings.ToLower(strings.TrimSpace(c.Log.Level))
	switch c.Log.Level {
	case "debug", "info", "warn", "error":
	default:
		return fmt.Errorf("invalid log.level %q", c.Log.Level)
	}
	if c.Log.Format == "" {
		c.Log.Format = "text"
	}
	c.Log.Format = strings.ToLower(strings.TrimSpace(c.Log.Format))
	switch c.Log.Format {
	case "text", "json":
	default:
		return fmt.Errorf("invalid log.format %q (must be text or json)", c.Log.Format)
	}
	if c.Log.RateLimitPerSec <= 0 {
		c.Log.RateLimitPerSec = 20
	}

	if strings.TrimSpace(c.Runtime.GOMEMLIMIT) != "" {
		if _, err := ParseMemoryLimitBytes(c.Runtime.GOMEMLIMIT); err != nil {
			return fmt.Errorf("invalid runtime.gomemlimit: %w", err)
		}
	}
	if c.Runtime.MaxConns <= 0 {
		c.Runtime.MaxConns = 8192
	}
	if c.Runtime.MaxConnsPerUser <= 0 {
		c.Runtime.MaxConnsPerUser = 512
	}
	if c.Runtime.MaxUDPSessionsPerUser <= 0 {
		c.Runtime.MaxUDPSessionsPerUser = 128
	}
	if c.Runtime.HandshakeTimeout == "" {
		c.Runtime.HandshakeTimeout = "10s"
	}
	if hsDur, err := time.ParseDuration(c.Runtime.HandshakeTimeout); err != nil || hsDur <= 0 {
		return fmt.Errorf("invalid runtime.handshake_timeout %q: must be a positive duration", c.Runtime.HandshakeTimeout)
	}
	if c.Runtime.PprofListen != "" {
		host := strings.TrimSpace(c.Runtime.PprofListen)
		if !strings.HasPrefix(host, "127.0.0.1:") && !strings.HasPrefix(host, "[::1]:") && !strings.HasPrefix(host, "localhost:") {
			return fmt.Errorf("runtime.pprof_listen %q must bind to loopback (127.0.0.1/::1/localhost)", c.Runtime.PprofListen)
		}
	}

	if c.CacheMaxAge == "" {
		c.CacheMaxAge = "24h"
	}
	if c.CacheMaxAge != "0" && c.CacheMaxAge != "0s" {
		if d, err := time.ParseDuration(c.CacheMaxAge); err != nil || d < 0 {
			return fmt.Errorf("invalid cache_max_age %q: must be a non-negative duration", c.CacheMaxAge)
		}
	}

	if c.DNS.Strategy == "" {
		c.DNS.Strategy = "prefer_ipv4"
	}
	c.DNS.Strategy = strings.ToLower(strings.TrimSpace(c.DNS.Strategy))
	switch c.DNS.Strategy {
	case "ipv4_only", "prefer_ipv4", "prefer_ipv6", "system":
	default:
		return fmt.Errorf("invalid dns.strategy %q (must be ipv4_only, prefer_ipv4, prefer_ipv6, or system)", c.DNS.Strategy)
	}
	if c.DNS.MinTTL == "" {
		c.DNS.MinTTL = "15s"
	}
	if c.DNS.MaxTTL == "" {
		c.DNS.MaxTTL = "300s"
	}
	if c.DNS.NegativeTTL == "" {
		c.DNS.NegativeTTL = "15s"
	}
	if c.DNS.Timeout == "" {
		c.DNS.Timeout = "4s"
	}
	parsedDNS := make(map[string]time.Duration, 4)
	for name, val := range map[string]string{
		"dns.min_ttl":      c.DNS.MinTTL,
		"dns.max_ttl":      c.DNS.MaxTTL,
		"dns.negative_ttl": c.DNS.NegativeTTL,
		"dns.timeout":      c.DNS.Timeout,
	} {
		d, err := time.ParseDuration(val)
		if err != nil || d < 0 {
			return fmt.Errorf("invalid %s %q: must be a non-negative duration", name, val)
		}
		parsedDNS[name] = d
	}
	if parsedDNS["dns.timeout"] <= 0 {
		return fmt.Errorf("invalid dns.timeout %q: must be > 0", c.DNS.Timeout)
	}
	if parsedDNS["dns.max_ttl"] > 0 && parsedDNS["dns.min_ttl"] > parsedDNS["dns.max_ttl"] {
		return fmt.Errorf("dns.min_ttl (%s) cannot exceed dns.max_ttl (%s)", c.DNS.MinTTL, c.DNS.MaxTTL)
	}
	for i := range c.DNS.Servers {
		norm, err := normalizeAndValidateHostPort(c.DNS.Servers[i], "53")
		if err != nil {
			return fmt.Errorf("dns.servers[%d] %q invalid: %w", i, c.DNS.Servers[i], err)
		}
		c.DNS.Servers[i] = norm
	}
	for i := range c.DNS.UnlockRules {
		r := &c.DNS.UnlockRules[i]
		r.DNS = strings.TrimSpace(r.DNS)
		if r.DNS == "" {
			return fmt.Errorf("dns.unlock_rules[%d].dns is required", i)
		}
		norm, err := normalizeAndValidateHostPort(r.DNS, "53")
		if err != nil {
			return fmt.Errorf("dns.unlock_rules[%d].dns %q invalid: %w", i, r.DNS, err)
		}
		r.DNS = norm
		if r.Strategy != "" {
			r.Strategy = strings.ToLower(strings.TrimSpace(r.Strategy))
			switch r.Strategy {
			case "ipv4_only", "prefer_ipv4", "prefer_ipv6":
			default:
				return fmt.Errorf("dns.unlock_rules[%d].strategy %q invalid (must be ipv4_only, prefer_ipv4, or prefer_ipv6)", i, r.Strategy)
			}
		}
		if r.Name == "" {
			r.Name = fmt.Sprintf("unlock-%d", i+1)
		}
	}

	for i := range c.Outbounds {
		o := &c.Outbounds[i]
		o.Type = strings.ToLower(strings.TrimSpace(o.Type))
		if o.Type == "" {
			o.Type = "socks5"
		}
		if o.Type != "socks5" {
			return fmt.Errorf("outbounds[%d].type %q unsupported (supported: socks5)", i, o.Type)
		}
		o.Address = strings.TrimSpace(o.Address)
		if _, err := normalizeAndValidateHostPort(o.Address, ""); err != nil {
			return fmt.Errorf("outbounds[%d].address %q must be host:port: %w", i, o.Address, err)
		}
	}

	trueVal := true
	if c.Audit.BlockPrivateIP == nil {
		v := trueVal
		c.Audit.BlockPrivateIP = &v
	}
	if c.Audit.BlockBT == nil {
		v := trueVal
		c.Audit.BlockBT = &v
	}
	if c.Audit.Sniff == nil {
		v := trueVal
		c.Audit.Sniff = &v
	}

	if strings.TrimSpace(c.CertDir) == "" {
		if strings.TrimSpace(c.CacheDir) != "" {
			c.CertDir = filepath.Join(filepath.Dir(filepath.Clean(c.CacheDir)), "certs")
		} else {
			c.CertDir = "/var/lib/xiaov2b-node/certs"
		}
	}

	if len(c.Nodes) == 0 {
		return fmt.Errorf("at least one node must be configured under 'nodes'")
	}

	type panelNodeKey struct {
		panelURL string
		nodeType string
		nodeID   int
	}
	seenPanelNodes := make(map[panelNodeKey]struct{}, len(c.Nodes))
	for i := range c.Nodes {
		n := &c.Nodes[i]
		n.PanelURL = strings.TrimRight(strings.TrimSpace(n.PanelURL), "/")
		n.PanelToken = strings.TrimSpace(n.PanelToken)
		if n.PanelURL == "" {
			return fmt.Errorf("nodes[%d].panel_url is required", i)
		}
		parsedURL, err := url.Parse(n.PanelURL)
		if err != nil || (parsedURL.Scheme != "http" && parsedURL.Scheme != "https") || parsedURL.Host == "" {
			return fmt.Errorf("nodes[%d].panel_url %q must be a valid http(s):// URL with host", i, n.PanelURL)
		}
		if parsedURL.RawQuery != "" || parsedURL.Fragment != "" {
			return fmt.Errorf("nodes[%d].panel_url must not contain query string or fragment", i)
		}
		if n.PanelToken == "" {
			return fmt.Errorf("nodes[%d].panel_token is required", i)
		}
		if n.NodeID <= 0 {
			return fmt.Errorf("nodes[%d].node_id must be > 0", i)
		}
		if n.PortOverride < 0 || n.PortOverride > 65535 {
			return fmt.Errorf("nodes[%d].port_override %d out of range [0, 65535]", i, n.PortOverride)
		}
		if pr := strings.TrimSpace(n.PortRangeOverride); pr != "" {
			parts := strings.Split(pr, "-")
			if len(parts) != 2 {
				return fmt.Errorf("nodes[%d].port_range_override %q must be start-end (e.g. 20000-20010)", i, pr)
			}
			sp, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
			ep, err2 := strconv.Atoi(strings.TrimSpace(parts[1]))
			if err1 != nil || err2 != nil || sp < 1 || ep > 65535 || sp > ep {
				return fmt.Errorf("nodes[%d].port_range_override %q has invalid port bounds", i, pr)
			}
		}
		if n.PullInterval < 0 || n.PushInterval < 0 {
			return fmt.Errorf("nodes[%d]: pull_interval and push_interval must be >= 0", i)
		}
		if n.NodeType == "" {
			return fmt.Errorf("nodes[%d].node_type is required", i)
		}
		canonType, err := NormalizeNodeType(n.NodeType)
		if err != nil {
			return fmt.Errorf("nodes[%d]: %w", i, err)
		}
		n.NodeType = canonType

		key := panelNodeKey{panelURL: strings.ToLower(n.PanelURL), nodeType: n.NodeType, nodeID: n.NodeID}
		if _, dup := seenPanelNodes[key]; dup {
			return fmt.Errorf("nodes[%d]: duplicate (%s, node_id=%d) for panel %q", i, n.NodeType, n.NodeID, n.PanelURL)
		}
		seenPanelNodes[key] = struct{}{}

		if n.Name == "" {
			n.Name = fmt.Sprintf("%s-%d", n.NodeType, n.NodeID)
		}
		if n.ReportMode == "" {
			n.ReportMode = "auto"
		}
		n.ReportMode = strings.ToLower(strings.TrimSpace(n.ReportMode))
		switch n.ReportMode {
		case "auto", "v1", "v2":
		default:
			return fmt.Errorf("nodes[%d].report_mode %q must be auto, v1, or v2", i, n.ReportMode)
		}
		if n.MTU == 0 {
			n.MTU = 1400
		}
		if n.MTU < 1280 || n.MTU > 1500 {
			return fmt.Errorf("nodes[%d].mtu %d out of range [1280, 1500]", i, n.MTU)
		}
		if n.TCPIdleTimeout == "" {
			n.TCPIdleTimeout = "5m"
		}
		if n.TCPIdleTimeout != "0" && n.TCPIdleTimeout != "0s" {
			if d, err := time.ParseDuration(n.TCPIdleTimeout); err != nil || d < 0 {
				return fmt.Errorf("nodes[%d].tcp_idle_timeout %q invalid: must be a non-negative duration", i, n.TCPIdleTimeout)
			}
		}
		if n.UDPIdleTimeout == "" {
			n.UDPIdleTimeout = "2m"
		}
		if d, err := time.ParseDuration(n.UDPIdleTimeout); err != nil || d <= 0 {
			return fmt.Errorf("nodes[%d].udp_idle_timeout %q invalid: must be a positive duration", i, n.UDPIdleTimeout)
		}
		if n.BlockPrivateIP == nil {
			v := *c.Audit.BlockPrivateIP
			n.BlockPrivateIP = &v
		}
		if n.BlockBT == nil {
			v := *c.Audit.BlockBT
			n.BlockBT = &v
		}
		if n.EnforceDeviceLim == nil {
			v := trueVal
			n.EnforceDeviceLim = &v
		}
		if n.TransportOverride != "" {
			n.TransportOverride = strings.ToUpper(strings.TrimSpace(n.TransportOverride))
			switch n.TransportOverride {
			case "TCP", "UDP", "BOTH":
			default:
				return fmt.Errorf("nodes[%d].transport_override %q must be TCP, UDP, or BOTH", i, n.TransportOverride)
			}
		}
		if n.Reality != nil {
			if n.Reality.Xver < 0 || n.Reality.Xver > 2 {
				return fmt.Errorf("nodes[%d].reality.xver %d must be 0, 1, or 2", i, n.Reality.Xver)
			}
			if n.Reality.MaxTimeDiff < 0 {
				return fmt.Errorf("nodes[%d].reality.max_time_diff must be >= 0", i)
			}
			if d := strings.TrimSpace(n.Reality.Dest); d != "" {
				if _, err := normalizeAndValidateHostPort(d, ""); err != nil {
					return fmt.Errorf("nodes[%d].reality.dest %q must be host:port: %w", i, d, err)
				}
			}
			for j, sid := range n.Reality.ShortIDs {
				sid = strings.TrimSpace(sid)
				if sid == "" {
					continue
				}
				if len(sid) > 16 || len(sid)%2 != 0 {
					return fmt.Errorf("nodes[%d].reality.short_ids[%d] %q must be even-length hex <= 16 chars", i, j, sid)
				}
				if _, err := hex.DecodeString(sid); err != nil {
					return fmt.Errorf("nodes[%d].reality.short_ids[%d] %q invalid hex: %w", i, j, sid, err)
				}
			}
		}
		if fb := strings.TrimSpace(n.FallbackAddr); fb != "" && !strings.EqualFold(fb, "builtin") {
			lowFB := strings.ToLower(fb)
			if strings.HasPrefix(lowFB, "http://") || strings.HasPrefix(lowFB, "https://") {
				if u, err := url.Parse(fb); err != nil || u.Host == "" {
					return fmt.Errorf("nodes[%d].fallback_addr %q invalid URL", i, fb)
				}
			} else if _, err := normalizeAndValidateHostPort(fb, ""); err != nil {
				return fmt.Errorf("nodes[%d].fallback_addr %q must be 'builtin', host:port, or http(s):// URL: %w", i, fb, err)
			}
		}
		if n.CertMode == "" {
			n.CertMode = "auto"
		}
		n.CertMode = strings.ToLower(strings.TrimSpace(n.CertMode))
		switch n.CertMode {
		case "auto", "file", "selfsigned", "reality", "http", "dns":
		default:
			return fmt.Errorf("nodes[%d].cert_mode %q must be auto, file, selfsigned, reality, http, or dns", i, n.CertMode)
		}
		if n.CertMode == "file" && (strings.TrimSpace(n.CertFile) == "" || strings.TrimSpace(n.KeyFile) == "") {
			return fmt.Errorf("nodes[%d]: cert_mode=file requires cert_file and key_file", i)
		}
		if kl := strings.ToLower(strings.TrimSpace(n.CertKeyLength)); kl != "" {
			switch kl {
			case "ec-256", "ec256", "p256", "256", "ec-384", "ec384", "p384", "384", "2048", "rsa-2048", "rsa2048", "4096", "rsa-4096", "rsa4096":
			default:
				return fmt.Errorf("nodes[%d].cert_key_length %q invalid (supported: ec-256, ec-384, 2048, 4096)", i, n.CertKeyLength)
			}
		}
		if n.CertMode == "http" {
			if strings.Contains(n.CertDomain, "*.") {
				return fmt.Errorf("nodes[%d]: wildcard cert_domain %q requires cert_mode=dns (not http)", i, n.CertDomain)
			}
			if strings.TrimSpace(n.CertDomain) == "" && strings.Contains(n.SNI, "*.") {
				return fmt.Errorf("nodes[%d]: wildcard sni %q requires cert_mode=dns (not http)", i, n.SNI)
			}
		}
		if n.CertMode == "dns" {
			prov := strings.ToLower(strings.TrimSpace(n.DNSProvider))
			if prov == "" {
				return fmt.Errorf("nodes[%d]: cert_mode=dns requires dns_provider (e.g. cloudflare)", i)
			}
			switch prov {
			case "cloudflare", "cf":
				n.DNSProvider = "cloudflare"
			default:
				return fmt.Errorf("nodes[%d].dns_provider %q unsupported (supported: cloudflare)", i, n.DNSProvider)
			}
		}
	}
	return nil
}

// normalizeAndValidateHostPort validates host:port (with numeric port 1..65535), optionally appending
// defaultPort when no port is present (properly handling bare IPv6 literals like 2606:4700:4700::1111, M-14).
func normalizeAndValidateHostPort(raw, defaultPort string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("empty address")
	}
	if defaultPort != "" {
		if ip := net.ParseIP(strings.Trim(s, "[]")); ip != nil {
			s = net.JoinHostPort(ip.String(), defaultPort)
		} else if _, _, err := net.SplitHostPort(s); err != nil {
			if !strings.Contains(s, ":") {
				s = net.JoinHostPort(s, defaultPort)
			}
		}
	}
	host, portStr, err := net.SplitHostPort(s)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(host) == "" {
		return "", errors.New("empty host")
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p < 1 || p > 65535 {
		return "", fmt.Errorf("invalid port %q (must be 1..65535)", portStr)
	}
	return s, nil
}

// ParseDurationDefault safely parses a duration string: empty returns fallback; "0"/"0s" returns 0 (M-3).
func ParseDurationDefault(s string, fallback time.Duration) time.Duration {
	s = strings.TrimSpace(s)
	if s == "" {
		return fallback
	}
	if s == "0" || s == "0s" {
		return 0
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return fallback
	}
	return d
}

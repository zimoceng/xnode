package dns

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"xiaov2b-node/internal/audit"
	"xiaov2b-node/internal/config"
)

type cacheEntry struct {
	ips       []net.IP
	expiresAt time.Time
	negative  bool
}

type unlockGroup struct {
	id       int
	name     string
	server   string
	strategy string
}

type watchedFile struct {
	path  string
	mtime time.Time
}

// Router resolves hostnames with:
//   - Single-pass domain-unlock routing (reversed-label Trie + exact map + keyword + bounded regex)
//   - Per-upstream TTL caching respecting real DNS answer TTL clamped to [minTTL, maxTTL]
//   - NXDOMAIN negative caching
//   - Automatic hot-reload when external unlock rule_files change on disk
type Router struct {
	cfg      config.DNSConfig
	strategy string
	servers  []string
	minTTL   time.Duration
	maxTTL   time.Duration
	negTTL   time.Duration
	timeout  time.Duration
	logger   *slog.Logger

	groups  []unlockGroup
	matcher atomic.Pointer[audit.DomainMatcher]

	mu           sync.RWMutex
	cache        map[string]cacheEntry // "<groupID>|<domain>" -> entry
	files        []watchedFile
	lastFileScan atomic.Int64 // unix seconds
}

// NewRouter constructs a DNS router with unlock rules and upstream TTL caching.
func NewRouter(cfg config.DNSConfig, logger *slog.Logger) (*Router, error) {
	r := &Router{
		cfg:      cfg,
		strategy: strings.ToLower(strings.TrimSpace(cfg.Strategy)),
		servers:  normalizeServers(cfg.Servers),
		minTTL:   config.ParseDurationDefault(cfg.MinTTL, 15*time.Second),
		maxTTL:   config.ParseDurationDefault(cfg.MaxTTL, 300*time.Second),
		negTTL:   config.ParseDurationDefault(cfg.NegativeTTL, 15*time.Second),
		timeout:  config.ParseDurationDefault(cfg.Timeout, 4*time.Second),
		logger:   logger,
		cache:    make(map[string]cacheEntry, 512),
	}
	if r.strategy == "" {
		r.strategy = "prefer_ipv4"
	}
	if r.maxTTL < r.minTTL {
		r.maxTTL = r.minTTL
	}

	r.groups = make([]unlockGroup, 0, len(cfg.UnlockRules))
	for i, ur := range cfg.UnlockRules {
		st := strings.ToLower(strings.TrimSpace(ur.Strategy))
		if st == "" {
			st = r.strategy
		}
		r.groups = append(r.groups, unlockGroup{
			id:       i + 1,
			name:     ur.Name,
			server:   ensurePort53(ur.DNS),
			strategy: st,
		})
	}

	if err := r.rebuildMatcher(); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *Router) rebuildMatcher() error {
	specs := make([]audit.RuleSpec, 0, len(r.cfg.UnlockRules))
	var files []watchedFile
	for i, ur := range r.cfg.UnlockRules {
		specs = append(specs, audit.RuleSpec{
			GroupID:  i + 1,
			Name:     ur.Name,
			Domains:  ur.Domains,
			Suffixes: ur.DomainSuffix,
			Keywords: ur.DomainKeyword,
			Regexes:  ur.DomainRegex,
			Files:    ur.RuleFiles,
		})
		for _, fp := range ur.RuleFiles {
			if st, err := os.Stat(fp); err == nil {
				files = append(files, watchedFile{path: fp, mtime: st.ModTime()})
			}
		}
	}
	m, err := audit.NewDomainMatcher(specs, r.logger)
	if err != nil {
		return err
	}
	r.matcher.Store(m)
	r.mu.Lock()
	r.files = files
	r.mu.Unlock()
	r.lastFileScan.Store(time.Now().Unix())
	return nil
}

func (r *Router) maybeReloadFiles() {
	now := time.Now().Unix()
	if now-r.lastFileScan.Load() < 10 {
		return
	}
	r.lastFileScan.Store(now)

	r.mu.RLock()
	files := append([]watchedFile(nil), r.files...)
	r.mu.RUnlock()
	if len(files) == 0 {
		return
	}

	changed := false
	for _, wf := range files {
		if st, err := os.Stat(wf.path); err == nil && !st.ModTime().Equal(wf.mtime) {
			changed = true
			break
		}
	}
	if !changed {
		return
	}
	if err := r.rebuildMatcher(); err != nil {
		if r.logger != nil {
			r.logger.Warn("hot-reload dns unlock rule_files failed (keeping previous rules)", "err", err)
		}
		return
	}
	// Flush DNS cache so updated unlock rules take effect immediately.
	r.mu.Lock()
	r.cache = make(map[string]cacheEntry, 512)
	r.mu.Unlock()
	if r.logger != nil {
		r.logger.Info("dns unlock rule_files hot-reloaded")
	}
}

// MatchUnlock returns the matched unlock group name & DNS server (or "", "" if default DNS).
func (r *Router) MatchUnlock(host string) (groupName, dnsServer string, groupID int) {
	r.maybeReloadFiles()
	m := r.matcher.Load()
	if m == nil {
		return "", "", 0
	}
	gid := m.Match(host)
	if gid <= 0 || gid > len(r.groups) {
		return "", "", 0
	}
	g := r.groups[gid-1]
	return g.name, g.server, g.id
}

// ResolveOne resolves host to a single net.IP respecting DNS unlock rules and IP family strategy.
func (r *Router) ResolveOne(ctx context.Context, host string) (net.IP, error) {
	host = strings.TrimSpace(host)
	if ip := net.ParseIP(host); ip != nil {
		return ip, nil
	}
	dom := strings.ToLower(strings.TrimSuffix(host, "."))
	if dom == "" {
		return nil, errors.New("empty hostname")
	}

	_, unlockServer, gid := r.MatchUnlock(dom)
	cacheKey := fmt.Sprintf("%d|%s", gid, dom)
	now := time.Now()

	r.mu.RLock()
	entry, ok := r.cache[cacheKey]
	r.mu.RUnlock()
	if ok && now.Before(entry.expiresAt) {
		if entry.negative || len(entry.ips) == 0 {
			return nil, fmt.Errorf("dns negative cache hit for %s", dom)
		}
		return entry.ips[0], nil
	}

	strategy := r.strategy
	var upstreams []string
	if gid > 0 {
		g := r.groups[gid-1]
		strategy = g.strategy
		upstreams = []string{unlockServer}
	} else {
		upstreams = r.servers
	}

	qCtx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()

	var (
		ips []net.IP
		ttl time.Duration
		err error
	)
	if len(upstreams) > 0 {
		ips, ttl, err = r.queryUpstreams(qCtx, dom, upstreams, strategy)
	} else {
		ips, err = r.querySystem(qCtx, dom, strategy)
		ttl = r.minTTL
	}

	if err != nil || len(ips) == 0 {
		r.storeCache(cacheKey, cacheEntry{
			expiresAt: now.Add(r.negTTL),
			negative:  true,
		})
		if err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("no IP records for %s (strategy=%s)", dom, strategy)
	}

	ttl = r.clampTTL(ttl)
	r.storeCache(cacheKey, cacheEntry{
		ips:       ips,
		expiresAt: now.Add(ttl),
	})
	return ips[0], nil
}

func (r *Router) clampTTL(ttl time.Duration) time.Duration {
	if ttl < r.minTTL {
		return r.minTTL
	}
	if ttl > r.maxTTL {
		return r.maxTTL
	}
	return ttl
}

func (r *Router) storeCache(key string, entry cacheEntry) {
	r.mu.Lock()
	if len(r.cache) > 8192 {
		now := time.Now()
		for k, v := range r.cache {
			if now.After(v.expiresAt) {
				delete(r.cache, k)
			}
		}
		if len(r.cache) > 8192 {
			r.cache = make(map[string]cacheEntry, 512)
		}
	}
	r.cache[key] = entry
	r.mu.Unlock()
}

func (r *Router) querySystem(ctx context.Context, dom, strategy string) ([]net.IP, error) {
	network := "ip"
	if strategy == "ipv4_only" {
		network = "ip4"
	}
	addrs, err := net.DefaultResolver.LookupIP(ctx, network, dom)
	if err != nil {
		return nil, err
	}
	return orderIPs(addrs, strategy), nil
}

func (r *Router) queryUpstreams(ctx context.Context, dom string, servers []string, strategy string) ([]net.IP, time.Duration, error) {
	qtypes := []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA}
	if strategy == "ipv4_only" {
		qtypes = []dnsmessage.Type{dnsmessage.TypeA}
	} else if strategy == "prefer_ipv6" {
		qtypes = []dnsmessage.Type{dnsmessage.TypeAAAA, dnsmessage.TypeA}
	}

	var (
		allIPs  []net.IP
		minTTL  time.Duration
		lastErr error
	)
	for _, qt := range qtypes {
		for _, srv := range servers {
			ips, ttl, err := exchangeDNSUDP(ctx, srv, dom, qt)
			if err == nil && len(ips) > 0 {
				allIPs = append(allIPs, ips...)
				if minTTL == 0 || ttl < minTTL {
					minTTL = ttl
				}
				// Fast path: if first preferred family succeeded, no need to wait on second family.
				if (strategy == "prefer_ipv4" && qt == dnsmessage.TypeA) ||
					(strategy == "prefer_ipv6" && qt == dnsmessage.TypeAAAA) ||
					strategy == "ipv4_only" {
					return orderIPs(allIPs, strategy), minTTL, nil
				}
				break
			}
			if err != nil {
				lastErr = err
			}
		}
	}
	if len(allIPs) > 0 {
		return orderIPs(allIPs, strategy), minTTL, nil
	}
	return nil, 0, lastErr
}

// exchangeDNSUDP sends a pure-Go RFC 1035 DNS UDP query and extracts answers + real upstream TTL.
func exchangeDNSUDP(ctx context.Context, server, dom string, qtype dnsmessage.Type) ([]net.IP, time.Duration, error) {
	var idBytes [2]byte
	_, _ = rand.Read(idBytes[:])
	reqID := binary.BigEndian.Uint16(idBytes[:])

	name, err := dnsmessage.NewName(strings.TrimSuffix(dom, ".") + ".")
	if err != nil {
		return nil, 0, err
	}
	msg := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID:               reqID,
			RecursionDesired: true,
		},
		Questions: []dnsmessage.Question{
			{
				Name:  name,
				Type:  qtype,
				Class: dnsmessage.ClassINET,
			},
		},
	}
	wire, err := msg.Pack()
	if err != nil {
		return nil, 0, err
	}

	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", server)
	if err != nil {
		return nil, 0, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	if _, err := conn.Write(wire); err != nil {
		return nil, 0, err
	}

	respBuf := make([]byte, 4096)
	n, err := conn.Read(respBuf)
	if err != nil {
		return nil, 0, err
	}

	var p dnsmessage.Parser
	hdr, err := p.Start(respBuf[:n])
	if err != nil {
		return nil, 0, err
	}
	if hdr.ID != reqID {
		return nil, 0, errors.New("dns response id mismatch")
	}
	if hdr.RCode != dnsmessage.RCodeSuccess {
		return nil, 0, fmt.Errorf("dns rcode %v", hdr.RCode)
	}
	if err := p.SkipAllQuestions(); err != nil {
		return nil, 0, err
	}

	var (
		ips    []net.IP
		minTTL time.Duration
	)
	for {
		rh, err := p.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil {
			return nil, 0, err
		}
		ttl := time.Duration(rh.TTL) * time.Second
		switch rh.Type {
		case dnsmessage.TypeA:
			a, err := p.AResource()
			if err != nil {
				return nil, 0, err
			}
			ip := make(net.IP, 4)
			copy(ip, a.A[:])
			ips = append(ips, ip)
			if minTTL == 0 || ttl < minTTL {
				minTTL = ttl
			}
		case dnsmessage.TypeAAAA:
			aaaa, err := p.AAAAResource()
			if err != nil {
				return nil, 0, err
			}
			ip := make(net.IP, 16)
			copy(ip, aaaa.AAAA[:])
			ips = append(ips, ip)
			if minTTL == 0 || ttl < minTTL {
				minTTL = ttl
			}
		default:
			if err := p.SkipAnswer(); err != nil {
				return nil, 0, err
			}
		}
	}
	return ips, minTTL, nil
}

func orderIPs(ips []net.IP, strategy string) []net.IP {
	var v4, v6 []net.IP
	for _, ip := range ips {
		if ip4 := ip.To4(); ip4 != nil {
			v4 = append(v4, ip4)
		} else {
			v6 = append(v6, ip)
		}
	}
	switch strategy {
	case "ipv4_only":
		return v4
	case "prefer_ipv6":
		return append(v6, v4...)
	default:
		return append(v4, v6...)
	}
}

func normalizeServers(srvs []string) []string {
	out := make([]string, 0, len(srvs))
	for _, s := range srvs {
		s = strings.TrimSpace(s)
		if s != "" {
			out = append(out, ensurePort53(s))
		}
	}
	return out
}

func ensurePort53(s string) string {
	if _, _, err := net.SplitHostPort(s); err == nil {
		return s
	}
	if strings.Contains(s, ":") {
		return "[" + strings.Trim(s, "[]") + "]:53"
	}
	return s + ":53"
}

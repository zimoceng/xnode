package dns

import (
	"container/list"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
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

const (
	maxDNSCacheEntries = 8192
	edns0UDPSize       = 1232
)

var (
	errAuthoritativeEmpty = errors.New("dns authoritative NXDOMAIN/NODATA")
)

type cacheEntry struct {
	key       string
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

type inflightCall struct {
	done chan struct{}
	ips  []net.IP
	err  error
}

// Router resolves hostnames with:
//   - Single-pass domain-unlock routing (reversed-label Trie + exact map + keyword + bounded regex)
//   - Bounded LRU cache (immune to random-subdomain wipe-all DoS) + singleflight deduplication (P1-10)
//   - Strict RFC 5452 DNS validation, EDNS0(1232B) + TC-to-TCP fallback, per-server failover timeouts
//   - Negative caching strictly for authoritative NXDOMAIN / NODATA (never transient SERVFAIL/timeouts)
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

	mu           sync.Mutex
	cacheMap     map[string]*list.Element
	cacheLRU     *list.List
	inflight     map[string]*inflightCall
	files        []watchedFile
	lastFileScan atomic.Int64  // unix seconds
	rrCounter    atomic.Uint64 // round-robin selector across resolved IPs
}

// NewRouter constructs a hardened DNS router with unlock rules, LRU caching, and RFC 5452 validation.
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
		cacheMap: make(map[string]*list.Element, 512),
		cacheLRU: list.New(),
		inflight: make(map[string]*inflightCall, 64),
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
	prev := r.lastFileScan.Load()
	if now-prev < 10 {
		return
	}
	if !r.lastFileScan.CompareAndSwap(prev, now) {
		return
	}

	r.mu.Lock()
	files := append([]watchedFile(nil), r.files...)
	r.mu.Unlock()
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
	r.cacheMap = make(map[string]*list.Element, 512)
	r.cacheLRU.Init()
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

func (r *Router) getCache(key string, now time.Time) (cacheEntry, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	elem, ok := r.cacheMap[key]
	if !ok {
		return cacheEntry{}, false
	}
	ent := elem.Value.(*cacheEntry)
	if !now.Before(ent.expiresAt) {
		r.cacheLRU.Remove(elem)
		delete(r.cacheMap, key)
		return cacheEntry{}, false
	}
	r.cacheLRU.MoveToFront(elem)
	return *ent, true
}

func (r *Router) storeCache(key string, entry cacheEntry) {
	entry.key = key
	r.mu.Lock()
	defer r.mu.Unlock()

	if elem, ok := r.cacheMap[key]; ok {
		elem.Value = &entry
		r.cacheLRU.MoveToFront(elem)
		return
	}
	elem := r.cacheLRU.PushFront(&entry)
	r.cacheMap[key] = elem

	// Bounded LRU eviction: evict ONLY the oldest entry instead of wiping the entire table (P1-10)!
	for r.cacheLRU.Len() > maxDNSCacheEntries {
		back := r.cacheLRU.Back()
		if back == nil {
			break
		}
		old := back.Value.(*cacheEntry)
		delete(r.cacheMap, old.key)
		r.cacheLRU.Remove(back)
	}
}

func cloneIPs(ips []net.IP) []net.IP {
	if len(ips) == 0 {
		return nil
	}
	out := make([]net.IP, len(ips))
	for i, ip := range ips {
		cp := make(net.IP, len(ip))
		copy(cp, ip)
		out[i] = cp
	}
	return out
}

// pickIP selects one IP from ordered ips using round-robin within the leading preferred IP family.
func (r *Router) pickIP(ips []net.IP) net.IP {
	if len(ips) == 0 {
		return nil
	}
	if len(ips) == 1 {
		return ips[0]
	}
	leadIsV4 := ips[0].To4() != nil
	poolEnd := 1
	for poolEnd < len(ips) && (ips[poolEnd].To4() != nil) == leadIsV4 {
		poolEnd++
	}
	idx := r.rrCounter.Add(1) - 1
	return ips[int(idx%uint64(poolEnd))]
}

// ResolveOne resolves host to a single net.IP respecting DNS unlock rules, LRU cache,
// round-robin multi-IP selection, and detached singleflight deduplication.
func (r *Router) ResolveOne(ctx context.Context, host string) (net.IP, error) {
	ips, err := r.ResolveAll(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("no IP records for %s", host)
	}
	return r.pickIP(ips), nil
}

// ResolveAll resolves host to all ordered net.IP records respecting DNS unlock rules,
// bounded LRU cache, and leader-cancel-safe singleflight deduplication (H-7).
func (r *Router) ResolveAll(ctx context.Context, host string) ([]net.IP, error) {
	host = strings.TrimSpace(host)
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}, nil
	}
	dom := strings.ToLower(strings.TrimSuffix(host, "."))
	if dom == "" {
		return nil, errors.New("empty hostname")
	}

	_, unlockServer, gid := r.MatchUnlock(dom)
	cacheKey := fmt.Sprintf("%d|%s", gid, dom)
	now := time.Now()

	if entry, ok := r.getCache(cacheKey, now); ok {
		if entry.negative || len(entry.ips) == 0 {
			return nil, fmt.Errorf("dns negative cache hit for %s", dom)
		}
		return cloneIPs(entry.ips), nil
	}

	return r.doSingleflight(ctx, cacheKey, func(bgCtx context.Context) ([]net.IP, error) {
		return r.resolveUncached(bgCtx, dom, gid, unlockServer, cacheKey)
	})
}

// doSingleflight deduplicates concurrent cache misses with an independent bounded background
// context so a canceled leader or panic NEVER poisons concurrent followers (H-7).
func (r *Router) doSingleflight(ctx context.Context, cacheKey string, fn func(context.Context) ([]net.IP, error)) ([]net.IP, error) {
	r.mu.Lock()
	if call, ok := r.inflight[cacheKey]; ok {
		r.mu.Unlock()
		select {
		case <-call.done:
			return cloneIPs(call.ips), call.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	call := &inflightCall{done: make(chan struct{})}
	r.inflight[cacheKey] = call
	r.mu.Unlock()

	go func() {
		defer func() {
			if rv := recover(); rv != nil {
				call.err = fmt.Errorf("dns resolver panic: %v", rv)
			}
			r.mu.Lock()
			delete(r.inflight, cacheKey)
			r.mu.Unlock()
			close(call.done)
		}()
		budget := r.timeout * 2
		if budget < 6*time.Second {
			budget = 6 * time.Second
		}
		if budget > 15*time.Second {
			budget = 15 * time.Second
		}
		bgCtx, cancel := context.WithTimeout(context.Background(), budget)
		defer cancel()
		call.ips, call.err = fn(bgCtx)
	}()

	select {
	case <-call.done:
		return cloneIPs(call.ips), call.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// ResolveAllDualStack resolves BOTH IPv4 (A) and IPv6 (AAAA) records with singleflight
// deduplication and without early-returning on prefer_ipv4/prefer_ipv6, used by Fail-Closed
// SOCKS5 chain SSRF pre-checks (M-8).
func (r *Router) ResolveAllDualStack(ctx context.Context, host string) ([]net.IP, error) {
	host = strings.TrimSpace(host)
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}, nil
	}
	dom := strings.ToLower(strings.TrimSuffix(host, "."))
	if dom == "" {
		return nil, errors.New("empty hostname")
	}

	_, unlockServer, gid := r.MatchUnlock(dom)
	cacheKey := fmt.Sprintf("dual|%d|%s", gid, dom)
	now := time.Now()
	if entry, ok := r.getCache(cacheKey, now); ok {
		if entry.negative || len(entry.ips) == 0 {
			return nil, fmt.Errorf("dns negative cache hit for %s", dom)
		}
		return cloneIPs(entry.ips), nil
	}

	return r.doSingleflight(ctx, cacheKey, func(bgCtx context.Context) ([]net.IP, error) {
		return r.resolveDualUncached(bgCtx, dom, gid, unlockServer, cacheKey)
	})
}

func (r *Router) resolveDualUncached(ctx context.Context, dom string, gid int, unlockServer, cacheKey string) ([]net.IP, error) {
	now := time.Now()
	strategy := r.strategy
	var upstreams []string
	if gid > 0 {
		g := r.groups[gid-1]
		strategy = g.strategy
		upstreams = []string{unlockServer}
	} else {
		upstreams = r.servers
	}

	var (
		ips           []net.IP
		ttl           time.Duration
		authoritative bool
		err           error
	)
	// Only delegate to the OS resolver for the default path (gid == 0) or when no upstream is configured.
	// Matched unlock rules (gid > 0) MUST ALWAYS query their dedicated unlock DNS server even under
	// global dns.strategy="system" (M-1).
	useSystem := len(upstreams) == 0 || (gid == 0 && strategy == "system")
	if !useSystem {
		ips, ttl, authoritative, err = r.queryUpstreams(ctx, dom, upstreams, "dual_all")
	} else {
		qCtx, cancel := context.WithTimeout(ctx, r.timeout)
		ips, err = r.querySystem(qCtx, dom, "dual_all")
		cancel()
		ttl = r.minTTL
		if err != nil {
			var dnsErr *net.DNSError
			if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
				authoritative = true
			}
		} else if len(ips) == 0 {
			authoritative = true
		}
	}
	if err != nil || len(ips) == 0 {
		if authoritative {
			r.storeCache(cacheKey, cacheEntry{expiresAt: now.Add(r.negTTL), negative: true})
		}
		if err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("no IP records for %s", dom)
	}
	ttl = r.clampTTL(ttl)
	r.storeCache(cacheKey, cacheEntry{ips: ips, expiresAt: now.Add(ttl)})
	return ips, nil
}

func (r *Router) resolveUncached(ctx context.Context, dom string, gid int, unlockServer, cacheKey string) ([]net.IP, error) {
	strategy := r.strategy
	var upstreams []string
	if gid > 0 {
		g := r.groups[gid-1]
		strategy = g.strategy
		upstreams = []string{unlockServer}
	} else {
		upstreams = r.servers
	}

	now := time.Now()
	var (
		ips           []net.IP
		ttl           time.Duration
		authoritative bool
		err           error
	)
	// Honor strategy == "system" explicitly for the default path (gid == 0) even when
	// dns.servers is populated (M-8), while unlock rules (gid > 0) ALWAYS query their
	// dedicated unlock DNS server (M-1).
	useSystem := len(upstreams) == 0 || (gid == 0 && strategy == "system")
	if !useSystem {
		ips, ttl, authoritative, err = r.queryUpstreams(ctx, dom, upstreams, strategy)
	} else {
		qCtx, cancel := context.WithTimeout(ctx, r.timeout)
		ips, err = r.querySystem(qCtx, dom, strategy)
		cancel()
		ttl = r.minTTL
		if err != nil {
			var dnsErr *net.DNSError
			if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
				authoritative = true
			}
		} else if len(ips) == 0 {
			authoritative = true
		}
	}

	if err != nil || len(ips) == 0 {
		// ONLY negative-cache authoritative NXDOMAIN / NODATA; never cache transient SERVFAIL or timeouts (P1-10)!
		if authoritative {
			r.storeCache(cacheKey, cacheEntry{
				expiresAt: now.Add(r.negTTL),
				negative:  true,
			})
		}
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
	return ips, nil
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

func (r *Router) queryUpstreams(ctx context.Context, dom string, servers []string, strategy string) ([]net.IP, time.Duration, bool, error) {
	qtypes := []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA}
	if strategy == "ipv4_only" {
		qtypes = []dnsmessage.Type{dnsmessage.TypeA}
	} else if strategy == "prefer_ipv6" {
		qtypes = []dnsmessage.Type{dnsmessage.TypeAAAA, dnsmessage.TypeA}
	}

	// Give each upstream its own bounded timeout slice so a dead primary never starves fallback servers (P1-10).
	perServerTimeout := r.timeout
	if len(servers) > 1 {
		perServerTimeout = r.timeout / time.Duration(len(servers))
		if perServerTimeout < 1500*time.Millisecond {
			perServerTimeout = 1500 * time.Millisecond
		}
	}

	type qtResult struct {
		ips        []net.IP
		ttl        time.Duration
		hasTTL     bool
		authEmpty  bool
		sawAuth    bool
		lastErr    error
	}
	queryOneType := func(qt dnsmessage.Type) qtResult {
		var res qtResult
		for _, srv := range servers {
			sCtx, cancel := context.WithTimeout(ctx, perServerTimeout)
			ips, ttl, err := exchangeDNS(sCtx, srv, dom, qt)
			cancel()
			if err == nil && len(ips) > 0 {
				res.ips = ips
				res.ttl = ttl
				res.hasTTL = true
				return res
			}
			if errors.Is(err, errAuthoritativeEmpty) {
				res.authEmpty = true
				res.sawAuth = true
				res.lastErr = err
				return res // authoritative NXDOMAIN/NODATA from healthy resolver; no need to hammer backup for same qtype
			}
			if err != nil {
				res.lastErr = err
			}
		}
		return res
	}

	// When both A and AAAA are always required (dual_all / inherited system unlock), query both
	// record types concurrently while preserving deterministic [A..., AAAA...] order!
	if len(qtypes) > 1 && (strategy == "dual_all" || strategy == "system") {
		results := make([]qtResult, len(qtypes))
		var wg sync.WaitGroup
		wg.Add(len(qtypes))
		for idx, qt := range qtypes {
			go func(i int, q dnsmessage.Type) {
				defer wg.Done()
				results[i] = queryOneType(q)
			}(idx, qt)
		}
		wg.Wait()

		var (
			allIPs        []net.IP
			minTTL        time.Duration
			hasTTL        bool
			lastErr       error
			allAuthEmpty  = true
			sawAuthAnswer = false
		)
		for _, res := range results {
			if len(res.ips) > 0 {
				allIPs = append(allIPs, res.ips...)
				if res.hasTTL && (!hasTTL || res.ttl < minTTL) {
					minTTL = res.ttl
					hasTTL = true
				}
			}
			if res.sawAuth {
				sawAuthAnswer = true
			}
			if !res.authEmpty {
				allAuthEmpty = false
			}
			if res.lastErr != nil {
				lastErr = res.lastErr
			}
		}
		if len(allIPs) > 0 {
			return orderIPs(allIPs, strategy), minTTL, false, nil
		}
		return nil, 0, sawAuthAnswer && allAuthEmpty, lastErr
	}

	var (
		allIPs        []net.IP
		minTTL        time.Duration
		hasTTL        bool
		lastErr       error
		allAuthEmpty  = true
		sawAuthAnswer = false
	)
	for _, qt := range qtypes {
		res := queryOneType(qt)
		if len(res.ips) > 0 {
			allIPs = append(allIPs, res.ips...)
			if res.hasTTL && (!hasTTL || res.ttl < minTTL) {
				minTTL = res.ttl
				hasTTL = true
			}
			if (strategy == "prefer_ipv4" && qt == dnsmessage.TypeA) ||
				(strategy == "prefer_ipv6" && qt == dnsmessage.TypeAAAA) ||
				strategy == "ipv4_only" {
				return orderIPs(allIPs, strategy), minTTL, false, nil
			}
		}
		if res.sawAuth {
			sawAuthAnswer = true
		}
		if !res.authEmpty {
			allAuthEmpty = false
		}
		if res.lastErr != nil {
			lastErr = res.lastErr
		}
	}
	if len(allIPs) > 0 {
		return orderIPs(allIPs, strategy), minTTL, false, nil
	}
	return nil, 0, sawAuthAnswer && allAuthEmpty, lastErr
}

// exchangeDNS sends an RFC 1035/6891 EDNS0(1232B) UDP query with strict RFC 5452 validation
// and automatic TC-to-TCP fallback when a response is truncated (P1-10).
func exchangeDNS(ctx context.Context, server, dom string, qtype dnsmessage.Type) ([]net.IP, time.Duration, error) {
	var idBytes [2]byte
	_, _ = rand.Read(idBytes[:])
	reqID := binary.BigEndian.Uint16(idBytes[:])

	canonName := strings.ToLower(strings.TrimSuffix(dom, ".")) + "."
	name, err := dnsmessage.NewName(canonName)
	if err != nil {
		return nil, 0, err
	}
	var optHdr dnsmessage.ResourceHeader
	_ = optHdr.SetEDNS0(edns0UDPSize, dnsmessage.RCodeSuccess, false)
	msg := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID:               reqID,
			RecursionDesired: true,
		},
		Questions: []dnsmessage.Question{{
			Name:  name,
			Type:  qtype,
			Class: dnsmessage.ClassINET,
		}},
		Additionals: []dnsmessage.Resource{{
			Header: optHdr,
			Body:   &dnsmessage.OPTResource{},
		}},
	}
	wire, err := msg.Pack()
	if err != nil {
		return nil, 0, err
	}

	rawResp, truncated, err := sendDNSUDP(ctx, server, wire, reqID)
	if err != nil {
		return nil, 0, err
	}
	if truncated {
		rawResp, err = sendDNSTCP(ctx, server, wire)
		if err != nil {
			return nil, 0, err
		}
	}
	return parseAndValidateDNSResponse(rawResp, reqID, canonName, qtype)
}

func sendDNSUDP(ctx context.Context, server string, wire []byte, reqID uint16) ([]byte, bool, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", server)
	if err != nil {
		return nil, false, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	if _, err := conn.Write(wire); err != nil {
		return nil, false, err
	}
	respBuf := make([]byte, 4096)
	n, err := conn.Read(respBuf)
	if err != nil {
		return nil, false, err
	}
	var p dnsmessage.Parser
	hdr, err := p.Start(respBuf[:n])
	if err != nil {
		return nil, false, err
	}
	// Verify response flag and TXID BEFORE trusting TC=1 for TCP fallback (M-5).
	if !hdr.Response {
		return nil, false, errors.New("dns udp packet is not a response")
	}
	if hdr.ID != reqID {
		return nil, false, errors.New("dns udp response id mismatch")
	}
	return respBuf[:n], hdr.Truncated, nil
}

func sendDNSTCP(ctx context.Context, server string, wire []byte) ([]byte, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", server)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	frame := make([]byte, 2+len(wire))
	binary.BigEndian.PutUint16(frame[0:2], uint16(len(wire)))
	copy(frame[2:], wire)
	if _, err := conn.Write(frame); err != nil {
		return nil, err
	}
	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, err
	}
	rLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if rLen < 12 || rLen > 65535 {
		return nil, errors.New("invalid dns tcp response length")
	}
	resp := make([]byte, rLen)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, err
	}
	return resp, nil
}

// parseAndValidateDNSResponse enforces RFC 5452 response/question/owner-name/CNAME validation (P1-10).
func parseAndValidateDNSResponse(resp []byte, reqID uint16, wantName string, qtype dnsmessage.Type) ([]net.IP, time.Duration, error) {
	var p dnsmessage.Parser
	hdr, err := p.Start(resp)
	if err != nil {
		return nil, 0, err
	}
	if !hdr.Response {
		return nil, 0, errors.New("dns packet is not a response")
	}
	if hdr.ID != reqID {
		return nil, 0, errors.New("dns response id mismatch")
	}

	// Verify Question section strictly: NOERROR and NXDOMAIN MUST echo exactly 1 matching question (M-5).
	qs, err := p.AllQuestions()
	if err != nil {
		return nil, 0, err
	}
	if hdr.RCode == dnsmessage.RCodeSuccess || hdr.RCode == dnsmessage.RCodeNameError {
		if len(qs) != 1 {
			return nil, 0, fmt.Errorf("dns response invalid question count %d", len(qs))
		}
	}
	if len(qs) > 0 {
		q := qs[0]
		if !strings.EqualFold(q.Name.String(), wantName) || q.Type != qtype || q.Class != dnsmessage.ClassINET {
			return nil, 0, errors.New("dns response question mismatch")
		}
	}

	if hdr.RCode == dnsmessage.RCodeNameError {
		return nil, 0, errAuthoritativeEmpty
	}
	if hdr.RCode != dnsmessage.RCodeSuccess {
		return nil, 0, fmt.Errorf("dns rcode %v", hdr.RCode)
	}

	// Two-pass answer parsing: collect all CNAME edges and A/AAAA records first, then traverse
	// the CNAME chain from wantName (up to 16 hops). This correctly accepts out-of-order answers
	// where an upstream returns A/AAAA before CNAME (M-5) while preserving strict bailiwick checks.
	type cnameEdge struct {
		target string
		ttl    time.Duration
	}
	type ipRecord struct {
		owner string
		ip    net.IP
		ttl   time.Duration
	}
	cnames := make(map[string]cnameEdge, 4)
	var ipRecs []ipRecord

	for {
		rh, err := p.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil {
			return nil, 0, err
		}
		if rh.Class != dnsmessage.ClassINET {
			if err := p.SkipAnswer(); err != nil {
				return nil, 0, err
			}
			continue
		}
		owner := strings.ToLower(rh.Name.String())
		ttl := time.Duration(rh.TTL) * time.Second

		switch rh.Type {
		case dnsmessage.TypeCNAME:
			cn, err := p.CNAMEResource()
			if err != nil {
				return nil, 0, err
			}
			if _, exists := cnames[owner]; !exists {
				cnames[owner] = cnameEdge{target: strings.ToLower(cn.CNAME.String()), ttl: ttl}
			}
		case dnsmessage.TypeA:
			if qtype != dnsmessage.TypeA {
				_ = p.SkipAnswer()
				continue
			}
			a, err := p.AResource()
			if err != nil {
				return nil, 0, err
			}
			ip := make(net.IP, 4)
			copy(ip, a.A[:])
			ipRecs = append(ipRecs, ipRecord{owner: owner, ip: ip, ttl: ttl})
		case dnsmessage.TypeAAAA:
			if qtype != dnsmessage.TypeAAAA {
				_ = p.SkipAnswer()
				continue
			}
			aaaa, err := p.AAAAResource()
			if err != nil {
				return nil, 0, err
			}
			ip := make(net.IP, 16)
			copy(ip, aaaa.AAAA[:])
			ipRecs = append(ipRecs, ipRecord{owner: owner, ip: ip, ttl: ttl})
		default:
			if err := p.SkipAnswer(); err != nil {
				return nil, 0, err
			}
		}
	}

	validOwners := map[string]struct{}{strings.ToLower(wantName): {}}
	var (
		ips    []net.IP
		minTTL time.Duration
		hasTTL bool
	)
	cur := strings.ToLower(wantName)
	for hop := 0; hop < 16; hop++ {
		edge, ok := cnames[cur]
		if !ok {
			break
		}
		if !hasTTL || edge.ttl < minTTL {
			minTTL = edge.ttl
			hasTTL = true
		}
		if _, seen := validOwners[edge.target]; seen {
			break
		}
		validOwners[edge.target] = struct{}{}
		cur = edge.target
	}
	for _, rec := range ipRecs {
		if _, ok := validOwners[rec.owner]; !ok {
			continue
		}
		ips = append(ips, rec.ip)
		if !hasTTL || rec.ttl < minTTL {
			minTTL = rec.ttl
			hasTTL = true
		}
	}
	if len(ips) == 0 {
		return nil, 0, errAuthoritativeEmpty // authoritative NODATA
	}
	return ips, minTTL, nil
}

func orderIPs(ips []net.IP, strategy string) []net.IP {
	if strategy == "system" {
		// Preserve OS resolver's RFC 6724 address selection order (L-1).
		return ips
	}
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

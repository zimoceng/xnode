package node

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"xiaov2b-node/internal/audit"
	"xiaov2b-node/internal/config"
	"xiaov2b-node/internal/dns"
	"xiaov2b-node/internal/limiter"
	"xiaov2b-node/internal/outbound"
	"xiaov2b-node/internal/panel"
	"xiaov2b-node/internal/protocol"
	panytls "xiaov2b-node/internal/protocol/anytls"
	phy2 "xiaov2b-node/internal/protocol/hysteria2"
	pmieru "xiaov2b-node/internal/protocol/mieru"
	pss2022 "xiaov2b-node/internal/protocol/ss2022"
	ptrojan "xiaov2b-node/internal/protocol/trojan"
	pvless "xiaov2b-node/internal/protocol/vless"
)

// SharedDeps holds process-wide shared read/routing infrastructure shared across nodes.
type SharedDeps struct {
	Runtime           config.RuntimeConfig
	CacheDir          string
	CacheMaxAge       time.Duration
	CertDir           string
	DNS               *dns.Router
	GlobalAuditMatch  *audit.DomainMatcher
	ChainRouter       *outbound.ChainRouter
	GlobalActiveConns      *atomic.Int64 // shared process-wide active connection counter
	PreAuthSem             chan struct{} // shared process-wide pre-auth/fallback semaphore
	Sniff                  bool
	InitialNoCacheAttempts int // >0 bounds initial panel retries when no disk snapshot exists so multi-node boot does not stall READY=1 (v1.1.7 P1-1)
	Logger                 *slog.Logger
}

// Node orchestrates a single isolated UniProxy node_id with cold-start disk cache,
// zero-downtime user hot-updates, and zero-loss traffic accounting.
type Node struct {
	cfg         config.NodeConfig
	shared      SharedDeps
	logger      *slog.Logger
	panelClient *panel.Client
	cache       *panel.SnapshotStore
	limiter     *limiter.Manager
	ipFilter    *audit.IPFilter
	dialer      *outbound.Dialer

	mu                sync.Mutex
	reportMu          sync.Mutex
	srv               protocol.Server
	lastCfg           *panel.NodeConfigResp
	lastUsers         []panel.User
	configConfirmedAt time.Time
	usersConfirmedAt  time.Time
	lastSnapWriteAt   time.Time
	pullInterval      time.Duration
	pushInterval      time.Duration
	pendingPush       map[int][2]int64
	pendingLoadedOnce sync.Once
	stopOnce          sync.Once
	cancel            context.CancelFunc
	wg                sync.WaitGroup
}

// New constructs an isolated Node instance for one node_id.
func New(nc config.NodeConfig, shared SharedDeps) (*Node, error) {
	pc, err := panel.NewClient(panel.ClientOptions{
		PanelURL:    nc.PanelURL,
		Token:       nc.PanelToken,
		NodeID:      nc.NodeID,
		NodeType:    nc.NodeType,
		ResolveIP:   nc.PanelResolveIP,
		InsecureTLS: nc.PanelInsecureTLS,
		ReportMode:  nc.ReportMode,
	})
	if err != nil {
		return nil, err
	}

	blockPrivate := true
	if nc.BlockPrivateIP != nil {
		blockPrivate = *nc.BlockPrivateIP
	}
	blockBT := true
	if nc.BlockBT != nil {
		blockBT = *nc.BlockBT
	}
	enforceDev := true
	if nc.EnforceDeviceLim != nil {
		enforceDev = *nc.EnforceDeviceLim
	}

	ipFilter := audit.NewIPFilter(blockPrivate)
	lim := limiter.NewManager(limiter.Options{
		EnforceDeviceLimit:    enforceDev,
		MaxConns:              shared.Runtime.MaxConns,
		MaxConnsPerUser:       shared.Runtime.MaxConnsPerUser,
		MaxUDPSessionsPerUser: shared.Runtime.MaxUDPSessionsPerUser,
		GlobalActiveConns:     shared.GlobalActiveConns,
	})
	dialer := &outbound.Dialer{
		DNS:         shared.DNS,
		IPFilter:    ipFilter,
		AuditDomain: shared.GlobalAuditMatch,
		Chain:       shared.ChainRouter,
		BlockBT:     blockBT,
		Sniff:       shared.Sniff,
		DialTimeout: 10 * time.Second,
	}

	logger := shared.Logger
	if logger == nil {
		logger = slog.Default()
	}

	cacheMaxAge := shared.CacheMaxAge
	if cacheMaxAge < 0 {
		cacheMaxAge = 24 * time.Hour
	}

	return &Node{
		cfg:          nc,
		shared:       shared,
		logger:       logger.With("node", nc.Name, "protocol", nc.NodeType, "node_id", nc.NodeID),
		panelClient:  pc,
		cache:        panel.NewSnapshotStore(shared.CacheDir, nc.PanelURL, nc.NodeType, nc.NodeID, nc.PanelToken, cacheMaxAge),
		limiter:      lim,
		ipFilter:     ipFilter,
		dialer:       dialer,
		pullInterval: 60 * time.Second,
		pushInterval: 60 * time.Second,
		pendingPush:  make(map[int][2]int64),
	}, nil
}

// AllowLoopbackForTest enables loopback destinations strictly for automated tests.
func (n *Node) AllowLoopbackForTest() {
	n.ipFilter.AllowLoopback = true
}

// Limiter exposes this node's isolated user limiter for tests and observability.
func (n *Node) Limiter() *limiter.Manager {
	return n.limiter
}

// ListenSummary returns the active protocol's listen address summary.
func (n *Node) ListenSummary() string {
	n.mu.Lock()
	srv := n.srv
	n.mu.Unlock()
	if srv == nil {
		return ""
	}
	return srv.ListenSummary()
}

// Start loads initial config & users (falling back to local disk snapshot if panel is down),
// starts the selected protocol Server, and launches sync/report background loops.
func (n *Node) Start(parentCtx context.Context) error {
	ctx, cancel := context.WithCancel(parentCtx)
	n.mu.Lock()
	n.cancel = cancel
	n.mu.Unlock()

	// Recover any unpushed traffic delta persisted before a crash/restart during a panel outage.
	// Guarded with sync.Once so background Start() retries never double-add WAL bytes (v1.1.7 P1-1).
	n.pendingLoadedOnce.Do(func() {
		if savedPending, pErr := n.cache.LoadPendingTraffic(); pErr == nil && len(savedPending) > 0 {
			n.mu.Lock()
			for uid, td := range savedPending {
				prev := n.pendingPush[uid]
				n.pendingPush[uid] = [2]int64{prev[0] + td[0], prev[1] + td[1]}
			}
			n.mu.Unlock()
			n.logger.Info("recovered pending traffic delta from disk", "users", len(savedPending))
		} else if pErr != nil {
			n.logger.Warn("load pending traffic delta failed", "err", pErr)
		}
	})

	nodeCfg, users, fromCache, cfgConfirmedAt, usersConfirmedAt, err := n.loadInitialState(ctx)
	if err != nil {
		cancel()
		return err
	}
	if fromCache {
		n.logger.Warn("panel unreachable on startup; cold-started from local snapshot cache", "users", len(users))
	}

	n.resolveIntervals(nodeCfg)
	n.applyPanelRoutes(nodeCfg.Routes)
	n.limiter.SyncUsers(toUserSpecs(users))

	deps := protocol.Deps{
		NodeConfig:       n.cfg,
		PanelConfig:      nodeCfg,
		Limiter:          n.limiter,
		Dialer:           n.dialer,
		PreAuthSem:       n.shared.PreAuthSem,
		CertDir:          n.shared.CertDir,
		Logger:           n.logger,
		HandshakeTimeout: config.ParseDurationDefault(n.shared.Runtime.HandshakeTimeout, 10*time.Second),
		TCPIdleTimeout:   config.ParseDurationDefault(n.cfg.TCPIdleTimeout, 5*time.Minute),
		UDPIdleTimeout:   config.ParseDurationDefault(n.cfg.UDPIdleTimeout, 2*time.Minute),
	}

	srv, err := buildProtocolServer(n.cfg.NodeType, deps)
	if err != nil {
		cancel()
		return fmt.Errorf("init protocol %s: %w", n.cfg.NodeType, err)
	}
	if err := srv.Start(ctx, users); err != nil {
		cancel()
		return fmt.Errorf("start protocol %s: %w", n.cfg.NodeType, err)
	}

	now := time.Now().UTC()
	n.mu.Lock()
	n.srv = srv
	n.lastCfg = nodeCfg
	n.lastUsers = append([]panel.User(nil), users...)
	n.configConfirmedAt = cfgConfirmedAt
	n.usersConfirmedAt = usersConfirmedAt
	if !fromCache {
		n.lastSnapWriteAt = now
	}
	n.mu.Unlock()

	// Persist startup snapshot ONLY AFTER protocol server has started successfully (P1-2)!
	if !fromCache {
		if sErr := n.cache.SaveWithFreshness(nodeCfg, users, cfgConfirmedAt, usersConfirmedAt); sErr != nil {
			n.logger.Warn("save startup snapshot cache failed", "err", sErr)
		}
	}

	n.logger.Info("node started",
		"listen", srv.ListenSummary(),
		"users", len(users),
		"from_cache", fromCache,
		"pull_interval", n.pullInterval.String(),
		"push_interval", n.pushInterval.String(),
	)

	n.wg.Add(2)
	go n.syncLoop(ctx)
	go n.reportLoop(ctx)
	return nil
}

// Stop stops accepting new connections first, closes active streams so final bytes commit cleanly,
// waits for any in-flight report to finish without mid-flight cancellation, and performs one final flush.
func (n *Node) Stop() {
	n.stopOnce.Do(func() {
		n.mu.Lock()
		srv := n.srv
		cancel := n.cancel
		n.mu.Unlock()

		// 1. Stop listener first so no new connections arrive while draining.
		if srv != nil {
			_ = srv.Close()
		}
		// 2. Close active streams so goroutines unwind and record final bytes.
		n.limiter.CloseAll()

		// 3. Wait briefly for unwinding connection goroutines to commit final bytes and call handle.Release().
		deadline := time.Now().Add(500 * time.Millisecond)
		for n.limiter.ActiveConnCount() > 0 && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}

		// 4. Signal background loops to stop and wait for any in-flight flushReport to finish cleanly.
		if cancel != nil {
			cancel()
		}
		n.wg.Wait()

		// 5. Final zero-loss flush of remaining traffic delta.
		flushCtx, flushCancel := context.WithTimeout(context.Background(), 5*time.Second)
		n.flushReport(flushCtx)
		flushCancel()
		n.logger.Info("node stopped")
	})
}

// ApplyUsersHot atomically updates limiter FIRST (so Hysteria2 TrafficLogger immediately detects
// evicted users and terminates QUIC sessions), then updates protocol server user maps.
func (n *Node) ApplyUsersHot(users []panel.User) (added, removed, updated int, elapsed time.Duration) {
	start := time.Now()
	now := time.Now().UTC()
	n.mu.Lock()
	srv := n.srv
	n.lastUsers = append([]panel.User(nil), users...)
	n.usersConfirmedAt = now
	lastCfg := n.lastCfg
	cfgAt := n.configConfirmedAt
	usersAt := n.usersConfirmedAt
	n.mu.Unlock()

	added, removed, updated = n.limiter.SyncUsers(toUserSpecs(users))
	if srv != nil {
		_ = srv.UpdateUsers(users)
	}

	if lastCfg != nil {
		if err := n.cache.SaveWithFreshness(lastCfg, users, cfgAt, usersAt); err != nil {
			n.logger.Warn("save user snapshot cache failed", "err", err)
		} else {
			n.mu.Lock()
			n.lastSnapWriteAt = now
			n.mu.Unlock()
		}
	}
	return added, removed, updated, time.Since(start)
}

func (n *Node) cacheRefreshInterval() time.Duration {
	maxAge := n.shared.CacheMaxAge
	if maxAge <= 0 {
		return time.Hour
	}
	d := maxAge / 4
	if d > time.Hour {
		d = time.Hour
	}
	if d < 10*time.Millisecond {
		d = 10 * time.Millisecond
	}
	return d
}

// maybePersistRefreshedSnapshot persists renewed 304 confirmation timestamps at a throttled cadence
// so long-running nodes receiving HTTP 304 for >24h never falsely fail offline cold-start (#06).
func (n *Node) maybePersistRefreshedSnapshot() {
	now := time.Now().UTC()
	interval := n.cacheRefreshInterval()

	n.mu.Lock()
	if n.lastCfg == nil || (!n.lastSnapWriteAt.IsZero() && now.Sub(n.lastSnapWriteAt) < interval) {
		n.mu.Unlock()
		return
	}
	cfg := n.lastCfg
	usersCopy := append([]panel.User(nil), n.lastUsers...)
	cfgAt := n.configConfirmedAt
	usersAt := n.usersConfirmedAt
	n.mu.Unlock()

	if err := n.cache.SaveWithFreshness(cfg, usersCopy, cfgAt, usersAt); err != nil {
		n.logger.Warn("refresh snapshot confirmation timestamp failed", "err", err)
		return
	}
	n.mu.Lock()
	n.lastSnapWriteAt = now
	n.mu.Unlock()
}

func buildProtocolServer(nodeType string, deps protocol.Deps) (protocol.Server, error) {
	switch nodeType {
	case "mieru":
		return pmieru.New(deps), nil
	case "shadowsocks":
		return pss2022.New(deps)
	case "trojan":
		return ptrojan.New(deps), nil
	case "anytls":
		return panytls.New(deps), nil
	case "hysteria2":
		return phy2.New(deps), nil
	case "vless":
		return pvless.New(deps)
	default:
		return nil, fmt.Errorf("unsupported protocol %q", nodeType)
	}
}

// applyPanelRoutes merges panel-pushed UniProxy block routes alongside global config audit rules,
// supporting V2Ray prefixes, Clash CSV (DOMAIN/DOMAIN-SUFFIX/DOMAIN-KEYWORD/DOMAIN-REGEX/IP-CIDR),
// bare V2Board/Xboard regexes, and literal IP/CIDR entries wired into IPFilter (M-6).
// Uses NewDomainMatcherLenient so one unsupported PCRE regex never voids valid block rules!
func (n *Node) applyPanelRoutes(routes []panel.RouteRule) {
	if len(routes) == 0 {
		n.dialer.SetPanelAuditDomain(nil)
		n.ipFilter.SetExtraBlocked(nil)
		return
	}
	var (
		blockDomains  []string
		blockSuffixes []string
		blockKeywords []string
		blockRegex    []string
		extraCIDRs    []netip.Prefix
	)
	addIPOrCIDR := func(raw string) bool {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return false
		}
		if p, err := netip.ParsePrefix(raw); err == nil {
			extraCIDRs = append(extraCIDRs, p.Masked())
			return true
		}
		if a, err := netip.ParseAddr(raw); err == nil {
			a = a.Unmap()
			bits := 128
			if a.Is4() {
				bits = 32
			}
			extraCIDRs = append(extraCIDRs, netip.PrefixFrom(a, bits))
			return true
		}
		return false
	}

	for _, r := range routes {
		if !strings.EqualFold(strings.TrimSpace(r.Action), "block") {
			continue
		}
		for _, m := range r.Match {
			m = strings.TrimSpace(m)
			if m == "" {
				continue
			}
			// 1. Handle Clash CSV style: TYPE,VALUE[,POLICY]
			if kindRaw, rest, ok := strings.Cut(m, ","); ok {
				kind := strings.ToUpper(strings.TrimSpace(kindRaw))
				switch kind {
				case "DOMAIN":
					val, _, _ := strings.Cut(rest, ",")
					blockDomains = append(blockDomains, strings.Trim(strings.TrimSpace(val), `"'`))
					continue
				case "DOMAIN-SUFFIX":
					val, _, _ := strings.Cut(rest, ",")
					blockSuffixes = append(blockSuffixes, strings.TrimPrefix(strings.Trim(strings.TrimSpace(val), `"'`), "*."))
					continue
				case "DOMAIN-KEYWORD":
					val, _, _ := strings.Cut(rest, ",")
					blockKeywords = append(blockKeywords, strings.Trim(strings.TrimSpace(val), `"'`))
					continue
				case "DOMAIN-REGEX":
					blockRegex = append(blockRegex, audit.StripClashRegexPolicy(rest))
					continue
				case "IP-CIDR", "IP-CIDR6":
					val, _, _ := strings.Cut(rest, ",")
					_ = addIPOrCIDR(strings.Trim(strings.TrimSpace(val), `"'`))
					continue
				}
			}

			// 2. Handle V2Ray/Xray prefixes and literal IP/CIDR
			low := strings.ToLower(m)
			switch {
			case strings.HasPrefix(low, "regexp:"):
				blockRegex = append(blockRegex, strings.TrimSpace(m[7:]))
			case strings.HasPrefix(low, "full:"):
				blockDomains = append(blockDomains, strings.TrimSpace(m[5:]))
			case strings.HasPrefix(low, "domain:"):
				blockSuffixes = append(blockSuffixes, strings.TrimPrefix(strings.TrimSpace(m[7:]), "*."))
			case strings.HasPrefix(low, "keyword:"):
				blockKeywords = append(blockKeywords, strings.TrimSpace(m[8:]))
			case addIPOrCIDR(m):
				// Added to extraCIDRs for IPFilter enforcement
			case looksLikeBareRegex(m):
				// V2Board / Xboard panels frequently push bare regexes without "regexp:" prefix (M-6).
				blockRegex = append(blockRegex, m)
			default:
				blockSuffixes = append(blockSuffixes, strings.TrimPrefix(m, "*."))
			}
		}
	}

	n.ipFilter.SetExtraBlocked(extraCIDRs)

	if len(blockDomains) == 0 && len(blockSuffixes) == 0 && len(blockKeywords) == 0 && len(blockRegex) == 0 {
		n.dialer.SetPanelAuditDomain(nil)
		return
	}
	m, warnErr := audit.NewDomainMatcherLenient([]audit.RuleSpec{
		{
			GroupID:  1,
			Name:     "panel-block",
			Domains:  blockDomains,
			Suffixes: blockSuffixes,
			Keywords: blockKeywords,
			Regexes:  blockRegex,
		},
	}, n.logger)
	if warnErr != nil {
		n.logger.Warn("panel route rule warning (valid rules still active)", "err", warnErr)
	}
	n.dialer.SetPanelAuditDomain(m)
}

func looksLikeBareRegex(s string) bool {
	if strings.HasPrefix(s, "*.") || strings.HasPrefix(s, "+.") {
		s = s[2:]
	}
	return strings.ContainsAny(s, `^$()[]\+?|*`)
}

// loadInitialState tries the panel with short exponential backoff+jitter; if a local disk
// snapshot exists and panel fails, cold-starts immediately from cache so outages never block boot!
// Caches fetchedCfg across retries so a subsequent FetchUsers retry NEVER deadlocks on HTTP 304,
// and resets Config ETag when falling back to cache so subsequent syncOnce is never stuck on 304 (M-1).
func (n *Node) loadInitialState(ctx context.Context) (*panel.NodeConfigResp, []panel.User, bool, time.Time, time.Time, error) {
	// Always clear both ETags at the start of an initial load attempt so background Start() retries
	// after a prior bind/ACME failure never receive HTTP 304 ErrNotModified (v1.1.7).
	n.panelClient.ResetETags()

	cachedSnap, cacheErr := n.cache.Load()
	if cacheErr != nil && !errors.Is(cacheErr, os.ErrNotExist) {
		n.logger.Warn("local snapshot cache unusable (will require live panel boot)", "err", cacheErr)
	}
	hasCache := cacheErr == nil && cachedSnap != nil && cachedSnap.Config != nil

	maxFastAttempts := 2
	if !hasCache {
		maxFastAttempts = n.shared.InitialNoCacheAttempts // 0 = retry until panel reachable or context cancelled
	}

	var fetchedCfg *panel.NodeConfigResp
	var cfgFetchedAt time.Time
	backoff := 500 * time.Millisecond
	for attempt := 1; ; attempt++ {
		var cErr error
		if fetchedCfg == nil {
			var cfg *panel.NodeConfigResp
			cfg, cErr = n.panelClient.FetchConfig(ctx)
			if cErr == nil && cfg != nil {
				fetchedCfg = cfg
				cfgFetchedAt = time.Now().UTC()
			}
		}
		if cErr == nil && fetchedCfg != nil {
			users, uErr := n.panelClient.FetchUsers(ctx)
			if uErr == nil {
				return fetchedCfg, users, false, cfgFetchedAt, time.Now().UTC(), nil
			}
			cErr = uErr
		}
		if ctx.Err() != nil {
			return nil, nil, false, time.Time{}, time.Time{}, ctx.Err()
		}
		if hasCache && attempt >= maxFastAttempts {
			// Clear ETags remembered during a partial FetchConfig success so syncOnce pulls live state!
			n.panelClient.ResetETags()
			return cachedSnap.Config, cachedSnap.Users, true, cachedSnap.ConfigConfirmedAt, cachedSnap.UsersConfirmedAt, nil
		}
		if !hasCache && maxFastAttempts > 0 && attempt >= maxFastAttempts {
			n.panelClient.ResetETags()
			return nil, nil, false, time.Time{}, time.Time{}, fmt.Errorf("initial panel fetch failed after %d attempt(s) with no local cache: %w", attempt, cErr)
		}
		n.logger.Warn("initial panel fetch failed, retrying", "attempt", attempt, "err", cErr)
		jitter := time.Duration(rand.Int64N(int64(backoff / 4)))
		select {
		case <-ctx.Done():
			return nil, nil, false, time.Time{}, time.Time{}, ctx.Err()
		case <-time.After(backoff + jitter):
		}
		if backoff < 10*time.Second {
			backoff *= 2
		}
	}
}

func (n *Node) syncLoop(ctx context.Context) {
	defer n.wg.Done()
	ticker := time.NewTicker(n.pullInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			func() {
				defer protocol.RecoverConn(n.logger, "node-sync")
				n.syncOnce(ctx)
			}()
		}
	}
}

func (n *Node) syncOnce(ctx context.Context) {
	if users, err := n.panelClient.FetchUsers(ctx); err != nil {
		if errors.Is(err, panel.ErrNotModified) {
			n.mu.Lock()
			n.usersConfirmedAt = time.Now().UTC()
			n.mu.Unlock()
			n.maybePersistRefreshedSnapshot()
		} else if ctx.Err() == nil {
			n.logger.Warn("poll users failed (retaining active snapshot)", "err", err)
		}
	} else {
		added, removed, updated, elapsed := n.ApplyUsersHot(users)
		if added > 0 || removed > 0 || updated > 0 {
			n.logger.Info("users hot-updated",
				"total", len(users),
				"added", added,
				"removed", removed,
				"updated", updated,
				"elapsed_ms", fmt.Sprintf("%.2f", float64(elapsed.Microseconds())/1000.0),
			)
		}
	}

	if n.cfg.EnforceDeviceLim != nil && *n.cfg.EnforceDeviceLim {
		if aliveList, err := n.panelClient.FetchAliveList(ctx); err != nil {
			if ctx.Err() == nil {
				n.logger.Warn("poll alive list failed", "err", err)
			}
		} else {
			n.limiter.UpdateRemoteAlive(aliveList)
		}
	}

	if nodeCfg, err := n.panelClient.FetchConfig(ctx); err != nil {
		if errors.Is(err, panel.ErrNotModified) {
			n.mu.Lock()
			n.configConfirmedAt = time.Now().UTC()
			n.mu.Unlock()
			n.maybePersistRefreshedSnapshot()
		} else if ctx.Err() == nil {
			n.logger.Warn("poll node config failed", "err", err)
		}
	} else if nodeCfg != nil {
		n.mu.Lock()
		srv := n.srv
		n.mu.Unlock()
		// Apply candidate config BEFORE mutating committed lastCfg, routes, or disk snapshot (P1-2)!
		if srv != nil {
			if uErr := srv.UpdateConfig(nodeCfg); uErr != nil {
				// Reset config ETag so the next syncOnce fetches and retries instead of locking on HTTP 304 (M-1)!
				n.panelClient.ResetConfigETag()
				n.logger.Error("hot-update node config failed; retaining previous committed config and snapshot (will retry on next poll)", "err", uErr)
				return
			}
		}
		now := time.Now().UTC()
		n.mu.Lock()
		n.lastCfg = nodeCfg
		n.configConfirmedAt = now
		usersCopy := append([]panel.User(nil), n.lastUsers...)
		cfgAt := n.configConfirmedAt
		usersAt := n.usersConfirmedAt
		n.mu.Unlock()

		n.applyPanelRoutes(nodeCfg.Routes)
		if sErr := n.cache.SaveWithFreshness(nodeCfg, usersCopy, cfgAt, usersAt); sErr != nil {
			n.logger.Warn("save config snapshot cache failed", "err", sErr)
		} else {
			n.mu.Lock()
			n.lastSnapWriteAt = now
			n.mu.Unlock()
		}
	}
}

func (n *Node) reportLoop(ctx context.Context) {
	defer n.wg.Done()
	ticker := time.NewTicker(n.pushInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			func() {
				defer protocol.RecoverConn(n.logger, "node-report")
				// Use an independent short timeout so shutdown never aborts an in-flight /push mid-HTTP-response!
				pushCtx, pushCancel := context.WithTimeout(context.Background(), 15*time.Second)
				defer pushCancel()
				n.flushReport(pushCtx)
			}()
		}
	}
}

func (n *Node) flushReport(ctx context.Context) {
	n.reportMu.Lock()
	defer n.reportMu.Unlock()

	drained := n.limiter.DrainTraffic()
	alive, selfCounts, onlineUsers := n.limiter.SnapshotAlivePending(n.cfg.NodeID)

	n.mu.Lock()
	merged := make(map[int][2]int64, len(n.pendingPush)+len(drained))
	for uid, td := range n.pendingPush {
		merged[uid] = td
	}
	for uid, td := range drained {
		prev := merged[uid]
		merged[uid] = [2]int64{prev[0] + td[0], prev[1] + td[1]}
	}
	n.mu.Unlock()

	if len(merged) == 0 && len(alive) == 0 {
		// Never clear lastReportedIP on an empty flush when no /alive request was sent,
		// otherwise a single-device user reconnecting on a new IP gets self-locked (#5)!
		return
	}

	// Write-ahead persist drained traffic BEFORE sending HTTP /push so a crash or SIGKILL
	// mid-request never drops the drained delta (P1-3).
	if len(merged) > 0 {
		n.mu.Lock()
		n.pendingPush = merged
		n.mu.Unlock()
		if sErr := n.cache.SavePendingTraffic(merged); sErr != nil {
			n.logger.Warn("persist WAL pending traffic delta before push failed", "err", sErr)
		}
	}

	// Clear committed traffic WAL IMMEDIATELY after /push is acknowledged (BEFORE issuing /alive)
	// so a crash while /alive is in flight NEVER replays already-billed traffic on restart (#1)!
	var walCleared sync.Once
	commitTrafficWAL := func() {
		walCleared.Do(func() {
			n.mu.Lock()
			n.pendingPush = make(map[int][2]int64)
			n.mu.Unlock()
			if len(merged) > 0 {
				if clrErr := n.cache.SavePendingTraffic(nil); clrErr != nil {
					n.logger.Error("clear committed WAL pending traffic file failed (manual reconciliation recommended)",
						"err", clrErr,
						"users_with_traffic", len(merged))
				}
			}
		})
	}

	outcome := n.panelClient.ReportDetailedWithCommitHook(ctx, merged, alive, commitTrafficWAL)
	if !outcome.TrafficCommitted && len(merged) > 0 {
		if ctx.Err() == nil {
			n.logger.Warn("push traffic failed (retaining WAL delta on disk for retry)",
				"err", outcome.Err,
				"users_with_traffic", len(merged))
		}
		n.mu.Lock()
		n.pendingPush = merged
		n.mu.Unlock()
		if sErr := n.cache.SavePendingTraffic(merged); sErr != nil {
			n.logger.Warn("persist pending traffic delta failed", "err", sErr)
		}
		// Only confirm alive self-counts if we actually sent /alive and it succeeded/unsupported.
		if len(alive) > 0 && (outcome.AliveErr == nil || outcome.AliveUnsupported) && outcome.Err == nil {
			n.limiter.ConfirmAliveReported(selfCounts)
		}
		return
	}

	// Safety net: ensure committed traffic state & WAL are cleared even if hook wasn't triggered.
	commitTrafficWAL()

	// Commit local IP self-counts ONLY when /alive was actually sent and succeeded/unsupported (#5, M-8).
	if len(alive) > 0 {
		if outcome.AliveUnsupported {
			n.logger.Debug("panel /alive endpoint unsupported (HTTP 404); local alive delta acknowledged")
			n.limiter.ConfirmAliveReported(selfCounts)
		} else if outcome.AliveErr == nil && outcome.Err == nil {
			n.limiter.ConfirmAliveReported(selfCounts)
		}
	}

	if outcome.AliveErr != nil && ctx.Err() == nil {
		n.logger.Warn("push alive failed (traffic already committed safely)", "err", outcome.AliveErr)
	} else if outcome.Err != nil && ctx.Err() == nil {
		n.logger.Warn("push report returned warning", "err", outcome.Err)
		return
	}

	n.logger.Info("report pushed",
		"traffic_users", len(merged),
		"online_users", onlineUsers,
		"active_conns", n.limiter.ActiveConnCount(),
	)
}

func (n *Node) resolveIntervals(nodeCfg *panel.NodeConfigResp) {
	pull := int(nodeCfg.BaseConfig.PullInterval)
	if n.cfg.PullInterval > 0 {
		pull = n.cfg.PullInterval
	}
	if pull < 15 {
		pull = 60
	}
	push := int(nodeCfg.BaseConfig.PushInterval)
	if n.cfg.PushInterval > 0 {
		push = n.cfg.PushInterval
	}
	if push < 15 {
		push = 60
	}
	n.pullInterval = time.Duration(pull) * time.Second
	n.pushInterval = time.Duration(push) * time.Second
}

func toUserSpecs(users []panel.User) []limiter.UserSpec {
	specs := make([]limiter.UserSpec, 0, len(users))
	for _, u := range users {
		uuid := strings.TrimSpace(u.UUID)
		if uuid == "" {
			continue
		}
		specs = append(specs, limiter.UserSpec{
			ID:             int(u.ID),
			UUID:           uuid,
			SpeedLimitMbps: int64(u.SpeedLimit),
			DeviceLimit:    int(u.DeviceLimit),
		})
	}
	return specs
}

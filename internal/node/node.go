package node

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"strings"
	"sync"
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
	Runtime          config.RuntimeConfig
	CacheDir         string
	CertDir          string
	DNS              *dns.Router
	GlobalAuditMatch *audit.DomainMatcher
	ChainRouter      *outbound.ChainRouter
	Sniff            bool
	Logger           *slog.Logger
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

	mu           sync.Mutex
	srv          protocol.Server
	lastCfg      *panel.NodeConfigResp
	lastUsers    []panel.User
	pullInterval time.Duration
	pushInterval time.Duration
	pendingPush  map[int][2]int64
	stopOnce     sync.Once
	cancel       context.CancelFunc
	wg           sync.WaitGroup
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

	return &Node{
		cfg:          nc,
		shared:       shared,
		logger:       logger.With("node", nc.Name, "protocol", nc.NodeType, "node_id", nc.NodeID),
		panelClient:  pc,
		cache:        panel.NewSnapshotStore(shared.CacheDir, nc.PanelURL, nc.NodeType, nc.NodeID),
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
	n.cancel = cancel

	nodeCfg, users, fromCache, err := n.loadInitialState(ctx)
	if err != nil {
		cancel()
		return err
	}
	if fromCache {
		n.logger.Warn("panel unreachable on startup; cold-started from local snapshot cache", "users", len(users))
	} else {
		if sErr := n.cache.Save(nodeCfg, users); sErr != nil {
			n.logger.Warn("save startup snapshot cache failed", "err", sErr)
		}
	}

	n.resolveIntervals(nodeCfg)
	n.applyPanelRoutes(nodeCfg.Routes)
	n.limiter.SyncUsers(toUserSpecs(users))

	deps := protocol.Deps{
		NodeConfig:       n.cfg,
		PanelConfig:      nodeCfg,
		Limiter:          n.limiter,
		Dialer:           n.dialer,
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

	n.mu.Lock()
	n.srv = srv
	n.lastCfg = nodeCfg
	n.lastUsers = append([]panel.User(nil), users...)
	n.mu.Unlock()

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

// Stop closes active streams so in-flight accounting commits cleanly, shuts down the protocol server,
// and performs a final zero-loss traffic flush to the panel.
func (n *Node) Stop() {
	n.stopOnce.Do(func() {
		if n.cancel != nil {
			n.cancel()
		}
		n.limiter.CloseAll()

		n.mu.Lock()
		srv := n.srv
		n.mu.Unlock()
		if srv != nil {
			_ = srv.Close()
		}
		n.wg.Wait()

		// Wait briefly for unwinding connection goroutines to commit final bytes and call handle.Release().
		deadline := time.Now().Add(500 * time.Millisecond)
		for n.limiter.ActiveConnCount() > 0 && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}

		flushCtx, flushCancel := context.WithTimeout(context.Background(), 5*time.Second)
		n.flushReport(flushCtx)
		flushCancel()
		n.logger.Info("node stopped")
	})
}

// ApplyUsersHot atomically updates protocol & limiter user tables with zero socket restart.
func (n *Node) ApplyUsersHot(users []panel.User) (added, removed, updated int, elapsed time.Duration) {
	start := time.Now()
	n.mu.Lock()
	srv := n.srv
	n.lastUsers = append([]panel.User(nil), users...)
	lastCfg := n.lastCfg
	n.mu.Unlock()

	if srv != nil {
		_ = srv.UpdateUsers(users)
	}
	added, removed, updated = n.limiter.SyncUsers(toUserSpecs(users))

	if lastCfg != nil {
		_ = n.cache.Save(lastCfg, users)
	}
	return added, removed, updated, time.Since(start)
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

// applyPanelRoutes merges panel-pushed UniProxy block routes alongside global config audit rules.
func (n *Node) applyPanelRoutes(routes []panel.RouteRule) {
	if len(routes) == 0 {
		n.dialer.SetPanelAuditDomain(nil)
		return
	}
	var blockSuffixes, blockRegex []string
	for _, r := range routes {
		if !strings.EqualFold(strings.TrimSpace(r.Action), "block") {
			continue
		}
		for _, m := range r.Match {
			m = strings.TrimSpace(m)
			if m == "" {
				continue
			}
			if strings.HasPrefix(strings.ToLower(m), "regexp:") {
				blockRegex = append(blockRegex, m[7:])
			} else {
				blockSuffixes = append(blockSuffixes, strings.TrimPrefix(m, "*."))
			}
		}
	}
	if len(blockSuffixes) == 0 && len(blockRegex) == 0 {
		n.dialer.SetPanelAuditDomain(nil)
		return
	}
	m, err := audit.NewDomainMatcher([]audit.RuleSpec{
		{GroupID: 1, Name: "panel-block", Suffixes: blockSuffixes, Regexes: blockRegex},
	}, n.logger)
	if err == nil {
		n.dialer.SetPanelAuditDomain(m)
	}
}

// loadInitialState tries the panel with short exponential backoff+jitter; if a local disk
// snapshot exists and panel fails, cold-starts immediately from cache so outages never block boot!
func (n *Node) loadInitialState(ctx context.Context) (*panel.NodeConfigResp, []panel.User, bool, error) {
	cachedSnap, cacheErr := n.cache.Load()
	hasCache := cacheErr == nil && cachedSnap != nil && cachedSnap.Config != nil

	maxFastAttempts := 2
	if !hasCache {
		maxFastAttempts = 0 // retry until panel reachable or context cancelled
	}

	backoff := 500 * time.Millisecond
	for attempt := 1; ; attempt++ {
		nodeCfg, cErr := n.panelClient.FetchConfig(ctx)
		if cErr == nil {
			users, uErr := n.panelClient.FetchUsers(ctx)
			if uErr == nil {
				return nodeCfg, users, false, nil
			}
			cErr = uErr
		}
		if ctx.Err() != nil {
			return nil, nil, false, ctx.Err()
		}
		if hasCache && attempt >= maxFastAttempts {
			return cachedSnap.Config, cachedSnap.Users, true, nil
		}
		n.logger.Warn("initial panel fetch failed, retrying", "attempt", attempt, "err", cErr)
		jitter := time.Duration(rand.Int64N(int64(backoff / 4)))
		select {
		case <-ctx.Done():
			return nil, nil, false, ctx.Err()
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
			n.syncOnce(ctx)
		}
	}
}

func (n *Node) syncOnce(ctx context.Context) {
	if users, err := n.panelClient.FetchUsers(ctx); err != nil {
		if !errors.Is(err, panel.ErrNotModified) && ctx.Err() == nil {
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
		if aliveList, err := n.panelClient.FetchAliveList(ctx); err == nil {
			n.limiter.UpdateRemoteAlive(aliveList)
		}
	}

	if nodeCfg, err := n.panelClient.FetchConfig(ctx); err == nil && nodeCfg != nil {
		n.mu.Lock()
		n.lastCfg = nodeCfg
		srv := n.srv
		usersCopy := append([]panel.User(nil), n.lastUsers...)
		n.mu.Unlock()
		if srv != nil {
			if uErr := srv.UpdateConfig(nodeCfg); uErr != nil {
				n.logger.Warn("hot-update node config returned warning", "err", uErr)
			}
		}
		n.applyPanelRoutes(nodeCfg.Routes)
		_ = n.cache.Save(nodeCfg, usersCopy)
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
			n.flushReport(ctx)
		}
	}
}

func (n *Node) flushReport(ctx context.Context) {
	drained := n.limiter.DrainTraffic()
	alive, onlineUsers := n.limiter.SnapshotAlive(n.cfg.NodeID)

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
		return
	}

	if err := n.panelClient.Report(ctx, merged, alive); err != nil {
		if ctx.Err() == nil {
			n.logger.Warn("push report failed (retaining traffic delta for retry)", "err", err, "users_with_traffic", len(merged))
		}
		n.mu.Lock()
		n.pendingPush = merged
		n.mu.Unlock()
		return
	}

	n.mu.Lock()
	n.pendingPush = make(map[int][2]int64)
	n.mu.Unlock()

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
			ID:             u.ID,
			UUID:           uuid,
			SpeedLimitMbps: int64(u.SpeedLimit),
			DeviceLimit:    int(u.DeviceLimit),
		})
	}
	return specs
}

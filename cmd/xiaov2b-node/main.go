package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	_ "net/http/pprof"
	"net/url"
	"os"
	"os/signal"
	"regexp"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	mierulog "github.com/enfein/mieru/v3/pkg/log"
	"golang.org/x/time/rate"
	"gopkg.in/yaml.v3"

	"xiaov2b-node/internal/audit"
	"xiaov2b-node/internal/config"
	"xiaov2b-node/internal/dns"
	"xiaov2b-node/internal/node"
	"xiaov2b-node/internal/outbound"
	"xiaov2b-node/internal/tlsutil"
)

var (
	version   = "1.1.6"
	gitCommit = "dev"
	buildTime = "dev"
)

func main() {
	cfgPath := flag.String("c", "config.yml", "path to YAML configuration file")
	showVer := flag.Bool("v", false, "show version and exit")
	checkOnly := flag.Bool("check", false, "validate config file (including DNS, audit, outbounds, certs) and exit")
	checkPlaceholder := flag.Bool("check-placeholder", false, "exit 0 if active nodes are configured, 2 if any active panel_token is a placeholder, 1 on parse error")
	showConfig := flag.Bool("show-config", false, "print configuration YAML with all secrets masked and exit")
	dnsTest := flag.String("dns-test", "", "test which DNS unlock rule matches and resolves a domain")
	certStatus := flag.Bool("cert-status", false, "inspect stored ACME/TLS certificate status for configured nodes")
	genReality := flag.Bool("gen-reality", false, "generate a VLESS REALITY X25519 keypair and ShortID and exit")
	flag.Parse()

	if *showVer {
		fmt.Printf("xiaov2b-node %s (commit: %s, zero-sing multi-protocol engine, built: %s)\n", version, gitCommit, buildTime)
		return
	}

	if *genReality {
		priv, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			fmt.Fprintf(os.Stderr, "generate X25519 key failed: %v\n", err)
			os.Exit(1)
		}
		var sid [8]byte
		_, _ = rand.Read(sid[:])
		fmt.Printf("PrivateKey: %s\n", base64.RawURLEncoding.EncodeToString(priv.Bytes()))
		fmt.Printf("PublicKey:  %s\n", base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes()))
		fmt.Printf("ShortID:    %s\n", hex.EncodeToString(sid[:]))
		return
	}

	if *showConfig {
		raw, err := os.ReadFile(*cfgPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "read config error: %v\n", err)
			os.Exit(1)
		}
		masked, err := maskConfigYAML(raw)
		if err != nil {
			fmt.Fprintf(os.Stderr, "mask config error: %v\n", err)
			os.Exit(1)
		}
		fmt.Print(string(masked))
		return
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "config error: %v\n", err)
		os.Exit(1)
	}

	if *checkPlaceholder {
		if hasActivePlaceholderToken(cfg) {
			fmt.Fprintln(os.Stderr, "placeholder panel_token detected in active nodes")
			os.Exit(2)
		}
		return
	}

	if *checkOnly {
		if err := runDeepConfigCheck(cfg); err != nil {
			fmt.Fprintf(os.Stderr, "config check failed: %v\n", err)
			os.Exit(1)
		}
		parts := make([]string, 0, len(cfg.Nodes))
		for _, n := range cfg.Nodes {
			parts = append(parts, fmt.Sprintf("%s[%s#%d]", n.Name, n.NodeType, n.NodeID))
		}
		fmt.Printf("config OK (%d node(s) configured: %s)\n", len(cfg.Nodes), strings.Join(parts, ", "))
		for _, w := range collectConfigWarnings(cfg) {
			fmt.Fprintln(os.Stderr, w)
		}
		return
	}

	if *certStatus {
		fmt.Printf("Cert storage dir: %s\n", cfg.CertDir)
		for _, n := range cfg.Nodes {
			dom := strings.TrimSpace(n.CertDomain)
			if dom == "" {
				dom = strings.TrimSpace(n.SNI)
			}
			switch n.CertMode {
			case "http", "dns":
				domains := tlsutil.ParseDomains(dom)
				primary := ""
				if len(domains) > 0 {
					primary = domains[0]
				}
				if primary == "" {
					fmt.Printf("- %s [%s#%d]: cert_mode=%s (domain resolved dynamically from panel server_name/host)\n",
						n.Name, n.NodeType, n.NodeID, n.CertMode)
					continue
				}
				info := tlsutil.InspectStoredCert(cfg.CertDir, primary)
				if !info.Exists {
					fmt.Printf("- %s [%s#%d]: cert_mode=%s domain=%s status=NOT_ISSUED_YET path=%s\n",
						n.Name, n.NodeType, n.NodeID, n.CertMode, primary, info.CertPath)
				} else if info.ParseErr != "" {
					fmt.Printf("- %s [%s#%d]: cert_mode=%s domain=%s status=ERROR(%s) path=%s\n",
						n.Name, n.NodeType, n.NodeID, n.CertMode, primary, info.ParseErr, info.CertPath)
				} else {
					fmt.Printf("- %s [%s#%d]: cert_mode=%s domain=%s issuer=%q expires=%s (%d days left) path=%s\n",
						n.Name, n.NodeType, n.NodeID, n.CertMode, primary, info.Issuer, info.NotAfter.Format(time.RFC3339), info.DaysLeft, info.CertPath)
				}
			case "file":
				fmt.Printf("- %s [%s#%d]: cert_mode=file cert=%s key=%s\n", n.Name, n.NodeType, n.NodeID, n.CertFile, n.KeyFile)
			default:
				fmt.Printf("- %s [%s#%d]: cert_mode=%s (no ACME certificate required)\n", n.Name, n.NodeType, n.NodeID, n.CertMode)
			}
		}
		return
	}

	logger := initLogger(cfg.Log)
	dnsRouter, err := dns.NewRouter(cfg.DNS, logger)
	if err != nil {
		fmt.Fprintf(os.Stderr, "dns router error: %v\n", err)
		os.Exit(1)
	}

	if *dnsTest != "" {
		groupName, dnsSrv, gid := dnsRouter.MatchUnlock(*dnsTest)
		if gid > 0 {
			fmt.Printf("domain=%s -> matched unlock rule %q (dns=%s)\n", *dnsTest, groupName, dnsSrv)
		} else {
			fmt.Printf("domain=%s -> default DNS (strategy=%s)\n", *dnsTest, cfg.DNS.Strategy)
		}
		testTimeout := config.ParseDurationDefault(cfg.DNS.Timeout, 4*time.Second) * 2
		if testTimeout < 10*time.Second {
			testTimeout = 10 * time.Second
		}
		ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
		defer cancel()
		ip, rErr := dnsRouter.ResolveOne(ctx, *dnsTest)
		if rErr != nil {
			fmt.Fprintf(os.Stderr, "resolve failed: %v\n", rErr)
			os.Exit(1)
		}
		fmt.Printf("resolved=%s\n", ip.String())
		return
	}

	if err := validateNodeCertDomains(cfg); err != nil {
		fmt.Fprintf(os.Stderr, "config error: %v\n", err)
		os.Exit(1)
	}

	if strings.EqualFold(strings.TrimSpace(cfg.DNS.Strategy), "system") && len(cfg.DNS.Servers) > 0 {
		logger.Warn("dns.strategy is system; configured dns.servers will be ignored for default resolution (unlock_rules still use their own dns server)", "servers", cfg.DNS.Servers)
	}

	applyRuntimeTuning(cfg.Runtime)
	if cfg.Log.Level != "debug" {
		mierulog.SetFormatter(&mierulog.NilFormatter{})
	}

	auditMatcher, err := audit.NewDomainMatcher([]audit.RuleSpec{
		{
			GroupID:  1,
			Name:     "global-block",
			Domains:  cfg.Audit.BlockDomains,
			Suffixes: cfg.Audit.BlockSuffixes,
			Keywords: cfg.Audit.BlockKeywords,
			Regexes:  cfg.Audit.BlockRegex,
			Files:    cfg.Audit.RuleFiles,
		},
	}, logger)
	if err != nil {
		fmt.Fprintf(os.Stderr, "audit rules error: %v\n", err)
		os.Exit(1)
	}

	chainRouter, err := outbound.NewChainRouter(cfg.Outbounds, logger)
	if err != nil {
		fmt.Fprintf(os.Stderr, "outbounds error: %v\n", err)
		os.Exit(1)
	}

	if cfg.Runtime.PprofListen != "" {
		go func() {
			logger.Info("starting localhost diagnostics server", "listen", cfg.Runtime.PprofListen)
			if err := http.ListenAndServe(cfg.Runtime.PprofListen, nil); err != nil {
				logger.Warn("pprof server exited", "err", err)
			}
		}()
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	sniffEnabled := true
	if cfg.Audit.Sniff != nil {
		sniffEnabled = *cfg.Audit.Sniff
	}
	preAuthCap := cfg.Runtime.MaxConns / 2
	if preAuthCap < 256 {
		preAuthCap = 256
	}
	if preAuthCap > 2048 {
		preAuthCap = 2048
	}
	shared := node.SharedDeps{
		Runtime:           cfg.Runtime,
		CacheDir:          cfg.CacheDir,
		CacheMaxAge:       config.ParseDurationDefault(cfg.CacheMaxAge, 24*time.Hour),
		CertDir:           cfg.CertDir,
		DNS:               dnsRouter,
		GlobalAuditMatch:  auditMatcher,
		ChainRouter:       chainRouter,
		GlobalActiveConns: &atomic.Int64{},
		PreAuthSem:        make(chan struct{}, preAuthCap),
		Sniff:             sniffEnabled,
		Logger:            logger,
	}

	// Construct all nodes first, then start them concurrently so one slow/unreachable panel
	// never blocks healthy nodes on the same VPS from coming online!
	nodes := make([]*node.Node, 0, len(cfg.Nodes))
	for _, nc := range cfg.Nodes {
		if strings.HasPrefix(strings.ToLower(nc.PanelURL), "http://") {
			logger.Warn("plaintext http:// panel_url configured; use https:// in production", "node", nc.Name)
		}
		nd, nErr := node.New(nc, shared)
		if nErr != nil {
			logger.Error("init node failed", "node", nc.Name, "err", nErr)
			os.Exit(1)
		}
		nodes = append(nodes, nd)
	}

	var startedCount atomic.Int32
	var fatalCount atomic.Int32
	var startMu sync.Mutex
	var startedNodes []string
	var failedNodes []string
	var startWG sync.WaitGroup
	for i, nd := range nodes {
		nc := cfg.Nodes[i]
		startWG.Add(1)
		go func(n *node.Node, name string) {
			defer startWG.Done()
			if sErr := n.Start(ctx); sErr != nil {
				if ctx.Err() == nil {
					logger.Error("start node failed", "node", name, "err", sErr)
					fatalCount.Add(1)
					startMu.Lock()
					failedNodes = append(failedNodes, name)
					startMu.Unlock()
				}
				return
			}
			startedCount.Add(1)
			startMu.Lock()
			startedNodes = append(startedNodes, fmt.Sprintf("%s(%s)", name, n.ListenSummary()))
			startMu.Unlock()
		}(nd, nc.Name)
	}

	// Wait for ALL configured nodes to bind their listeners before reporting systemd READY=1 (#6).
	// If ANY node fails fatally during startup, refuse READY=1, log exact started vs failed lists,
	// cleanly shut down started nodes, and exit 1 so systemd/install.sh rolls back immediately!
	allDone := make(chan struct{})
	go func() {
		startWG.Wait()
		close(allDone)
	}()

	exitCode := 0
	select {
	case <-allDone:
		startMu.Lock()
		okList := append([]string(nil), startedNodes...)
		badList := append([]string(nil), failedNodes...)
		startMu.Unlock()

		if fatalCount.Load() > 0 && ctx.Err() == nil {
			logger.Error("startup failed: not all configured nodes became ready",
				"started", len(okList),
				"failed", len(badList),
				"started_nodes", okList,
				"failed_nodes", badList,
			)
			_ = sdNotify(fmt.Sprintf("ERRNO=1\nSTATUS=startup failed (%d failed: %s)", len(badList), strings.Join(badList, ", ")))
			exitCode = 1
			stop()
		} else {
			logger.Info("xiaov2b-node ready",
				"version", version,
				"commit", gitCommit,
				"started", len(okList),
				"total", len(nodes),
				"nodes", okList,
			)
			if nErr := sdNotify(fmt.Sprintf("READY=1\nSTATUS=ready (%d/%d nodes listening)", len(okList), len(nodes))); nErr != nil {
				logger.Warn("systemd sd_notify READY=1 failed", "err", nErr)
			}
			<-ctx.Done()
		}
	case <-ctx.Done():
	}

	_ = sdNotify("STOPPING=1\nSTATUS=flushing traffic and shutting down")
	logger.Info("shutdown signal received, flushing traffic and closing nodes...")
	startWG.Wait()

	var wg sync.WaitGroup
	for _, nd := range nodes {
		wg.Add(1)
		go func(n *node.Node) {
			defer wg.Done()
			n.Stop()
		}(nd)
	}
	wg.Wait()
	logger.Info("shutdown complete")
	if exitCode != 0 {
		os.Exit(exitCode)
	}
}

func hasActivePlaceholderToken(cfg *config.Config) bool {
	if cfg == nil || len(cfg.Nodes) == 0 {
		return true
	}
	for _, n := range cfg.Nodes {
		tok := strings.TrimSpace(n.PanelToken)
		if tok == "" || strings.Contains(strings.ToUpper(tok), "REPLACE_WITH_YOUR_TOKEN") {
			return true
		}
	}
	return false
}

func validateNodeCertDomains(cfg *config.Config) error {
	for i, n := range cfg.Nodes {
		if rawDom := strings.TrimSpace(n.CertDomain); rawDom != "" {
			// Share SplitCertDomains across -check, normal startup, and runtime ParseDomains!
			valid, invalid := tlsutil.SplitCertDomains(rawDom)
			if len(invalid) > 0 {
				return fmt.Errorf("nodes[%d] (%s): invalid cert_domain %q", i, n.Name, invalid[0])
			}
			if len(valid) == 0 {
				return fmt.Errorf("nodes[%d] (%s): empty cert_domain", i, n.Name)
			}
		}
	}
	return nil
}

func collectConfigWarnings(cfg *config.Config) []string {
	var warnings []string
	if strings.EqualFold(strings.TrimSpace(cfg.DNS.Strategy), "system") && len(cfg.DNS.Servers) > 0 {
		warnings = append(warnings, fmt.Sprintf("WARNING: dns.strategy is \"system\"; configured dns.servers (%s) will be ignored for default resolution (unlock_rules still use their own dns server)", strings.Join(cfg.DNS.Servers, ", ")))
	}
	for _, n := range cfg.Nodes {
		if strings.HasPrefix(strings.ToLower(n.PanelURL), "http://") {
			warnings = append(warnings, fmt.Sprintf("WARNING: node %q uses plaintext http:// panel_url (use https:// in production)", n.Name))
		}
	}
	return warnings
}

func runDeepConfigCheck(cfg *config.Config) error {
	// Direct check-time logs to stderr so stdout contains ONLY the machine-parseable "config OK ..." line (M-9).
	logger := initLoggerWithWriter(cfg.Log, os.Stderr)
	if _, err := dns.NewRouter(cfg.DNS, logger); err != nil {
		return fmt.Errorf("dns config: %w", err)
	}
	if _, err := audit.NewDomainMatcher([]audit.RuleSpec{
		{
			GroupID:  1,
			Name:     "global-block",
			Domains:  cfg.Audit.BlockDomains,
			Suffixes: cfg.Audit.BlockSuffixes,
			Keywords: cfg.Audit.BlockKeywords,
			Regexes:  cfg.Audit.BlockRegex,
			Files:    cfg.Audit.RuleFiles,
		},
	}, logger); err != nil {
		return fmt.Errorf("audit rules: %w", err)
	}
	if _, err := outbound.NewChainRouter(cfg.Outbounds, logger); err != nil {
		return fmt.Errorf("outbounds: %w", err)
	}
	for i, n := range cfg.Nodes {
		hasCert := strings.TrimSpace(n.CertFile) != ""
		hasKey := strings.TrimSpace(n.KeyFile) != ""
		if n.CertMode == "file" || (n.CertMode == "auto" && (hasCert || hasKey)) {
			if !hasCert || !hasKey {
				return fmt.Errorf("nodes[%d] (%s): cert_file and key_file must both be set when specified under cert_mode=%s", i, n.Name, n.CertMode)
			}
			if _, err := tls.LoadX509KeyPair(n.CertFile, n.KeyFile); err != nil {
				return fmt.Errorf("nodes[%d] (%s): invalid cert_file/key_file: %w", i, n.Name, err)
			}
		}
		if n.Reality != nil && strings.TrimSpace(n.Reality.PrivateKey) != "" {
			raw := strings.TrimSpace(n.Reality.PrivateKey)
			valid := false
			for _, enc := range []*base64.Encoding{base64.RawURLEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.StdEncoding} {
				if b, err := enc.DecodeString(raw); err == nil && len(b) == 32 {
					valid = true
					break
				}
			}
			if !valid {
				if b, err := hex.DecodeString(raw); err == nil && len(b) == 32 {
					valid = true
				}
			}
			if !valid {
				return fmt.Errorf("nodes[%d] (%s): reality.private_key must decode to 32 bytes", i, n.Name)
			}
		}
	}
	if err := validateNodeCertDomains(cfg); err != nil {
		return err
	}
	return nil
}

func maskConfigYAML(raw []byte) ([]byte, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	maskYAMLNode(&doc)
	var out bytes.Buffer
	enc := yaml.NewEncoder(&out)
	enc.SetIndent(2)
	if err := enc.Encode(&doc); err != nil {
		return nil, err
	}
	_ = enc.Close()
	return out.Bytes(), nil
}

func isSensitiveYAMLKey(k string) bool {
	low := strings.ToLower(strings.TrimSpace(k))
	for _, needle := range []string{
		"panel_token", "password", "private_key", "obfs_password",
		"api_token", "api_key", "secret", "token",
	} {
		if low == needle || strings.Contains(low, needle) {
			return true
		}
	}
	return false
}

var (
	commentSensitiveKVRe = regexp.MustCompile(`(?i)\b([a-z0-9_-]*(?:panel_token|password|private_key|obfs_password|api_token|api_key|secret|token)[a-z0-9_-]*)\s*:\s*([^,\}\]\n]+)`)
	commentURLUserinfoRe = regexp.MustCompile(`(?i)(https?://)([^/\s@]+)@`)
)

func redactURLUserinfo(s string) string {
	u, err := url.Parse(strings.TrimSpace(s))
	if err != nil || u.User == nil {
		return s
	}
	u.User = url.User("***REDACTED***")
	return u.String()
}

func maskCommentSecrets(comment string) string {
	if comment == "" {
		return ""
	}
	out := commentURLUserinfoRe.ReplaceAllString(comment, "${1}***REDACTED***@")
	out = commentSensitiveKVRe.ReplaceAllString(out, `${1}: "***REDACTED***"`)
	return out
}

func maskYAMLNode(n *yaml.Node) {
	if n == nil {
		return
	}
	n.HeadComment = maskCommentSecrets(n.HeadComment)
	n.LineComment = maskCommentSecrets(n.LineComment)
	n.FootComment = maskCommentSecrets(n.FootComment)
	if n.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(n.Content); i += 2 {
			k := n.Content[i]
			v := n.Content[i+1]
			k.HeadComment = maskCommentSecrets(k.HeadComment)
			k.LineComment = maskCommentSecrets(k.LineComment)
			k.FootComment = maskCommentSecrets(k.FootComment)
			if k.Kind == yaml.ScalarNode && strings.EqualFold(strings.TrimSpace(k.Value), "dns_env") && v.Kind == yaml.MappingNode {
				// Redact EVERY value under dns_env (e.g. CF_Key, CF_Email, CF_DNS_API_TOKEN) unconditionally (M-9)!
				maskAllMappingScalars(v)
				continue
			}
			if k.Kind == yaml.ScalarNode && v.Kind == yaml.ScalarNode && strings.TrimSpace(v.Value) != "" {
				if isSensitiveYAMLKey(k.Value) {
					v.Value = "***REDACTED***"
					v.Tag = "!!str"
					v.HeadComment = maskCommentSecrets(v.HeadComment)
					v.LineComment = maskCommentSecrets(v.LineComment)
					v.FootComment = maskCommentSecrets(v.FootComment)
					continue
				}
				if strings.Contains(v.Value, "://") && strings.Contains(v.Value, "@") {
					v.Value = redactURLUserinfo(v.Value)
				}
			}
			maskYAMLNode(v)
		}
		return
	}
	for _, child := range n.Content {
		maskYAMLNode(child)
	}
}

func maskAllMappingScalars(n *yaml.Node) {
	if n == nil {
		return
	}
	n.HeadComment = maskCommentSecrets(n.HeadComment)
	n.LineComment = maskCommentSecrets(n.LineComment)
	n.FootComment = maskCommentSecrets(n.FootComment)
	if n.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(n.Content); i += 2 {
			k := n.Content[i]
			v := n.Content[i+1]
			k.HeadComment = maskCommentSecrets(k.HeadComment)
			k.LineComment = maskCommentSecrets(k.LineComment)
			k.FootComment = maskCommentSecrets(k.FootComment)
			if v.Kind == yaml.ScalarNode && strings.TrimSpace(v.Value) != "" {
				v.Value = "***REDACTED***"
				v.Tag = "!!str"
			} else {
				maskAllMappingScalars(v)
			}
			v.HeadComment = maskCommentSecrets(v.HeadComment)
			v.LineComment = maskCommentSecrets(v.LineComment)
			v.FootComment = maskCommentSecrets(v.FootComment)
		}
	}
}

type rateLimitedHandler struct {
	inner slog.Handler
	lim   *rate.Limiter
}

func (h *rateLimitedHandler) Enabled(ctx context.Context, lvl slog.Level) bool {
	return h.inner.Enabled(ctx, lvl)
}

func (h *rateLimitedHandler) Handle(ctx context.Context, r slog.Record) error {
	if r.Level >= slog.LevelWarn && !h.lim.Allow() {
		return nil
	}
	return h.inner.Handle(ctx, r)
}

func (h *rateLimitedHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &rateLimitedHandler{inner: h.inner.WithAttrs(attrs), lim: h.lim}
}

func (h *rateLimitedHandler) WithGroup(name string) slog.Handler {
	return &rateLimitedHandler{inner: h.inner.WithGroup(name), lim: h.lim}
}

func initLogger(lc config.LogConfig) *slog.Logger {
	return initLoggerWithWriter(lc, os.Stdout)
}

func initLoggerWithWriter(lc config.LogConfig, w *os.File) *slog.Logger {
	var lvl slog.Level
	switch lc.Level {
	case "debug":
		lvl = slog.LevelDebug
	case "info":
		lvl = slog.LevelInfo
	case "error":
		lvl = slog.LevelError
	default:
		lvl = slog.LevelWarn
	}
	opts := &slog.HandlerOptions{Level: lvl}
	var h slog.Handler
	if strings.EqualFold(lc.Format, "json") {
		h = slog.NewJSONHandler(w, opts)
	} else {
		h = slog.NewTextHandler(w, opts)
	}
	if lc.RateLimitPerSec > 0 {
		burst := lc.RateLimitPerSec * 2
		if burst < 10 {
			burst = 10
		}
		h = &rateLimitedHandler{
			inner: h,
			lim:   rate.NewLimiter(rate.Limit(lc.RateLimitPerSec), burst),
		}
	}
	return slog.New(h)
}

func applyRuntimeTuning(rc config.RuntimeConfig) {
	if os.Getenv("GOGC") == "" && rc.GOGC > 0 {
		debug.SetGCPercent(rc.GOGC)
	}
	if os.Getenv("GOMEMLIMIT") == "" && rc.GOMEMLIMIT != "" {
		if limit, err := config.ParseMemoryLimitBytes(rc.GOMEMLIMIT); err == nil && limit > 0 {
			debug.SetMemoryLimit(limit)
		}
	}
}

package main

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	_ "net/http/pprof"
	"os"
	"os/signal"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	mierulog "github.com/enfein/mieru/v3/pkg/log"

	"xiaov2b-node/internal/audit"
	"xiaov2b-node/internal/config"
	"xiaov2b-node/internal/dns"
	"xiaov2b-node/internal/node"
	"xiaov2b-node/internal/outbound"
	"xiaov2b-node/internal/tlsutil"
)

var (
	version   = "1.0.0"
	buildTime = "dev"
)

func main() {
	cfgPath := flag.String("c", "config.yml", "path to YAML configuration file")
	showVer := flag.Bool("v", false, "show version and exit")
	checkOnly := flag.Bool("check", false, "validate config file and exit")
	dnsTest := flag.String("dns-test", "", "test which DNS unlock rule matches and resolves a domain")
	certStatus := flag.Bool("cert-status", false, "inspect stored ACME/TLS certificate status for configured nodes")
	genReality := flag.Bool("gen-reality", false, "generate a VLESS REALITY X25519 keypair and ShortID and exit")
	flag.Parse()

	if *showVer {
		fmt.Printf("xiaov2b-node %s (zero-sing multi-protocol engine, built: %s)\n", version, buildTime)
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

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "config error: %v\n", err)
		os.Exit(1)
	}

	if *checkOnly {
		parts := make([]string, 0, len(cfg.Nodes))
		for _, n := range cfg.Nodes {
			parts = append(parts, fmt.Sprintf("%s[%s#%d]", n.Name, n.NodeType, n.NodeID))
		}
		fmt.Printf("config OK (%d node(s) configured: %s)\n", len(cfg.Nodes), strings.Join(parts, ", "))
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
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		ip, rErr := dnsRouter.ResolveOne(ctx, *dnsTest)
		if rErr != nil {
			fmt.Fprintf(os.Stderr, "resolve failed: %v\n", rErr)
			os.Exit(1)
		}
		fmt.Printf("resolved=%s\n", ip.String())
		return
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
	shared := node.SharedDeps{
		Runtime:          cfg.Runtime,
		CacheDir:         cfg.CacheDir,
		CertDir:          cfg.CertDir,
		DNS:              dnsRouter,
		GlobalAuditMatch: auditMatcher,
		ChainRouter:      chainRouter,
		Sniff:            sniffEnabled,
		Logger:           logger,
	}

	nodes := make([]*node.Node, 0, len(cfg.Nodes))
	for _, nc := range cfg.Nodes {
		nd, nErr := node.New(nc, shared)
		if nErr != nil {
			logger.Error("init node failed", "node", nc.Name, "err", nErr)
			os.Exit(1)
		}
		if sErr := nd.Start(ctx); sErr != nil {
			logger.Error("start node failed", "node", nc.Name, "err", sErr)
			for _, started := range nodes {
				started.Stop()
			}
			os.Exit(1)
		}
		nodes = append(nodes, nd)
	}

	logger.Info("xiaov2b-node ready", "version", version, "nodes", len(nodes))
	<-ctx.Done()
	logger.Info("shutdown signal received, flushing traffic and closing nodes...")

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
}

func initLogger(lc config.LogConfig) *slog.Logger {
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
	if strings.EqualFold(lc.Format, "json") {
		return slog.New(slog.NewJSONHandler(os.Stdout, opts))
	}
	return slog.New(slog.NewTextHandler(os.Stdout, opts))
}

func applyRuntimeTuning(rc config.RuntimeConfig) {
	if os.Getenv("GOGC") == "" && rc.GOGC > 0 {
		debug.SetGCPercent(rc.GOGC)
	}
	if os.Getenv("GOMEMLIMIT") == "" && rc.GOMEMLIMIT != "" {
		if limit, err := parseMemBytes(rc.GOMEMLIMIT); err == nil && limit > 0 {
			debug.SetMemoryLimit(limit)
		}
	}
}

func parseMemBytes(s string) (int64, error) {
	s = strings.TrimSpace(s)
	multipliers := []struct {
		suffix string
		mult   int64
	}{
		{"GiB", 1024 * 1024 * 1024},
		{"MiB", 1024 * 1024},
		{"KiB", 1024},
		{"GB", 1000 * 1000 * 1000},
		{"MB", 1000 * 1000},
		{"KB", 1000},
		{"G", 1024 * 1024 * 1024},
		{"M", 1024 * 1024},
		{"K", 1024},
		{"B", 1},
	}
	for _, m := range multipliers {
		if strings.HasSuffix(s, m.suffix) {
			numStr := strings.TrimSpace(strings.TrimSuffix(s, m.suffix))
			v, err := strconv.ParseInt(numStr, 10, 64)
			if err != nil {
				return 0, err
			}
			return v * m.mult, nil
		}
	}
	return strconv.ParseInt(s, 10, 64)
}

package tlsutil

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/acme"
	"golang.org/x/net/dns/dnsmessage"
)

const (
	defaultACMEDirectory = acme.LetsEncryptURL
	defaultRenewBefore   = 30 * 24 * time.Hour
)

// ACMEOptions configures built-in pure-Go RFC 8555 automatic certificate issuance and renewal.
type ACMEOptions struct {
	Mode            string            // "http" or "dns"
	Domains         []string          // SAN domains (e.g. ["jp1.example.com"] or ["*.example.com"])
	KeyLength       string            // "ec-256" (default), "ec-384", "2048", "4096"
	Email           string            // optional ACME contact email
	CertDir         string            // persistent storage dir (default /var/lib/xiaov2b-node/certs)
	HTTPListen      string            // temporary HTTP-01 listen addr (default ":80")
	DNSProvider     string            // e.g. "cloudflare" when Mode == "dns"
	DNSEnv          map[string]string // credentials for DNS-01 provider
	DirectoryURL    string            // optional override (defaults to Let's Encrypt production)
	HTTPClient      *http.Client      // optional override (for tests)
	DNSProviderImpl DNSProvider       // optional pre-built provider (for tests)
	DNSPropTimeout  time.Duration     // DNS-01 propagation wait timeout (default 60s)
	DNSCheckServer  string            // DNS server to verify TXT propagation (default "1.1.1.1:53"); "skip" disables lookup
	Logger          *slog.Logger
}

// CertInfo summarizes a stored certificate's validity for CLI diagnostics (xnode cert).
type CertInfo struct {
	Domain   string
	CertPath string
	KeyPath  string
	Source   string // "bundle", "legacy", or "prev_bundle" when Exists is true
	Subject  string
	Issuer   string
	NotAfter time.Time
	DaysLeft int
	Exists   bool
	ParseErr string
}

// ACMEManager manages issuance, atomic PEM persistence, hot GetCertificate serving,
// and background renewal (30 days before expiry) with ZERO node downtime.
type ACMEManager struct {
	opts           ACMEOptions
	primary        string
	certPath       string
	keyPath        string
	bundlePath     string
	prevBundlePath string
	acctPath       string
	logger         *slog.Logger
	activeCert     atomic.Pointer[tls.Certificate]
	renewMu        sync.Mutex
	renewStarted   atomic.Bool
	refCount       int                // guarded by sharedACMEMu (M-7)
	renewCancel    context.CancelFunc // guarded by sharedACMEMu (M-7)
}

// Process-wide shared manager registry keyed by normalized disk storage key (certDir + primaryDomain)
// so multi-node configs sharing a certificate path never race on disk writes or Let's Encrypt rate limits (H-1, M-7).
var (
	sharedACMEMu   sync.Mutex
	sharedACMEMgrs = make(map[string]*ACMEManager)
	acctKeyMu      sync.Mutex
)

func getOrCreateSharedACMEManager(opts ACMEOptions) (*ACMEManager, error) {
	if len(opts.Domains) == 0 {
		return nil, errors.New("acme requires at least one domain (set cert_domain or sni)")
	}
	dir := strings.TrimSpace(opts.CertDir)
	if dir == "" {
		dir = "/var/lib/xiaov2b-node/certs"
	}
	certPath, _ := CertPathsForDomain(dir, opts.Domains[0])
	key := filepath.Clean(certPath)

	wantMode := strings.ToLower(strings.TrimSpace(opts.Mode))
	wantKL, err := NormalizeKeyLength(opts.KeyLength)
	if err != nil {
		return nil, err
	}
	wantSorted := append([]string(nil), opts.Domains...)
	sort.Strings(wantSorted)

	sharedACMEMu.Lock()
	defer sharedACMEMu.Unlock()
	if existing, ok := sharedACMEMgrs[key]; ok {
		exSorted := append([]string(nil), existing.opts.Domains...)
		sort.Strings(exSorted)
		if existing.opts.Mode != wantMode || existing.opts.KeyLength != wantKL || strings.Join(exSorted, ",") != strings.Join(wantSorted, ",") {
			return nil, fmt.Errorf("conflicting ACME settings for certificate path %q (existing mode=%s key=%s domains=%v vs new mode=%s key=%s domains=%v)",
				key, existing.opts.Mode, existing.opts.KeyLength, exSorted, wantMode, wantKL, wantSorted)
		}
		existing.refCount++
		return existing, nil
	}
	mgr, err := NewACMEManager(opts)
	if err != nil {
		return nil, err
	}
	mgr.refCount = 1
	sharedACMEMgrs[key] = mgr
	return mgr, nil
}

// releaseSharedACMEManager decrements the shared reference count, canceling the renewal loop and
// evicting uncached/unused entries cleanly when the LAST referencing node shuts down or fails init (M-7).
func releaseSharedACMEManager(mgr *ACMEManager) {
	if mgr == nil {
		return
	}
	key := filepath.Clean(mgr.certPath)
	sharedACMEMu.Lock()
	if mgr.refCount > 0 {
		mgr.refCount--
	}
	var cancelFn context.CancelFunc
	if mgr.refCount == 0 {
		cancelFn = mgr.renewCancel
		mgr.renewCancel = nil
		if cur, ok := sharedACMEMgrs[key]; ok && cur == mgr {
			delete(sharedACMEMgrs, key)
		}
	}
	sharedACMEMu.Unlock()
	if cancelFn != nil {
		cancelFn()
	}
}

// NormalizeKeyLength validates and canonicalizes soga-style cert_key_length values.
func NormalizeKeyLength(s string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "ec-256", "ec256", "p256", "256":
		return "ec-256", nil
	case "ec-384", "ec384", "p384", "384":
		return "ec-384", nil
	case "2048", "rsa-2048", "rsa2048":
		return "2048", nil
	case "4096", "rsa-4096", "rsa4096":
		return "4096", nil
	default:
		return "", fmt.Errorf("unsupported cert_key_length %q (supported: ec-256, ec-384, 2048, 4096)", s)
	}
}

// IsValidACMEDomain strictly validates an RFC 1035 hostname (optionally leading "*.")
// so malicious panel values like "..." or "../evil" can NEVER cause path traversal (P1-9).
func IsValidACMEDomain(d string) bool {
	if d == "" || len(d) > 253 {
		return false
	}
	check := d
	if strings.HasPrefix(check, "*.") {
		check = check[2:]
		if strings.Contains(check, "*") {
			return false
		}
	} else if strings.Contains(check, "*") {
		return false
	}
	labels := strings.Split(check, ".")
	if len(labels) < 2 {
		return false
	}
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 {
			return false
		}
		if lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
			return false
		}
		for i := 0; i < len(lbl); i++ {
			ch := lbl[i]
			ok := (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-'
			if !ok {
				return false
			}
		}
	}
	return true
}

// SplitCertDomains splits a comma-separated (ASCII or full-width) cert_domain string into
// deduplicated valid RFC 1035 domains and invalid tokens so -check and runtime agree 100% (M-3).
func SplitCertDomains(raw string) (valid, invalid []string) {
	raw = strings.ReplaceAll(raw, "，", ",")
	seen := make(map[string]struct{})
	for _, part := range strings.Split(raw, ",") {
		trimmed := strings.TrimSpace(part)
		if trimmed == "" {
			continue
		}
		d := strings.ToLower(strings.TrimRight(trimmed, "."))
		if !IsValidACMEDomain(d) {
			invalid = append(invalid, trimmed)
			continue
		}
		if _, dup := seen[d]; dup {
			continue
		}
		seen[d] = struct{}{}
		valid = append(valid, d)
	}
	return valid, invalid
}

// ParseDomains splits a comma-separated cert_domain string into strictly validated RFC 1035 domains.
func ParseDomains(raw string) []string {
	valid, _ := SplitCertDomains(raw)
	return valid
}

// CertPathsForDomain returns deterministic PEM storage paths strictly confined inside certDir (P1-9).
func CertPathsForDomain(certDir, primaryDomain string) (certPath, keyPath string) {
	if strings.TrimSpace(certDir) == "" {
		certDir = "/var/lib/xiaov2b-node/certs"
	}
	baseDir := filepath.Clean(certDir)
	dom := strings.ToLower(strings.TrimRight(strings.TrimSpace(primaryDomain), "."))
	if !IsValidACMEDomain(dom) {
		dom = "default"
	}
	safe := strings.ReplaceAll(dom, "*", "_wildcard_")
	dir := filepath.Join(baseDir, safe)
	// Belt-and-suspenders confinement check via filepath.Rel
	if rel, err := filepath.Rel(baseDir, dir); err != nil || strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {
		dir = filepath.Join(baseDir, "default")
	}
	return filepath.Join(dir, "fullchain.pem"), filepath.Join(dir, "privkey.pem")
}

func certStoragePaths(certDir, primaryDomain string) (certPath, keyPath, bundlePath, prevBundlePath string) {
	cp, kp := CertPathsForDomain(certDir, primaryDomain)
	base := strings.TrimSuffix(cp, ".crt")
	return cp, kp, base + ".bundle.pem", base + ".prev.bundle.pem"
}

type storedCertCandidate struct {
	source string
	path   string
	cert   tls.Certificate
	leaf   *x509.Certificate
}

// selectStoredCertReadOnly evaluates stored certificate candidates in the EXACT priority order
// used at runtime: primary atomic bundle -> legacy fullchain/privkey -> previous-generation bundle.
// When verifyDomains is non-empty, only unexpired certs matching all SANs qualify (runtime load);
// when verifyDomains is nil (status inspection), unexpired keypairs are preferred and any parseable
// expired keypair is still surfaced so CLI diagnostics report expiry instead of NOT_ISSUED_YET (P2-3).
func selectStoredCertReadOnly(certPath, keyPath, bundlePath, prevBundlePath string, verifyDomains []string) (selected *storedCertCandidate, anyFileExists bool, firstErr error) {
	type probeSpec struct {
		source string
		path   string
		load   func() (tls.Certificate, error)
		exists func() bool
	}
	fileExists := func(p string) bool {
		if p == "" {
			return false
		}
		_, err := os.Stat(p)
		return err == nil
	}
	specs := []probeSpec{
		{
			source: "bundle",
			path:   bundlePath,
			load:   func() (tls.Certificate, error) { return loadBundlePEM(bundlePath) },
			exists: func() bool { return fileExists(bundlePath) },
		},
		{
			source: "legacy",
			path:   certPath,
			load:   func() (tls.Certificate, error) { return tls.LoadX509KeyPair(certPath, keyPath) },
			exists: func() bool { return fileExists(certPath) },
		},
		{
			source: "prev_bundle",
			path:   prevBundlePath,
			load:   func() (tls.Certificate, error) { return loadBundlePEM(prevBundlePath) },
			exists: func() bool { return fileExists(prevBundlePath) },
		},
	}

	now := time.Now()
	var expiredFallback *storedCertCandidate
	for _, sp := range specs {
		if sp.path == "" || !sp.exists() {
			continue
		}
		anyFileExists = true
		cert, err := sp.load()
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if len(cert.Certificate) == 0 {
			if firstErr == nil {
				firstErr = errors.New("empty certificate chain")
			}
			continue
		}
		leaf, err := x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		cert.Leaf = leaf

		validTime := !now.Before(leaf.NotBefore) && !now.After(leaf.NotAfter)
		if len(verifyDomains) > 0 {
			if !validTime {
				continue
			}
			domOK := true
			for _, dom := range verifyDomains {
				if strings.HasPrefix(dom, "*.") {
					probeHost := "_." + strings.TrimPrefix(dom, "*.")
					if err := leaf.VerifyHostname(probeHost); err != nil {
						domOK = false
						break
					}
				} else if err := leaf.VerifyHostname(dom); err != nil {
					domOK = false
					break
				}
			}
			if !domOK {
				continue
			}
			return &storedCertCandidate{source: sp.source, path: sp.path, cert: cert, leaf: leaf}, true, nil
		}

		// Status inspection mode (verifyDomains == nil): prefer unexpired match, fall back to expired.
		cand := &storedCertCandidate{source: sp.source, path: sp.path, cert: cert, leaf: leaf}
		if validTime {
			return cand, true, nil
		}
		if expiredFallback == nil {
			expiredFallback = cand
		}
	}
	return expiredFallback, anyFileExists, firstErr
}

func diagnoseUnusableCert(leaf *x509.Certificate, verifyDomains []string) string {
	now := time.Now()
	if now.Before(leaf.NotBefore) {
		return fmt.Sprintf("certificate not yet valid (notBefore=%s)", leaf.NotBefore.Format(time.RFC3339))
	}
	if now.After(leaf.NotAfter) {
		return fmt.Sprintf("certificate expired (notAfter=%s)", leaf.NotAfter.Format(time.RFC3339))
	}
	for _, dom := range verifyDomains {
		probeHost := dom
		if strings.HasPrefix(dom, "*.") {
			probeHost = "_." + strings.TrimPrefix(dom, "*.")
		}
		if err := leaf.VerifyHostname(probeHost); err != nil {
			return fmt.Sprintf("certificate does not cover configured domain %q: %v", dom, err)
		}
	}
	return "stored certificate unusable"
}

// InspectStoredCertForDomains inspects stored ACME certificates using the EXACT runtime selection
// criteria (bundle -> legacy -> prev_bundle, requiring unexpired validity and SAN match for all
// configured domains). If only an expired or domain-mismatched file exists on disk, it surfaces
// Exists=true with an explicit ParseErr explaining why runtime will skip it (v1.1.8 P2-2).
func InspectStoredCertForDomains(certDir string, domains []string) CertInfo {
	var clean []string
	for _, d := range domains {
		d = strings.ToLower(strings.TrimRight(strings.TrimSpace(d), "."))
		if d != "" {
			clean = append(clean, d)
		}
	}
	primary := ""
	if len(clean) > 0 {
		primary = clean[0]
	}
	cp, kp, bp, pbp := certStoragePaths(certDir, primary)
	info := CertInfo{
		Domain:   primary,
		CertPath: cp,
		KeyPath:  kp,
	}

	// 1. Prefer the exact certificate candidate runtime loadValidDiskCert() would activate.
	if len(clean) > 0 {
		if cand, _, _ := selectStoredCertReadOnly(cp, kp, bp, pbp, clean); cand != nil {
			info.Exists = true
			info.Source = cand.source
			info.CertPath = cand.path
			if cand.source != "legacy" {
				info.KeyPath = cand.path
			}
			info.Subject = cand.leaf.Subject.CommonName
			info.Issuer = cand.leaf.Issuer.CommonName
			info.NotAfter = cand.leaf.NotAfter
			info.DaysLeft = int(time.Until(cand.leaf.NotAfter).Hours() / 24)
			return info
		}
	}

	// 2. No runtime-usable cert matched all domains; inspect on-disk files to report exact reason.
	cand, anyExists, firstErr := selectStoredCertReadOnly(cp, kp, bp, pbp, nil)
	if cand != nil {
		info.Exists = true
		info.Source = cand.source
		info.CertPath = cand.path
		if cand.source != "legacy" {
			info.KeyPath = cand.path
		}
		info.Subject = cand.leaf.Subject.CommonName
		info.Issuer = cand.leaf.Issuer.CommonName
		info.NotAfter = cand.leaf.NotAfter
		info.DaysLeft = int(time.Until(cand.leaf.NotAfter).Hours() / 24)
		now := time.Now()
		if len(clean) > 0 || now.Before(cand.leaf.NotBefore) || now.After(cand.leaf.NotAfter) {
			info.ParseErr = diagnoseUnusableCert(cand.leaf, clean)
		}
		return info
	}
	if !anyExists {
		return info
	}
	info.Exists = true
	if firstErr != nil {
		info.ParseErr = firstErr.Error()
		return info
	}
	info.ParseErr = "invalid PEM"
	return info
}

// InspectStoredCert reads a stored certificate for status display without triggering issuance,
// validating against primaryDomain using the exact same priority order as runtime loading (P2-3, v1.1.8 P2-2).
func InspectStoredCert(certDir, primaryDomain string) CertInfo {
	doms := ParseDomains(primaryDomain)
	if len(doms) == 0 && strings.TrimSpace(primaryDomain) != "" {
		doms = []string{strings.TrimSpace(primaryDomain)}
	}
	return InspectStoredCertForDomains(certDir, doms)
}

// NewACMEManager validates ACME options and prepares confined storage paths.
func NewACMEManager(opts ACMEOptions) (*ACMEManager, error) {
	mode := strings.ToLower(strings.TrimSpace(opts.Mode))
	if mode != "http" && mode != "dns" {
		return nil, fmt.Errorf("invalid ACME cert_mode %q (expected http or dns)", opts.Mode)
	}
	validDoms := make([]string, 0, len(opts.Domains))
	for _, d := range opts.Domains {
		d = strings.ToLower(strings.TrimRight(strings.TrimSpace(d), "."))
		if !IsValidACMEDomain(d) {
			return nil, fmt.Errorf("invalid ACME domain %q", d)
		}
		validDoms = append(validDoms, d)
	}
	if len(validDoms) == 0 {
		return nil, errors.New("ACME cert_domain is empty or invalid (set cert_domain, sni, or panel server_name)")
	}
	opts.Domains = validDoms

	if mode == "http" {
		for _, d := range opts.Domains {
			if strings.HasPrefix(d, "*.") {
				return nil, fmt.Errorf("wildcard domain %q requires cert_mode=dns (HTTP-01 does not support wildcards)", d)
			}
		}
	}
	kl, err := NormalizeKeyLength(opts.KeyLength)
	if err != nil {
		return nil, err
	}
	opts.Mode = mode
	opts.KeyLength = kl
	if strings.TrimSpace(opts.CertDir) == "" {
		opts.CertDir = "/var/lib/xiaov2b-node/certs"
	}
	if strings.TrimSpace(opts.HTTPListen) == "" {
		opts.HTTPListen = ":80"
	}
	if strings.TrimSpace(opts.DirectoryURL) == "" {
		opts.DirectoryURL = defaultACMEDirectory
	}
	if opts.DNSPropTimeout <= 0 {
		opts.DNSPropTimeout = 60 * time.Second
	}
	if opts.DNSCheckServer == "" {
		opts.DNSCheckServer = "1.1.1.1:53"
	}
	if mode == "dns" && opts.DNSProviderImpl == nil {
		prov, err := NewDNSProvider(opts.DNSProvider, opts.DNSEnv)
		if err != nil {
			return nil, err
		}
		opts.DNSProviderImpl = prov
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}

	primary := opts.Domains[0]
	cp, kp, bp, pbp := certStoragePaths(opts.CertDir, primary)
	return &ACMEManager{
		opts:           opts,
		primary:        primary,
		certPath:       cp,
		keyPath:        kp,
		bundlePath:     bp,
		prevBundlePath: pbp,
		acctPath:       filepath.Join(filepath.Clean(opts.CertDir), "account.key"),
		logger:         logger.With("component", "acme", "mode", mode, "domain", primary),
	}, nil
}

// GetCertificate implements tls.Config.GetCertificate with lock-free atomic pointer read.
func (m *ACMEManager) GetCertificate(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	c := m.activeCert.Load()
	if c == nil {
		return nil, errors.New("ACME certificate not loaded")
	}
	return c, nil
}

// EnsureCert loads a valid cached PEM certificate if >30d remain, otherwise obtains a new one via ACME.
func (m *ACMEManager) EnsureCert(ctx context.Context) error {
	m.renewMu.Lock()
	defer m.renewMu.Unlock()

	if cert, leaf, ok := m.loadValidDiskCert(); ok {
		m.activeCert.Store(cert)
		if time.Until(leaf.NotAfter) > defaultRenewBefore {
			m.logger.Info("loaded valid cached ACME certificate",
				"expires", leaf.NotAfter.Format(time.RFC3339),
				"days_left", int(time.Until(leaf.NotAfter).Hours()/24),
			)
			return nil
		}
		m.logger.Info("cached ACME certificate nearing expiry, renewing",
			"expires", leaf.NotAfter.Format(time.RFC3339),
		)
	}

	cert, leaf, err := m.obtainAndSave(ctx)
	if err != nil {
		if existing := m.activeCert.Load(); existing != nil {
			var existingLeaf *x509.Certificate
			if existing.Leaf != nil {
				existingLeaf = existing.Leaf
			} else if len(existing.Certificate) > 0 {
				existingLeaf, _ = x509.ParseCertificate(existing.Certificate[0])
			}
			if existingLeaf != nil && time.Now().Before(existingLeaf.NotAfter) {
				m.logger.Warn("ACME renewal failed, continuing with existing unexpired certificate",
					"expires", existingLeaf.NotAfter.Format(time.RFC3339),
					"err", err,
				)
				return nil
			}
			m.logger.Error("ACME renewal failed and cached certificate is expired", "err", err)
		}
		return err
	}
	m.activeCert.Store(cert)
	m.logger.Info("ACME certificate issued and activated",
		"key_length", m.opts.KeyLength,
		"expires", leaf.NotAfter.Format(time.RFC3339),
	)
	return nil
}

// EnsureRenewLoopStarted attaches nodeCtx to the shared ACMEManager's ref-counted lifecycle:
// the background renewal loop stays alive as long as AT LEAST ONE referencing node is running
// (H-1) and cleanly cancels when the last referencing node shuts down (M-7).
func (m *ACMEManager) EnsureRenewLoopStarted(nodeCtx context.Context) {
	sharedACMEMu.Lock()
	if m.renewCancel == nil && m.renewStarted.CompareAndSwap(false, true) {
		rCtx, rCancel := context.WithCancel(context.Background())
		m.renewCancel = rCancel
		sharedACMEMu.Unlock()
		m.StartRenewLoop(rCtx)
	} else {
		sharedACMEMu.Unlock()
	}
	if nodeCtx != nil {
		context.AfterFunc(nodeCtx, func() {
			releaseSharedACMEManager(m)
		})
	}
}

// StartRenewLoop checks certificate validity every 12h and hot-renews seamlessly 30 days before expiry.
func (m *ACMEManager) StartRenewLoop(ctx context.Context) {
	go func() {
		defer m.renewStarted.Store(false)
		ticker := time.NewTicker(12 * time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				renewCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
				if err := m.EnsureCert(renewCtx); err != nil && ctx.Err() == nil {
					m.logger.Warn("background ACME renewal check failed", "err", err)
				}
				cancel()
			}
		}
	}()
}

func loadBundlePEM(path string) (tls.Certificate, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.X509KeyPair(raw, raw)
}

func (m *ACMEManager) validateDiskCert(cert tls.Certificate) (*tls.Certificate, *x509.Certificate, bool) {
	if len(cert.Certificate) == 0 {
		return nil, nil, false
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil, nil, false
	}
	now := time.Now()
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return nil, nil, false
	}
	for _, dom := range m.opts.Domains {
		if strings.HasPrefix(dom, "*.") {
			// Verify wildcard SAN properly using a synthetic subdomain ("_." + apex), NEVER apex alone (P1-9)!
			probeHost := "_." + strings.TrimPrefix(dom, "*.")
			if err := leaf.VerifyHostname(probeHost); err != nil {
				return nil, nil, false
			}
		} else {
			if err := leaf.VerifyHostname(dom); err != nil {
				return nil, nil, false
			}
		}
	}
	cert.Leaf = leaf
	return &cert, leaf, true
}

// loadValidDiskCert loads the single-file atomic bundle first (immune to mid-rename key/cert
// tearing, #9), then falls back to legacy .crt/.key and finally to the preserved previous generation,
// sharing the exact selection order with InspectStoredCert (P2-3).
func (m *ACMEManager) loadValidDiskCert() (*tls.Certificate, *x509.Certificate, bool) {
	cand, _, _ := selectStoredCertReadOnly(m.certPath, m.keyPath, m.bundlePath, m.prevBundlePath, m.opts.Domains)
	if cand == nil {
		return nil, nil, false
	}
	if cand.source == "prev_bundle" {
		m.logger.Warn("loaded previous generation ACME certificate bundle after primary cert check failed",
			"expires", cand.leaf.NotAfter.Format(time.RFC3339))
	}
	c := cand.cert
	return &c, cand.leaf, true
}

func (m *ACMEManager) obtainAndSave(ctx context.Context) (*tls.Certificate, *x509.Certificate, error) {
	if err := os.MkdirAll(filepath.Dir(m.certPath), 0o750); err != nil {
		return nil, nil, fmt.Errorf("mkdir cert dir: %w", err)
	}
	acctKey, err := m.loadOrCreateAccountKey()
	if err != nil {
		return nil, nil, err
	}

	client := &acme.Client{
		Key:          acctKey,
		DirectoryURL: m.opts.DirectoryURL,
		HTTPClient:   m.opts.HTTPClient,
	}

	acct := &acme.Account{}
	if email := strings.TrimSpace(m.opts.Email); email != "" {
		acct.Contact = []string{"mailto:" + email}
	}
	if _, err := client.Register(ctx, acct, acme.AcceptTOS); err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
		return nil, nil, fmt.Errorf("acme register account: %w", err)
	}

	order, err := client.AuthorizeOrder(ctx, acme.DomainIDs(m.opts.Domains...))
	if err != nil {
		return nil, nil, fmt.Errorf("acme authorize order: %w", err)
	}

	for _, authzURL := range order.AuthzURLs {
		authz, err := client.GetAuthorization(ctx, authzURL)
		if err != nil {
			return nil, nil, fmt.Errorf("acme get authz: %w", err)
		}
		if authz.Status == acme.StatusValid {
			continue
		}
		if err := m.solveAuthz(ctx, client, authz); err != nil {
			return nil, nil, err
		}
	}

	order, err = client.WaitOrder(ctx, order.URI)
	if err != nil {
		return nil, nil, fmt.Errorf("acme wait order: %w", err)
	}

	certSigner, keyPEM, err := generateCertKey(m.opts.KeyLength)
	if err != nil {
		return nil, nil, err
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: m.primary},
		DNSNames: m.opts.Domains,
	}, certSigner)
	if err != nil {
		return nil, nil, fmt.Errorf("create CSR: %w", err)
	}

	derChain, _, err := client.CreateOrderCert(ctx, order.FinalizeURL, csrDER, true)
	if err != nil {
		return nil, nil, fmt.Errorf("acme finalize cert: %w", err)
	}
	if len(derChain) == 0 {
		return nil, nil, errors.New("acme returned empty certificate chain")
	}

	var certPEM bytes.Buffer
	for _, der := range derChain {
		if err := pem.Encode(&certPEM, &pem.Block{Type: "CERTIFICATE", Bytes: der}); err != nil {
			return nil, nil, err
		}
	}

	// Verify keypair matches BEFORE persisting to disk!
	tlsCert, err := tls.X509KeyPair(certPEM.Bytes(), keyPEM)
	if err != nil {
		return nil, nil, fmt.Errorf("verify issued keypair: %w", err)
	}
	leaf, err := x509.ParseCertificate(tlsCert.Certificate[0])
	if err != nil {
		return nil, nil, err
	}
	tlsCert.Leaf = leaf

	// Preserve the previous valid generation before replacing primary bundle (#9).
	if m.prevBundlePath != "" {
		if prevRaw, err := os.ReadFile(m.bundlePath); err == nil && len(prevRaw) > 0 {
			if prevCert, kErr := tls.X509KeyPair(prevRaw, prevRaw); kErr == nil {
				if _, _, ok := m.validateDiskCert(prevCert); ok {
					_ = atomicWriteFile(m.prevBundlePath, prevRaw, 0o600)
				}
			}
		} else if oldCertRaw, cErr := os.ReadFile(m.certPath); cErr == nil {
			if oldKeyRaw, kErr := os.ReadFile(m.keyPath); kErr == nil {
				if prevCert, pErr := tls.X509KeyPair(oldCertRaw, oldKeyRaw); pErr == nil {
					if _, _, ok := m.validateDiskCert(prevCert); ok {
						var prevBuf bytes.Buffer
						prevBuf.Write(oldCertRaw)
						if !bytes.HasSuffix(oldCertRaw, []byte("\n")) {
							prevBuf.WriteByte('\n')
						}
						prevBuf.Write(oldKeyRaw)
						_ = atomicWriteFile(m.prevBundlePath, prevBuf.Bytes(), 0o600)
					}
				}
			}
		}
	}

	// Commit complete cert chain + private key in ONE single POSIX atomic rename (#9).
	var bundleBuf bytes.Buffer
	bundleBuf.Write(certPEM.Bytes())
	if !bytes.HasSuffix(certPEM.Bytes(), []byte("\n")) {
		bundleBuf.WriteByte('\n')
	}
	bundleBuf.Write(keyPEM)
	if err := atomicWriteFile(m.bundlePath, bundleBuf.Bytes(), 0o600); err != nil {
		return nil, nil, fmt.Errorf("persist atomic certificate bundle: %w", err)
	}

	// Also maintain legacy .crt/.key files for external tools & `xnode cert` inspection.
	if err := atomicWritePair(m.keyPath, keyPEM, 0o600, m.certPath, certPEM.Bytes(), 0o644); err != nil {
		m.logger.Warn("sync legacy cert/key files failed (atomic bundle is already committed)", "err", err)
	}
	return &tlsCert, leaf, nil
}

func (m *ACMEManager) solveAuthz(ctx context.Context, client *acme.Client, authz *acme.Authorization) error {
	wantType := "http-01"
	if m.opts.Mode == "dns" {
		wantType = "dns-01"
	}
	var chal *acme.Challenge
	for _, c := range authz.Challenges {
		if c.Type == wantType {
			chal = c
			break
		}
	}
	if chal == nil {
		return fmt.Errorf("acme server did not offer %s challenge for %s", wantType, authz.Identifier.Value)
	}

	if wantType == "http-01" {
		respBody, err := client.HTTP01ChallengeResponse(chal.Token)
		if err != nil {
			return err
		}
		chalPath := client.HTTP01ChallengePath(chal.Token)
		release, err := acquireHTTP01Route(m.opts.HTTPListen, chalPath, respBody)
		if err != nil {
			return fmt.Errorf("bind HTTP-01 listener %s: %w", m.opts.HTTPListen, err)
		}
		defer release()

		if _, err := client.Accept(ctx, chal); err != nil {
			return fmt.Errorf("acme accept http-01: %w", err)
		}
		if _, err := client.WaitAuthorization(ctx, authz.URI); err != nil {
			return fmt.Errorf("acme http-01 validation failed for %s: %w", authz.Identifier.Value, err)
		}
		return nil
	}

	// DNS-01 challenge
	txtVal, err := client.DNS01ChallengeRecord(chal.Token)
	if err != nil {
		return err
	}
	fqdn := "_acme-challenge." + strings.TrimPrefix(strings.TrimSuffix(authz.Identifier.Value, "."), "*.")
	cleanup, err := m.opts.DNSProviderImpl.Present(ctx, fqdn, txtVal)
	if err != nil {
		return fmt.Errorf("dns-01 present %s: %w", fqdn, err)
	}
	defer func() {
		cleanCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		if cErr := cleanup(cleanCtx); cErr != nil && m.logger != nil {
			m.logger.Warn("dns-01 TXT cleanup failed", "fqdn", fqdn, "err", cErr)
		}
		cancel()
	}()

	if !strings.EqualFold(m.opts.DNSCheckServer, "skip") {
		waitForDNSPropagation(ctx, m.opts.DNSCheckServer, fqdn, txtVal, m.opts.DNSPropTimeout)
	}

	if _, err := client.Accept(ctx, chal); err != nil {
		return fmt.Errorf("acme accept dns-01: %w", err)
	}
	if _, err := client.WaitAuthorization(ctx, authz.URI); err != nil {
		return fmt.Errorf("acme dns-01 validation failed for %s: %w", authz.Identifier.Value, err)
	}
	return nil
}

func (m *ACMEManager) loadOrCreateAccountKey() (crypto.Signer, error) {
	acctKeyMu.Lock()
	defer acctKeyMu.Unlock()

	raw, err := os.ReadFile(m.acctPath)
	if err == nil {
		if blk, _ := pem.Decode(raw); blk != nil {
			if k, err := x509.ParseECPrivateKey(blk.Bytes); err == nil {
				return k, nil
			}
			if k, err := x509.ParsePKCS8PrivateKey(blk.Bytes); err == nil {
				if signer, ok := k.(crypto.Signer); ok {
					return signer, nil
				}
			}
		}
		return nil, fmt.Errorf("existing ACME account key %q is corrupt or unreadable PEM (refusing to overwrite)", m.acctPath)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read ACME account key %q: %w", m.acctPath, err)
	}

	if err := os.MkdirAll(filepath.Dir(m.acctPath), 0o750); err != nil {
		return nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
	if err := atomicWriteFile(m.acctPath, pemBytes, 0o600); err != nil {
		return nil, err
	}
	return key, nil
}

func generateCertKey(keyLength string) (crypto.Signer, []byte, error) {
	switch keyLength {
	case "ec-256", "":
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		der, err := x509.MarshalECPrivateKey(k)
		if err != nil {
			return nil, nil, err
		}
		return k, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), nil
	case "ec-384":
		k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		der, err := x509.MarshalECPrivateKey(k)
		if err != nil {
			return nil, nil, err
		}
		return k, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), nil
	case "2048":
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return nil, nil, err
		}
		return k, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)}), nil
	case "4096":
		k, err := rsa.GenerateKey(rand.Reader, 4096)
		if err != nil {
			return nil, nil, err
		}
		return k, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)}), nil
	default:
		return nil, nil, fmt.Errorf("unsupported cert_key_length %q", keyLength)
	}
}

func stageTempFile(path string, data []byte, perm os.FileMode) (string, error) {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-cert-*")
	if err != nil {
		return "", err
	}
	tmpName := tmp.Name()
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return "", err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return "", err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return "", err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return "", err
	}
	return tmpName, nil
}

func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
}

func atomicWriteFile(path string, data []byte, perm os.FileMode) error {
	tmpName, err := stageTempFile(path, data, perm)
	if err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	syncDir(filepath.Dir(path))
	return nil
}

func atomicWritePair(path1 string, data1 []byte, perm1 os.FileMode, path2 string, data2 []byte, perm2 os.FileMode) error {
	tmp1, err := stageTempFile(path1, data1, perm1)
	if err != nil {
		return err
	}
	tmp2, err := stageTempFile(path2, data2, perm2)
	if err != nil {
		_ = os.Remove(tmp1)
		return err
	}
	if err := os.Rename(tmp1, path1); err != nil {
		_ = os.Remove(tmp1)
		_ = os.Remove(tmp2)
		return err
	}
	if err := os.Rename(tmp2, path2); err != nil {
		_ = os.Remove(tmp2)
		return err
	}
	syncDir(filepath.Dir(path1))
	if d2 := filepath.Dir(path2); d2 != filepath.Dir(path1) {
		syncDir(d2)
	}
	return nil
}

// --- Shared temporary HTTP-01 listener registry (hardened with full timeouts & forced Close, P2-10) ---

type http01Slot struct {
	srv    *http.Server
	ln     net.Listener
	routes map[string]string
	refs   int
}

var (
	http01Mu    sync.Mutex
	http01Slots = make(map[string]*http01Slot)
)

func acquireHTTP01Route(listenAddr, path, body string) (func(), error) {
	http01Mu.Lock()
	defer http01Mu.Unlock()

	slot, ok := http01Slots[listenAddr]
	if !ok {
		ln, err := net.Listen("tcp", listenAddr)
		if err != nil {
			return nil, err
		}
		slot = &http01Slot{
			ln:     ln,
			routes: make(map[string]string),
		}
		slot.srv = &http.Server{
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       10 * time.Second,
			WriteTimeout:      10 * time.Second,
			IdleTimeout:       10 * time.Second,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http01Mu.Lock()
				val, exists := slot.routes[r.URL.Path]
				http01Mu.Unlock()
				if !exists {
					http.NotFound(w, r)
					return
				}
				w.Header().Set("Content-Type", "text/plain")
				_, _ = w.Write([]byte(val))
			}),
		}
		http01Slots[listenAddr] = slot
		go func() { _ = slot.srv.Serve(ln) }()
	}
	slot.routes[path] = body
	slot.refs++

	var once sync.Once
	return func() {
		once.Do(func() {
			http01Mu.Lock()
			delete(slot.routes, path)
			slot.refs--
			var srvToClose *http.Server
			if slot.refs <= 0 {
				// Close listener BEFORE deleting map entry so immediate concurrent re-acquire never hits EADDRINUSE (M-7)!
				_ = slot.ln.Close()
				delete(http01Slots, listenAddr)
				srvToClose = slot.srv
			}
			http01Mu.Unlock()
			if srvToClose != nil {
				shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				_ = srvToClose.Shutdown(shutCtx)
				cancel()
				_ = srvToClose.Close()
			}
		})
	}, nil
}

// waitForDNSPropagation polls a public UDP DNS resolver until the expected TXT record appears
// or timeout expires (using random TXID per query, P2-10).
func waitForDNSPropagation(ctx context.Context, dnsServer, fqdn, wantVal string, timeout time.Duration) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if queryTXTHasValue(dnsServer, fqdn, wantVal) {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(3 * time.Second):
		}
	}
}

func queryTXTHasValue(server, fqdn, wantVal string) bool {
	if !strings.HasSuffix(fqdn, ".") {
		fqdn += "."
	}
	name, err := dnsmessage.NewName(fqdn)
	if err != nil {
		return false
	}
	var idBytes [2]byte
	_, _ = rand.Read(idBytes[:])
	reqID := binary.BigEndian.Uint16(idBytes[:])

	msg := dnsmessage.Message{
		Header: dnsmessage.Header{ID: reqID, RecursionDesired: true},
		Questions: []dnsmessage.Question{{
			Name:  name,
			Type:  dnsmessage.TypeTXT,
			Class: dnsmessage.ClassINET,
		}},
	}
	packed, err := msg.Pack()
	if err != nil {
		return false
	}

	conn, err := net.DialTimeout("udp", server, 3*time.Second)
	if err != nil {
		return false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write(packed); err != nil {
		return false
	}
	respBuf := make([]byte, 4096)
	n, err := conn.Read(respBuf)
	if err != nil {
		return false
	}
	var p dnsmessage.Parser
	hdr, err := p.Start(respBuf[:n])
	if err != nil || !hdr.Response || hdr.ID != reqID {
		return false
	}
	_ = p.SkipAllQuestions()
	for {
		hdr, err := p.AnswerHeader()
		if err != nil {
			break
		}
		if hdr.Type == dnsmessage.TypeTXT {
			rec, err := p.TXTResource()
			if err == nil && strings.Join(rec.TXT, "") == wantVal {
				return true
			}
		} else {
			_ = p.SkipAnswer()
		}
	}
	return false
}

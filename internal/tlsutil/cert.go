package tlsutil

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"log/slog"
	"math/big"
	"os"
	"strings"
	"sync"
	"time"
)

// HotCert reloads PEM certificate and key files transparently whenever their mtime changes
// (e.g. external acme.sh / certbot renewal with zero node downtime).
// Uses TryLock to prevent 30s reload thundering herds and always advances lastCheck (P2-10).
type HotCert struct {
	certPath string
	keyPath  string

	mu        sync.RWMutex
	reloadMu  sync.Mutex
	cert      *tls.Certificate
	certMtime time.Time
	keyMtime  time.Time
	lastCheck time.Time
}

// NewHotCert loads certPath/keyPath immediately and enables lazy mtime hot-reloading.
func NewHotCert(certPath, keyPath string) (*HotCert, error) {
	hc := &HotCert{
		certPath: certPath,
		keyPath:  keyPath,
	}
	if err := hc.reload(); err != nil {
		return nil, err
	}
	return hc, nil
}

func (h *HotCert) reload() error {
	cStat, err := os.Stat(h.certPath)
	if err != nil {
		return fmt.Errorf("stat cert %q: %w", h.certPath, err)
	}
	kStat, err := os.Stat(h.keyPath)
	if err != nil {
		return fmt.Errorf("stat key %q: %w", h.keyPath, err)
	}
	c, err := tls.LoadX509KeyPair(h.certPath, h.keyPath)
	if err != nil {
		return fmt.Errorf("load keypair (%q, %q): %w", h.certPath, h.keyPath, err)
	}
	h.mu.Lock()
	h.cert = &c
	h.certMtime = cStat.ModTime()
	h.keyMtime = kStat.ModTime()
	h.lastCheck = time.Now()
	h.mu.Unlock()
	return nil
}

// GetCertificate implements tls.Config.GetCertificate with single-flight throttled 30s mtime checks (P2-10).
func (h *HotCert) GetCertificate(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	h.mu.RLock()
	cert := h.cert
	lastCheck := h.lastCheck
	cMtime := h.certMtime
	kMtime := h.keyMtime
	h.mu.RUnlock()

	if time.Since(lastCheck) >= 30*time.Second && h.reloadMu.TryLock() {
		defer h.reloadMu.Unlock()
		// Re-check after acquiring TryLock
		h.mu.RLock()
		stillDue := time.Since(h.lastCheck) >= 30*time.Second
		h.mu.RUnlock()
		if stillDue {
			cStat, err1 := os.Stat(h.certPath)
			kStat, err2 := os.Stat(h.keyPath)
			if err1 == nil && err2 == nil && (!cStat.ModTime().Equal(cMtime) || !kStat.ModTime().Equal(kMtime)) {
				if err := h.reload(); err == nil {
					h.mu.RLock()
					cert = h.cert
					h.mu.RUnlock()
					return cert, nil
				}
			}
			// ALWAYS advance lastCheck even on bad/partial cert on disk so handshakes never spin on disk I/O (P2-10).
			h.mu.Lock()
			h.lastCheck = time.Now()
			h.mu.Unlock()
		}
	}
	return cert, nil
}

// GenerateSelfSigned creates an in-memory ECDSA P-256 TLS certificate for serverName.
func GenerateSelfSigned(serverName string) (tls.Certificate, error) {
	if serverName == "" {
		serverName = "bing.com"
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: serverName},
		DNSNames:     []string{serverName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}, nil
}

// ServerTLSOptions unifies manual PEM, self-signed, and built-in ACME HTTP-01 / DNS-01 TLS setup.
type ServerTLSOptions struct {
	CertMode       string            // auto, file, selfsigned, http, dns
	CertFile       string
	KeyFile        string
	SNI            string
	CertDomain     string            // ACME domain(s); falls back to SNI
	CertKeyLength  string            // ec-256, ec-384, 2048, 4096
	DNSProvider    string            // cloudflare (when CertMode == "dns")
	DNSEnv         map[string]string // DNS provider API credentials
	ACMEEmail      string
	ACMEHTTPListen string
	CertDir        string
	NextProtos     []string
	Logger         *slog.Logger
}

// BuildServerTLSConfig creates a hardened TLS 1.2+/1.3 server config from ServerTLSOptions.
// When CertMode is "http" or "dns", it deduplicates managers process-wide per (certDir, domains)
// so multi-node configs share one ACME renewal loop without racing on disk or rate limits (P1-9).
func BuildServerTLSConfig(ctx context.Context, opts ServerTLSOptions) (*tls.Config, error) {
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		// Pin strictly AEAD cipher suites for TLS 1.2 (disallowing legacy CBC suites, M-7).
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
			tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
		},
		NextProtos: opts.NextProtos,
	}
	mode := strings.ToLower(strings.TrimSpace(opts.CertMode))
	switch mode {
	case "file":
		hc, err := NewHotCert(opts.CertFile, opts.KeyFile)
		if err != nil {
			return nil, err
		}
		tlsCfg.GetCertificate = hc.GetCertificate
		return tlsCfg, nil

	case "http", "dns":
		domains := ParseDomains(opts.CertDomain)
		if len(domains) == 0 && strings.TrimSpace(opts.SNI) != "" {
			domains = ParseDomains(opts.SNI)
		}
		mgr, err := getOrCreateSharedACMEManager(ACMEOptions{
			Mode:        mode,
			Domains:     domains,
			KeyLength:   opts.CertKeyLength,
			Email:       opts.ACMEEmail,
			CertDir:     opts.CertDir,
			HTTPListen:  opts.ACMEHTTPListen,
			DNSProvider: opts.DNSProvider,
			DNSEnv:      opts.DNSEnv,
			Logger:      opts.Logger,
		})
		if err != nil {
			return nil, err
		}
		issueCtx, cancel := context.WithTimeout(ctx, 3*time.Minute)
		err = mgr.EnsureCert(issueCtx)
		cancel()
		if err != nil {
			evictSharedACMEManagerIfUncached(mgr)
			return nil, fmt.Errorf("ACME (%s) ensure cert failed: %w", mode, err)
		}
		mgr.EnsureRenewLoopStarted(ctx)
		tlsCfg.GetCertificate = mgr.GetCertificate
		return tlsCfg, nil

	case "auto":
		if opts.CertFile != "" && opts.KeyFile != "" {
			hc, err := NewHotCert(opts.CertFile, opts.KeyFile)
			if err != nil {
				return nil, err
			}
			tlsCfg.GetCertificate = hc.GetCertificate
			return tlsCfg, nil
		}
		fallthrough

	case "selfsigned", "":
		cert, err := GenerateSelfSigned(opts.SNI)
		if err != nil {
			return nil, err
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
		return tlsCfg, nil

	default:
		return nil, fmt.Errorf("unsupported cert_mode %q for TLS server", opts.CertMode)
	}
}

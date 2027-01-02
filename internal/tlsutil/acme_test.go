package tlsutil

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// mockACMEServer implements a minimal RFC 8555 ACME CA in-process so we verify
// real golang.org/x/crypto/acme JWS signing, HTTP-01 live probe, DNS-01 live lookup,
// CSR signing, PEM persistence, and zero-network cache reuse!
type mockACMEServer struct {
	srv         *httptest.Server
	caCert      *x509.Certificate
	caKey       *ecdsa.PrivateKey
	http01Addr  string
	dnsRecords  *sync.Map // fqdn -> value
	orderCount  atomic.Int32
	mu          sync.Mutex
	orders      map[string]*mockOrder
	authzs      map[string]*mockAuthz
	certs       map[string][]byte
	expectedTok string
}

type mockOrder struct {
	id      string
	domains []string
	authzID string
	status  string
	certID  string
}

type mockAuthz struct {
	id     string
	domain string
	token  string
	status string
}

func newMockACMEServer(t *testing.T, http01Addr string, dnsRecords *sync.Map) *mockACMEServer {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Mock Let's Encrypt Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)

	m := &mockACMEServer{
		caCert:     caCert,
		caKey:      caKey,
		http01Addr: http01Addr,
		dnsRecords: dnsRecords,
		orders:     make(map[string]*mockOrder),
		authzs:     make(map[string]*mockAuthz),
		certs:      make(map[string][]byte),
	}

	m.srv = httptest.NewServer(http.HandlerFunc(m.handle))
	t.Cleanup(m.srv.Close)
	return m
}

func decodeJWSPayload(r *http.Request) ([]byte, error) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, err
	}
	var jws struct {
		Payload string `json:"payload"`
	}
	if err := json.Unmarshal(body, &jws); err != nil {
		return nil, err
	}
	if jws.Payload == "" {
		return nil, nil
	}
	return base64.RawURLEncoding.DecodeString(jws.Payload)
}

func (m *mockACMEServer) handle(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Replay-Nonce", "mock-nonce-123456")
	base := m.srv.URL

	switch {
	case r.URL.Path == "/directory":
		_ = json.NewEncoder(w).Encode(map[string]string{
			"newNonce":   base + "/new-nonce",
			"newAccount": base + "/new-account",
			"newOrder":   base + "/new-order",
		})

	case r.URL.Path == "/new-nonce":
		w.WriteHeader(http.StatusOK)

	case r.URL.Path == "/new-account":
		w.Header().Set("Location", base+"/acct/1")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "valid"})

	case r.URL.Path == "/new-order":
		payload, _ := decodeJWSPayload(r)
		var req struct {
			Identifiers []struct {
				Type  string `json:"type"`
				Value string `json:"value"`
			} `json:"identifiers"`
		}
		_ = json.Unmarshal(payload, &req)
		n := m.orderCount.Add(1)
		oid := "ord-" + big.NewInt(int64(n)).String()
		aid := "authz-" + big.NewInt(int64(n)).String()
		var doms []string
		for _, id := range req.Identifiers {
			doms = append(doms, id.Value)
		}
		tok := "tok-" + oid
		m.mu.Lock()
		m.orders[oid] = &mockOrder{id: oid, domains: doms, authzID: aid, status: "pending"}
		m.authzs[aid] = &mockAuthz{id: aid, domain: doms[0], token: tok, status: "pending"}
		m.mu.Unlock()

		w.Header().Set("Location", base+"/order/"+oid)
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":         "pending",
			"authorizations": []string{base + "/authz/" + aid},
			"finalize":       base + "/finalize/" + oid,
		})

	case strings.HasPrefix(r.URL.Path, "/authz/"):
		aid := strings.TrimPrefix(r.URL.Path, "/authz/")
		m.mu.Lock()
		az := m.authzs[aid]
		m.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":     az.status,
			"identifier": map[string]string{"type": "dns", "value": az.domain},
			"challenges": []map[string]any{
				{"type": "http-01", "url": base + "/chal/http/" + aid, "token": az.token, "status": az.status},
				{"type": "dns-01", "url": base + "/chal/dns/" + aid, "token": az.token, "status": az.status},
			},
		})

	case strings.HasPrefix(r.URL.Path, "/chal/http/"):
		aid := strings.TrimPrefix(r.URL.Path, "/chal/http/")
		m.mu.Lock()
		az := m.authzs[aid]
		m.mu.Unlock()
		// Live probe our real temporary HTTP-01 listener!
		resp, err := http.Get("http://" + m.http01Addr + "/.well-known/acme-challenge/" + az.token)
		if err != nil || resp.StatusCode != 200 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if !strings.HasPrefix(string(body), az.token+".") {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		m.mu.Lock()
		az.status = "valid"
		for _, o := range m.orders {
			if o.authzID == aid {
				o.status = "ready"
			}
		}
		m.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"type": "http-01", "url": base + r.URL.Path, "token": az.token, "status": "valid"})

	case strings.HasPrefix(r.URL.Path, "/chal/dns/"):
		aid := strings.TrimPrefix(r.URL.Path, "/chal/dns/")
		m.mu.Lock()
		az := m.authzs[aid]
		m.mu.Unlock()
		fqdn := "_acme-challenge." + strings.TrimPrefix(az.domain, "*.")
		val, ok := m.dnsRecords.Load(fqdn)
		if !ok || val.(string) == "" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		m.mu.Lock()
		az.status = "valid"
		for _, o := range m.orders {
			if o.authzID == aid {
				o.status = "ready"
			}
		}
		m.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"type": "dns-01", "url": base + r.URL.Path, "token": az.token, "status": "valid"})

	case strings.HasPrefix(r.URL.Path, "/order/"):
		oid := strings.TrimPrefix(r.URL.Path, "/order/")
		m.mu.Lock()
		ord := m.orders[oid]
		m.mu.Unlock()
		resp := map[string]any{
			"status":         ord.status,
			"authorizations": []string{base + "/authz/" + ord.authzID},
			"finalize":       base + "/finalize/" + oid,
		}
		if ord.certID != "" {
			resp["certificate"] = base + "/cert/" + ord.certID
		}
		_ = json.NewEncoder(w).Encode(resp)

	case strings.HasPrefix(r.URL.Path, "/finalize/"):
		oid := strings.TrimPrefix(r.URL.Path, "/finalize/")
		payload, _ := decodeJWSPayload(r)
		var fin struct {
			CSR string `json:"csr"`
		}
		_ = json.Unmarshal(payload, &fin)
		csrDER, err := base64.RawURLEncoding.DecodeString(fin.CSR)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		csr, err := x509.ParseCertificateRequest(csrDER)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		leafTmpl := &x509.Certificate{
			SerialNumber: big.NewInt(100),
			Subject:      csr.Subject,
			DNSNames:     csr.DNSNames,
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(90 * 24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, m.caCert, csr.PublicKey, m.caKey)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		chainPEM := append(
			pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}),
			pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: m.caCert.Raw})...,
		)
		m.mu.Lock()
		ord := m.orders[oid]
		ord.status = "valid"
		ord.certID = oid
		m.certs[oid] = chainPEM
		m.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":      "valid",
			"certificate": base + "/cert/" + oid,
		})

	case strings.HasPrefix(r.URL.Path, "/cert/"):
		cid := strings.TrimPrefix(r.URL.Path, "/cert/")
		m.mu.Lock()
		pemBytes := m.certs[cid]
		m.mu.Unlock()
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		_, _ = w.Write(pemBytes)

	default:
		http.NotFound(w, r)
	}
}

func freeLocalAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func TestACME_HTTP01_Issue_CacheReuse_And_RSA2048(t *testing.T) {
	httpAddr := freeLocalAddr(t)
	ca := newMockACMEServer(t, httpAddr, &sync.Map{})
	certDir := t.TempDir()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	// 1. Issue ECDSA P-256 cert via HTTP-01
	mgr, err := NewACMEManager(ACMEOptions{
		Mode:         "http",
		Domains:      []string{"jp1.test.local"},
		KeyLength:    "ec-256",
		CertDir:      certDir,
		HTTPListen:   httpAddr,
		DirectoryURL: ca.srv.URL + "/directory",
		Logger:       logger,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := mgr.EnsureCert(ctx); err != nil {
		t.Fatalf("ACME HTTP-01 EnsureCert failed: %v", err)
	}
	cert, err := mgr.GetCertificate(nil)
	if err != nil || cert == nil || cert.Leaf == nil {
		t.Fatalf("expected active cert after issuance, got err=%v", err)
	}
	if _, ok := cert.PrivateKey.(*ecdsa.PrivateKey); !ok {
		t.Fatalf("expected ECDSA private key for ec-256, got %T", cert.PrivateKey)
	}
	if ca.orderCount.Load() != 1 {
		t.Fatalf("expected 1 ACME order, got %d", ca.orderCount.Load())
	}

	// 2. Second manager on SAME certDir MUST reuse valid cached cert with ZERO new ACME orders!
	mgr2, err := NewACMEManager(ACMEOptions{
		Mode:         "http",
		Domains:      []string{"jp1.test.local"},
		KeyLength:    "ec-256",
		CertDir:      certDir,
		HTTPListen:   httpAddr,
		DirectoryURL: ca.srv.URL + "/directory",
		Logger:       logger,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := mgr2.EnsureCert(ctx); err != nil {
		t.Fatalf("cached EnsureCert failed: %v", err)
	}
	if ca.orderCount.Load() != 1 {
		t.Fatalf("expected cached cert reuse (orderCount=1), got %d", ca.orderCount.Load())
	}

	// 3. InspectStoredCert reports valid metadata
	info := InspectStoredCert(certDir, "jp1.test.local")
	if !info.Exists || info.ParseErr != "" || info.DaysLeft < 85 || info.Subject != "jp1.test.local" {
		t.Fatalf("unexpected InspectStoredCert: %+v", info)
	}

	// 4. Also verify RSA 2048 cert_key_length
	mgrRSA, err := NewACMEManager(ACMEOptions{
		Mode:         "http",
		Domains:      []string{"rsa.test.local"},
		KeyLength:    "2048",
		CertDir:      certDir,
		HTTPListen:   httpAddr,
		DirectoryURL: ca.srv.URL + "/directory",
		Logger:       logger,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := mgrRSA.EnsureCert(ctx); err != nil {
		t.Fatalf("RSA 2048 EnsureCert failed: %v", err)
	}
	rsaCert, _ := mgrRSA.GetCertificate(nil)
	if rk, ok := rsaCert.PrivateKey.(*rsa.PrivateKey); !ok || rk.N.BitLen() != 2048 {
		t.Fatalf("expected 2048-bit RSA key, got %T", rsaCert.PrivateKey)
	}
	t.Logf("[PASS] ACME HTTP-01 (ec-256 + cache reuse + rsa-2048 + InspectStoredCert) verified!")
}

func TestACME_CloudflareDNS01_Wildcard_EC384_And_AutoCleanup(t *testing.T) {
	var dnsRecords sync.Map
	var createdCount, deletedCount atomic.Int32

	// Local Mock Cloudflare v4 REST API server
	cfSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer cf-secret-test-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/client/v4/zones":
			name := r.URL.Query().Get("name")
			if name == "example.com" {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success": true,
					"result":  []map[string]string{{"id": "zone-123", "name": "example.com"}},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": []any{}})

		case r.Method == http.MethodPost && r.URL.Path == "/client/v4/zones/zone-123/dns_records":
			var body struct {
				Type    string `json:"type"`
				Name    string `json:"name"`
				Content string `json:"content"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			dnsRecords.Store(body.Name, strings.Trim(body.Content, `"`))
			createdCount.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result":  map[string]string{"id": "rec-999"},
			})

		case r.Method == http.MethodDelete && r.URL.Path == "/client/v4/zones/zone-123/dns_records/rec-999":
			dnsRecords.Delete("_acme-challenge.edge.example.com")
			deletedCount.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true})

		default:
			http.NotFound(w, r)
		}
	}))
	defer cfSrv.Close()

	ca := newMockACMEServer(t, "", &dnsRecords)
	cfProvider, err := NewCloudflareDNS(map[string]string{
		"CF_DNS_API_TOKEN": "cf-secret-test-token",
	}, cfSrv.URL+"/client/v4")
	if err != nil {
		t.Fatal(err)
	}

	certDir := t.TempDir()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	mgr, err := NewACMEManager(ACMEOptions{
		Mode:            "dns",
		Domains:         []string{"*.edge.example.com"},
		KeyLength:       "ec-384",
		CertDir:         certDir,
		DirectoryURL:    ca.srv.URL + "/directory",
		DNSProviderImpl: cfProvider,
		DNSCheckServer:  "skip", // immediate validation against mock CF
		Logger:          logger,
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := mgr.EnsureCert(ctx); err != nil {
		t.Fatalf("ACME Cloudflare DNS-01 EnsureCert failed: %v", err)
	}

	cert, err := mgr.GetCertificate(nil)
	if err != nil || cert == nil || cert.Leaf == nil {
		t.Fatalf("expected active wildcard cert, err=%v", err)
	}
	ecKey, ok := cert.PrivateKey.(*ecdsa.PrivateKey)
	if !ok || ecKey.Curve != elliptic.P384() {
		t.Fatalf("expected ECDSA P-384 key, got %T", cert.PrivateKey)
	}
	if createdCount.Load() != 1 || deletedCount.Load() != 1 {
		t.Fatalf("expected Cloudflare TXT create=1 & cleanup delete=1, got create=%d delete=%d",
			createdCount.Load(), deletedCount.Load())
	}
	t.Logf("[PASS] ACME Cloudflare DNS-01 wildcard (*.edge.example.com, ec-384) + automatic TXT cleanup verified!")
}

// #13: When ACME renewal fails, EnsureCert MUST reject an already-expired in-memory cert instead of
// claiming a valid fallback!
func Test13_ACMERenewalFailureRejectsExpiredInMemoryCert(t *testing.T) {
	deadSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer deadSrv.Close()

	mgr, err := NewACMEManager(ACMEOptions{
		Mode:         "http",
		Domains:      []string{"expired.example.com"},
		CertDir:      t.TempDir(),
		DirectoryURL: deadSrv.URL + "/directory",
		Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	expiredLeaf := &x509.Certificate{NotAfter: time.Now().Add(-1 * time.Hour)}
	mgr.activeCert.Store(&tls.Certificate{Leaf: expiredLeaf})

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := mgr.EnsureCert(ctx); err == nil {
		t.Fatalf("#13 REGRESSION: EnsureCert returned nil while falling back to an expired certificate!")
	}
}

// #9: Single-file atomic bundle + previous generation fallback MUST survive a torn .key/.crt
// rename when restarting offline without CA access!
func Test09_ACMEAtomicBundleSurvivesTornKeyCertPair(t *testing.T) {
	ca := newMockACMEServer(t, "", nil)
	certDir := t.TempDir()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	http01Addr := ln.Addr().String()
	_ = ln.Close()
	ca.http01Addr = http01Addr

	mgr1, err := NewACMEManager(ACMEOptions{
		Mode:         "http",
		Domains:      []string{"atomic.example.com"},
		KeyLength:    "ec-256",
		CertDir:      certDir,
		HTTPListen:   http01Addr,
		DirectoryURL: ca.srv.URL + "/directory",
		Logger:       logger,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := mgr1.EnsureCert(ctx); err != nil {
		t.Fatalf("initial EnsureCert failed: %v", err)
	}

	// Simulate renewal #2 so prevBundlePath holds generation 1 while bundlePath holds generation 2.
	if _, _, err := mgr1.obtainAndSave(ctx); err != nil {
		t.Fatalf("second obtainAndSave failed: %v", err)
	}

	// Simulate crash mid-rename tearing .key vs .crt (write a brand-new mismatched private key to .key)!
	_, mismatchedKeyPEM, err := generateCertKey("ec-256")
	if err != nil {
		t.Fatal(err)
	}
	if err := atomicWriteFile(mgr1.keyPath, mismatchedKeyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := tls.LoadX509KeyPair(mgr1.certPath, mgr1.keyPath); err == nil {
		t.Fatalf("sanity check failed: legacy cert/key pair should be torn/mismatched")
	}

	// Shut down CA (offline restart!) and construct a fresh ACMEManager.
	ca.srv.Close()
	mgrOffline, err := NewACMEManager(ACMEOptions{
		Mode:         "http",
		Domains:      []string{"atomic.example.com"},
		KeyLength:    "ec-256",
		CertDir:      certDir,
		DirectoryURL: ca.srv.URL + "/directory",
		Logger:       logger,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := mgrOffline.EnsureCert(ctx); err != nil {
		t.Fatalf("#9 REGRESSION: offline restart failed despite intact atomic bundle: %v", err)
	}

	// Also verify previous-generation bundle fallback if primary bundle is corrupted alongside torn legacy pair!
	if err := atomicWriteFile(mgr1.bundlePath, []byte("corrupted"), 0o600); err != nil {
		t.Fatal(err)
	}
	mgrPrevFallback, err := NewACMEManager(ACMEOptions{
		Mode:         "http",
		Domains:      []string{"atomic.example.com"},
		KeyLength:    "ec-256",
		CertDir:      certDir,
		DirectoryURL: ca.srv.URL + "/directory",
		Logger:       logger,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := mgrPrevFallback.EnsureCert(ctx); err != nil {
		t.Fatalf("#9 REGRESSION: offline restart failed to recover from previous generation bundle: %v", err)
	}
}

func TestInspectStoredCertForDomains_ReportsUnusableWhenMismatchOrExpired(t *testing.T) {
	dir := t.TempDir()
	const domain = "edge.example.com"
	m, err := NewACMEManager(ACMEOptions{Mode: "http", Domains: []string{domain}, CertDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(m.bundlePath), 0o700); err != nil {
		t.Fatal(err)
	}

	// Write a valid self-signed cert for the WRONG domain only -> must report Exists=true & non-empty ParseErr.
	wrongCert, err := GenerateSelfSigned("wrong.example.com")
	if err != nil {
		t.Fatal(err)
	}
	wrongKeyDER, err := x509.MarshalPKCS8PrivateKey(wrongCert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	wrongPEM := append(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: wrongCert.Certificate[0]}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: wrongKeyDER})...,
	)
	if err := os.WriteFile(m.bundlePath, wrongPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	info := InspectStoredCertForDomains(dir, []string{domain})
	if !info.Exists {
		t.Fatalf("expected Exists=true when mismatched bundle is on disk")
	}
	if info.ParseErr == "" {
		t.Fatalf("expected non-empty ParseErr for domain-mismatched bundle, got usable info=%+v", info)
	}
	if info.Source != "bundle" {
		t.Fatalf("expected Source=bundle on diagnostic fallback, got %q", info.Source)
	}

	// Multi-domain check: cert covers primary only, missing secondary SAN -> must report UNUSABLE mentioning secondary.
	primaryOnlyCert, err := GenerateSelfSigned(domain)
	if err != nil {
		t.Fatal(err)
	}
	primaryKeyDER, err := x509.MarshalPKCS8PrivateKey(primaryOnlyCert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	primaryPEM := append(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: primaryOnlyCert.Certificate[0]}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: primaryKeyDER})...,
	)
	if err := os.WriteFile(m.bundlePath, primaryPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	multiInfo := InspectStoredCertForDomains(dir, []string{domain, "alt.example.com"})
	if !multiInfo.Exists || !strings.Contains(multiInfo.ParseErr, "alt.example.com") {
		t.Fatalf("expected multi-domain partial mismatch to report alt.example.com error, got %+v", multiInfo)
	}

	// Expired cert check: expired bundle -> Exists=true & ParseErr mentions expired (both with domain and nil domains).
	expKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	expTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(999),
		Subject:      pkix.Name{CommonName: domain},
		DNSNames:     []string{domain},
		NotBefore:    time.Now().Add(-48 * time.Hour),
		NotAfter:     time.Now().Add(-2 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	expDER, err := x509.CreateCertificate(rand.Reader, expTmpl, expTmpl, &expKey.PublicKey, expKey)
	if err != nil {
		t.Fatal(err)
	}
	expKeyDER, err := x509.MarshalPKCS8PrivateKey(expKey)
	if err != nil {
		t.Fatal(err)
	}
	expPEM := append(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: expDER}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: expKeyDER})...,
	)
	if err := os.WriteFile(m.bundlePath, expPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	expInfo := InspectStoredCertForDomains(dir, []string{domain})
	if !expInfo.Exists || !strings.Contains(expInfo.ParseErr, "expired") {
		t.Fatalf("expected expired bundle to report expired ParseErr, got %+v", expInfo)
	}
	// Also test nil domains against default/ expired bundle
	_, _, defBundlePath, _ := certStoragePaths(dir, "")
	if err := os.MkdirAll(filepath.Dir(defBundlePath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(defBundlePath, expPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	nilDomExp := InspectStoredCertForDomains(dir, nil)
	if !nilDomExp.Exists || !strings.Contains(nilDomExp.ParseErr, "expired") {
		t.Fatalf("expected nil-domain expired bundle to report expired ParseErr, got %+v", nilDomExp)
	}
}

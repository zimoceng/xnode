package config

import (
	"strings"
	"testing"
)

func TestParseMultiNodeIDAndDefaults(t *testing.T) {
	raw := `
nodes:
  - name: hk-main
    panel_url: "https://panel.example.com/"
    panel_token: "tok-1"
    node_id: 39,37,38
    node_type: ss2022
`
	cfg, err := Parse([]byte(raw))
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if cfg.Log.Level != "warn" {
		t.Fatalf("expected safe default log.level=warn, got %q", cfg.Log.Level)
	}
	if cfg.Runtime.MaxConns != 8192 || cfg.Runtime.MaxConnsPerUser != 512 {
		t.Fatalf("unexpected default hard limits: %+v", cfg.Runtime)
	}
	if len(cfg.Nodes) != 3 {
		t.Fatalf("expected 3 nodes, got %d", len(cfg.Nodes))
	}
	wantIDs := []int{39, 37, 38}
	for i, n := range cfg.Nodes {
		if n.NodeID != wantIDs[i] || n.NodeType != "shadowsocks" {
			t.Fatalf("node[%d]: got id=%d type=%q", i, n.NodeID, n.NodeType)
		}
	}
}

func TestRejectNonLoopbackPprofAndDuplicates(t *testing.T) {
	badPprof := `
runtime:
  pprof_listen: "0.0.0.0:6060"
nodes:
  - panel_url: "https://panel.example.com"
    panel_token: "tok"
    node_id: 1
    node_type: trojan
`
	if _, err := Parse([]byte(badPprof)); err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Fatalf("expected loopback error for 0.0.0.0:6060 pprof_listen, got %v", err)
	}

	dupNodes := `
nodes:
  - panel_url: "https://panel.example.com"
    panel_token: "tok"
    node_id: 10,11
    node_type: mieru
  - panel_url: "https://panel.example.com/"
    panel_token: "tok"
    node_id: 11
    node_type: mieru
`
	if _, err := Parse([]byte(dupNodes)); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("expected duplicate error, got %v", err)
	}
}

func TestACMEConfigValidation(t *testing.T) {
	// 1. soga-style HTTP cert_mode with optional dns_provider populated -> valid!
	okHTTP := `
nodes:
  - panel_url: "https://panel.example.com"
    panel_token: "tok"
    node_id: 1,2
    node_type: vless
    cert_mode: http
    cert_domain: "jp1.example.com"
    cert_key_length: "ec-256"
    dns_provider: cloudflare
`
	cfg, err := Parse([]byte(okHTTP))
	if err != nil {
		t.Fatalf("expected valid http ACME config, got %v", err)
	}
	if len(cfg.Nodes) != 2 || cfg.Nodes[1].CertMode != "http" || cfg.Nodes[1].CertDomain != "jp1.example.com" {
		t.Fatalf("unexpected expanded ACME nodes: %+v", cfg.Nodes)
	}

	// 2. Wildcard with cert_mode=http -> rejected!
	badWildcard := `
nodes:
  - panel_url: "https://panel.example.com"
    panel_token: "tok"
    node_id: 1
    node_type: vless
    cert_mode: http
    cert_domain: "*.example.com"
`
	if _, err := Parse([]byte(badWildcard)); err == nil || !strings.Contains(err.Error(), "cert_mode=dns") {
		t.Fatalf("expected wildcard rejection on cert_mode=http, got %v", err)
	}

	// 3. cert_mode=dns without dns_provider -> rejected!
	badDNS := `
nodes:
  - panel_url: "https://panel.example.com"
    panel_token: "tok"
    node_id: 1
    node_type: vless
    cert_mode: dns
    cert_domain: "*.example.com"
`
	if _, err := Parse([]byte(badDNS)); err == nil || !strings.Contains(err.Error(), "dns_provider") {
		t.Fatalf("expected dns_provider error on cert_mode=dns, got %v", err)
	}

	// 4. cert_mode=dns + dns_provider=cloudflare + dns_env -> valid!
	okDNS := `
nodes:
  - panel_url: "https://panel.example.com"
    panel_token: "tok"
    node_id: 5
    node_type: vless
    cert_mode: dns
    cert_domain: "*.example.com"
    cert_key_length: "4096"
    dns_provider: cloudflare
    dns_env:
      CF_DNS_API_TOKEN: "demo-tok"
`
	cfgDNS, err := Parse([]byte(okDNS))
	if err != nil {
		t.Fatalf("expected valid dns ACME config, got %v", err)
	}
	if cfgDNS.Nodes[0].DNSEnv["CF_DNS_API_TOKEN"] != "demo-tok" {
		t.Fatalf("expected CF_DNS_API_TOKEN preserved, got %+v", cfgDNS.Nodes[0].DNSEnv)
	}
}

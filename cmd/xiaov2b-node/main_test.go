package main

import (
	"strings"
	"testing"
	"time"

	"xiaov2b-node/internal/config"
	"xiaov2b-node/internal/tlsutil"
)

// P2-4 & M-14: Structured YAML AST secret masking catches list-first-line items, case-insensitive keys,
// flow mappings, panel_url userinfo credentials, and commented-out flow/multi-colon secrets.
func TestMaskConfigYAML(t *testing.T) {
	raw := `
outbounds:
  - {name: s5, type: socks5, address: "1.2.3.4:1080", password: "FLOW_PASSWORD_SECRET"}
nodes:
  - panel_token: "LIST_FIRST_LINE_TOKEN"
    panel_url: "https://admin:URL_PASS_SECRET@panel.example.com"
    node_id: 1
    node_type: vless
    # {panel_token: "COMMENT_FLOW_TOKEN", password: "COMMENT_FLOW_PASS"}
    # https://user:COMMENT_URL_PASS@old.panel.example.com
    dns_env:
      cf_dns_api_token: "LOWERCASE_CF_SECRET"
      CF_Key: "GLOBAL_CF_KEY_SECRET"
      CF_Email: "owner@secret.example"
    reality:
      private_key: "REALITY_PRIV_SECRET"
`
	masked, err := maskConfigYAML([]byte(raw))
	if err != nil {
		t.Fatalf("maskConfigYAML: %v", err)
	}
	out := string(masked)
	for _, leak := range []string{
		"FLOW_PASSWORD_SECRET",
		"LIST_FIRST_LINE_TOKEN",
		"URL_PASS_SECRET",
		"COMMENT_FLOW_TOKEN",
		"COMMENT_FLOW_PASS",
		"COMMENT_URL_PASS",
		"LOWERCASE_CF_SECRET",
		"GLOBAL_CF_KEY_SECRET",
		"owner@secret.example",
		"REALITY_PRIV_SECRET",
	} {
		if strings.Contains(out, leak) {
			t.Fatalf("maskConfigYAML leaked secret %q!\nOutput:\n%s", leak, out)
		}
	}
	if !strings.Contains(out, "***REDACTED***") {
		t.Fatalf("expected ***REDACTED*** placeholders in masked output")
	}
}

// M-3 & M-14: ParseDurationDefault("", fallback) returns fallback while "0" returns 0;
// bare IPv6 DNS servers & invalid reality short_ids / port_range_override are validated cleanly.
func TestM3AndM14_ConfigValidationAndDurationDefault(t *testing.T) {
	if got := config.ParseDurationDefault("", 24*time.Hour); got != 24*time.Hour {
		t.Fatalf("M-3: ParseDurationDefault('', 24h) must return 24h, got %v", got)
	}
	if got := config.ParseDurationDefault("0", 24*time.Hour); got != 0 {
		t.Fatalf("M-3: ParseDurationDefault('0', 24h) must return 0, got %v", got)
	}

	// Valid bare IPv6 DNS server MUST normalize cleanly
	validYAML := `
dns:
  servers:
    - "1.1.1.1"
    - "2606:4700:4700::1111"
nodes:
  - name: n1
    panel_url: "https://panel.example.com"
    panel_token: "tok"
    node_id: 1
    node_type: vless
    reality:
      dest: "example.com:443"
      short_ids: ["a1b2c3d4"]
`
	cfg, err := config.Parse([]byte(validYAML))
	if err != nil {
		t.Fatalf("expected bare IPv6 DNS server to validate, got: %v", err)
	}
	if cfg.DNS.Servers[1] != "[2606:4700:4700::1111]:53" {
		t.Fatalf("unexpected normalized IPv6 DNS server: %q", cfg.DNS.Servers[1])
	}

	// Invalid odd-length hex short_id MUST fail validation
	badSID := strings.Replace(validYAML, `short_ids: ["a1b2c3d4"]`, `short_ids: ["xyz"]`, 1)
	if _, err := config.Parse([]byte(badSID)); err == nil {
		t.Fatalf("M-14: expected invalid non-hex reality.short_ids to fail validation")
	}

	// Invalid port_range_override MUST fail validation
	badRange := validYAML + "    port_range_override: \"30000-20000\"\n"
	if _, err := config.Parse([]byte(badRange)); err == nil {
		t.Fatalf("M-14: expected reversed port_range_override to fail validation")
	}

	// M-9: panel_url containing fragment or query MUST be rejected!
	badFrag := strings.Replace(validYAML, `"https://panel.example.com"`, `"https://panel.example.com#secret"`, 1)
	if _, err := config.Parse([]byte(badFrag)); err == nil {
		t.Fatalf("M-9: expected panel_url with #fragment to be rejected")
	}

	// M-9: runDeepConfigCheck MUST reject invalid cert_domain token even alongside a valid domain!
	badDomYAML := strings.Replace(validYAML, "    reality:\n      dest: \"example.com:443\"\n      short_ids: [\"a1b2c3d4\"]\n", "    cert_mode: http\n    cert_domain: \"ok.example.com, ../evil\"\n", 1)
	cfgBadDom, err := config.Parse([]byte(badDomYAML))
	if err != nil {
		t.Fatalf("unexpected parse failure: %v", err)
	}
	if err := runDeepConfigCheck(cfgBadDom); err == nil {
		t.Fatalf("M-9 REGRESSION: runDeepConfigCheck must reject invalid cert_domain token '../evil'")
	}

	// M-9: wildcard sni under cert_mode=http (with empty cert_domain) MUST be rejected!
	wildSNI := strings.Replace(validYAML, "    reality:\n      dest: \"example.com:443\"\n      short_ids: [\"a1b2c3d4\"]\n", "    cert_mode: http\n    sni: \"*.edge.example.com\"\n", 1)
	if _, err := config.Parse([]byte(wildSNI)); err == nil {
		t.Fatalf("M-9: wildcard sni under cert_mode=http must be rejected")
	}

	// M-3: -check and runtime tlsutil.ParseDomains MUST agree on cert_domain parsing!
	certCases := []struct {
		name      string
		raw       string
		wantOK    bool
		wantDoms  []string
	}{
		{"space_separated_rejected", "a.com b.com", false, nil},
		{"trailing_dot_accepted", "example.com.", true, []string{"example.com"}},
		{"fullwidth_comma_accepted", "a.example.com，b.example.com", true, []string{"a.example.com", "b.example.com"}},
		{"bad_second_token_rejected", "ok.example.com, ../evil", false, nil},
		{"only_commas_rejected", ", ,", false, nil},
	}
	for _, tc := range certCases {
		t.Run(tc.name, func(t *testing.T) {
			yml := strings.Replace(validYAML,
				"    reality:\n      dest: \"example.com:443\"\n      short_ids: [\"a1b2c3d4\"]\n",
				"    cert_mode: http\n    cert_domain: \""+tc.raw+"\"\n", 1)
			parsedCfg, err := config.Parse([]byte(yml))
			if err != nil {
				t.Fatalf("config.Parse failed unexpectedly: %v", err)
			}
			checkErr := runDeepConfigCheck(parsedCfg)
			runtimeDoms := tlsutil.ParseDomains(tc.raw)
			if tc.wantOK {
				if checkErr != nil {
					t.Fatalf("M-3: -check rejected valid cert_domain %q: %v", tc.raw, checkErr)
				}
				if strings.Join(runtimeDoms, ",") != strings.Join(tc.wantDoms, ",") {
					t.Fatalf("M-3: ParseDomains(%q) = %v, want %v", tc.raw, runtimeDoms, tc.wantDoms)
				}
			} else {
				if checkErr == nil {
					t.Fatalf("M-3: -check accepted invalid cert_domain %q (runtime got %v)", tc.raw, runtimeDoms)
				}
			}
		})
	}
}

// M-1 & L-1 (v1.1.3 review): unlock_rules must reject per-rule strategy="system", while global
// strategy="system" with unlock_rules (empty per-rule strategy) is accepted and emits a clear warning
// when dns.servers is also configured.
func TestM1AndL1_SystemStrategyConfigValidationAndWarnings(t *testing.T) {
	baseYAML := `
dns:
  strategy: system
  servers:
    - "1.1.1.1:53"
  unlock_rules:
    - name: "streaming"
      dns: "10.0.0.53:53"
      domain_suffix: ["netflix.com"]
nodes:
  - name: n1
    panel_url: "https://panel.example.com"
    panel_token: "tok"
    node_id: 1
    node_type: vless
    reality:
      dest: "example.com:443"
      short_ids: ["a1b2c3d4"]
`
	cfg, err := config.Parse([]byte(baseYAML))
	if err != nil {
		t.Fatalf("expected global dns.strategy=system with unlock_rules to parse: %v", err)
	}
	if err := runDeepConfigCheck(cfg); err != nil {
		t.Fatalf("expected runDeepConfigCheck to pass: %v", err)
	}
	warns := collectConfigWarnings(cfg)
	foundDNSWarn := false
	for _, w := range warns {
		if strings.Contains(w, "dns.strategy") && strings.Contains(w, "dns.servers") {
			foundDNSWarn = true
		}
	}
	if !foundDNSWarn {
		t.Fatalf("L-1 REGRESSION: expected warning when dns.strategy=system with non-empty dns.servers, got %v", warns)
	}

	// No DNS warning when dns.servers is empty under strategy=system
	noSrvYAML := strings.Replace(baseYAML, "  servers:\n    - \"1.1.1.1:53\"\n", "", 1)
	cfgNoSrv, err := config.Parse([]byte(noSrvYAML))
	if err != nil {
		t.Fatalf("unexpected parse error: %v", err)
	}
	if warns := collectConfigWarnings(cfgNoSrv); len(warns) != 0 {
		t.Fatalf("expected no warnings when dns.servers is empty, got %v", warns)
	}

	// No DNS warning when dns.strategy is prefer_ipv4
	prefV4YAML := strings.Replace(baseYAML, "strategy: system", "strategy: prefer_ipv4", 1)
	cfgPrefV4, err := config.Parse([]byte(prefV4YAML))
	if err != nil {
		t.Fatalf("unexpected parse error: %v", err)
	}
	if warns := collectConfigWarnings(cfgPrefV4); len(warns) != 0 {
		t.Fatalf("expected no warnings under prefer_ipv4, got %v", warns)
	}

	// Per-rule strategy="system" MUST be rejected by config validation!
	badRuleYAML := strings.Replace(baseYAML, "      domain_suffix: [\"netflix.com\"]\n", "      strategy: system\n      domain_suffix: [\"netflix.com\"]\n", 1)
	if _, err := config.Parse([]byte(badRuleYAML)); err == nil {
		t.Fatalf("M-1 REGRESSION: expected per-rule dns.unlock_rules[0].strategy=system to be rejected")
	}
}

// P1-1: hasActivePlaceholderToken MUST ignore commented-out example tokens while rejecting active ones;
// validateNodeCertDomains MUST match -check and startup identically.
func TestP1_1_ActivePlaceholderCheckIgnoresComments(t *testing.T) {
	withCommentedPlaceholders := `
nodes:
  - name: prod-vless
    panel_url: "https://panel.example.com"
    panel_token: "real-production-secret-token"
    node_id: 1
    node_type: vless
    reality:
      dest: "example.com:443"
      short_ids: ["a1b2c3d4"]
  # - name: example-anytls
  #   panel_token: "REPLACE_WITH_YOUR_TOKEN"
  #   node_id: 2
  #   node_type: anytls
`
	cfg, err := config.Parse([]byte(withCommentedPlaceholders))
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	if hasActivePlaceholderToken(cfg) {
		t.Fatalf("P1-1 REGRESSION: commented REPLACE_WITH_YOUR_TOKEN falsely triggered placeholder detection!")
	}

	activePlaceholder := strings.Replace(withCommentedPlaceholders, "real-production-secret-token", "REPLACE_WITH_YOUR_TOKEN", 1)
	cfgPh, err := config.Parse([]byte(activePlaceholder))
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	if !hasActivePlaceholderToken(cfgPh) {
		t.Fatalf("expected active REPLACE_WITH_YOUR_TOKEN to be detected as placeholder")
	}
}

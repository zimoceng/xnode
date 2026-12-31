package main

import (
	"strings"
	"testing"
)

// P2-4: Structured YAML AST secret masking catches list-first-line items, case-insensitive keys,
// flow mappings, and commented-out old secrets without regex blind spots.
func TestMaskConfigYAML(t *testing.T) {
	raw := `
outbounds:
  - {name: s5, type: socks5, address: "1.2.3.4:1080", password: "FLOW_PASSWORD_SECRET"}
nodes:
  - panel_token: "LIST_FIRST_LINE_TOKEN"
    panel_url: "https://panel.example.com"
    node_id: 1
    node_type: vless
    # panel_token: "COMMENTED_OLD_SECRET"
    dns_env:
      cf_dns_api_token: "LOWERCASE_CF_SECRET"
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
		"COMMENTED_OLD_SECRET",
		"LOWERCASE_CF_SECRET",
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

package config

import "testing"

// P2-2: Strict KnownFields, URL syntax, port_override range, negative durations, case-insensitive gomemlimit.
func TestStrictConfigValidation(t *testing.T) {
	// 1. Unknown YAML field MUST fail loudly!
	unknownYAML := `
nodes:
  - panel_url: https://panel.example.com
    panel_token: tok
    node_id: 1
    node_type: vless
    typo_unknown_field: 123
`
	if _, err := Parse([]byte(unknownYAML)); err == nil {
		t.Fatalf("expected unknown YAML field to be rejected by KnownFields(true)")
	}

	// 2. Invalid panel_url scheme/host MUST fail!
	badURL := `
nodes:
  - panel_url: "ftp://panel.example.com"
    panel_token: tok
    node_id: 1
    node_type: vless
`
	if _, err := Parse([]byte(badURL)); err == nil {
		t.Fatalf("expected ftp:// panel_url to be rejected")
	}

	// 3. port_override > 65535 MUST fail!
	badPort := `
nodes:
  - panel_url: "https://panel.example.com"
    panel_token: tok
    node_id: 1
    node_type: vless
    port_override: 70000
`
	if _, err := Parse([]byte(badPort)); err == nil {
		t.Fatalf("expected port_override=70000 to be rejected")
	}

	// 4. Negative duration MUST fail!
	badDur := `
runtime:
  handshake_timeout: -5s
nodes:
  - panel_url: "https://panel.example.com"
    panel_token: tok
    node_id: 1
    node_type: vless
`
	if _, err := Parse([]byte(badDur)); err == nil {
		t.Fatalf("expected negative handshake_timeout to be rejected")
	}

	// 5. Case-insensitive gomemlimit ("256mib") MUST pass, malformed ("256xyz") MUST fail!
	validLower := `
runtime:
  gomemlimit: "256mib"
cache_max_age: "12h"
nodes:
  - panel_url: "https://panel.example.com"
    panel_token: tok
    node_id: 1
    node_type: vless
`
	if _, err := Parse([]byte(validLower)); err != nil {
		t.Fatalf("expected lowercase 256mib gomemlimit to pass, got: %v", err)
	}
	if _, err := ParseMemoryLimitBytes("256xyz"); err == nil {
		t.Fatalf("expected malformed memory limit to fail")
	}
}

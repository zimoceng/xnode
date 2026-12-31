package panel

import (
	"encoding/json"
	"testing"
)

func TestPHPWeakTypedUniProxyJSON(t *testing.T) {
	// Case 1: PHP/Laravel returns numeric server_port/xver, string booleans, string pull_interval, comma routes
	raw1 := `{
		"protocol": "vless",
		"network": "tcp",
		"server_port": "443",
		"tls": "2",
		"flow": "xtls-rprx-vision",
		"ignore_client_bandwidth": "1",
		"tls_settings": {
			"server_name": "gateway.icloud.com",
			"dest": "gateway.icloud.com",
			"server_port": 443,
			"short_id": "a1b2c3d4",
			"private_key": "dGVzdA",
			"xver": 0,
			"max_time_diff": "60000",
			"allow_insecure": "0"
		},
		"routes": [
			{"id": "1", "action": "block", "match": "a.example.com, b.example.com\nc.example.com"}
		],
		"base_config": {"pull_interval": "60", "push_interval": 30}
	}`
	var cfg1 NodeConfigResp
	if err := json.Unmarshal([]byte(raw1), &cfg1); err != nil {
		t.Fatalf("failed to unmarshal PHP weak-typed VLESS REALITY config: %v", err)
	}
	if int(cfg1.ServerPort) != 443 || int(cfg1.TLS) != 2 || !bool(cfg1.IgnoreCliBW) {
		t.Fatalf("unexpected parsed fields: port=%d tls=%d ignore=%v", cfg1.ServerPort, cfg1.TLS, cfg1.IgnoreCliBW)
	}
	if cfg1.TLSSettings == nil || string(cfg1.TLSSettings.ServerPort) != "443" || string(cfg1.TLSSettings.Xver) != "0" || int(cfg1.TLSSettings.MaxTimeDiff) != 60000 || bool(cfg1.TLSSettings.AllowInsec) {
		t.Fatalf("unexpected tls_settings: %+v", cfg1.TLSSettings)
	}
	if len(cfg1.Routes) != 1 || len(cfg1.Routes[0].Match) != 3 {
		t.Fatalf("expected 3 parsed route matches from comma/newline string, got %+v", cfg1.Routes)
	}

	// Case 2: PHP json_encode([]) encodes empty tls_settings as [] instead of {} or null!
	raw2 := `{
		"protocol": "vless",
		"server_port": 8443,
		"tls": 0,
		"tls_settings": [],
		"base_config": {"pull_interval": 60, "push_interval": 60}
	}`
	var cfg2 NodeConfigResp
	if err := json.Unmarshal([]byte(raw2), &cfg2); err != nil {
		t.Fatalf("failed to unmarshal PHP empty-array tls_settings []: %v", err)
	}
	if int(cfg2.ServerPort) != 8443 {
		t.Fatalf("expected port 8443, got %d", cfg2.ServerPort)
	}
}

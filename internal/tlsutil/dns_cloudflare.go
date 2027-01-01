package tlsutil

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// DNSProvider solves ACME DNS-01 challenges by publishing and cleaning up _acme-challenge TXT records.
type DNSProvider interface {
	Name() string
	Present(ctx context.Context, fqdn, value string) (cleanup func(context.Context) error, err error)
}

// CloudflareDNS implements ACME DNS-01 directly against the Cloudflare v4 REST API
// with zero heavy third-party SDK dependencies.
// Supports:
//   - Scoped API Token: CF_DNS_API_TOKEN (or CLOUDFLARE_DNS_API_TOKEN / CF_Token)
//   - Legacy Global Key: CF_API_EMAIL + CF_API_KEY (or CLOUDFLARE_EMAIL + CLOUDFLARE_API_KEY)
//   - Optional explicit Zone ID: CF_ZONE_ID (skips zone discovery for least-privilege single-zone tokens!)
type CloudflareDNS struct {
	apiToken string
	email    string
	apiKey   string
	zoneID   string
	baseURL  string // defaults to https://api.cloudflare.com/client/v4 (overridable for tests)
	client   *http.Client
}

// NewDNSProvider builds a DNS-01 provider from name and env map (falling back to os.Getenv).
func NewDNSProvider(name string, env map[string]string) (DNSProvider, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "cloudflare", "cf":
		return NewCloudflareDNS(env, "")
	default:
		return nil, fmt.Errorf("unsupported dns_provider %q (supported: cloudflare)", name)
	}
}

// NewCloudflareDNS constructs a Cloudflare v4 DNS-01 provider.
func NewCloudflareDNS(env map[string]string, baseURL string) (*CloudflareDNS, error) {
	get := func(keys ...string) string {
		for _, k := range keys {
			if env != nil {
				if v := strings.TrimSpace(env[k]); v != "" {
					return v
				}
				for ek, ev := range env {
					if strings.EqualFold(ek, k) && strings.TrimSpace(ev) != "" {
						return strings.TrimSpace(ev)
					}
				}
			}
			if v := strings.TrimSpace(os.Getenv(k)); v != "" {
				return v
			}
		}
		return ""
	}

	token := get("CF_DNS_API_TOKEN", "CLOUDFLARE_DNS_API_TOKEN", "CF_API_TOKEN", "CF_Token")
	email := get("CF_API_EMAIL", "CLOUDFLARE_EMAIL", "CF_Email")
	apiKey := get("CF_API_KEY", "CLOUDFLARE_API_KEY", "CF_Key")
	zoneID := get("CF_ZONE_ID", "CLOUDFLARE_ZONE_ID")

	if token == "" && (email == "" || apiKey == "") {
		return nil, errors.New("cloudflare dns_provider requires CF_DNS_API_TOKEN (or CF_API_EMAIL + CF_API_KEY) in dns_env or environment")
	}
	if baseURL == "" {
		baseURL = "https://api.cloudflare.com/client/v4"
	}
	return &CloudflareDNS{
		apiToken: token,
		email:    email,
		apiKey:   apiKey,
		zoneID:   zoneID,
		baseURL:  strings.TrimRight(baseURL, "/"),
		client:   &http.Client{Timeout: 20 * time.Second},
	}, nil
}

func (c *CloudflareDNS) Name() string { return "cloudflare" }

func (c *CloudflareDNS) Present(ctx context.Context, fqdn, value string) (func(context.Context) error, error) {
	cleanName := strings.TrimSuffix(strings.TrimSpace(fqdn), ".")
	zoneID := c.zoneID
	if zoneID == "" {
		var err error
		zoneID, err = c.findZoneID(ctx, cleanName)
		if err != nil {
			return nil, fmt.Errorf("cloudflare find zone for %q: %w", cleanName, err)
		}
	}

	recBody := map[string]any{
		"type":    "TXT",
		"name":    cleanName,
		"content": fmt.Sprintf("%q", value),
		"ttl":     120,
	}
	var createResp struct {
		Success bool `json:"success"`
		Errors  []struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"errors"`
		Result struct {
			ID string `json:"id"`
		} `json:"result"`
	}
	if err := c.doJSON(ctx, http.MethodPost, "/zones/"+zoneID+"/dns_records", recBody, &createResp); err != nil {
		return nil, fmt.Errorf("cloudflare create TXT %q: %w", cleanName, err)
	}
	if !createResp.Success || createResp.Result.ID == "" {
		return nil, fmt.Errorf("cloudflare create TXT %q failed: %+v", cleanName, createResp.Errors)
	}

	recordID := createResp.Result.ID
	cleanup := func(cleanCtx context.Context) error {
		var delResp struct {
			Success bool `json:"success"`
			Errors  []struct {
				Code    int    `json:"code"`
				Message string `json:"message"`
			} `json:"errors"`
		}
		if err := c.doJSON(cleanCtx, http.MethodDelete, "/zones/"+zoneID+"/dns_records/"+recordID, nil, &delResp); err != nil {
			return err
		}
		if !delResp.Success {
			return fmt.Errorf("cloudflare delete TXT %s returned success=false: %+v", recordID, delResp.Errors)
		}
		return nil
	}
	return cleanup, nil
}

// findZoneID walks up domain labels skipping leading _acme-challenge and continuing past
// HTTP 400/403/404 responses (common with scoped single-zone Cloudflare API tokens, P1-9).
func (c *CloudflareDNS) findZoneID(ctx context.Context, fqdn string) (string, error) {
	clean := strings.TrimSuffix(strings.TrimSpace(fqdn), ".")
	clean = strings.TrimPrefix(clean, "_acme-challenge.")
	labels := strings.Split(clean, ".")
	if len(labels) < 2 {
		return "", fmt.Errorf("invalid domain %q", fqdn)
	}
	var lastErr error
	for i := 0; i <= len(labels)-2; i++ {
		candidate := strings.Join(labels[i:], ".")
		var resp struct {
			Success bool `json:"success"`
			Result  []struct {
				ID   string `json:"id"`
				Name string `json:"name"`
			} `json:"result"`
		}
		endpoint := "/zones?name=" + url.QueryEscape(candidate) + "&status=active"
		err := c.doJSON(ctx, http.MethodGet, endpoint, nil, &resp)
		if err != nil {
			var he *cfHTTPError
			if errors.As(err, &he) && (he.code == http.StatusBadRequest || he.code == http.StatusForbidden || he.code == http.StatusNotFound) {
				lastErr = err
				continue
			}
			return "", err
		}
		if resp.Success && len(resp.Result) > 0 && resp.Result[0].ID != "" {
			return resp.Result[0].ID, nil
		}
	}
	if lastErr != nil {
		return "", fmt.Errorf("no active Cloudflare zone matched %q (last error: %w)", fqdn, lastErr)
	}
	return "", fmt.Errorf("no active Cloudflare zone matched %q", fqdn)
}

type cfHTTPError struct {
	code int
	body string
}

func (e *cfHTTPError) Error() string {
	return fmt.Sprintf("HTTP %d: %s", e.code, e.body)
}

func (c *CloudflareDNS) doJSON(ctx context.Context, method, path string, reqPayload any, out any) error {
	var bodyReader io.Reader
	if reqPayload != nil {
		b, err := json.Marshal(reqPayload)
		if err != nil {
			return err
		}
		bodyReader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bodyReader)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.apiToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.apiToken)
	} else {
		req.Header.Set("X-Auth-Email", c.email)
		req.Header.Set("X-Auth-Key", c.apiKey)
	}

	resp, err := c.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return &cfHTTPError{code: resp.StatusCode, body: strings.TrimSpace(string(data))}
	}
	if out != nil && len(data) > 0 {
		return json.Unmarshal(data, out)
	}
	return nil
}

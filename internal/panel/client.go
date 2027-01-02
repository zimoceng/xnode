package panel

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ErrNotModified indicates HTTP 304 ETag cache hit.
var ErrNotModified = errors.New("not modified")

// ClientOptions configures a UniProxy client for one node_id.
type ClientOptions struct {
	PanelURL    string
	Token       string
	NodeID      int
	NodeType    string // mieru, shadowsocks, trojan, anytls, hysteria2, vless
	ResolveIP   string
	InsecureTLS bool
	ReportMode  string // auto, v1, v2
	HTTPTimeout time.Duration
}

// FlexInt tolerates JSON integers encoded as numbers, strings, or null, rejecting NaN/Inf (P2-8).
type FlexInt int

func (fi *FlexInt) UnmarshalJSON(b []byte) error {
	s := strings.TrimSpace(string(b))
	if s == "" || s == "null" || s == `""` {
		*fi = 0
		return nil
	}
	s = strings.Trim(s, `"`)
	if s == "" {
		*fi = 0
		return nil
	}
	v, err := strconv.Atoi(s)
	if err != nil {
		f, fErr := strconv.ParseFloat(s, 64)
		if fErr == nil && !math.IsNaN(f) && !math.IsInf(f, 0) && f >= math.MinInt32 && f <= math.MaxInt32 {
			*fi = FlexInt(int(f))
			return nil
		}
		return fmt.Errorf("invalid FlexInt %q", s)
	}
	*fi = FlexInt(v)
	return nil
}

// FlexString tolerates JSON strings, numbers, booleans, or null (common in PHP/Laravel panels).
type FlexString string

func (fs *FlexString) UnmarshalJSON(b []byte) error {
	s := strings.TrimSpace(string(b))
	if s == "" || s == "null" {
		*fs = ""
		return nil
	}
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		var unq string
		if err := json.Unmarshal(b, &unq); err == nil {
			*fs = FlexString(unq)
			return nil
		}
	}
	*fs = FlexString(strings.Trim(s, `"`))
	return nil
}

// FlexBool tolerates JSON booleans, 0/1 numbers, "0"/"1"/"true"/"false" strings, or null.
type FlexBool bool

func (fb *FlexBool) UnmarshalJSON(b []byte) error {
	s := strings.ToLower(strings.Trim(strings.TrimSpace(string(b)), `"`))
	switch s {
	case "", "null", "0", "false", "no", "off":
		*fb = false
	case "1", "true", "yes", "on":
		*fb = true
	default:
		*fb = false
	}
	return nil
}

// FlexStringSlice tolerates JSON string arrays, single comma/newline strings, or null.
type FlexStringSlice []string

func (fss *FlexStringSlice) UnmarshalJSON(b []byte) error {
	s := strings.TrimSpace(string(b))
	if s == "" || s == "null" || s == `""` {
		*fss = nil
		return nil
	}
	if s[0] == '[' {
		var arr []FlexString
		if err := json.Unmarshal(b, &arr); err != nil {
			return err
		}
		out := make([]string, 0, len(arr))
		for _, item := range arr {
			if v := strings.TrimSpace(string(item)); v != "" {
				out = append(out, v)
			}
		}
		*fss = out
		return nil
	}
	var single string
	if err := json.Unmarshal(b, &single); err != nil {
		return err
	}
	parts := strings.FieldsFunc(single, func(r rune) bool {
		return r == ',' || r == '\n' || r == '\r'
	})
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if v := strings.TrimSpace(p); v != "" {
			out = append(out, v)
		}
	}
	*fss = out
	return nil
}

// BaseConfig represents panel polling/pushing defaults.
type BaseConfig struct {
	PushInterval FlexInt `json:"push_interval"`
	PullInterval FlexInt `json:"pull_interval"`
}

// RouteRule represents a UniProxy panel-pushed route/audit/dns rule.
type RouteRule struct {
	ID          FlexInt         `json:"id"`
	Match       FlexStringSlice `json:"match"`
	Action      string          `json:"action"` // block, dns, route, block_ip
	ActionValue FlexString      `json:"action_value"`
}

// TLSSettings holds VLESS REALITY / TLS settings returned by UniProxy.
// Tolerates PHP/Laravel encoding empty settings as [] or numbers as strings/ints.
type TLSSettings struct {
	ServerName  FlexString `json:"server_name"`
	Dest        FlexString `json:"dest"`
	ServerPort  FlexString `json:"server_port"`
	ShortID     FlexString `json:"short_id"`
	PrivateKey  FlexString `json:"private_key"`
	PublicKey   FlexString `json:"public_key"`
	Xver        FlexString `json:"xver"`
	MaxTimeDiff FlexInt    `json:"max_time_diff"`
	AllowInsec  FlexBool   `json:"allow_insecure"`
}

func (ts *TLSSettings) UnmarshalJSON(b []byte) error {
	s := strings.TrimSpace(string(b))
	if s == "" || s == "null" || s == "[]" || s == `""` {
		return nil
	}
	type alias TLSSettings
	var tmp alias
	if err := json.Unmarshal(b, &tmp); err != nil {
		return err
	}
	*ts = TLSSettings(tmp)
	return nil
}

// NodeConfigResp models the union of UniProxy /config fields across all 6 supported protocols.
type NodeConfigResp struct {
	Protocol   string  `json:"protocol"`
	ListenIP   string  `json:"listen_ip"`
	ServerPort FlexInt `json:"server_port"`
	Ports      string  `json:"ports"`

	// Mieru
	Transport      string          `json:"transport"`
	TrafficPattern json.RawMessage `json:"traffic_pattern"`

	// Shadowsocks / SS-2022
	Cipher    string `json:"cipher"`
	ServerKey string `json:"server_key"`

	// Trojan / AnyTLS / Hysteria2 / VLESS
	Host          string          `json:"host"`
	ServerName    string          `json:"server_name"`
	TLS           FlexInt         `json:"tls"` // 0=none, 1=tls, 2=reality
	TLSSettings   *TLSSettings    `json:"tls_settings"`
	Flow          string          `json:"flow"` // e.g. "xtls-rprx-vision"
	Network       string          `json:"network"`
	PaddingScheme json.RawMessage `json:"padding_scheme"`
	Obfs          string          `json:"obfs"`
	ObfsPassword  string          `json:"obfs_password"`
	UpMbps        FlexInt         `json:"up_mbps"`
	DownMbps      FlexInt         `json:"down_mbps"`
	IgnoreCliBW   FlexBool        `json:"ignore_client_bandwidth"`

	Routes     []RouteRule `json:"routes"`
	BaseConfig BaseConfig  `json:"base_config"`
}

// User models a panel user entry from UniProxy/user.
type User struct {
	ID          FlexInt `json:"id"`
	UUID        string  `json:"uuid"`
	SpeedLimit  FlexInt `json:"speed_limit"`
	DeviceLimit FlexInt `json:"device_limit"`
}

// usersResp uses a pointer slice so a malformed 200 OK `{}` missing the "users" key
// fails loudly instead of wiping 100% of active users (P2-8).
type usersResp struct {
	Users *[]User `json:"users"`
}

// aliveMap tolerates PHP encoding an empty alive table as `[]` or `null` instead of `{}` (P1-4).
type aliveMap map[int]int

func (am *aliveMap) UnmarshalJSON(b []byte) error {
	s := strings.TrimSpace(string(b))
	if s == "" || s == "null" || s == "[]" {
		*am = make(map[int]int)
		return nil
	}
	var raw map[string]FlexInt
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	out := make(map[int]int, len(raw))
	for k, v := range raw {
		if uid, err := strconv.Atoi(strings.TrimSpace(k)); err == nil {
			out[uid] = int(v)
		}
	}
	*am = out
	return nil
}

type aliveListResp struct {
	Alive aliveMap `json:"alive"`
}

// ReportOutcome distinguishes traffic push success, /alive 404 unsupported, and alive push errors
// to prevent double-billing and false alive confirmation (P1-2, P1-3).
type ReportOutcome struct {
	TrafficCommitted bool
	AliveUnsupported bool
	AliveErr         error
	Err              error
}

// Client talks to xiaoV2b / NewV2board / Xboard UniProxy APIs.
type Client struct {
	opts       ClientOptions
	panelHost  string
	httpClient *http.Client

	mu         sync.Mutex
	configETag string
	usersETag  string
	useV2      bool
}

// NewClient constructs a resilient UniProxy HTTP client that never leaks panel_token in errors
// and blocks cross-origin redirects (P1-1, P2-8).
func NewClient(opts ClientOptions) (*Client, error) {
	opts.PanelURL = strings.TrimRight(strings.TrimSpace(opts.PanelURL), "/")
	if opts.PanelURL == "" {
		return nil, errors.New("panel_url is empty")
	}
	parsed, err := url.Parse(opts.PanelURL)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return nil, fmt.Errorf("invalid panel_url %q", opts.PanelURL)
	}
	if opts.HTTPTimeout <= 0 {
		opts.HTTPTimeout = 15 * time.Second
	}

	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	transport := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		MaxIdleConns:          16,
		MaxIdleConnsPerHost:   8,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 2 * time.Second,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: opts.InsecureTLS,
			MinVersion:         tls.VersionTLS12,
		},
	}

	targetHost := parsed.Hostname()
	if ip := strings.TrimSpace(opts.ResolveIP); ip != "" {
		transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			h, p, sErr := net.SplitHostPort(addr)
			if sErr == nil && strings.EqualFold(h, targetHost) {
				addr = net.JoinHostPort(ip, p)
			}
			return dialer.DialContext(ctx, network, addr)
		}
	} else {
		transport.DialContext = dialer.DialContext
	}

	canonicalHostPort := func(u *url.URL) string {
		h := strings.ToLower(u.Hostname())
		p := u.Port()
		if p == "" {
			if strings.EqualFold(u.Scheme, "https") {
				p = "443"
			} else {
				p = "80"
			}
		}
		return net.JoinHostPort(h, p)
	}
	wantOrigin := canonicalHostPort(parsed)

	httpCli := &http.Client{
		Transport: transport,
		Timeout:   opts.HTTPTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			// Prevent leaking panel_token across origins/ports, HTTPS->HTTP downgrades, AND
			// block ANY POST redirect (e.g. WAF 302 to /login converting POST /push to GET 200 HTML, H-6!).
			if len(via) >= 3 {
				return errors.New("stopped after 3 redirects")
			}
			if len(via) > 0 && via[0].Method != http.MethodGet && via[0].Method != http.MethodHead {
				return fmt.Errorf("refusing redirect on %s request", via[0].Method)
			}
			if canonicalHostPort(req.URL) != wantOrigin {
				return errors.New("refusing cross-origin/cross-port panel redirect")
			}
			if strings.EqualFold(parsed.Scheme, "https") && !strings.EqualFold(req.URL.Scheme, "https") {
				return errors.New("refusing HTTPS->HTTP panel redirect downgrade")
			}
			return nil
		},
	}

	return &Client{
		opts:       opts,
		panelHost:  parsed.Host,
		httpClient: httpCli,
		useV2:      strings.EqualFold(opts.ReportMode, "v2"),
	}, nil
}

// ResetConfigETag clears the cached config ETag (used if boot falls back to an older disk snapshot, M-1).
func (c *Client) ResetConfigETag() {
	c.mu.Lock()
	c.configETag = ""
	c.mu.Unlock()
}

// ResetETags clears BOTH config and users ETags so a fresh startup or background Start() retry
// after a failed bind/ACME step never deadlocks on HTTP 304 ErrNotModified (v1.1.7).
func (c *Client) ResetETags() {
	c.mu.Lock()
	c.configETag = ""
	c.usersETag = ""
	c.mu.Unlock()
}

type redactedError struct {
	msg   string
	cause error
}

func (e *redactedError) Error() string { return e.msg }
func (e *redactedError) Unwrap() error { return e.cause }

// sanitizeHTTPError strips query strings (especially panel_token) from *url.Error while preserving
// error unwrapping (errors.Is/errors.As) and guarding nil ue.Err (P1-1, M-15).
func (c *Client) sanitizeHTTPError(err error) error {
	if err == nil {
		return nil
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		safeURL := ue.URL
		if u, pErr := url.Parse(ue.URL); pErr == nil {
			u.RawQuery = ""
			u.Fragment = ""
			u.User = nil
			safeURL = u.String()
		} else {
			if idx := strings.IndexAny(safeURL, "?#"); idx >= 0 {
				safeURL = safeURL[:idx]
			}
		}
		safeURL = c.redactToken(safeURL)
		causeStr := "unknown error"
		if ue.Err != nil {
			causeStr = c.redactToken(ue.Err.Error())
		}
		return &redactedError{
			msg:   fmt.Sprintf("%s %s: %s", ue.Op, safeURL, causeStr),
			cause: ue.Err,
		}
	}
	return &redactedError{
		msg:   c.redactToken(err.Error()),
		cause: err,
	}
}

func (c *Client) redactToken(s string) string {
	if tok := c.opts.Token; tok != "" {
		s = strings.ReplaceAll(s, tok, "[REDACTED]")
		s = strings.ReplaceAll(s, url.QueryEscape(tok), "[REDACTED]")
	}
	return s
}

func (c *Client) apiNodeType() string {
	return c.opts.NodeType
}

func (c *Client) buildURL(endpoint string) string {
	q := url.Values{}
	q.Set("token", c.opts.Token)
	q.Set("node_id", strconv.Itoa(c.opts.NodeID))
	q.Set("node_type", c.apiNodeType())
	return c.opts.PanelURL + endpoint + "?" + q.Encode()
}

// FetchConfig retrieves node configuration with ETag caching.
func (c *Client) FetchConfig(ctx context.Context) (*NodeConfigResp, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.buildURL("/api/v1/server/UniProxy/config"), nil)
	if err != nil {
		return nil, c.sanitizeHTTPError(err)
	}
	c.mu.Lock()
	etag := c.configETag
	c.mu.Unlock()
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, c.sanitizeHTTPError(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotModified {
		return nil, ErrNotModified
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, c.sanitizeHTTPError(err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("config HTTP %d: %s", resp.StatusCode, c.redactToken(snippet(body)))
	}

	var out NodeConfigResp
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("decode config json: %w (body=%s)", err, c.redactToken(snippet(body)))
	}
	// RFC 9110: replace stored ETag unconditionally on HTTP 200 (clearing stale ETag when omitted, #4).
	c.mu.Lock()
	c.configETag = resp.Header.Get("ETag")
	c.mu.Unlock()
	return &out, nil
}

// FetchUsers retrieves active users for this node_id with ETag caching.
func (c *Client) FetchUsers(ctx context.Context) ([]User, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.buildURL("/api/v1/server/UniProxy/user"), nil)
	if err != nil {
		return nil, c.sanitizeHTTPError(err)
	}
	c.mu.Lock()
	etag := c.usersETag
	c.mu.Unlock()
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, c.sanitizeHTTPError(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotModified {
		return nil, ErrNotModified
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return nil, c.sanitizeHTTPError(err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("users HTTP %d: %s", resp.StatusCode, c.redactToken(snippet(body)))
	}

	var out usersResp
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("decode users json: %w (body=%s)", err, c.redactToken(snippet(body)))
	}
	if out.Users == nil {
		return nil, fmt.Errorf("users response missing required \"users\" key (body=%s)", c.redactToken(snippet(body)))
	}
	// RFC 9110: replace stored ETag unconditionally on HTTP 200 (clearing stale ETag when omitted, #4).
	c.mu.Lock()
	c.usersETag = resp.Header.Get("ETag")
	c.mu.Unlock()
	return *out.Users, nil
}

// FetchAliveList pulls cluster-wide alive IP counts per user ID for global device_limit.
func (c *Client) FetchAliveList(ctx context.Context) (map[int]int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.buildURL("/api/v1/server/UniProxy/alivelist"), nil)
	if err != nil {
		return nil, c.sanitizeHTTPError(err)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, c.sanitizeHTTPError(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, c.sanitizeHTTPError(err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("alivelist HTTP %d: %s", resp.StatusCode, c.redactToken(snippet(body)))
	}
	var parsed aliveListResp
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, fmt.Errorf("decode alivelist json: %w", err)
	}
	if parsed.Alive == nil {
		return make(map[int]int), nil
	}
	return map[int]int(parsed.Alive), nil
}

// ReportDetailed sends traffic deltas and online IPs while explicitly reporting whether traffic
// was committed so a subsequent /alive failure NEVER causes double-billing (P1-2).
func (c *Client) ReportDetailed(ctx context.Context, traffic map[int][2]int64, alive map[int][]string) ReportOutcome {
	return c.ReportDetailedWithCommitHook(ctx, traffic, alive, nil)
}

// ReportDetailedWithCommitHook invokes onTrafficCommitted IMMEDIATELY after traffic is accepted
// by the panel (BEFORE issuing v1 /alive), closing the crash-between-push-and-alive replay window (#1).
func (c *Client) ReportDetailedWithCommitHook(ctx context.Context, traffic map[int][2]int64, alive map[int][]string, onTrafficCommitted func()) ReportOutcome {
	if len(traffic) == 0 && len(alive) == 0 {
		return ReportOutcome{TrafficCommitted: true}
	}
	c.mu.Lock()
	useV2 := c.useV2
	c.mu.Unlock()

	if useV2 {
		err := c.reportV2(ctx, traffic, alive)
		if err == nil && len(traffic) > 0 && onTrafficCommitted != nil {
			onTrafficCommitted()
		}
		return ReportOutcome{TrafficCommitted: err == nil, Err: err}
	}

	out := c.reportV1Detailed(ctx, traffic, alive, onTrafficCommitted)
	if out.Err == nil {
		return out
	}
	// Only fall back to v2 if traffic was NOT yet committed and v1 returned 404.
	if !out.TrafficCommitted && strings.EqualFold(c.opts.ReportMode, "auto") && isNotFoundErr(out.Err) {
		if v2Err := c.reportV2(ctx, traffic, alive); v2Err == nil {
			c.mu.Lock()
			c.useV2 = true
			c.mu.Unlock()
			if len(traffic) > 0 && onTrafficCommitted != nil {
				onTrafficCommitted()
			}
			return ReportOutcome{TrafficCommitted: true}
		} else {
			return ReportOutcome{
				TrafficCommitted: false,
				Err:              fmt.Errorf("v1 failed (%v) and v2 fallback failed (%w)", out.Err, v2Err),
			}
		}
	}
	return out
}

// Report preserves backwards compatibility for callers expecting a single error.
func (c *Client) Report(ctx context.Context, traffic map[int][2]int64, alive map[int][]string) error {
	out := c.ReportDetailed(ctx, traffic, alive)
	if out.Err != nil {
		return out.Err
	}
	return out.AliveErr
}

func (c *Client) reportV1Detailed(ctx context.Context, traffic map[int][2]int64, alive map[int][]string, onTrafficCommitted func()) ReportOutcome {
	trafficCommitted := len(traffic) == 0
	if len(traffic) > 0 {
		payload := make(map[string][2]int64, len(traffic))
		for uid, td := range traffic {
			payload[strconv.Itoa(uid)] = td
		}
		if err := c.postJSON(ctx, c.buildURL("/api/v1/server/UniProxy/push"), payload); err != nil {
			return ReportOutcome{TrafficCommitted: false, Err: err}
		}
		trafficCommitted = true
		if onTrafficCommitted != nil {
			onTrafficCommitted()
		}
	}
	if len(alive) > 0 {
		payload := make(map[string][]string, len(alive))
		for uid, ips := range alive {
			payload[strconv.Itoa(uid)] = ips
		}
		if err := c.postJSON(ctx, c.buildURL("/api/v1/server/UniProxy/alive"), payload); err != nil {
			if isNotFoundErr(err) {
				return ReportOutcome{TrafficCommitted: trafficCommitted, AliveUnsupported: true}
			}
			// Traffic is ALREADY committed on panel; return AliveErr separately so caller does NOT retry traffic!
			return ReportOutcome{TrafficCommitted: trafficCommitted, AliveErr: err}
		}
	}
	return ReportOutcome{TrafficCommitted: trafficCommitted}
}

func (c *Client) reportV2(ctx context.Context, traffic map[int][2]int64, alive map[int][]string) error {
	body := map[string]any{}
	if len(traffic) > 0 {
		tMap := make(map[string][2]int64, len(traffic))
		for uid, td := range traffic {
			tMap[strconv.Itoa(uid)] = td
		}
		body["traffic"] = tMap
	}
	if len(alive) > 0 {
		aMap := make(map[string][]string, len(alive))
		for uid, ips := range alive {
			cleaned := make([]string, 0, len(ips))
			for _, raw := range ips {
				ipStr := raw
				if idx := strings.LastIndexByte(ipStr, '_'); idx > 0 {
					ipStr = ipStr[:idx]
				}
				ipStr = strings.TrimSpace(ipStr)
				if ipStr != "" {
					cleaned = append(cleaned, ipStr)
				}
			}
			if len(cleaned) > 0 {
				aMap[strconv.Itoa(uid)] = cleaned
			}
		}
		if len(aMap) > 0 {
			body["alive"] = aMap
		}
	}
	if len(body) == 0 {
		return nil
	}
	return c.postJSON(ctx, c.buildURL("/api/v2/server/report"), body)
}

type httpStatusError struct {
	code int
	body string
}

func (e *httpStatusError) Error() string {
	return fmt.Sprintf("HTTP %d: %s", e.code, e.body)
}

func isNotFoundErr(err error) bool {
	var he *httpStatusError
	return errors.As(err, &he) && he.code == http.StatusNotFound
}

func (c *Client) postJSON(ctx context.Context, endpoint string, payload any) error {
	data, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(data))
	if err != nil {
		return c.sanitizeHTTPError(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return c.sanitizeHTTPError(err)
	}
	defer resp.Body.Close()
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if readErr != nil {
		return fmt.Errorf("read response on %s (HTTP %d): %w", endpointNoQuery(endpoint), resp.StatusCode, c.sanitizeHTTPError(readErr))
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return &httpStatusError{code: resp.StatusCode, body: c.redactToken(snippet(body))}
	}
	// Reject unexpected HTML responses (e.g. WAF/login challenge returning 200 OK) so traffic is never silently dropped (H-6).
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	trimmedBody := bytes.TrimSpace(body)
	if strings.Contains(ct, "text/html") || bytes.HasPrefix(bytes.ToLower(trimmedBody), []byte("<!doctype html")) || bytes.HasPrefix(bytes.ToLower(trimmedBody), []byte("<html")) {
		return fmt.Errorf("unexpected HTML response on %s (HTTP %d)", endpointNoQuery(endpoint), resp.StatusCode)
	}
	return nil
}

func endpointNoQuery(ep string) string {
	if idx := strings.IndexByte(ep, '?'); idx >= 0 {
		return ep[:idx]
	}
	return ep
}

func snippet(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 200 {
		return s[:200] + "..."
	}
	return s
}

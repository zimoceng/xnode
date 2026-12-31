package panel

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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

// FlexInt tolerates JSON integers encoded as numbers, strings, or null.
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
		if f, fErr := strconv.ParseFloat(s, 64); fErr == nil {
			*fi = FlexInt(int(f))
			return nil
		}
		return err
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
	Host           string          `json:"host"`
	ServerName     string          `json:"server_name"`
	TLS            FlexInt         `json:"tls"` // 0=none, 1=tls, 2=reality
	TLSSettings    *TLSSettings    `json:"tls_settings"`
	Flow           string          `json:"flow"` // e.g. "xtls-rprx-vision"
	Network        string          `json:"network"`
	PaddingScheme  json.RawMessage `json:"padding_scheme"`
	Obfs           string          `json:"obfs"`
	ObfsPassword   string          `json:"obfs_password"`
	UpMbps         FlexInt         `json:"up_mbps"`
	DownMbps       FlexInt         `json:"down_mbps"`
	IgnoreCliBW    FlexBool        `json:"ignore_client_bandwidth"`

	Routes     []RouteRule `json:"routes"`
	BaseConfig BaseConfig  `json:"base_config"`
}

// User models a panel user entry from UniProxy/user.
type User struct {
	ID          int     `json:"id"`
	UUID        string  `json:"uuid"`
	SpeedLimit  FlexInt `json:"speed_limit"`
	DeviceLimit FlexInt `json:"device_limit"`
}

type usersResp struct {
	Users []User `json:"users"`
}

type aliveListResp struct {
	Alive map[string]int `json:"alive"`
}

// Client talks to xiaoV2b / NewV2board / Xboard UniProxy APIs.
type Client struct {
	opts       ClientOptions
	httpClient *http.Client

	mu         sync.Mutex
	configETag string
	usersETag  string
	useV2      bool
}

// NewClient constructs a resilient UniProxy HTTP client.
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

	if ip := strings.TrimSpace(opts.ResolveIP); ip != "" {
		targetHost := parsed.Hostname()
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

	return &Client{
		opts: opts,
		httpClient: &http.Client{
			Transport: transport,
			Timeout:   opts.HTTPTimeout,
		},
		useV2: strings.EqualFold(opts.ReportMode, "v2"),
	}, nil
}

func (c *Client) apiNodeType() string {
	// UniProxy uses "hysteria" on some V2Board forks and "hysteria2" on Xboard;
	// keep configured canonical type unless overridden.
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
		return nil, err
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
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotModified {
		return nil, ErrNotModified
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("config HTTP %d: %s", resp.StatusCode, snippet(body))
	}

	var out NodeConfigResp
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("decode config json: %w (body=%s)", err, snippet(body))
	}
	if newETag := resp.Header.Get("ETag"); newETag != "" {
		c.mu.Lock()
		c.configETag = newETag
		c.mu.Unlock()
	}
	return &out, nil
}

// FetchUsers retrieves active users for this node_id with ETag caching.
func (c *Client) FetchUsers(ctx context.Context) ([]User, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.buildURL("/api/v1/server/UniProxy/user"), nil)
	if err != nil {
		return nil, err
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
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotModified {
		return nil, ErrNotModified
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("users HTTP %d: %s", resp.StatusCode, snippet(body))
	}

	var out usersResp
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("decode users json: %w (body=%s)", err, snippet(body))
	}
	if newETag := resp.Header.Get("ETag"); newETag != "" {
		c.mu.Lock()
		c.usersETag = newETag
		c.mu.Unlock()
	}
	return out.Users, nil
}

// FetchAliveList pulls cluster-wide alive IP counts per user ID for global device_limit.
func (c *Client) FetchAliveList(ctx context.Context) (map[int]int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.buildURL("/api/v1/server/UniProxy/alivelist"), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("alivelist HTTP %d: %s", resp.StatusCode, snippet(body))
	}
	var parsed aliveListResp
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, nil
	}
	res := make(map[int]int, len(parsed.Alive))
	for k, v := range parsed.Alive {
		if uid, err := strconv.Atoi(k); err == nil {
			res[uid] = v
		}
	}
	return res, nil
}

// Report sends traffic deltas and online IPs, auto-falling back from v1 to v2 on 404.
func (c *Client) Report(ctx context.Context, traffic map[int][2]int64, alive map[int][]string) error {
	if len(traffic) == 0 && len(alive) == 0 {
		return nil
	}
	c.mu.Lock()
	useV2 := c.useV2
	c.mu.Unlock()

	if useV2 {
		return c.reportV2(ctx, traffic, alive)
	}

	err := c.reportV1(ctx, traffic, alive)
	if err == nil {
		return nil
	}
	if strings.EqualFold(c.opts.ReportMode, "auto") && isNotFoundErr(err) {
		if v2Err := c.reportV2(ctx, traffic, alive); v2Err == nil {
			c.mu.Lock()
			c.useV2 = true
			c.mu.Unlock()
			return nil
		} else {
			return fmt.Errorf("v1 failed (%v) and v2 fallback failed (%w)", err, v2Err)
		}
	}
	return err
}

func (c *Client) reportV1(ctx context.Context, traffic map[int][2]int64, alive map[int][]string) error {
	if len(traffic) > 0 {
		payload := make(map[string][2]int64, len(traffic))
		for uid, td := range traffic {
			payload[strconv.Itoa(uid)] = td
		}
		if err := c.postJSON(ctx, c.buildURL("/api/v1/server/UniProxy/push"), payload); err != nil {
			return err
		}
	}
	if len(alive) > 0 {
		payload := make(map[string][]string, len(alive))
		for uid, ips := range alive {
			payload[strconv.Itoa(uid)] = ips
		}
		if err := c.postJSON(ctx, c.buildURL("/api/v1/server/UniProxy/alive"), payload); err != nil && !isNotFoundErr(err) {
			return err
		}
	}
	return nil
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
				if ip := net.ParseIP(strings.TrimSpace(ipStr)); ip != nil {
					cleaned = append(cleaned, ip.String())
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
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return &httpStatusError{code: resp.StatusCode, body: snippet(body)}
	}
	return nil
}

func snippet(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 200 {
		return s[:200] + "..."
	}
	return s
}

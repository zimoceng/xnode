package panel

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"
)

const DefaultCacheMaxAge = 24 * time.Hour

var (
	ErrSnapshotExpired   = errors.New("cached panel snapshot expired")
	ErrSnapshotTampered  = errors.New("cached panel snapshot failed HMAC integrity verification")
)

// Snapshot persists the last known-good panel config & users on disk
// so the node can cold-start and serve traffic while the panel is temporarily unreachable.
type Snapshot struct {
	SavedAt           time.Time       `json:"saved_at"`
	ConfigConfirmedAt time.Time       `json:"config_confirmed_at,omitempty"`
	UsersConfirmedAt  time.Time       `json:"users_confirmed_at,omitempty"`
	Config            *NodeConfigResp `json:"config"`
	Users             []User          `json:"users"`
}

type signedEnvelope struct {
	Payload json.RawMessage `json:"payload"`
	MAC     string          `json:"mac,omitempty"`
}

// SnapshotStore manages crash-safe, HMAC-authenticated 0600 JSON cache files + pending traffic deltas
// per (panel_url, node_type, node_id) with domain-separated keys (P1-13, P1-2, M-3).
type SnapshotStore struct {
	mu          sync.Mutex
	path        string
	pendingPath string
	snapKey     []byte
	pendingKey  []byte
	maxAge      time.Duration
}

// NewSnapshotStore creates a snapshot store in cacheDir. Empty cacheDir disables persistence.
// Pass maxAge < 0 for DefaultCacheMaxAge (24h); maxAge == 0 explicitly disables TTL expiration (M-3).
func NewSnapshotStore(cacheDir, panelURL, nodeType string, nodeID int, hmacSecret string, maxAge time.Duration) *SnapshotStore {
	if cacheDir == "" {
		return &SnapshotStore{}
	}
	if maxAge < 0 {
		maxAge = DefaultCacheMaxAge
	}
	nodeIDStr := strconv.Itoa(nodeID)
	h := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%d", panelURL, nodeType, nodeID)))
	tag := hex.EncodeToString(h[:6])
	// Domain-separate HMAC keys by purpose + (panelURL, nodeType, nodeID) so caches cannot be
	// replayed across different nodes sharing the same panel_token or between snapshot/pending files (M-3).
	snapSum := sha256.Sum256([]byte("xiaov2b-node-cache-hmac|v2|snapshot|" + hmacSecret + "|" + panelURL + "|" + nodeType + "|" + nodeIDStr))
	pendSum := sha256.Sum256([]byte("xiaov2b-node-cache-hmac|v2|pending|" + hmacSecret + "|" + panelURL + "|" + nodeType + "|" + nodeIDStr))
	return &SnapshotStore{
		path:        filepath.Join(cacheDir, fmt.Sprintf("node_%s_%d_%s.json", nodeType, nodeID, tag)),
		pendingPath: filepath.Join(cacheDir, fmt.Sprintf("pending_%s_%d_%s.json", nodeType, nodeID, tag)),
		snapKey:     snapSum[:],
		pendingKey:  pendSum[:],
		maxAge:      maxAge,
	}
}

func signWith(key, payload []byte) string {
	mac := hmac.New(sha256.New, key)
	mac.Write(payload)
	return hex.EncodeToString(mac.Sum(nil))
}

func verifyWith(key, payload []byte, gotMAC string) bool {
	if len(key) == 0 || gotMAC == "" {
		return false
	}
	expected := signWith(key, payload)
	return hmac.Equal([]byte(expected), []byte(gotMAC))
}

// Save atomically persists an HMAC-authenticated snapshot with fsync + dir sync and 0600 permissions (P1-13).
func (s *SnapshotStore) Save(cfg *NodeConfigResp, users []User) error {
	now := time.Now().UTC()
	return s.SaveWithFreshness(cfg, users, now, now)
}

// SaveWithFreshness atomically persists an HMAC-authenticated snapshot tracking independent
// confirmation timestamps for config and users so HTTP 304 renewals keep valid snapshots fresh
// while updates to one side never silently extend an expired other side (#06).
func (s *SnapshotStore) SaveWithFreshness(cfg *NodeConfigResp, users []User, cfgConfirmedAt, usersConfirmedAt time.Time) error {
	if s == nil || s.path == "" || cfg == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now().UTC()
	if cfgConfirmedAt.IsZero() {
		cfgConfirmedAt = now
	}
	if usersConfirmedAt.IsZero() {
		usersConfirmedAt = now
	}
	snap := Snapshot{
		SavedAt:           now,
		ConfigConfirmedAt: cfgConfirmedAt.UTC(),
		UsersConfirmedAt:  usersConfirmedAt.UTC(),
		Config:            cfg,
		Users:             users,
	}
	payload, err := json.Marshal(&snap)
	if err != nil {
		return err
	}
	env := signedEnvelope{
		Payload: payload,
		MAC:     signWith(s.snapKey, payload),
	}
	raw, err := json.Marshal(&env)
	if err != nil {
		return err
	}
	return atomicWriteFsync(s.path, raw, 0o600)
}

// Load reads and verifies the last persisted snapshot (enforcing HMAC and independent maxAge
// expiration for config and users, P1-13, M-3, #06).
func (s *SnapshotStore) Load() (*Snapshot, error) {
	if s == nil || s.path == "" {
		return nil, os.ErrNotExist
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	raw, err := os.ReadFile(s.path)
	if err != nil {
		return nil, err
	}

	var env signedEnvelope
	if err := json.Unmarshal(raw, &env); err == nil && len(env.Payload) > 0 {
		if !verifyWith(s.snapKey, env.Payload, env.MAC) {
			return nil, ErrSnapshotTampered
		}
		var snap Snapshot
		if err := json.Unmarshal(env.Payload, &snap); err != nil {
			return nil, err
		}
		if snap.Config == nil {
			return nil, fmt.Errorf("snapshot %s missing config", s.path)
		}
		cfgAt := snap.ConfigConfirmedAt
		if cfgAt.IsZero() {
			cfgAt = snap.SavedAt
		}
		usersAt := snap.UsersConfirmedAt
		if usersAt.IsZero() {
			usersAt = snap.SavedAt
		}
		if s.maxAge > 0 {
			if cfgAt.IsZero() || usersAt.IsZero() {
				return nil, fmt.Errorf("%w (missing confirmation timestamp)", ErrSnapshotExpired)
			}
			if age := time.Since(cfgAt); age > s.maxAge {
				return nil, fmt.Errorf("%w (config age=%s max=%s)", ErrSnapshotExpired, age.Round(time.Second), s.maxAge)
			}
			if age := time.Since(usersAt); age > s.maxAge {
				return nil, fmt.Errorf("%w (users age=%s max=%s)", ErrSnapshotExpired, age.Round(time.Second), s.maxAge)
			}
		}
		snap.ConfigConfirmedAt = cfgAt
		snap.UsersConfirmedAt = usersAt
		return &snap, nil
	}

	return nil, ErrSnapshotTampered
}

// SavePendingTraffic atomically persists unsent traffic deltas to disk so panel outages across
// restarts NEVER drop user billing (P1-2). Passing empty map removes the pending file cleanly.
func (s *SnapshotStore) SavePendingTraffic(pending map[int][2]int64) error {
	if s == nil || s.pendingPath == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if len(pending) == 0 {
		if err := os.Remove(s.pendingPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	payload, err := json.Marshal(pending)
	if err != nil {
		return err
	}
	env := signedEnvelope{
		Payload: payload,
		MAC:     signWith(s.pendingKey, payload),
	}
	raw, err := json.Marshal(&env)
	if err != nil {
		return err
	}
	return atomicWriteFsync(s.pendingPath, raw, 0o600)
}

// LoadPendingTraffic recovers any unsent traffic deltas saved before a restart.
func (s *SnapshotStore) LoadPendingTraffic() (map[int][2]int64, error) {
	if s == nil || s.pendingPath == "" {
		return nil, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	raw, err := os.ReadFile(s.pendingPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var env signedEnvelope
	if err := json.Unmarshal(raw, &env); err != nil || len(env.Payload) == 0 || !verifyWith(s.pendingKey, env.Payload, env.MAC) {
		return nil, ErrSnapshotTampered
	}
	out := make(map[int][2]int64)
	if err := json.Unmarshal(env.Payload, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func atomicWriteFsync(dst string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(dst)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-snap-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}
	if err := tmp.Chmod(perm); err != nil {
		cleanup()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	// Best-effort parent directory fsync for crash durability on Linux filesystems.
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

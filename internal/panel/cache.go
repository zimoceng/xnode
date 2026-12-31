package panel

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// Snapshot persists the last known-good panel config & users on disk
// so the node can cold-start and serve traffic even while the panel is down (5xx/timeout).
type Snapshot struct {
	SavedAt time.Time       `json:"saved_at"`
	Config  *NodeConfigResp `json:"config"`
	Users   []User          `json:"users"`
}

// SnapshotStore manages atomic 0600 JSON cache files per (panel_url, node_type, node_id).
type SnapshotStore struct {
	path string
}

// NewSnapshotStore creates a snapshot store in cacheDir. Empty cacheDir disables persistence.
func NewSnapshotStore(cacheDir, panelURL, nodeType string, nodeID int) *SnapshotStore {
	if cacheDir == "" {
		return &SnapshotStore{}
	}
	h := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%d", panelURL, nodeType, nodeID)))
	name := fmt.Sprintf("node_%s_%d_%s.json", nodeType, nodeID, hex.EncodeToString(h[:6]))
	return &SnapshotStore{path: filepath.Join(cacheDir, name)}
}

// Save atomically persists a snapshot with 0600 permissions.
func (s *SnapshotStore) Save(cfg *NodeConfigResp, users []User) error {
	if s == nil || s.path == "" || cfg == nil {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0750); err != nil {
		return err
	}
	snap := Snapshot{
		SavedAt: time.Now().UTC(),
		Config:  cfg,
		Users:   users,
	}
	raw, err := json.Marshal(&snap)
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

// Load reads the last persisted snapshot if present and valid.
func (s *SnapshotStore) Load() (*Snapshot, error) {
	if s == nil || s.path == "" {
		return nil, os.ErrNotExist
	}
	raw, err := os.ReadFile(s.path)
	if err != nil {
		return nil, err
	}
	var snap Snapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return nil, err
	}
	if snap.Config == nil {
		return nil, fmt.Errorf("snapshot %s missing config", s.path)
	}
	return &snap, nil
}

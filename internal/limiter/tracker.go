package limiter

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/time/rate"
)

var (
	ErrUserNotFound        = errors.New("user not active")
	ErrDeviceLimitExceeded = errors.New("device limit exceeded")
	ErrGlobalConnLimit     = errors.New("global max_conns limit reached")
	ErrUserConnLimit       = errors.New("per-user max_conns_per_user limit reached")
	ErrUserUDPSessionLimit = errors.New("per-user max_udp_sessions_per_user limit reached")
)

// UserSpec is the normalized panel user metadata for a single node_id.
type UserSpec struct {
	ID             int
	UUID           string
	SpeedLimitMbps int64 // Mbps; 0 = unlimited
	DeviceLimit    int   // max concurrent unique IPs; 0 = unlimited
}

// Options configures hard resource guardrails on a per-node Manager.
type Options struct {
	EnforceDeviceLimit    bool
	MaxConns              int // 0 = unlimited
	MaxConnsPerUser       int // 0 = unlimited
	MaxUDPSessionsPerUser int // 0 = unlimited
}

type userState struct {
	id          int
	uuid        string
	upload      atomic.Int64
	download    atomic.Int64
	speedMbps   atomic.Int64
	deviceLimit atomic.Int64

	upLim   atomic.Pointer[rate.Limiter]
	downLim atomic.Pointer[rate.Limiter]

	mu          sync.Mutex
	conns       map[io.Closer]string // closer -> normalized client IP
	ipCounts    map[string]int       // client IP -> active conn count
	udpSessions int
}

func newUserState(spec UserSpec) *userState {
	st := &userState{
		id:       spec.ID,
		uuid:     spec.UUID,
		conns:    make(map[io.Closer]string, 4),
		ipCounts: make(map[string]int, 2),
	}
	st.applyLimits(spec.SpeedLimitMbps, spec.DeviceLimit)
	return st
}

func (u *userState) applyLimits(speedMbps int64, deviceLimit int) {
	u.deviceLimit.Store(int64(deviceLimit))
	if u.speedMbps.Swap(speedMbps) == speedMbps && (speedMbps <= 0 || u.upLim.Load() != nil) {
		return
	}
	if speedMbps <= 0 {
		u.upLim.Store(nil)
		u.downLim.Store(nil)
		return
	}
	// Convert Mbps -> bytes/sec (1 Mbps = 125,000 B/s).
	bps := float64(speedMbps) * 125000.0
	burst := int(bps / 4) // 250ms burst for smooth pacing
	if burst < 64*1024 {
		burst = 64 * 1024
	}
	if burst > 4*1024*1024 {
		burst = 4 * 1024 * 1024
	}
	u.upLim.Store(rate.NewLimiter(rate.Limit(bps), burst))
	u.downLim.Store(rate.NewLimiter(rate.Limit(bps), burst))
}

func (u *userState) waitLimit(ctx context.Context, lim *rate.Limiter, n int) error {
	if lim == nil || n <= 0 {
		return nil
	}
	burst := lim.Burst()
	for n > 0 {
		chunk := n
		if chunk > burst {
			chunk = burst
		}
		if err := lim.WaitN(ctx, chunk); err != nil {
			return err
		}
		n -= chunk
	}
	return nil
}

// Manager tracks per-node isolated user traffic, speed limits, device limits,
// hard connection caps, and instant eviction with zero global lock on data path.
type Manager struct {
	opts Options

	mu          sync.RWMutex
	users       map[string]*userState // uuid -> state
	remoteAlive map[int]int           // uid -> global alive IP count from panel alivelist
	activeConns atomic.Int64
}

// NewManager creates an isolated per-node traffic & connection manager.
func NewManager(opts Options) *Manager {
	return &Manager{
		opts:        opts,
		users:       make(map[string]*userState, 512),
		remoteAlive: make(map[int]int),
	}
}

// SyncUsers performs incremental atomic user table sync for this node.
// Existing valid users keep active connections uninterrupted; removed users are evicted immediately.
func (m *Manager) SyncUsers(specs []UserSpec) (added, removed, updated int) {
	desired := make(map[string]UserSpec, len(specs))
	for _, sp := range specs {
		if sp.UUID == "" {
			continue
		}
		desired[sp.UUID] = sp
	}

	var toEvict []*userState

	m.mu.Lock()
	for uuid, existing := range m.users {
		sp, ok := desired[uuid]
		if !ok {
			delete(m.users, uuid)
			toEvict = append(toEvict, existing)
			removed++
			continue
		}
		if existing.speedMbps.Load() != sp.SpeedLimitMbps || int(existing.deviceLimit.Load()) != sp.DeviceLimit {
			existing.applyLimits(sp.SpeedLimitMbps, sp.DeviceLimit)
			updated++
		}
	}
	for uuid, sp := range desired {
		if _, exists := m.users[uuid]; !exists {
			m.users[uuid] = newUserState(sp)
			added++
		}
	}
	m.mu.Unlock()

	// Evict outside manager & user locks to prevent lock-inversion deadlocks with Closer.Close().
	for _, evicted := range toEvict {
		evicted.mu.Lock()
		closers := make([]io.Closer, 0, len(evicted.conns))
		for c := range evicted.conns {
			closers = append(closers, c)
		}
		evicted.mu.Unlock()
		for _, c := range closers {
			_ = c.Close()
		}
	}
	return added, removed, updated
}

// IsActive returns true if uuid is currently registered on this node.
func (m *Manager) IsActive(uuid string) bool {
	m.mu.RLock()
	_, ok := m.users[uuid]
	m.mu.RUnlock()
	return ok
}

// UpdateRemoteAlive updates cluster-wide alive IP counts from UniProxy/alivelist.
func (m *Manager) UpdateRemoteAlive(alive map[int]int) {
	if alive == nil {
		return
	}
	m.mu.Lock()
	m.remoteAlive = alive
	m.mu.Unlock()
}

// RegisterConn attaches an active proxy stream/connection to uuid while enforcing
// global max_conns, per-user max_conns_per_user, and cluster-wide device_limit.
func (m *Manager) RegisterConn(uuid, clientIP string, closer io.Closer) (*UserHandle, error) {
	if m.opts.MaxConns > 0 && m.activeConns.Load() >= int64(m.opts.MaxConns) {
		return nil, ErrGlobalConnLimit
	}

	m.mu.RLock()
	st, ok := m.users[uuid]
	remoteCount := 0
	if ok {
		remoteCount = m.remoteAlive[st.id]
	}
	m.mu.RUnlock()
	if !ok {
		return nil, ErrUserNotFound
	}

	ip := normalizeIP(clientIP)
	st.mu.Lock()
	if m.opts.MaxConnsPerUser > 0 && len(st.conns) >= m.opts.MaxConnsPerUser {
		st.mu.Unlock()
		return nil, ErrUserConnLimit
	}
	if m.opts.EnforceDeviceLimit {
		limit := int(st.deviceLimit.Load())
		if limit > 0 {
			_, alreadyActiveOnIP := st.ipCounts[ip]
			if !alreadyActiveOnIP {
				effective := len(st.ipCounts)
				if remoteCount > effective {
					effective = remoteCount
				}
				if effective >= limit {
					st.mu.Unlock()
					return nil, fmt.Errorf("%w: active=%d limit=%d", ErrDeviceLimitExceeded, effective, limit)
				}
			}
		}
	}
	st.conns[closer] = ip
	st.ipCounts[ip]++
	st.mu.Unlock()

	m.activeConns.Add(1)
	return &UserHandle{
		mgr:    m,
		state:  st,
		closer: closer,
	}, nil
}

// AcquireUDPSession reserves a UDP NAT slot under the per-user hard cap.
func (h *UserHandle) AcquireUDPSession() error {
	limit := h.mgr.opts.MaxUDPSessionsPerUser
	h.state.mu.Lock()
	defer h.state.mu.Unlock()
	if limit > 0 && h.state.udpSessions >= limit {
		return ErrUserUDPSessionLimit
	}
	h.state.udpSessions++
	return nil
}

// ReleaseUDPSession releases a previously reserved UDP NAT slot.
func (h *UserHandle) ReleaseUDPSession() {
	h.state.mu.Lock()
	if h.state.udpSessions > 0 {
		h.state.udpSessions--
	}
	h.state.mu.Unlock()
}

// HasSpeedLimit reports whether the user currently has a non-zero speed limit
// (used to choose user-space throttled copy vs zero-copy splice).
func (h *UserHandle) HasSpeedLimit() bool {
	return h.state.speedMbps.Load() > 0
}

// DrainTraffic atomically swaps out non-zero [upload, download] byte deltas per user ID.
func (m *Manager) DrainTraffic() map[int][2]int64 {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make(map[int][2]int64)
	for _, st := range m.users {
		u := st.upload.Swap(0)
		d := st.download.Swap(0)
		if u > 0 || d > 0 {
			out[st.id] = [2]int64{u, d}
		}
	}
	return out
}

// SnapshotAlive returns active user IP lists formatted as "<ip>_<nodeID>".
func (m *Manager) SnapshotAlive(nodeID int) (alive map[int][]string, onlineUsers int) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	alive = make(map[int][]string)
	for _, st := range m.users {
		st.mu.Lock()
		if len(st.ipCounts) > 0 {
			onlineUsers++
			ips := make([]string, 0, len(st.ipCounts))
			for ip := range st.ipCounts {
				ips = append(ips, fmt.Sprintf("%s_%d", ip, nodeID))
			}
			alive[st.id] = ips
		}
		st.mu.Unlock()
	}
	return alive, onlineUsers
}

// ActiveConnCount returns total open proxy connections on this node.
func (m *Manager) ActiveConnCount() int64 {
	return m.activeConns.Load()
}

// UserCount returns active user count on this node.
func (m *Manager) UserCount() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.users)
}

// CloseAll terminates all active connections on graceful shutdown.
func (m *Manager) CloseAll() {
	m.mu.RLock()
	states := make([]*userState, 0, len(m.users))
	for _, st := range m.users {
		states = append(states, st)
	}
	m.mu.RUnlock()

	for _, st := range states {
		st.mu.Lock()
		closers := make([]io.Closer, 0, len(st.conns))
		for c := range st.conns {
			closers = append(closers, c)
		}
		st.mu.Unlock()
		for _, c := range closers {
			_ = c.Close()
		}
	}
}

// UserHandle tracks a single active connection's accounting and cleanup.
type UserHandle struct {
	mgr    *Manager
	state  *userState
	closer io.Closer
	once   sync.Once
}

func (h *UserHandle) UserID() int    { return h.state.id }
func (h *UserHandle) UUID() string   { return h.state.uuid }

// RecordUpload accounts client->target bytes and enforces upload speed_limit.
func (h *UserHandle) RecordUpload(ctx context.Context, n int) error {
	if n <= 0 {
		return nil
	}
	h.state.upload.Add(int64(n))
	return h.state.waitLimit(ctx, h.state.upLim.Load(), n)
}

// RecordDownload accounts target->client bytes and enforces download speed_limit.
func (h *UserHandle) RecordDownload(ctx context.Context, n int) error {
	if n <= 0 {
		return nil
	}
	h.state.download.Add(int64(n))
	return h.state.waitLimit(ctx, h.state.downLim.Load(), n)
}

// AddUploadOnly records upload bytes without token-bucket wait (for splice fast path).
func (h *UserHandle) AddUploadOnly(n int64) {
	if n > 0 {
		h.state.upload.Add(n)
	}
}

// AddDownloadOnly records download bytes without token-bucket wait (for splice fast path).
func (h *UserHandle) AddDownloadOnly(n int64) {
	if n > 0 {
		h.state.download.Add(n)
	}
}

// Release unregisters the connection from the user's active IP table.
func (h *UserHandle) Release() {
	h.once.Do(func() {
		h.state.mu.Lock()
		if ip, ok := h.state.conns[h.closer]; ok {
			delete(h.state.conns, h.closer)
			if cnt := h.state.ipCounts[ip] - 1; cnt <= 0 {
				delete(h.state.ipCounts, ip)
			} else {
				h.state.ipCounts[ip] = cnt
			}
			h.mgr.activeConns.Add(-1)
		}
		h.state.mu.Unlock()
	})
}

// TrackedConn wraps a client-facing net.Conn so Read (upload) and Write (download)
// automatically account traffic and enforce per-user speed limits.
type TrackedConn struct {
	net.Conn
	handle *UserHandle
	ctx    context.Context
}

func NewTrackedConn(ctx context.Context, conn net.Conn, handle *UserHandle) *TrackedConn {
	return &TrackedConn{Conn: conn, handle: handle, ctx: ctx}
}

func (c *TrackedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		if wErr := c.handle.RecordUpload(c.ctx, n); wErr != nil {
			return n, wErr
		}
	}
	return n, err
}

func (c *TrackedConn) Write(p []byte) (int, error) {
	if len(p) > 0 {
		if wErr := c.handle.RecordDownload(c.ctx, len(p)); wErr != nil {
			return 0, wErr
		}
	}
	return c.Conn.Write(p)
}

// SetIdleDeadline refreshes read/write deadline cleanly.
func SetIdleDeadline(conn net.Conn, d time.Duration) {
	if d > 0 {
		_ = conn.SetDeadline(time.Now().Add(d))
	}
}

func normalizeIP(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err == nil {
		addr = host
	}
	if ip := net.ParseIP(addr); ip != nil {
		return ip.String()
	}
	return addr
}

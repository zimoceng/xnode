package limiter

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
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
	MaxConns              int           // process-wide (or node-wide if GlobalActiveConns==nil) hard cap; 0 = unlimited
	MaxConnsPerUser       int           // per-user hard connection cap; 0 = unlimited
	MaxUDPSessionsPerUser int           // per-user UDP NAT cap; 0 = unlimited
	GlobalActiveConns     *atomic.Int64 // optional shared counter across all nodes in the process
}

type connEntry struct {
	closer io.Closer
	ip     string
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
	evicted     bool                 // prevents SyncUsers vs RegisterConn zombie-connection race (P0-7)
	conns       map[uint64]connEntry // unique connID -> (closer, normalized client IP) (M-8)
	ipCounts    map[string]int       // normalized client IP -> active conn count
	udpSessions int
}

func newUserState(spec UserSpec) *userState {
	st := &userState{
		id:       spec.ID,
		uuid:     spec.UUID,
		conns:    make(map[uint64]connEntry, 4),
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

const defaultSelfAliveTTL = 3 * time.Minute

type selfAliveEntry struct {
	count      int       // latest confirmed local IP count
	reportedAt time.Time // when count was confirmed
	peakCount  int       // optional higher prior local IP count decaying on its own timestamp
	peakAt     time.Time // NEVER refreshed on lower count so peak expires cleanly after TTL
}

// Manager tracks per-node isolated user traffic, speed limits, device limits,
// hard connection caps, and instant eviction with zero zombie races and zero billing loss.
type Manager struct {
	opts        Options
	globalConns *atomic.Int64 // points to opts.GlobalActiveConns if set, else &localConns
	localConns  atomic.Int64
	nextConnID  atomic.Uint64

	mu           sync.RWMutex
	users        map[string]*userState  // uuid -> state
	remoteAlive  map[int]int            // uid -> global alive IP count from panel alivelist
	lastReported map[int]selfAliveEntry // uid -> per-user local IP count last confirmed pushed by THIS node
	selfAliveTTL time.Duration          // expire stale self-deduction so other nodes are not masked (#5)

	retiredMu      sync.Mutex
	retiredTraffic map[int][2]int64 // traffic salvaged from evicted/removed users (P1-2)
}

func (m *Manager) selfReportedLocked(uid int, now time.Time) int {
	entry, ok := m.lastReported[uid]
	if !ok {
		return 0
	}
	ttl := m.selfAliveTTL
	if ttl <= 0 {
		ttl = defaultSelfAliveTTL
	}
	eff := 0
	if entry.count > 0 && (entry.reportedAt.IsZero() || now.Sub(entry.reportedAt) <= ttl) {
		eff = entry.count
	}
	if entry.peakCount > eff && !entry.peakAt.IsZero() && now.Sub(entry.peakAt) <= ttl {
		eff = entry.peakCount
	}
	return eff
}

// MaxConns returns the configured hard global connection cap (0 = unlimited).
func (m *Manager) MaxConns() int {
	return m.opts.MaxConns
}

// NewManager creates an isolated per-node traffic & connection manager.
func NewManager(opts Options) *Manager {
	m := &Manager{
		opts:           opts,
		users:          make(map[string]*userState, 512),
		remoteAlive:    make(map[int]int),
		lastReported:   make(map[int]selfAliveEntry),
		retiredTraffic: make(map[int][2]int64),
	}
	if opts.GlobalActiveConns != nil {
		m.globalConns = opts.GlobalActiveConns
	} else {
		m.globalConns = &m.localConns
	}
	return m
}

func (m *Manager) reserveGlobalSlot() bool {
	limit := int64(m.opts.MaxConns)
	if limit <= 0 {
		m.globalConns.Add(1)
		if m.globalConns != &m.localConns {
			m.localConns.Add(1)
		}
		return true
	}
	for {
		cur := m.globalConns.Load()
		if cur >= limit {
			return false
		}
		if m.globalConns.CompareAndSwap(cur, cur+1) {
			if m.globalConns != &m.localConns {
				m.localConns.Add(1)
			}
			return true
		}
	}
}

func (m *Manager) releaseGlobalSlot() {
	m.globalConns.Add(-1)
	if m.globalConns != &m.localConns {
		m.localConns.Add(-1)
	}
}

func (m *Manager) salvageTraffic(st *userState) {
	u := st.upload.Swap(0)
	d := st.download.Swap(0)
	if u <= 0 && d <= 0 {
		return
	}
	m.retiredMu.Lock()
	prev := m.retiredTraffic[st.id]
	m.retiredTraffic[st.id] = [2]int64{prev[0] + u, prev[1] + d}
	m.retiredMu.Unlock()
}

// SyncUsers performs incremental atomic user table sync for this node.
// Existing valid users keep active connections uninterrupted; removed users are marked evicted
// under st.mu (eliminating P0-7 zombie race), salvaged for billing (P1-2), and evicted immediately.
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
		if existing.id != sp.ID {
			// Panel migration reassigned numeric user ID for the same UUID:
			// evict and salvage traffic under the old ID, then recreate state under the new ID!
			toEvict = append(toEvict, existing)
			m.users[uuid] = newUserState(sp)
			updated++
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

	// Mark evicted & snapshot closers under st.mu, then close outside all locks to avoid deadlock!
	for _, evicted := range toEvict {
		evicted.mu.Lock()
		evicted.evicted = true
		closers := make([]io.Closer, 0, len(evicted.conns))
		for _, entry := range evicted.conns {
			closers = append(closers, entry.closer)
		}
		evicted.mu.Unlock()

		for _, c := range closers {
			_ = c.Close()
		}
		m.salvageTraffic(evicted)
	}
	return added, removed, updated
}

// CheckDeviceLimit validates whether uuid is active and clientIP is within the user's cluster-wide
// device_limit WITHOUT reserving a connection slot (used for early QUIC/session admission, H-12).
func (m *Manager) CheckDeviceLimit(uuid, clientIP string) error {
	m.mu.RLock()
	st, ok := m.users[uuid]
	remoteCount := 0
	lastSelf := 0
	if ok {
		remoteCount = m.remoteAlive[st.id]
		lastSelf = m.selfReportedLocked(st.id, time.Now())
	}
	m.mu.RUnlock()
	if !ok {
		return ErrUserNotFound
	}
	ip := normalizeIP(clientIP)
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.evicted {
		return ErrUserNotFound
	}
	if !m.opts.EnforceDeviceLimit {
		return nil
	}
	limit := int(st.deviceLimit.Load())
	if limit <= 0 {
		return nil
	}
	if _, alreadyActiveOnIP := st.ipCounts[ip]; alreadyActiveOnIP {
		return nil
	}
	otherNodes := remoteCount - lastSelf
	if otherNodes < 0 {
		otherNodes = 0
	}
	effective := len(st.ipCounts) + otherNodes
	if effective >= limit {
		return fmt.Errorf("%w: active=%d limit=%d", ErrDeviceLimitExceeded, effective, limit)
	}
	return nil
}

// IsActive returns true if uuid is currently registered and not evicted on this node.
func (m *Manager) IsActive(uuid string) bool {
	m.mu.RLock()
	st, ok := m.users[uuid]
	m.mu.RUnlock()
	if !ok {
		return false
	}
	st.mu.Lock()
	ev := st.evicted
	st.mu.Unlock()
	return !ev
}

// UpdateRemoteAlive updates cluster-wide alive IP counts from UniProxy/alivelist.
// Accepts empty non-nil map cleanly so cluster count returning to 0 clears stale entries (P1-4),
// and explicitly retires per-user local self-deduction whenever the panel reports 0 (or clamps it
// down when cluster total drops below our old reported count, v1.1.7 P2-1).
func (m *Manager) UpdateRemoteAlive(alive map[int]int) {
	if alive == nil {
		return
	}
	m.mu.Lock()
	m.remoteAlive = alive
	for uid, entry := range m.lastReported {
		rem := alive[uid]
		if rem <= 0 {
			delete(m.lastReported, uid)
		} else {
			if entry.count > rem {
				entry.count = rem
			}
			if entry.peakCount > rem {
				entry.peakCount = rem
			}
			m.lastReported[uid] = entry
		}
	}
	m.mu.Unlock()
}

// RegisterConn attaches an active proxy stream/connection to uuid while atomically enforcing
// global max_conns (CAS), per-user max_conns_per_user, evicted guard (P0-7), and cluster-wide device_limit.
func (m *Manager) RegisterConn(uuid, clientIP string, closer io.Closer) (*UserHandle, error) {
	if closer == nil {
		return nil, errors.New("nil closer")
	}
	if !m.reserveGlobalSlot() {
		return nil, ErrGlobalConnLimit
	}

	m.mu.RLock()
	st, ok := m.users[uuid]
	remoteCount := 0
	lastSelf := 0
	if ok {
		remoteCount = m.remoteAlive[st.id]
		lastSelf = m.selfReportedLocked(st.id, time.Now())
	}
	m.mu.RUnlock()
	if !ok {
		m.releaseGlobalSlot()
		return nil, ErrUserNotFound
	}

	ip := normalizeIP(clientIP)
	st.mu.Lock()
	if st.evicted {
		st.mu.Unlock()
		m.releaseGlobalSlot()
		return nil, ErrUserNotFound
	}
	if m.opts.MaxConnsPerUser > 0 && len(st.conns) >= m.opts.MaxConnsPerUser {
		st.mu.Unlock()
		m.releaseGlobalSlot()
		return nil, ErrUserConnLimit
	}
	if m.opts.EnforceDeviceLimit {
		limit := int(st.deviceLimit.Load())
		if limit > 0 {
			_, alreadyActiveOnIP := st.ipCounts[ip]
			if !alreadyActiveOnIP {
				// Deduct this node's previously reported IP count from cluster total so switching
				// Wi-Fi -> 5G on the same node does not self-lock for 60-120s (P2-11).
				otherNodes := remoteCount - lastSelf
				if otherNodes < 0 {
					otherNodes = 0
				}
				effective := len(st.ipCounts) + otherNodes
				if effective >= limit {
					st.mu.Unlock()
					m.releaseGlobalSlot()
					return nil, fmt.Errorf("%w: active=%d limit=%d", ErrDeviceLimitExceeded, effective, limit)
				}
			}
		}
	}
	cid := m.nextConnID.Add(1)
	st.conns[cid] = connEntry{closer: closer, ip: ip}
	st.ipCounts[ip]++
	st.mu.Unlock()

	return &UserHandle{
		mgr:    m,
		state:  st,
		connID: cid,
	}, nil
}

// AcquireUDPSession reserves a UDP NAT slot under the per-user hard cap.
// Guarded by h.released under h.state.mu so concurrent Release() can never leak slots (M-8).
func (h *UserHandle) AcquireUDPSession() error {
	limit := h.mgr.opts.MaxUDPSessionsPerUser
	h.state.mu.Lock()
	defer h.state.mu.Unlock()
	if h.state.evicted || h.released {
		return ErrUserNotFound
	}
	if limit > 0 && h.state.udpSessions >= limit {
		return ErrUserUDPSessionLimit
	}
	h.state.udpSessions++
	h.udpHeld++
	return nil
}

// ReleaseUDPSession idempotently releases one UDP NAT slot previously acquired by THIS handle (P1-7, M-8).
func (h *UserHandle) ReleaseUDPSession() {
	h.state.mu.Lock()
	defer h.state.mu.Unlock()
	if h.udpHeld <= 0 {
		return
	}
	h.udpHeld--
	if h.state.udpSessions > 0 {
		h.state.udpSessions--
	}
}

// HasSpeedLimit reports whether the user currently has a non-zero speed limit.
func (h *UserHandle) HasSpeedLimit() bool {
	return h.state.speedMbps.Load() > 0
}

// DrainTraffic atomically swaps out non-zero [upload, download] byte deltas per user ID,
// including traffic salvaged from evicted/removed users (P1-2).
func (m *Manager) DrainTraffic() map[int][2]int64 {
	out := make(map[int][2]int64)

	m.mu.RLock()
	for _, st := range m.users {
		u := st.upload.Swap(0)
		d := st.download.Swap(0)
		if u > 0 || d > 0 {
			prev := out[st.id]
			out[st.id] = [2]int64{prev[0] + u, prev[1] + d}
		}
	}
	m.mu.RUnlock()

	m.retiredMu.Lock()
	for uid, td := range m.retiredTraffic {
		if td[0] > 0 || td[1] > 0 {
			prev := out[uid]
			out[uid] = [2]int64{prev[0] + td[0], prev[1] + td[1]}
		}
		delete(m.retiredTraffic, uid)
	}
	m.retiredMu.Unlock()

	return out
}

// SnapshotAlivePending returns active user IP lists formatted as "<ip>_<nodeID>" and
// the local per-user IP counts WITHOUT updating lastReportedIP yet. Callers MUST invoke
// ConfirmAliveReported(selfCounts) ONLY after the panel accepts /alive (M-8).
func (m *Manager) SnapshotAlivePending(nodeID int) (alive map[int][]string, selfCounts map[int]int, onlineUsers int) {
	m.mu.RLock()
	users := make([]*userState, 0, len(m.users))
	for _, st := range m.users {
		users = append(users, st)
	}
	m.mu.RUnlock()

	alive = make(map[int][]string)
	selfCounts = make(map[int]int)
	for _, st := range users {
		st.mu.Lock()
		if len(st.ipCounts) > 0 {
			onlineUsers++
			selfCounts[st.id] = len(st.ipCounts)
			ips := make([]string, 0, len(st.ipCounts))
			for ip := range st.ipCounts {
				ips = append(ips, fmt.Sprintf("%s_%d", ip, nodeID))
			}
			alive[st.id] = ips
		}
		st.mu.Unlock()
	}
	return alive, selfCounts, onlineUsers
}

// ConfirmAliveReported records per-user local IP counts after a successful /alive push so
// subsequent cluster device_limit checks deduct this node's own reported IPs accurately (M-8, #5).
// Because UniProxy /alive only carries currently-online users, omitting a recently-disconnected user
// while other users remain online does NOT wipe that user's prior self-deduction until either
// UpdateRemoteAlive observes cluster count dropping to 0 or selfAliveTTL expires (v1.1.7 P2-1).
func (m *Manager) ConfirmAliveReported(selfCounts map[int]int) {
	now := time.Now()
	ttl := m.selfAliveTTL
	if ttl <= 0 {
		ttl = defaultSelfAliveTTL
	}
	m.mu.Lock()
	for uid, entry := range m.lastReported {
		curFresh := entry.count > 0 && (entry.reportedAt.IsZero() || now.Sub(entry.reportedAt) <= ttl)
		pkFresh := entry.peakCount > 0 && !entry.peakAt.IsZero() && now.Sub(entry.peakAt) <= ttl
		if !curFresh && !pkFresh {
			delete(m.lastReported, uid)
			continue
		}
		if !pkFresh && entry.peakCount > 0 {
			entry.peakCount = 0
			entry.peakAt = time.Time{}
			m.lastReported[uid] = entry
		}
	}
	for uid, cnt := range selfCounts {
		if cnt <= 0 {
			continue
		}
		prev := m.lastReported[uid]
		next := selfAliveEntry{count: cnt, reportedAt: now}
		// Preserve a still-fresh higher prior count WITHOUT refreshing its peakAt timestamp so
		// multi-IP -> fewer-IP transitions gracefully bridge one panel refresh then expire after TTL.
		if prev.peakCount > cnt && !prev.peakAt.IsZero() && now.Sub(prev.peakAt) <= ttl {
			next.peakCount = prev.peakCount
			next.peakAt = prev.peakAt
		}
		if prev.count > cnt && prev.count > next.peakCount && !prev.reportedAt.IsZero() && now.Sub(prev.reportedAt) <= ttl {
			next.peakCount = prev.count
			next.peakAt = prev.reportedAt
		}
		m.lastReported[uid] = next
	}
	m.mu.Unlock()
}

// SnapshotAlive returns active user IP lists formatted as "<ip>_<nodeID>" and immediately
// records selfCounts (convenience helper for tests; production push loop uses SnapshotAlivePending + ConfirmAliveReported).
func (m *Manager) SnapshotAlive(nodeID int) (alive map[int][]string, onlineUsers int) {
	alive, selfCounts, onlineUsers := m.SnapshotAlivePending(nodeID)
	m.ConfirmAliveReported(selfCounts)
	return alive, onlineUsers
}

// ActiveConnCount returns total open proxy connections on this node.
func (m *Manager) ActiveConnCount() int64 {
	return m.localConns.Load()
}

// UserCount returns active user count on this node.
func (m *Manager) UserCount() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.users)
}

// CloseAll marks users evicted and terminates all active connections on graceful shutdown.
func (m *Manager) CloseAll() {
	m.mu.RLock()
	states := make([]*userState, 0, len(m.users))
	for _, st := range m.users {
		states = append(states, st)
	}
	m.mu.RUnlock()

	for _, st := range states {
		st.mu.Lock()
		st.evicted = true
		closers := make([]io.Closer, 0, len(st.conns))
		for _, entry := range st.conns {
			closers = append(closers, entry.closer)
		}
		st.mu.Unlock()
		for _, c := range closers {
			_ = c.Close()
		}
	}
}

// UserHandle tracks a single active connection's accounting, UDP slot ownership, and cleanup.
type UserHandle struct {
	mgr      *Manager
	state    *userState
	connID   uint64
	udpHeld  int  // guarded by state.mu (M-8)
	released bool // guarded by state.mu (M-8)
	once     sync.Once
}

func (h *UserHandle) UserID() int  { return h.state.id }
func (h *UserHandle) UUID() string { return h.state.uuid }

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

// WaitDownload enforces download speed_limit pacing WITHOUT accounting bytes yet,
// so protocols like Mieru UDP can call WaitDownload -> Write -> AddDownloadOnly matching TCP accounting.
func (h *UserHandle) WaitDownload(ctx context.Context, n int) error {
	if n <= 0 {
		return nil
	}
	return h.state.waitLimit(ctx, h.state.downLim.Load(), n)
}

// AddDownloadOnly records download bytes without token-bucket wait (for splice / post-write accounting).
func (h *UserHandle) AddDownloadOnly(n int64) {
	if n > 0 {
		h.state.download.Add(n)
	}
}

// Release unregisters the connection from the user's active IP table, atomically releases any
// unreleased UDP slots owned by this handle, and salvages final bytes if user was evicted (M-8).
func (h *UserHandle) Release() {
	h.once.Do(func() {
		h.state.mu.Lock()
		h.released = true
		if h.udpHeld > 0 {
			h.state.udpSessions -= h.udpHeld
			if h.state.udpSessions < 0 {
				h.state.udpSessions = 0
			}
			h.udpHeld = 0
		}
		evicted := h.state.evicted
		if entry, ok := h.state.conns[h.connID]; ok {
			delete(h.state.conns, h.connID)
			if cnt := h.state.ipCounts[entry.ip] - 1; cnt <= 0 {
				delete(h.state.ipCounts, entry.ip)
			} else {
				h.state.ipCounts[entry.ip] = cnt
			}
			h.mgr.releaseGlobalSlot()
		}
		h.state.mu.Unlock()

		if evicted {
			h.mgr.salvageTraffic(h.state)
		}
	})
}

// TrackedConn wraps a client-facing net.Conn so Read (upload) and Write (download)
// account actual bytes transferred and enforce per-user speed limits.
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
	if len(p) == 0 {
		return 0, nil
	}
	// Apply download rate limit pacing, then account ONLY actual bytes written (P2-11).
	if lim := c.handle.state.downLim.Load(); lim != nil {
		if wErr := c.handle.state.waitLimit(c.ctx, lim, len(p)); wErr != nil {
			return 0, wErr
		}
	}
	n, err := c.Conn.Write(p)
	if n > 0 {
		h := c.handle
		h.state.download.Add(int64(n))
	}
	return n, err
}

// SetIdleDeadline refreshes read/write deadline cleanly.
func SetIdleDeadline(conn net.Conn, d time.Duration) {
	if d > 0 {
		_ = conn.SetDeadline(time.Now().Add(d))
	}
}

// normalizeIP canonicalizes client IP addresses; IPv6 addresses are grouped by /64 prefix
// so IPv6 privacy extensions on a single device do not falsely trigger device_limit (P2-11).
func normalizeIP(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err == nil {
		addr = host
	}
	if a, err := netip.ParseAddr(addr); err == nil {
		a = a.Unmap().WithZone("")
		if a.Is6() {
			p64, pErr := a.Prefix(64)
			if pErr == nil {
				return p64.String()
			}
		}
		return a.String()
	}
	return addr
}

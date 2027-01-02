package limiter

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type stubCloser struct {
	closed atomic.Bool
}

func (s *stubCloser) Close() error {
	s.closed.Store(true)
	return nil
}

// P0-7: Concurrent SyncUsers eviction vs RegisterConn MUST NEVER leave an unkillable zombie connection!
func TestEvictedUserRaceNeverCreatesZombie(t *testing.T) {
	m := NewManager(Options{MaxConns: 1000, MaxConnsPerUser: 500})
	for iter := 0; iter < 100; iter++ {
		m.SyncUsers([]UserSpec{{ID: 1, UUID: "user-race"}})
		var wg sync.WaitGroup
		var registered []*stubCloser
		var mu sync.Mutex

		for g := 0; g < 8; g++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				cl := &stubCloser{}
				h, err := m.RegisterConn("user-race", "198.51.100.1:1234", cl)
				if err == nil {
					mu.Lock()
					registered = append(registered, cl)
					mu.Unlock()
					// Hold briefly then release if still alive
					time.Sleep(time.Millisecond)
					h.Release()
				}
			}()
		}
		// Evict concurrently
		m.SyncUsers(nil)
		wg.Wait()

		// Every single connection that succeeded before/during eviction MUST have been closed by SyncUsers!
		for idx, cl := range registered {
			if !cl.closed.Load() {
				t.Fatalf("iter %d: connection %d survived eviction (P0-7 zombie!)", iter, idx)
			}
		}
		if got := m.ActiveConnCount(); got != 0 {
			t.Fatalf("iter %d: leaked active conns: %d", iter, got)
		}
	}
}

// P1-2: Evicted user traffic MUST be salvaged into DrainTraffic() (both pre-eviction and late Release bytes).
func TestEvictedUserTrafficSalvaged(t *testing.T) {
	m := NewManager(Options{MaxConns: 100, MaxConnsPerUser: 10})
	m.SyncUsers([]UserSpec{{ID: 42, UUID: "u42"}})

	cl := &stubCloser{}
	h, err := m.RegisterConn("u42", "203.0.113.5:5555", cl)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.RecordUpload(context.Background(), 1234); err != nil {
		t.Fatal(err)
	}
	if err := h.RecordDownload(context.Background(), 5678); err != nil {
		t.Fatal(err)
	}

	// Evict user BEFORE DrainTraffic runs!
	m.SyncUsers(nil)
	if !cl.closed.Load() {
		t.Fatalf("expected connection to be closed on eviction")
	}
	// Simulate late final bytes recorded while goroutine unwinds before Release()
	h.AddUploadOnly(100)
	h.AddDownloadOnly(200)
	h.Release()

	drained := m.DrainTraffic()
	td, ok := drained[42]
	if !ok {
		t.Fatalf("evicted user 42 traffic was lost! drained=%+v", drained)
	}
	if td[0] != 1334 || td[1] != 5878 {
		t.Fatalf("expected salvaged traffic [1334 5878], got %+v", td)
	}
}

// P1-7: ReleaseUDPSession() MUST be idempotent and never underflow udpSessions!
func TestReleaseUDPSessionIdempotent(t *testing.T) {
	m := NewManager(Options{MaxConns: 100, MaxConnsPerUser: 10, MaxUDPSessionsPerUser: 1})
	m.SyncUsers([]UserSpec{{ID: 1, UUID: "u-udp"}})

	h1, err := m.RegisterConn("u-udp", "203.0.113.1:1000", &stubCloser{})
	if err != nil {
		t.Fatal(err)
	}
	defer h1.Release()

	if err := h1.AcquireUDPSession(); err != nil {
		t.Fatalf("first AcquireUDPSession failed: %v", err)
	}
	// Second acquire must fail (limit=1)
	if err := h1.AcquireUDPSession(); err == nil {
		t.Fatalf("expected second AcquireUDPSession to hit limit=1")
	}
	// Double release must NOT decrement counter below 0!
	h1.ReleaseUDPSession()
	h1.ReleaseUDPSession()
	h1.ReleaseUDPSession()

	// Now acquire once -> must succeed, second acquire MUST STILL fail (proving no underflow!)
	if err := h1.AcquireUDPSession(); err != nil {
		t.Fatalf("re-acquire failed: %v", err)
	}
	if err := h1.AcquireUDPSession(); err == nil {
		t.Fatalf("double ReleaseUDPSession underflowed udpSessions counter!")
	}
}

// P2-1: Shared GlobalActiveConns enforces process-wide max_conns across multiple node Managers!
func TestGlobalMaxConnsSharedAcrossNodes(t *testing.T) {
	var global atomic.Int64
	m1 := NewManager(Options{MaxConns: 2, MaxConnsPerUser: 10, GlobalActiveConns: &global})
	m2 := NewManager(Options{MaxConns: 2, MaxConnsPerUser: 10, GlobalActiveConns: &global})
	m1.SyncUsers([]UserSpec{{ID: 1, UUID: "u1"}})
	m2.SyncUsers([]UserSpec{{ID: 2, UUID: "u2"}})

	h1, err := m1.RegisterConn("u1", "198.51.100.1:1", &stubCloser{})
	if err != nil {
		t.Fatal(err)
	}
	defer h1.Release()

	h2, err := m2.RegisterConn("u2", "198.51.100.2:2", &stubCloser{})
	if err != nil {
		t.Fatal(err)
	}
	defer h2.Release()

	// Third connection across either node MUST fail global max_conns=2!
	if _, err := m1.RegisterConn("u1", "198.51.100.1:3", &stubCloser{}); err == nil {
		t.Fatalf("expected 3rd connection to fail global max_conns=2")
	}
	if global.Load() != 2 {
		t.Fatalf("expected global counter=2, got %d", global.Load())
	}
}

// P2-11: IPv6 /64 prefix grouping + self-deduction prevents false device_limit lockout.
func TestDeviceLimitIPv6Prefix64AndSelfDeduction(t *testing.T) {
	m := NewManager(Options{EnforceDeviceLimit: true, MaxConns: 100, MaxConnsPerUser: 10})
	m.SyncUsers([]UserSpec{{ID: 7, UUID: "u7", DeviceLimit: 1}})

	// Two different temporary IPv6 addresses in the SAME /64 count as 1 device!
	h1, err := m.RegisterConn("u7", "[2001:db8:abcd:1234::1]:1111", &stubCloser{})
	if err != nil {
		t.Fatalf("first IPv6 conn failed: %v", err)
	}
	h2, err := m.RegisterConn("u7", "[2001:db8:abcd:1234::beef]:2222", &stubCloser{})
	if err != nil {
		t.Fatalf("same /64 temporary IPv6 should share 1 device slot: %v", err)
	}
	// Different /64 must be rejected under device_limit=1
	if _, err := m.RegisterConn("u7", "[2001:db8:abcd:9999::1]:3333", &stubCloser{}); err == nil {
		t.Fatalf("expected different IPv6 /64 to hit device_limit=1")
	}

	// Snapshot reports 1 local IP to panel, panel echoes back remoteAlive[7]=1 (self-reported).
	_, _ = m.SnapshotAlive(1)
	m.UpdateRemoteAlive(map[int]int{7: 1})

	// User disconnects Wi-Fi and switches to 5G (new IP) -> self-deduction means 0 other nodes active -> allowed!
	h1.Release()
	h2.Release()
	h3, err := m.RegisterConn("u7", "198.51.100.99:4444", &stubCloser{})
	if err != nil {
		t.Fatalf("expected Wi-Fi->5G handoff to succeed with self-deduction, got: %v", err)
	}
	h3.Release()
	_ = net.IPv4zero
}

// M-8 & H-12: Release vs AcquireUDPSession race safety, duplicate closer safety, Pending alive confirmation, and CheckDeviceLimit!
func TestM8AndH12_ReleaseUDPRacePendingAliveAndCheckDeviceLimit(t *testing.T) {
	m := NewManager(Options{
		EnforceDeviceLimit:    true,
		MaxConns:              100,
		MaxConnsPerUser:       10,
		MaxUDPSessionsPerUser: 2,
	})
	m.SyncUsers([]UserSpec{{ID: 9, UUID: "u9", DeviceLimit: 1}})

	// 1. Concurrent AcquireUDPSession + Release MUST NEVER leak udpSessions!
	for iter := 0; iter < 50; iter++ {
		h, err := m.RegisterConn("u9", "198.51.100.1:1000", &stubCloser{})
		if err != nil {
			t.Fatalf("iter %d RegisterConn: %v", iter, err)
		}
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_ = h.AcquireUDPSession()
		}()
		go func() {
			defer wg.Done()
			h.Release()
		}()
		wg.Wait()
	}
	// After all handles released, a fresh handle MUST be able to acquire BOTH UDP slots!
	hCheck, err := m.RegisterConn("u9", "198.51.100.1:1000", &stubCloser{})
	if err != nil {
		t.Fatal(err)
	}
	if err := hCheck.AcquireUDPSession(); err != nil {
		t.Fatalf("M-8 REGRESSION: leaked UDP slot 1 after Release race: %v", err)
	}
	if err := hCheck.AcquireUDPSession(); err != nil {
		t.Fatalf("M-8 REGRESSION: leaked UDP slot 2 after Release race: %v", err)
	}

	// 2. H-12 CheckDeviceLimit rejects 2nd IP while 1st IP is active!
	if err := m.CheckDeviceLimit("u9", "198.51.100.2:2000"); err == nil {
		t.Fatalf("H-12: expected CheckDeviceLimit to reject 2nd IP under device_limit=1")
	}
	if err := m.CheckDeviceLimit("u9", "198.51.100.1:9999"); err != nil {
		t.Fatalf("H-12: expected CheckDeviceLimit to allow same IP, got %v", err)
	}

	// 3. M-8 SnapshotAlivePending MUST NOT overwrite lastReportedIP until ConfirmAliveReported is called!
	_, selfCounts, online := m.SnapshotAlivePending(1)
	if online != 1 || selfCounts[9] != 1 {
		t.Fatalf("unexpected pending alive snapshot: online=%d counts=%+v", online, selfCounts)
	}
	m.UpdateRemoteAlive(map[int]int{9: 1})
	hCheck.Release()
	// Because ConfirmAliveReported was NOT called (simulating /alive 500 failure), remoteAlive[9]=1 is treated
	// as another node -> new IP blocked until confirmed; once confirmed, self-deduction allows handoff!
	if err := m.CheckDeviceLimit("u9", "198.51.100.50:5000"); err == nil {
		t.Fatalf("M-8: unconfirmed SnapshotAlivePending should not have overwritten lastReportedIP")
	}
	m.ConfirmAliveReported(selfCounts)
	if err := m.CheckDeviceLimit("u9", "198.51.100.50:5000"); err != nil {
		t.Fatalf("M-8: after ConfirmAliveReported, self-deduction should allow IP handoff, got %v", err)
	}
}

// Panel UUID->UserID migration MUST salvage old ID traffic and bill new sessions to the new ID;
// WaitDownload + AddDownloadOnly separates pacing from post-write accounting.
func TestUUIDUserIDMigrationAndWaitDownload(t *testing.T) {
	m := NewManager(Options{MaxConns: 100, MaxConnsPerUser: 10})
	m.SyncUsers([]UserSpec{{ID: 10, UUID: "mig-uuid"}})

	oldCloser := &stubCloser{}
	hOld, err := m.RegisterConn("mig-uuid", "198.51.100.1:1001", oldCloser)
	if err != nil {
		t.Fatal(err)
	}
	hOld.AddUploadOnly(500)
	hOld.AddDownloadOnly(700)

	// Reassign same UUID from user ID 10 -> 20
	added, removed, updated := m.SyncUsers([]UserSpec{{ID: 20, UUID: "mig-uuid"}})
	if added != 0 || removed != 0 || updated != 1 {
		t.Fatalf("expected updated=1 on UUID ID migration, got added=%d removed=%d updated=%d", added, removed, updated)
	}
	hOld.Release()

	hNew, err := m.RegisterConn("mig-uuid", "198.51.100.1:1002", &stubCloser{})
	if err != nil {
		t.Fatal(err)
	}
	if hNew.UserID() != 20 {
		t.Fatalf("expected migrated UserID=20, got %d", hNew.UserID())
	}
	if err := hNew.WaitDownload(context.Background(), 200); err != nil {
		t.Fatal(err)
	}
	// Verify WaitDownload alone did NOT bill bytes yet!
	if drained := m.DrainTraffic(); drained[20] != ([2]int64{}) {
		t.Fatalf("WaitDownload must not account bytes before write: got %+v", drained[20])
	} else if drained[10] != ([2]int64{500, 700}) {
		t.Fatalf("expected salvaged old ID 10 traffic {500,700}, got %+v", drained[10])
	}
	hNew.AddUploadOnly(100)
	hNew.AddDownloadOnly(200)
	hNew.Release()

	if drained := m.DrainTraffic(); drained[20] != ([2]int64{100, 200}) {
		t.Fatalf("expected new ID 20 traffic {100,200}, got %+v", drained)
	}
}

// #5: Stale self-reported alive count MUST expire after selfAliveTTL so another node genuinely
// occupying the device slot is NOT indefinitely masked!
func Test05_SelfAliveDeductionExpiresAfterTTL(t *testing.T) {
	m := NewManager(Options{EnforceDeviceLimit: true, MaxConns: 100, MaxConnsPerUser: 10})
	m.selfAliveTTL = 50 * time.Millisecond
	m.SyncUsers([]UserSpec{{ID: 42, UUID: "u42", DeviceLimit: 1}})

	m.ConfirmAliveReported(map[int]int{42: 1})
	m.UpdateRemoteAlive(map[int]int{42: 1})

	// Immediately after reporting, self-deduction allows same-node IP switch.
	if err := m.CheckDeviceLimit("u42", "198.51.100.2:1000"); err != nil {
		t.Fatalf("expected handoff within selfAliveTTL, got: %v", err)
	}

	// After selfAliveTTL elapses, remoteAlive=1 reflects another node -> MUST reject!
	time.Sleep(80 * time.Millisecond)
	if err := m.CheckDeviceLimit("u42", "198.51.100.2:1000"); err == nil {
		t.Fatalf("#5 REGRESSION: stale self-deduction masked another node past selfAliveTTL!")
	}
}

// v1.1.7 review P2: dropping from 2 local IPs to 1 local IP while continuing periodic /alive
// pushes MUST let the old peak=2 expire after selfAliveTTL rather than refreshing it forever!
func TestSelfAlivePeakDecaysOnLowerCount(t *testing.T) {
	m := NewManager(Options{EnforceDeviceLimit: true, MaxConns: 100, MaxConnsPerUser: 10})
	m.selfAliveTTL = 80 * time.Millisecond
	m.SyncUsers([]UserSpec{{ID: 42, UUID: "u42", DeviceLimit: 2}})

	h1, err := m.RegisterConn("u42", "198.51.100.1:1000", &stubCloser{})
	if err != nil {
		t.Fatal(err)
	}
	defer h1.Release()

	// Previously had 2 local IPs on this node, then dropped to 1 local IP + 1 IP on Node B (remote=2).
	m.ConfirmAliveReported(map[int]int{42: 2})
	m.UpdateRemoteAlive(map[int]int{42: 2})

	time.Sleep(45 * time.Millisecond)
	// Periodic push reports only 1 local IP; peak=2 still graces briefly without extending peakAt.
	m.ConfirmAliveReported(map[int]int{42: 1})
	time.Sleep(55 * time.Millisecond)
	// Total elapsed > 80ms since peak=2 -> peak MUST have decayed to 1, so Node B's 1 slot is visible!
	m.ConfirmAliveReported(map[int]int{42: 1})
	if err := m.CheckDeviceLimit("u42", "198.51.100.9:2000"); err == nil {
		t.Fatalf("stale peak=2 did not decay after TTL, masking Node B's active device!")
	}
}

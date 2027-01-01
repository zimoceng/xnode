package outbound

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"xiaov2b-node/internal/audit"
	"xiaov2b-node/internal/dns"
	"xiaov2b-node/internal/limiter"
)

var (
	ErrBlockedBySSRF  = errors.New("destination blocked by SSRF private IP policy")
	ErrBlockedByAudit = errors.New("destination blocked by domain audit policy")
	ErrBlockedByBT    = errors.New("traffic blocked by BitTorrent policy")
)

const (
	defaultCopyBufSize = 32 * 1024
	spliceChunkBytes   = 128 * 1024
)

var copyBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, defaultCopyBufSize)
		return &b
	},
}

// Dialer performs policy-checked outbound dialing (literal SSRF -> domain audit -> chain/DNS unlock -> post-DNS SSRF -> dial).
type Dialer struct {
	DNS         *dns.Router
	IPFilter    *audit.IPFilter
	AuditDomain *audit.DomainMatcher // global config audit block rules
	panelAudit  atomic.Pointer[audit.DomainMatcher]
	Chain       *ChainRouter // optional SOCKS5 chain outbounds
	BlockBT     bool
	Sniff       bool
	DialTimeout time.Duration
}

// SetPanelAuditDomain atomically updates panel-pushed block routes without overwriting global AuditDomain.
func (d *Dialer) SetPanelAuditDomain(m *audit.DomainMatcher) {
	d.panelAudit.Store(m)
}

// CheckDomain returns ErrBlockedByAudit if domain matches global config OR panel-pushed audit block rules.
func (d *Dialer) CheckDomain(host string) error {
	if host == "" || net.ParseIP(host) != nil {
		return nil
	}
	if d.AuditDomain != nil && d.AuditDomain.Match(host) > 0 {
		return fmt.Errorf("%w: %s", ErrBlockedByAudit, host)
	}
	if pm := d.panelAudit.Load(); pm != nil && pm.Match(host) > 0 {
		return fmt.Errorf("%w: %s", ErrBlockedByAudit, host)
	}
	return nil
}

// InspectFirstPayload checks a reassembled initial payload chunk for plaintext BT and SNI/HTTP Host audit rules.
func (d *Dialer) InspectFirstPayload(data []byte) error {
	if len(data) == 0 {
		return nil
	}
	if d.BlockBT && audit.IsPlaintextBT(data) {
		return ErrBlockedByBT
	}
	if d.Sniff {
		if sniffed, _ := audit.SniffHost(data); sniffed != "" {
			if err := d.CheckDomain(sniffed); err != nil {
				return err
			}
		}
	}
	return nil
}

// DialTCP enforces literal SSRF, domain audit, optional SOCKS5 chain (with pre-DNS SSRF check when BlockPrivate is on),
// DNS unlock resolution, and post-DNS SSRF before dialing TCP (P0-8).
func (d *Dialer) DialTCP(ctx context.Context, host string, port int) (net.Conn, error) {
	if port <= 0 || port > 65535 {
		return nil, fmt.Errorf("invalid destination port %d", port)
	}

	// 1. Always reject literal private/bogon/zone-scoped IPs BEFORE chain matching (P0-8).
	if d.IPFilter != nil {
		if isLit, blocked := d.IPFilter.IsBlockedLiteralHost(host); isLit {
			if blocked {
				return nil, fmt.Errorf("%w: %s", ErrBlockedBySSRF, host)
			}
		}
	}

	if err := d.CheckDomain(host); err != nil {
		return nil, err
	}

	// 2. Optional SOCKS5 chain outbound for matched non-IP domains (Fail-Closed SSRF check, H-9!)
	if d.Chain != nil && host != "" {
		if ob := d.Chain.Match(host); ob != nil {
			if d.IPFilter != nil && d.IPFilter.BlockPrivate {
				if d.IPFilter.IsBlockedInternalHostname(host) {
					return nil, fmt.Errorf("%w: internal hostname %s blocked on chain outbound", ErrBlockedBySSRF, host)
				}
				if d.DNS == nil {
					return nil, fmt.Errorf("%w: cannot verify chain target %s without DNS", ErrBlockedBySSRF, host)
				}
				// Dual-stack full resolution prevents a domain with public A + private AAAA (::1) from bypassing BlockPrivate (M-8)!
				ips, rErr := d.DNS.ResolveAllDualStack(ctx, host)
				if rErr != nil {
					return nil, fmt.Errorf("%w: chain target %s pre-resolution failed (fail-closed): %v", ErrBlockedBySSRF, host, rErr)
				}
				for _, ip := range ips {
					if d.IPFilter.IsBlocked(ip) {
						return nil, fmt.Errorf("%w: chain target %s resolved to blocked IP", ErrBlockedBySSRF, host)
					}
				}
			}
			return dialSOCKS5TCP(ctx, ob, host, port, d.DialTimeout)
		}
	}

	dstIP, err := d.ResolveAndCheckIP(ctx, host)
	if err != nil {
		return nil, err
	}

	timeout := d.DialTimeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	nd := net.Dialer{
		Timeout:   timeout,
		KeepAlive: 30 * time.Second,
	}
	conn, err := nd.DialContext(dialCtx, "tcp", net.JoinHostPort(dstIP.String(), strconv.Itoa(port)))
	if err != nil {
		return nil, err
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	return conn, nil
}

// ResolveAndCheckIP resolves host (honoring DNS unlock rules) and enforces post-DNS SSRF protection.
func (d *Dialer) ResolveAndCheckIP(ctx context.Context, host string) (net.IP, error) {
	if d.IPFilter != nil {
		if isLit, blocked := d.IPFilter.IsBlockedLiteralHost(host); isLit {
			if blocked {
				return nil, fmt.Errorf("%w: %s", ErrBlockedBySSRF, host)
			}
		}
	}

	var ip net.IP
	if parsed := net.ParseIP(host); parsed != nil {
		ip = parsed
	} else {
		if err := d.CheckDomain(host); err != nil {
			return nil, err
		}
		if d.DNS == nil {
			return nil, errors.New("dns router not configured")
		}
		resolved, err := d.DNS.ResolveOne(ctx, host)
		if err != nil {
			return nil, err
		}
		ip = resolved
	}
	if d.IPFilter != nil && d.IPFilter.IsBlocked(ip) {
		return nil, fmt.Errorf("%w: %s (%s)", ErrBlockedBySSRF, host, ip.String())
	}
	return ip, nil
}

// CopyBidiTCP relays traffic bidirectionally using bounded 32KB pooled buffers,
// reassembling the initial payload up to 8KB to defeat 1-byte fragmentation bypasses on BT/SNI sniffing (P0-9).
// Only performs TCP half-close on genuine io.EOF; on eviction/close/write errors immediately closes BOTH
// sides so targetConn never leaks for TCPIdleTimeout (H-10)!
func (d *Dialer) CopyBidiTCP(ctx context.Context, clientConn, targetConn net.Conn, handle *limiter.UserHandle, idleTimeout time.Duration) {
	tracked := limiter.NewTrackedConn(ctx, clientConn, handle)
	var abortOnce sync.Once
	abortBoth := func() {
		abortOnce.Do(func() {
			_ = clientConn.Close()
			_ = targetConn.Close()
		})
	}
	var lastActivity atomic.Int64
	lastActivity.Store(time.Now().UnixNano())
	touchActivity := func() {
		lastActivity.Store(time.Now().UnixNano())
	}
	nextReadDeadline := func() time.Time {
		rem := idleTimeout - time.Since(time.Unix(0, lastActivity.Load()))
		if rem < 50*time.Millisecond {
			rem = 50 * time.Millisecond
		}
		if rem > idleTimeout {
			rem = idleTimeout
		}
		return time.Now().Add(rem)
	}
	isTimeoutWhilePeerActive := func(err error) bool {
		if idleTimeout <= 0 || err == nil {
			return false
		}
		var ne net.Error
		if !errors.As(err, &ne) || !ne.Timeout() {
			return false
		}
		return time.Since(time.Unix(0, lastActivity.Load())) < idleTimeout
	}

	var wg sync.WaitGroup
	wg.Add(2)

	// Client -> Target (upload; reassembles initial header for BT/SNI sniffing if enabled)
	go func() {
		defer wg.Done()

		if d.BlockBT || d.Sniff {
			for {
				if idleTimeout > 0 {
					_ = clientConn.SetReadDeadline(nextReadDeadline())
				}
				firstChunk, rErr := audit.ReadSniffBuffer(tracked)
				if len(firstChunk) > 0 {
					touchActivity()
					if d.InspectFirstPayload(firstChunk) != nil {
						abortBoth()
						return
					}
					if idleTimeout > 0 {
						_ = targetConn.SetWriteDeadline(time.Now().Add(idleTimeout))
					}
					if _, wErr := targetConn.Write(firstChunk); wErr != nil {
						abortBoth()
						return
					}
				}
				if rErr != nil {
					if len(firstChunk) == 0 && isTimeoutWhilePeerActive(rErr) {
						continue
					}
					if errors.Is(rErr, io.EOF) {
						halfCloseWrite(targetConn)
					} else {
						abortBoth()
					}
					return
				}
				break
			}
		}

		bufPtr := copyBufPool.Get().(*[]byte)
		defer copyBufPool.Put(bufPtr)
		buf := *bufPtr

		for {
			if idleTimeout > 0 {
				_ = clientConn.SetReadDeadline(nextReadDeadline())
			}
			nr, rErr := tracked.Read(buf)
			if nr > 0 {
				touchActivity()
				if idleTimeout > 0 {
					_ = targetConn.SetWriteDeadline(time.Now().Add(idleTimeout))
				}
				if _, wErr := targetConn.Write(buf[:nr]); wErr != nil {
					abortBoth()
					return
				}
			}
			if rErr != nil {
				if isTimeoutWhilePeerActive(rErr) {
					continue
				}
				if errors.Is(rErr, io.EOF) {
					halfCloseWrite(targetConn)
				} else {
					abortBoth()
				}
				return
			}
		}
	}()

	// Target -> Client (download)
	go func() {
		defer wg.Done()
		bufPtr := copyBufPool.Get().(*[]byte)
		defer copyBufPool.Put(bufPtr)
		buf := *bufPtr

		for {
			if idleTimeout > 0 {
				_ = targetConn.SetReadDeadline(nextReadDeadline())
			}
			nr, rErr := targetConn.Read(buf)
			if nr > 0 {
				touchActivity()
				if idleTimeout > 0 {
					_ = clientConn.SetWriteDeadline(time.Now().Add(idleTimeout))
				}
				if _, wErr := tracked.Write(buf[:nr]); wErr != nil {
					abortBoth()
					return
				}
			}
			if rErr != nil {
				if isTimeoutWhilePeerActive(rErr) {
					continue
				}
				if errors.Is(rErr, io.EOF) {
					halfCloseWrite(clientConn)
				} else {
					abortBoth()
				}
				return
			}
		}
	}()

	wg.Wait()
}

// SpliceBidiTCP performs chunked io.CopyN between two raw *net.TCPConn endpoints so Linux
// transparently executes kernel splice(2) zero-copy while still reporting real-time accounting.
func SpliceBidiTCP(clientRaw, targetRaw net.Conn, handle *limiter.UserHandle) {
	var wg sync.WaitGroup
	wg.Add(2)

	copyChunked := func(dst, src net.Conn, addFn func(int64)) {
		defer wg.Done()
		for {
			n, err := io.CopyN(dst, src, spliceChunkBytes)
			if n > 0 {
				addFn(n)
			}
			if err != nil {
				break
			}
		}
		halfCloseWrite(dst)
	}

	go copyChunked(targetRaw, clientRaw, handle.AddUploadOnly)
	go copyChunked(clientRaw, targetRaw, handle.AddDownloadOnly)
	wg.Wait()
}

func halfCloseWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	} else {
		_ = c.SetReadDeadline(time.Now())
	}
}

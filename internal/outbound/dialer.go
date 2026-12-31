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

	// 2. Optional SOCKS5 chain outbound for matched non-IP domains
	if d.Chain != nil && host != "" {
		if ob := d.Chain.Match(host); ob != nil {
			// Guard against attacker domain resolving to residential SOCKS5 LAN / cloud metadata (P0-8):
			// when BlockPrivate is enabled and local DNS is available, verify resolved IP is non-private.
			if d.IPFilter != nil && d.IPFilter.BlockPrivate && d.DNS != nil {
				if ip, rErr := d.DNS.ResolveOne(ctx, host); rErr == nil && d.IPFilter.IsBlocked(ip) {
					return nil, fmt.Errorf("%w: chain target %s resolved to blocked IP", ErrBlockedBySSRF, host)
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
func (d *Dialer) CopyBidiTCP(ctx context.Context, clientConn, targetConn net.Conn, handle *limiter.UserHandle, idleTimeout time.Duration) {
	tracked := limiter.NewTrackedConn(ctx, clientConn, handle)
	var wg sync.WaitGroup
	wg.Add(2)

	// Client -> Target (upload; reassembles initial header for BT/SNI sniffing if enabled)
	go func() {
		defer wg.Done()

		if d.BlockBT || d.Sniff {
			if idleTimeout > 0 {
				_ = clientConn.SetReadDeadline(time.Now().Add(idleTimeout))
			}
			firstChunk, rErr := audit.ReadSniffBuffer(tracked)
			if len(firstChunk) > 0 {
				if d.InspectFirstPayload(firstChunk) != nil {
					_ = targetConn.Close()
					_ = clientConn.Close()
					return
				}
				if idleTimeout > 0 {
					_ = targetConn.SetWriteDeadline(time.Now().Add(idleTimeout))
				}
				if _, wErr := targetConn.Write(firstChunk); wErr != nil {
					halfCloseWrite(targetConn)
					return
				}
			}
			if rErr != nil {
				halfCloseWrite(targetConn)
				return
			}
		}

		bufPtr := copyBufPool.Get().(*[]byte)
		defer copyBufPool.Put(bufPtr)
		buf := *bufPtr

		for {
			if idleTimeout > 0 {
				_ = clientConn.SetReadDeadline(time.Now().Add(idleTimeout))
			}
			nr, rErr := tracked.Read(buf)
			if nr > 0 {
				if idleTimeout > 0 {
					_ = targetConn.SetWriteDeadline(time.Now().Add(idleTimeout))
				}
				if _, wErr := targetConn.Write(buf[:nr]); wErr != nil {
					break
				}
			}
			if rErr != nil {
				break
			}
		}
		halfCloseWrite(targetConn)
	}()

	// Target -> Client (download)
	go func() {
		defer wg.Done()
		bufPtr := copyBufPool.Get().(*[]byte)
		defer copyBufPool.Put(bufPtr)
		buf := *bufPtr

		for {
			if idleTimeout > 0 {
				_ = targetConn.SetReadDeadline(time.Now().Add(idleTimeout))
			}
			nr, rErr := targetConn.Read(buf)
			if nr > 0 {
				if idleTimeout > 0 {
					_ = clientConn.SetWriteDeadline(time.Now().Add(idleTimeout))
				}
				if _, wErr := tracked.Write(buf[:nr]); wErr != nil {
					break
				}
			}
			if rErr != nil {
				break
			}
		}
		halfCloseWrite(clientConn)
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

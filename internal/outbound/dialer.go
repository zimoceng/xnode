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

// Dialer performs policy-checked outbound dialing (domain audit -> chain/DNS unlock -> post-DNS SSRF -> dial).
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

// DialTCP resolves host via chain or DNS unlock router, enforces post-DNS SSRF & domain audit, and dials TCP.
func (d *Dialer) DialTCP(ctx context.Context, host string, port int) (net.Conn, error) {
	if port <= 0 || port > 65535 {
		return nil, fmt.Errorf("invalid destination port %d", port)
	}
	if err := d.CheckDomain(host); err != nil {
		return nil, err
	}

	// Optional SOCKS5 chain outbound for matched domains (e.g. residential streaming egress)
	if d.Chain != nil && host != "" {
		if ob := d.Chain.Match(host); ob != nil {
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
// enforcing optional first-packet plaintext BT blocking and idle timeout.
func (d *Dialer) CopyBidiTCP(ctx context.Context, clientConn, targetConn net.Conn, handle *limiter.UserHandle, idleTimeout time.Duration) {
	tracked := limiter.NewTrackedConn(ctx, clientConn, handle)
	var wg sync.WaitGroup
	wg.Add(2)

	// Client -> Target (upload; checks first packet for plaintext BT if enabled)
	go func() {
		defer wg.Done()
		bufPtr := copyBufPool.Get().(*[]byte)
		defer copyBufPool.Put(bufPtr)
		buf := *bufPtr

		first := true
		for {
			if idleTimeout > 0 {
				_ = clientConn.SetReadDeadline(time.Now().Add(idleTimeout))
			}
			nr, rErr := tracked.Read(buf)
			if nr > 0 {
				if first {
					if d.BlockBT && audit.IsPlaintextBT(buf[:nr]) {
						_ = targetConn.Close()
						_ = clientConn.Close()
						return
					}
					if d.Sniff {
						if sniffed, _ := audit.SniffHost(buf[:nr]); sniffed != "" {
							if d.CheckDomain(sniffed) != nil {
								_ = targetConn.Close()
								_ = clientConn.Close()
								return
							}
						}
					}
					first = false
				}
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
// transparently executes kernel splice(2) zero-copy while still reporting real-time accounting
// every 2 MiB. Only call this when handle.HasSpeedLimit() == false and both conns are raw TCP!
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

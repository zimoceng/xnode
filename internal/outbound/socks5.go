package outbound

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"time"

	"xiaov2b-node/internal/audit"
	"xiaov2b-node/internal/config"
)

// ChainRouter optionally routes matched domains through named external SOCKS5 proxies
// (e.g. residential IP chain unlock).
type ChainRouter struct {
	outbounds []config.OutboundConfig
	matcher   *audit.DomainMatcher
}

func NewChainRouter(cfgs []config.OutboundConfig, logger *slog.Logger) (*ChainRouter, error) {
	if len(cfgs) == 0 {
		return nil, nil
	}
	specs := make([]audit.RuleSpec, 0, len(cfgs))
	for i, ob := range cfgs {
		if !strings.EqualFold(strings.TrimSpace(ob.Type), "socks5") {
			return nil, fmt.Errorf("outbounds[%d]: unsupported type %q (only socks5 supported)", i, ob.Type)
		}
		if strings.TrimSpace(ob.Address) == "" {
			return nil, fmt.Errorf("outbounds[%d]: address is required", i)
		}
		specs = append(specs, audit.RuleSpec{
			GroupID:  i + 1,
			Name:     ob.Name,
			Domains:  ob.Domains,
			Suffixes: ob.DomainSuffix,
			Keywords: ob.DomainKeyword,
			Files:    ob.RuleFiles,
		})
	}
	m, err := audit.NewDomainMatcher(specs, logger)
	if err != nil {
		return nil, err
	}
	return &ChainRouter{outbounds: cfgs, matcher: m}, nil
}

// Match returns the matching SOCKS5 outbound config for a non-IP domain host, if any.
// Literal IP addresses never match domain chain rules (preventing IP-literal SSRF bypass, P0-8).
func (r *ChainRouter) Match(host string) *config.OutboundConfig {
	if r == nil || r.matcher == nil {
		return nil
	}
	h := strings.TrimPrefix(strings.TrimSuffix(strings.TrimSpace(host), "]"), "[")
	if h == "" || net.ParseIP(h) != nil || strings.ContainsRune(h, '%') {
		return nil
	}
	gid := r.matcher.Match(h)
	if gid <= 0 || gid > len(r.outbounds) {
		return nil
	}
	return &r.outbounds[gid-1]
}

// dialSOCKS5TCP performs a lightweight RFC 1928 (+ RFC 1929 user/pass) SOCKS5 TCP CONNECT.
func dialSOCKS5TCP(ctx context.Context, ob *config.OutboundConfig, dstHost string, dstPort int, timeout time.Duration) (net.Conn, error) {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	d := net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", ob.Address)
	if err != nil {
		return nil, fmt.Errorf("socks5 dial %s: %w", ob.Address, err)
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))

	useAuth := ob.Username != "" || ob.Password != ""
	if useAuth {
		_, err = conn.Write([]byte{0x05, 0x02, 0x00, 0x02})
	} else {
		_, err = conn.Write([]byte{0x05, 0x01, 0x00})
	}
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	var methodResp [2]byte
	if _, err := io.ReadFull(conn, methodResp[:]); err != nil || methodResp[0] != 0x05 {
		_ = conn.Close()
		return nil, errors.New("socks5 invalid method response")
	}
	switch methodResp[1] {
	case 0x00:
		// no auth
	case 0x02:
		if !useAuth {
			_ = conn.Close()
			return nil, errors.New("socks5 server requires username/password")
		}
		u, p := ob.Username, ob.Password
		if len(u) > 255 || len(p) > 255 {
			_ = conn.Close()
			return nil, errors.New("socks5 credentials too long")
		}
		authReq := make([]byte, 0, 3+len(u)+len(p))
		authReq = append(authReq, 0x01, byte(len(u)))
		authReq = append(authReq, u...)
		authReq = append(authReq, byte(len(p)))
		authReq = append(authReq, p...)
		if _, err := conn.Write(authReq); err != nil {
			_ = conn.Close()
			return nil, err
		}
		var authResp [2]byte
		if _, err := io.ReadFull(conn, authResp[:]); err != nil || authResp[1] != 0x00 {
			_ = conn.Close()
			return nil, errors.New("socks5 authentication failed")
		}
	default:
		_ = conn.Close()
		return nil, fmt.Errorf("socks5 unsupported auth method 0x%02x", methodResp[1])
	}

	// Build CONNECT request (pass domain name to remote SOCKS5 so remote side resolves it!)
	req := make([]byte, 0, 10+len(dstHost))
	req = append(req, 0x05, 0x01, 0x00)
	if ip := net.ParseIP(dstHost); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			req = append(req, 0x01)
			req = append(req, ip4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		if len(dstHost) > 255 {
			_ = conn.Close()
			return nil, errors.New("socks5 domain too long")
		}
		req = append(req, 0x03, byte(len(dstHost)))
		req = append(req, dstHost...)
	}
	req = append(req, byte(dstPort>>8), byte(dstPort))
	if _, err := conn.Write(req); err != nil {
		_ = conn.Close()
		return nil, err
	}

	var repHdr [4]byte
	if _, err := io.ReadFull(conn, repHdr[:]); err != nil || repHdr[0] != 0x05 || repHdr[1] != 0x00 {
		_ = conn.Close()
		return nil, fmt.Errorf("socks5 connect rejected (rep=0x%02x err=%v)", repHdr[1], err)
	}
	var skipLen int
	switch repHdr[3] {
	case 0x01:
		skipLen = 4 + 2
	case 0x04:
		skipLen = 16 + 2
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(conn, l[:]); err != nil {
			_ = conn.Close()
			return nil, err
		}
		skipLen = int(l[0]) + 2
	default:
		_ = conn.Close()
		return nil, errors.New("socks5 bad bind atyp")
	}
	if _, err := io.CopyN(io.Discard, conn, int64(skipLen)); err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	return conn, nil
}

var (
	_ = binary.BigEndian
	_ = strconv.Itoa
)

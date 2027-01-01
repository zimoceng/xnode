package trojan

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"log/slog"
	"net"
	"sync"
	"testing"
	"time"

	"xiaov2b-node/internal/audit"
	"xiaov2b-node/internal/config"
	"xiaov2b-node/internal/limiter"
	"xiaov2b-node/internal/outbound"
	"xiaov2b-node/internal/panel"
	"xiaov2b-node/internal/protocol"
)

// CR-5: A valid Trojan request arriving coalesced with TLS close_notify (Read returning (n>0, io.EOF))
// MUST NEVER leak the user's SHA-224 password hash to FallbackAddr!
func TestCoalescedCloseNotifyDoesNotLeakPasswordHashToFallback(t *testing.T) {
	// Recording fallback server
	var (
		fbMu   sync.Mutex
		fbData []byte
	)
	fbLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer fbLn.Close()
	go func() {
		for {
			c, err := fbLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
				buf := make([]byte, 4096)
				n, _ := conn.Read(buf)
				if n > 0 {
					fbMu.Lock()
					fbData = append(fbData, buf[:n]...)
					fbMu.Unlock()
				}
				_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK"))
			}(c)
		}
	}()

	// Local echo target
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	// Pick free port for Trojan server
	tmpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := tmpLn.Addr().(*net.TCPAddr).Port
	_ = tmpLn.Close()

	uuid := "11112222-3333-4444-5555-666677778888"
	lim := limiter.NewManager(limiter.Options{MaxConns: 64, MaxConnsPerUser: 16})
	lim.SyncUsers([]limiter.UserSpec{{ID: 1, UUID: uuid}})
	ipf := audit.NewIPFilter(true)
	ipf.AllowLoopback = true

	srv := New(protocol.Deps{
		NodeConfig: config.NodeConfig{
			Name:         "trojan-cr5-test",
			ListenIP:     "127.0.0.1",
			PortOverride: port,
			CertMode:     "selfsigned",
			FallbackAddr: fbLn.Addr().String(),
		},
		PanelConfig:      &panel.NodeConfigResp{ServerPort: panel.FlexInt(port)},
		Limiter:          lim,
		Dialer:           &outbound.Dialer{IPFilter: ipf, BlockBT: true, Sniff: true, DialTimeout: 3 * time.Second},
		Logger:           slog.New(slog.NewTextHandler(io.Discard, nil)),
		HandshakeTimeout: 3 * time.Second,
		TCPIdleTimeout:   5 * time.Second,
		UDPIdleTimeout:   5 * time.Second,
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := srv.Start(ctx, []panel.User{{ID: 1, UUID: uuid}}); err != nil {
		t.Fatalf("trojan Start: %v", err)
	}
	defer srv.Close()

	// Build a complete valid Trojan TCP request to echoLn, then send + CloseWrite (TLS close_notify) immediately!
	echoAddr := echoLn.Addr().(*net.TCPAddr)
	validHash := HashPassword(uuid)
	var req bytes.Buffer
	req.WriteString(validHash)
	req.WriteString("\r\n")
	req.WriteByte(cmdConnect)
	req.WriteByte(0x01)
	req.Write(echoAddr.IP.To4())
	req.WriteByte(byte(echoAddr.Port >> 8))
	req.WriteByte(byte(echoAddr.Port))
	req.WriteString("\r\n")
	req.WriteString("hello-before-eof")

	// Send multiple rapid write+CloseWrite pairs so TLS application data & close_notify coalesce!
	for i := 0; i < 5; i++ {
		c, err := tls.Dial("tcp", echoLn.Addr().(*net.TCPAddr).IP.String()+":"+srv.ListenSummary()[len("127.0.0.1:"):len("127.0.0.1:")+len(stringFromPort(port))], &tls.Config{InsecureSkipVerify: true})
		if err != nil {
			t.Fatalf("tls dial: %v", err)
		}
		_, _ = c.Write(req.Bytes())
		_ = c.CloseWrite()
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		got, _ := io.ReadAll(c)
		_ = c.Close()
		if string(got) != "hello-before-eof" {
			t.Fatalf("iter %d: expected echoed payload 'hello-before-eof', got %q", i, string(got))
		}
	}

	// Verify fallback server NEVER received the valid user's password hash!
	time.Sleep(50 * time.Millisecond)
	fbMu.Lock()
	leaked := string(fbData)
	fbMu.Unlock()
	if bytes.Contains([]byte(leaked), []byte(validHash)) || len(leaked) > 0 {
		t.Fatalf("CR-5 REGRESSION: valid Trojan password hash leaked to FallbackAddr! got=%q", leaked)
	}

	// Sanity check: an unauthorized HTTP probe STILL hits FallbackAddr!
	probe, err := tls.Dial("tcp", net.JoinHostPort("127.0.0.1", stringFromPort(port)), &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = probe.Write([]byte("GET / HTTP/1.1\r\nHost: probe.local\r\n\r\n"))
	_ = probe.SetReadDeadline(time.Now().Add(2 * time.Second))
	pResp, _ := io.ReadAll(probe)
	_ = probe.Close()
	if !bytes.Contains(pResp, []byte("200 OK")) {
		t.Fatalf("expected unauthorized HTTP probe to hit fallback, got %q", string(pResp))
	}
}

func stringFromPort(p int) string {
	return net.JoinHostPort("", string([]byte{}))[1:] + itoa(p)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [12]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

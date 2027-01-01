package outbound

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"testing"
	"time"

	"xiaov2b-node/internal/audit"
	"xiaov2b-node/internal/config"
	"xiaov2b-node/internal/limiter"
)

// P0-8: SOCKS5 chain MUST NEVER bypass literal private/bogon/zone-scoped IP SSRF protection!
func TestSOCKS5ChainCannotBypassSSRF(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	chain, err := NewChainRouter([]config.OutboundConfig{{
		Name:          "res-s5",
		Type:          "socks5",
		Address:       "127.0.0.1:1", // unreachable port; SSRF must block BEFORE dialing SOCKS5!
		DomainKeyword: []string{"127", "169", "fe80", "localhost"},
	}}, logger)
	if err != nil {
		t.Fatal(err)
	}

	d := &Dialer{
		IPFilter: audit.NewIPFilter(true),
		Chain:    chain,
	}

	for _, target := range []string{
		"127.0.0.1",
		"169.254.169.254",
		"192.168.1.1",
		"::1",
		"fe80::1%eth0",
		"64:ff9b:1::127.0.0.1",
	} {
		if chain.Match(target) != nil {
			t.Fatalf("ChainRouter.Match(%q) should skip literal/zone-scoped IPs", target)
		}
		_, err := d.DialTCP(context.Background(), target, 80)
		if !errors.Is(err, ErrBlockedBySSRF) {
			t.Fatalf("DialTCP(%q) expected ErrBlockedBySSRF, got: %v", target, err)
		}
	}
}

// #10: CopyBidiTCP MUST NOT kill an active one-way stream (e.g. continuous download with silent upload)
// after idleTimeout, while STILL closing a genuinely idle bidirectional connection promptly!
func Test10_CopyBidiTCPKeepsOneWayLongStreamAliveAndClosesTrueIdle(t *testing.T) {
	makeTCPPair := func(t *testing.T) (net.Conn, net.Conn) {
		t.Helper()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		ch := make(chan net.Conn, 1)
		go func() {
			c, err := ln.Accept()
			if err == nil {
				ch <- c
			}
		}()
		c1, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		c2 := <-ch
		return c1, c2
	}

	clientPeer, clientSide := makeTCPPair(t)
	defer clientPeer.Close()
	defer clientSide.Close()
	targetSide, targetPeer := makeTCPPair(t)
	defer targetSide.Close()
	defer targetPeer.Close()

	mgr := limiter.NewManager(limiter.Options{MaxConns: 10, MaxConnsPerUser: 10})
	mgr.SyncUsers([]limiter.UserSpec{{ID: 1, UUID: "u1"}})
	handle, err := mgr.RegisterConn("u1", "198.51.100.1:1000", clientSide)
	if err != nil {
		t.Fatal(err)
	}
	defer handle.Release()

	d := &Dialer{BlockBT: false, Sniff: false}
	idleTimeout := 140 * time.Millisecond
	relayDone := make(chan struct{})
	go func() {
		defer close(relayDone)
		d.CopyBidiTCP(context.Background(), clientSide, targetSide, handle, idleTimeout)
	}()

	// Stream ONLY Target -> Client for ~3x idleTimeout while Client -> Target sends ZERO bytes!
	const chunks = 10
	chunk := bytes.Repeat([]byte("D"), 64)
	writeErrCh := make(chan error, 1)
	go func() {
		for i := 0; i < chunks; i++ {
			if _, err := targetPeer.Write(chunk); err != nil {
				writeErrCh <- err
				return
			}
			time.Sleep(45 * time.Millisecond)
		}
		writeErrCh <- nil
	}()

	got := make([]byte, chunks*len(chunk))
	_ = clientPeer.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(clientPeer, got); err != nil {
		t.Fatalf("#10 REGRESSION: active one-way download was prematurely killed! err=%v", err)
	}
	if wErr := <-writeErrCh; wErr != nil {
		t.Fatalf("target write failed during one-way stream: %v", wErr)
	}
	if !bytes.Equal(got, bytes.Repeat(chunk, chunks)) {
		t.Fatalf("corrupted one-way stream payload")
	}

	// Now go truly idle in BOTH directions -> CopyBidiTCP MUST exit promptly!
	select {
	case <-relayDone:
	case <-time.After(1 * time.Second):
		t.Fatalf("CopyBidiTCP failed to close genuinely idle bidirectional connection")
	}
}

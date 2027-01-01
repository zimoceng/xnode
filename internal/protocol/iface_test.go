package protocol

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"
)

// CR-2: ServeFallback builtin HTTP/1.1 MUST cap request header size (16 KiB) to prevent unauthenticated OOM!
func TestServeFallbackBuiltinHeaderLimitAndResponses(t *testing.T) {
	// 1. Oversized (>16 KiB) HTTP/1.1 header without CRLFCRLF MUST terminate quickly with 400/close, not OOM!
	c1, s1 := net.Pipe()
	done1 := make(chan struct{})
	go func() {
		defer close(done1)
		ServeFallback(context.Background(), "builtin", s1, []byte("GET / HTTP/1.1\r\n"))
	}()

	// Write 64 KiB of endless header bytes in background
	go func() {
		chunk := bytes.Repeat([]byte("X-Flood: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\r\n"), 64)
		for i := 0; i < 32; i++ {
			if _, err := c1.Write(chunk); err != nil {
				return
			}
		}
		_ = c1.Close()
	}()

	_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
	resp1, _ := io.ReadAll(c1)
	_ = c1.Close()

	select {
	case <-done1:
	case <-time.After(2 * time.Second):
		t.Fatalf("ServeFallback builtin hung on oversized HTTP/1.1 header")
	}
	if !strings.Contains(string(resp1), "400 Bad Request") && len(resp1) > 0 {
		t.Fatalf("expected 400 Bad Request or immediate close on oversized header, got %q", string(resp1))
	}

	// 2. Normal HTTP/1.1 GET returns RFC-compliant 404 without forged Server header.
	c2, s2 := net.Pipe()
	go func() {
		ServeFallback(context.Background(), "builtin", s2, []byte("GET /hello HTTP/1.1\r\nHost: test.local\r\n\r\n"))
	}()
	_ = c2.SetReadDeadline(time.Now().Add(2 * time.Second))
	resp2, _ := io.ReadAll(c2)
	_ = c2.Close()
	if !strings.Contains(string(resp2), "404 Not Found") || strings.Contains(string(resp2), "Server: nginx") {
		t.Fatalf("unexpected builtin 404 response: %q", string(resp2))
	}
}

// H-13: External ServeFallback MUST abort immediately when parent ctx is canceled (no 2-minute shutdown hang!).
func TestServeFallbackExternalCancelsOnContextDone(t *testing.T) {
	// Blackhole backend accepts TCP and never writes or closes.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(io.Discard, conn)
			}(c)
		}
	}()

	c, s := net.Pipe()
	defer c.Close()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		ServeFallback(ctx, ln.Addr().String(), s, []byte("GET / HTTP/1.1\r\nHost: slow.local\r\n\r\n"))
	}()

	// Let ServeFallback dial the blackhole backend, then cancel parent ctx.
	time.Sleep(50 * time.Millisecond)
	start := time.Now()
	cancel()

	select {
	case <-done:
		if time.Since(start) > time.Second {
			t.Fatalf("ServeFallback took too long after ctx cancel: %v", time.Since(start))
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("ServeFallback leaked/hung after parent context cancellation (H-13)")
	}
}

func TestRecoverConnCatchesPanic(t *testing.T) {
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, nil))
	func() {
		defer RecoverConn(logger, "test-proto")
		panic("simulated protocol panic")
	}()
	if !strings.Contains(logBuf.String(), "simulated protocol panic") {
		t.Fatalf("expected RecoverConn to log panic message, got %q", logBuf.String())
	}
}

func TestSocks5AddrParsers(t *testing.T) {
	// IPv4 with port 0 allowed by ReadSocks5AddrAllowZeroPort, rejected by ReadSocks5Addr
	v4Zero := []byte{0x01, 0, 0, 0, 0, 0x00, 0x00}
	addr, err := ReadSocks5AddrAllowZeroPort(bytes.NewReader(v4Zero))
	if err != nil || addr.Host != "0.0.0.0" || addr.Port != 0 {
		t.Fatalf("ReadSocks5AddrAllowZeroPort failed: %+v err=%v", addr, err)
	}
	if _, err := ReadSocks5Addr(bytes.NewReader(v4Zero)); err == nil {
		t.Fatalf("ReadSocks5Addr should reject port 0")
	}

	// Domain with port 443
	dom := append([]byte{0x03, 11}, []byte("example.com")...)
	dom = append(dom, 0x01, 0xbb)
	parsed, consumed, err := ParseSocks5Addr(dom)
	if err != nil || consumed != len(dom) || parsed.Host != "example.com" || parsed.Port != 443 {
		t.Fatalf("ParseSocks5Addr domain failed: %+v consumed=%d err=%v", parsed, consumed, err)
	}
}

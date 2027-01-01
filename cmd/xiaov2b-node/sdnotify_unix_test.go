//go:build unix

package main

import (
	"net"
	"path/filepath"
	"testing"
	"time"
)

func TestSDNotifySendsDatagram(t *testing.T) {
	sockPath := filepath.Join(t.TempDir(), "notify.sock")
	conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: sockPath, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	t.Setenv("NOTIFY_SOCKET", sockPath)
	if err := sdNotify("READY=1\nSTATUS=listening"); err != nil {
		t.Fatalf("sdNotify failed: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 256)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("read notify datagram: %v", err)
	}
	if got := string(buf[:n]); got != "READY=1\nSTATUS=listening" {
		t.Fatalf("unexpected notify payload: %q", got)
	}
}

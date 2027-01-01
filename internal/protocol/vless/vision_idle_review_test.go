// Regression case for internal/protocol/vless/ of zimoceng/xnode.
// Run: go test ./internal/protocol/vless -run '^TestReview' -v -count=1
// Exercises the relay only. No external network or TLS endpoints are needed.
package vless

import (
	"bytes"
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"xiaov2b-node/internal/limiter"
	"xiaov2b-node/internal/outbound"
)

func TestReviewVisionOneWayActivity(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, in := net.Pipe()
		target, out := net.Pipe()
		defer client.Close()
		defer in.Close()
		defer target.Close()
		defer out.Close()
		mgr := limiter.NewManager(limiter.Options{})
		mgr.SyncUsers([]limiter.UserSpec{{ID: 1, UUID: "local"}})
		h, err := mgr.RegisterConn("local", "192.0.2.1:2000", in)
		if err != nil {
			t.Fatal(err)
		}
		defer h.Release()
		const idle = 5 * time.Minute
		id := [16]byte{1}
		done := make(chan struct{})
		ctx := t.Context()
		go func() {
			defer close(done)
			visionRelay(ctx, in, in, out, id, h, &outbound.Dialer{}, idle)
		}()
		go io.Copy(io.Discard, client)
		// Send one request, then only consume the response.
		request := []byte("GET /stream HTTP/1.1\r\nHost: test.invalid\r\n\r\n")
		packet := encodeVisionPacket(request, id, false, true, visionCmdEnd, false)
		if _, err := client.Write(packet); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(request))
		if _, err := io.ReadFull(target, got); err != nil || !bytes.Equal(got, request) {
			t.Fatalf("initial request failed: %q, %v", got, err)
		}
		chunk := bytes.Repeat([]byte("d"), 1024)
		start := time.Now()
		for i := 0; i < 22; i++ {
			if _, err := target.Write(chunk); err != nil {
				t.Fatalf("active download interrupted at %s: %v", time.Since(start), err)
			}
			time.Sleep(30 * time.Second)
			synctest.Wait()
			select {
			case <-done:
				t.Fatalf("relay closed after %s with download activity every 30s", time.Since(start))
			default:
			}
		}
		// The relay should still terminate when both sides stop transferring data.
		select {
		case <-done:
		case <-time.After(2 * idle):
			t.Fatal("genuinely idle relay failed to close")
		}
	})
}

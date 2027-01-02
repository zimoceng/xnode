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

// Give the quiet side a chance to handle its simultaneous timeout first.
// No bytes are delayed and the deadline is unchanged.
type reviewDelayedTimeout struct{ net.Conn }

func (c reviewDelayedTimeout) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if isTimeoutErr(err) {
		time.Sleep(time.Millisecond)
	}
	return n, err
}

func TestReview116VisionLowRateDirect(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, raw := net.Pipe()
		target, out := net.Pipe()
		defer client.Close()
		defer raw.Close()
		defer target.Close()
		defer out.Close()
		in := reviewDelayedTimeout{raw}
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
		defer func() {
			client.Close()
			target.Close()
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Error("relay failed to shut down after both peers closed")
			}
		}()
		request := []byte("start")
		packet := encodeVisionPacket(request, id, false, true, visionCmdDirect, false)
		if _, err := client.Write(packet); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(target, make([]byte, len(request))); err != nil {
			t.Fatal(err)
		}
		chunk := bytes.Repeat([]byte("X"), 1024)
		got := make([]byte, len(chunk))
		start := time.Now()
		time.Sleep(2 * time.Millisecond)
		for i := 0; i < 22; i++ {
			if _, err := client.Write(chunk); err != nil {
				t.Fatalf("upload failed at %s: %v", time.Since(start), err)
			}
			if _, err := io.ReadFull(target, got); err != nil || !bytes.Equal(got, chunk) {
				t.Fatalf("target failed to receive: %v", err)
			}
			time.Sleep(30 * time.Second)
			synctest.Wait()
			select {
			case <-done:
				t.Fatalf("relay closed after %s with successful direct transfers every 30s", time.Since(start))
			default:
			}
		}
		select {
		case <-done:
		case <-time.After(3 * idle):
			t.Fatal("truly idle connection stayed open")
		}
	})
}

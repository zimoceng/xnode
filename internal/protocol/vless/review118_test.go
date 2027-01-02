package vless

import (
	"testing"
	"time"
)

func TestReview118VisionNearBoundary(t *testing.T) {
	for _, plain := range []string{"0", "1"} {
		t.Setenv("XNODE_REVIEW_PLAIN_PIPE", plain)
		for _, left := range []time.Duration{31 * time.Second, 30 * time.Second, 29 * time.Second, time.Second, 100 * time.Millisecond, 10 * time.Millisecond} {
			t.Run("plain="+plain+"/left="+left.String(), func(t *testing.T) { review117Sparse(t, left) })
		}
	}
}

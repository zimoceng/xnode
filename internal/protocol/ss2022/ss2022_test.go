package ss2022

import (
	"crypto/aes"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"lukechampine.com/blake3"

	"xiaov2b-node/internal/panel"
	"xiaov2b-node/internal/protocol"
)

// P0-2: Verify SIP023 TCP EIH uses blake3.DeriveKey("shadowsocks 2022 identity subkey", iPSK || salt)
// with direct AES-ECB encryption of blake3(uPSK)[:16] (NO XOR with salt!).
func TestSIP023_TCPEIH_AES128AndAES256(t *testing.T) {
	for _, tc := range []struct {
		name    string
		cipher  string
		keySize int
		iPSK    string
		uPSK    string
	}{
		{"aes-128", "2022-blake3-aes-128-gcm", 16, "0123456789abcdef", "fedcba9876543210"},
		{"aes-256", "2022-blake3-aes-256-gcm", 32, "0123456789abcdef0123456789abcdef", "fedcba9876543210fedcba9876543210"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, err := New(protocol.Deps{
				PanelConfig: &panel.NodeConfigResp{
					Cipher:    tc.cipher,
					ServerKey: tc.iPSK,
				},
			})
			if err != nil {
				t.Fatalf("New(%s): %v", tc.cipher, err)
			}
			if err := srv.UpdateUsers([]panel.User{{ID: 1, UUID: tc.uPSK}}); err != nil {
				t.Fatal(err)
			}

			salt := make([]byte, tc.keySize)
			_, _ = rand.Read(salt)
			uHash := computeUPSKHash([]byte(tc.uPSK))

			// Independent SIP023 calculation
			idMat := append(append([]byte(nil), []byte(tc.iPSK)...), salt...)
			idSubkey := make([]byte, tc.keySize)
			blake3.DeriveKey(idSubkey, "shadowsocks 2022 identity subkey", idMat)
			blk, _ := aes.NewCipher(idSubkey)
			var specEIH [16]byte
			blk.Encrypt(specEIH[:], uHash[:])

			u, err := srv.lookupUserByEIH(salt, specEIH[:])
			if err != nil || u.uuid != tc.uPSK {
				t.Fatalf("SIP023 TCP EIH lookup failed: user=%v err=%v", u, err)
			}

			// Verify old buggy XOR construction is REJECTED!
			oldBlk, _ := aes.NewCipher([]byte(tc.iPSK))
			var buggyPlain, buggyEIH [16]byte
			for i := 0; i < 16; i++ {
				buggyPlain[i] = uHash[i] ^ salt[i]
			}
			oldBlk.Encrypt(buggyEIH[:], buggyPlain[:])
			if _, err := srv.lookupUserByEIH(salt, buggyEIH[:]); err == nil {
				t.Fatalf("expected old buggy XOR EIH to be rejected!")
			}
		})
	}
}

// P0-3: Verify time-bucketed saltFilter retains salts >= 2*bucketDur (90s) and rejects replays.
func TestTimeBucketedSaltFilter(t *testing.T) {
	f := newSaltFilter(45*time.Second, 1000)
	t0 := f.bucketStart
	s1 := []byte("0123456789abcdef")

	if !f.addIfNewAt(s1, t0) {
		t.Fatal("first insert must succeed")
	}
	if f.addIfNewAt(s1, t0.Add(30*time.Second)) {
		t.Fatal("replay at +30s must be rejected")
	}
	if f.addIfNewAt(s1, t0.Add(89*time.Second)) {
		t.Fatal("replay at +89s (within 2 buckets) must be rejected")
	}
	// After 3 full bucket rotations (>= 135s >> 60s timestamp window), salt expires cleanly.
	if !f.addIfNewAt(s1, t0.Add(140*time.Second)) {
		t.Fatal("salt should expire after 3 full buckets")
	}
}

// P0-3: Verify 2048-bit UDP sliding anti-replay window.
func TestUDPReplayWindow(t *testing.T) {
	var w udpReplayWindow
	if !w.CheckAndAccept(10) {
		t.Fatal("packet 10 should be accepted")
	}
	if w.CheckAndAccept(10) {
		t.Fatal("duplicate packet 10 must be rejected")
	}
	// Out-of-order older packet within window
	if !w.CheckAndAccept(5) {
		t.Fatal("out-of-order packet 5 should be accepted")
	}
	if w.CheckAndAccept(5) {
		t.Fatal("duplicate packet 5 must be rejected")
	}
	// Jump forward by 2048 -> packet 5 and 10 fall outside window
	if !w.CheckAndAccept(2058) {
		t.Fatal("packet 2058 should advance window")
	}
	if w.CheckAndAccept(10) {
		t.Fatal("packet 10 is now outside 2048 window and must be rejected")
	}
	// Packet at exact lower edge of window (2058 - 2047 = 11) must be accepted once
	if !w.CheckAndAccept(11) {
		t.Fatal("packet 11 at lower window edge should be accepted")
	}
	if w.CheckAndAccept(11) {
		t.Fatal("duplicate packet 11 must be rejected")
	}
}

// P1-14 & P2-14: Reject ChaCha20 loudly, verify 0xffff maxChunkPayload, and verify DeriveKey redacts secret!
func TestCipherRejectionAndSecretRedaction(t *testing.T) {
	if maxChunkPayload != 0xffff {
		t.Fatalf("SIP022 maxChunkPayload must be 0xffff, got 0x%x", maxChunkPayload)
	}
	_, err := New(protocol.Deps{
		PanelConfig: &panel.NodeConfigResp{
			Cipher:    "2022-blake3-chacha20-poly1305",
			ServerKey: "0123456789abcdef0123456789abcdef",
		},
	})
	if err == nil {
		t.Fatalf("expected ChaCha20 multi-user EIH to fail loudly at New()")
	}
	secret := "SUPER_SECRET_SHORT"
	_, kErr := DeriveKey(secret, 32)
	if kErr == nil || strings.Contains(kErr.Error(), secret) {
		t.Fatalf("DeriveKey error must not echo secret! err=%v", kErr)
	}
}

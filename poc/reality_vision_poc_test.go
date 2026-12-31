package poc

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"reflect"
	"testing"
	"time"
	"unsafe"

	utls "github.com/refraction-networking/utls"
	"github.com/xtls/reality"
)

// drainRealityRawInput safely extracts any unread raw bytes from xtls/reality.Conn
// across both Go <=1.26 (rawInput bytes.Buffer) and Go 1.27+ (rawInput *bytes.Buffer + smallInput *bytes.Buffer).
func drainRealityRawInput(c *reality.Conn) ([]byte, error) {
	v := reflect.ValueOf(c).Elem()
	var out []byte

	// 1. Drain already-decrypted plaintext in c.input (bytes.Reader)
	if f := v.FieldByName("input"); f.IsValid() && f.CanAddr() {
		r := (*bytes.Reader)(unsafe.Pointer(f.UnsafeAddr()))
		if r.Len() > 0 {
			b, err := io.ReadAll(r)
			if err != nil {
				return nil, err
			}
			out = append(out, b...)
		}
	}

	// 2. Drain raw TLS record buffer in c.rawInput (supports both *bytes.Buffer and bytes.Buffer!)
	drainBufField := func(name string) {
		f := v.FieldByName(name)
		if !f.IsValid() || !f.CanAddr() {
			return
		}
		if f.Kind() == reflect.Ptr {
			ptr := *(**bytes.Buffer)(unsafe.Pointer(f.UnsafeAddr()))
			if ptr != nil && ptr.Len() > 0 {
				out = append(out, ptr.Next(ptr.Len())...)
			}
		} else {
			buf := (*bytes.Buffer)(unsafe.Pointer(f.UnsafeAddr()))
			if buf.Len() > 0 {
				out = append(out, buf.Next(buf.Len())...)
			}
		}
	}
	drainBufField("rawInput")
	drainBufField("smallInput")
	return out, nil
}

// startDecoyTLS13Server simulates a legitimate TLS 1.3 website (dest) for REALITY mirroring & fallback.
func startDecoyTLS13Server(t *testing.T, serverName string) string {
	t.Helper()
	cert := makeSelfSignedCert(t, serverName)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
				buf := make([]byte, 4096)
				_, err := conn.Read(buf)
				if err != nil {
					return
				}
				_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\nDECOY-SITE-OK"))
			}(c)
		}
	}()
	return ln.Addr().String()
}

// dialAuthorizedRealityClient constructs an authentic REALITY TLS 1.3 ClientHello using utls
// matching the exact X25519MLKEM768 + X25519 + AES-GCM SessionID contract of xtls/reality!
func dialAuthorizedRealityClient(t *testing.T, addr, serverName string, serverPub *ecdh.PublicKey, shortID [8]byte) (*utls.UConn, error) {
	t.Helper()
	rawConn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return nil, err
	}
	uCfg := &utls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS13,
	}
	uConn := utls.UClient(rawConn, uCfg, utls.HelloChrome_Auto)
	if err := uConn.BuildHandshakeState(); err != nil {
		_ = rawConn.Close()
		return nil, err
	}

	hello := uConn.HandshakeState.Hello
	hello.SessionId = make([]byte, 32)
	// Match xtls/reality server key selection order: prefer standalone X25519 keyshare if present,
	// else fall back to the X25519 part of X25519MLKEM768 (MlkemEcdhe).
	var clientPriv *ecdh.PrivateKey
	ksp := uConn.HandshakeState.State13.KeyShareKeys
	if ksp == nil {
		_ = rawConn.Close()
		return nil, errors.New("utls HelloChrome_Auto missing KeyShareKeys")
	}
	hasStandaloneX25519 := false
	for _, ks := range hello.KeyShares {
		if ks.Group == utls.X25519 && len(ks.Data) == 32 {
			hasStandaloneX25519 = true
			break
		}
	}
	if hasStandaloneX25519 && ksp.Ecdhe != nil {
		clientPriv = ksp.Ecdhe
	} else if ksp.MlkemEcdhe != nil {
		clientPriv = ksp.MlkemEcdhe
	} else if ksp.Ecdhe != nil {
		clientPriv = ksp.Ecdhe
	}
	if clientPriv == nil {
		_ = rawConn.Close()
		return nil, errors.New("utls missing usable X25519 private key")
	}
	authKey, err := clientPriv.ECDH(serverPub)
	if err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	authKey, err = hkdf.Key(sha256.New, authKey, hello.Random[:20], "REALITY", 32)
	if err != nil {
		_ = rawConn.Close()
		return nil, err
	}

	var plain [16]byte
	plain[0], plain[1], plain[2] = 25, 1, 1 // ClientVer
	binary.BigEndian.PutUint32(plain[4:8], uint32(time.Now().Unix()))
	copy(plain[8:16], shortID[:])

	// Marshal raw ClientHello with zeroed SessionId to use as AAD!
	if err := uConn.MarshalClientHelloNoECH(); err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	block, _ := aes.NewCipher(authKey)
	aead, _ := cipher.NewGCM(block)
	sealed := aead.Seal(nil, hello.Random[20:], plain[:], hello.Raw)
	copy(hello.Raw[39:], sealed)
	copy(hello.SessionId, sealed)

	if err := uConn.Handshake(); err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	return uConn, nil
}

func TestStage0PoC_XTLSReality_FallbackAndRawSpliceTransition(t *testing.T) {
	decoyName := "decoy.test.local"
	decoyAddr := startDecoyTLS13Server(t, decoyName)

	privKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	shortID := [8]byte{0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0}

	rCfg := &reality.Config{
		Show:                   false,
		SessionTicketsDisabled: true, // REQUIRED by xtls/reality so stdlib NST doesn't collide with handshakeLen[6] mimicry!
		DialContext:            (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
		Type:        "tcp",
		Dest:        decoyAddr,
		ServerNames: map[string]bool{decoyName: true},
		PrivateKey:  privKey.Bytes(),
		MaxTimeDiff: time.Minute,
		ShortIds:    map[[8]byte]bool{shortID: true},
	}
	reality.DetectPostHandshakeRecordsLens(rCfg)
	// Wait briefly for startup background post-handshake probe to finish (like real server warmup).
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if v, ok := reality.GlobalPostHandshakeRecordsLens.Load(decoyAddr + " " + decoyName + " 2"); ok {
			if _, ready := v.([]int); ready {
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	// Accept loop running official xtls/reality.Server()!
	srvErrCh := make(chan error, 4)
	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				rc, err := reality.Server(ctx, c, rCfg)
				if err != nil {
					t.Logf("server reality.Server returned err: %v", err)
					return
				}
				t.Logf("server reality.Server returned OK! reading marker...")
				// Authorized REALITY client! Read a VLESS/Vision control marker over TLS...
				marker := make([]byte, 12)
				if _, err := io.ReadFull(rc, marker); err != nil {
					t.Logf("server ReadFull(marker) err: %v", err)
					srvErrCh <- err
					return
				}
				t.Logf("server got marker=%q, writing DIRECTOK...", string(marker))
				if string(marker) != "VISIONDIRECT" {
					srvErrCh <- errors.New("unexpected marker")
					return
				}
				// Send server switch ACK over outer REALITY TLS before switching to raw TCP direct splice!
				if _, err := rc.Write([]byte("DIRECTOK")); err != nil {
					t.Logf("server rc.Write err: %v", err)
					srvErrCh <- err
					return
				}
				t.Logf("server wrote DIRECTOK, draining rawInput...")
				// Drain Go 1.27 rawInput (*bytes.Buffer) safely & switch to raw TCP direct copy!
				leftover, err := drainRealityRawInput(rc)
				if err != nil {
					srvErrCh <- err
					return
				}
				rawTCP := rc.NetConn()
				if len(leftover) > 0 {
					if _, err := rawTCP.Write(leftover); err != nil {
						srvErrCh <- err
						return
					}
				}
				// Echo raw direct payload (simulating Vision TLS 1.3 direct pass-through -> Linux splice(2))!
				_, _ = io.CopyN(rawTCP, rawTCP, 256*1024)
			}(raw)
		}
	}()

	// 1. Test A: Active-probe unauthorized TLS client MUST seamlessly hit the decoy server!
	probeConn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
		ServerName:         decoyName,
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS13,
	})
	if err != nil {
		t.Fatalf("unauthorized probe TLS dial failed (should mirror decoy): %v", err)
	}
	_, _ = probeConn.Write([]byte("GET / HTTP/1.1\r\nHost: decoy.test.local\r\n\r\n"))
	probeResp, err := io.ReadAll(probeConn)
	_ = probeConn.Close()
	if err != nil || !bytes.Contains(probeResp, []byte("DECOY-SITE-OK")) {
		t.Fatalf("expected active probe to mirror decoy HTTP 200, got resp=%q err=%v", string(probeResp), err)
	}
	t.Logf("[PASS] xtls/reality active-probe transparent fallback to decoy TLS 1.3 verified!")

	// 2. Test B: Authorized REALITY handshake + Go 1.27 rawInput drain + direct raw TCP transition!
	uConn, err := dialAuthorizedRealityClient(t, ln.Addr().String(), decoyName, privKey.PublicKey(), shortID)
	if err != nil {
		t.Fatalf("authorized REALITY dial failed: %v", err)
	}
	defer uConn.Close()

	if _, err := uConn.Write([]byte("VISIONDIRECT")); err != nil {
		t.Fatal(err)
	}
	ack := make([]byte, 8)
	if _, err := io.ReadFull(uConn, ack); err != nil {
		t.Fatalf("read DIRECTOK ack: %v", err)
	}
	if string(ack) != "DIRECTOK" {
		t.Fatalf("unexpected ack: %q", ack)
	}

	// Now switch client side directly to raw TCP Conn (just like Vision TLS 1.3 raw pass-through!)
	rawClientTCP := uConn.NetConn()
	payload := bytes.Repeat([]byte("R"), 256*1024)
	errCh := make(chan error, 1)
	go func() {
		_, wErr := rawClientTCP.Write(payload)
		errCh <- wErr
	}()
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(rawClientTCP, got); err != nil {
		t.Fatalf("read 256KB direct raw payload: %v", err)
	}
	if wErr := <-errCh; wErr != nil {
		t.Fatalf("write 256KB direct raw payload: %v", wErr)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("256KB direct payload corrupted")
	}

	select {
	case err := <-srvErrCh:
		t.Fatalf("server error: %v", err)
	default:
	}

	t.Logf("[PASS] xtls/reality official server handshake + Go 1.27 *bytes.Buffer rawInput drain + 256KB raw TCP direct transition with ZERO sing dependency!")
}

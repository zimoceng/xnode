package node_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	hyclient "github.com/apernet/hysteria/core/v2/client"
	"github.com/apernet/hysteria/extras/v2/obfs"
	utls "github.com/refraction-networking/utls"
	"github.com/xtls/reality"
	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/http2"

	"xiaov2b-node/internal/audit"
	"xiaov2b-node/internal/config"
	"xiaov2b-node/internal/dns"
	"xiaov2b-node/internal/node"
	"xiaov2b-node/internal/outbound"
	"xiaov2b-node/internal/panel"
	ptrojan "xiaov2b-node/internal/protocol/trojan"
	pvless "xiaov2b-node/internal/protocol/vless"
)

func makeTestCert(t *testing.T, dnsName string) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{dnsName},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}

func startDecoyTLS13(t *testing.T, serverName, body string) string {
	t.Helper()
	cert := makeTestCert(t, serverName)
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
				if _, err := conn.Read(buf); err != nil {
					return
				}
				_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n" + body))
			}(c)
		}
	}()
	return ln.Addr().String()
}

// startInnerTLS13Echo starts a TLS 1.3 echo server to verify real TLS-1.3-inside-VLESS-Vision direct splice!
func startInnerTLS13Echo(t *testing.T, serverName string) *net.TCPAddr {
	t.Helper()
	cert := makeTestCert(t, serverName)
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln := tls.NewListener(rawLn, &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
	})
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return rawLn.Addr().(*net.TCPAddr)
}

func dialAuthorizedReality(t *testing.T, addr, serverName string, serverPub *ecdh.PublicKey, shortID [8]byte) (*utls.UConn, error) {
	t.Helper()
	rawConn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return nil, err
	}
	uConn := utls.UClient(rawConn, &utls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS13,
	}, utls.HelloChrome_Auto)
	if err := uConn.BuildHandshakeState(); err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	hello := uConn.HandshakeState.Hello
	hello.SessionId = make([]byte, 32)
	ksp := uConn.HandshakeState.State13.KeyShareKeys
	var clientPriv *ecdh.PrivateKey
	hasX25519 := false
	for _, ks := range hello.KeyShares {
		if ks.Group == utls.X25519 && len(ks.Data) == 32 {
			hasX25519 = true
			break
		}
	}
	if hasX25519 && ksp.Ecdhe != nil {
		clientPriv = ksp.Ecdhe
	} else if ksp.MlkemEcdhe != nil {
		clientPriv = ksp.MlkemEcdhe
	} else {
		clientPriv = ksp.Ecdhe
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
	plain[0], plain[1], plain[2] = 25, 1, 1
	binary.BigEndian.PutUint32(plain[4:8], uint32(time.Now().Unix()))
	copy(plain[8:16], shortID[:])

	if err := uConn.MarshalClientHelloNoECH(); err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	blk, _ := aes.NewCipher(authKey)
	aead, _ := cipher.NewGCM(blk)
	sealed := aead.Seal(nil, hello.Random[20:], plain[:], hello.Raw)
	copy(hello.Raw[39:], sealed)
	copy(hello.SessionId, sealed)
	if err := uConn.Handshake(); err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	return uConn, nil
}

// --- Stage 2 Test 1: Pure-Go AnyTLS v2 (TCP mux + UoT v2 + PaddingScheme + Fallback + Eviction) ---

func TestStage2_AnyTLS_V2_TCP_UoT_Fallback_Eviction(t *testing.T) {
	echoTCP := startTCPEcho(t)
	echoUDP := startUDPEcho(t)
	decoyAddr := startHTTPDecoy(t)
	port := freePort(t)
	cacheDir := t.TempDir()

	uuidA := "aaaa1111-1111-2222-3333-aaaaaaaaaaaa"
	uuidB := "bbbb2222-1111-2222-3333-bbbbbbbbbbbb"

	tp := newTestPanel(t, map[string]any{
		"protocol":       "anytls",
		"listen_ip":      "127.0.0.1",
		"server_port":    port,
		"server_name":    "anytls.test.local",
		"padding_scheme": []string{"stop=4", "0=30-30", "1=100-200"},
		"base_config":    map[string]int{"pull_interval": 60, "push_interval": 60},
	}, []panel.User{
		{ID: 101, UUID: uuidA},
		{ID: 102, UUID: uuidB},
	})

	boolTrue := true
	nd, err := node.New(config.NodeConfig{
		Name:             "anytls-1",
		PanelURL:         tp.srv.URL,
		PanelToken:       "tok",
		NodeID:           30,
		NodeType:         "anytls",
		ReportMode:       "v1",
		ListenIP:         "127.0.0.1",
		CertMode:         "selfsigned",
		FallbackAddr:     decoyAddr,
		TCPIdleTimeout:   "1m",
		UDPIdleTimeout:   "30s",
		BlockPrivateIP:   &boolTrue,
		BlockBT:          &boolTrue,
		EnforceDeviceLim: &boolTrue,
	}, newTestShared(t, cacheDir))
	if err != nil {
		t.Fatal(err)
	}
	nd.AllowLoopbackForTest()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := nd.Start(ctx); err != nil {
		t.Fatalf("anytls Start: %v", err)
	}

	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))

	// 1. Unauthorized HTTP probe MUST fall back to decoy!
	probe, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = probe.Write([]byte("GET / HTTP/1.1\r\nHost: anytls.test.local\r\n\r\n"))
	probeResp, _ := io.ReadAll(probe)
	_ = probe.Close()
	if !bytes.Contains(probeResp, []byte("TROJAN-DECOY")) {
		t.Fatalf("expected AnyTLS fallback decoy response, got %q", string(probeResp))
	}

	writeAnyFrame := func(w io.Writer, cmd uint8, sid uint32, data []byte) error {
		var hdr [7]byte
		hdr[0] = cmd
		binary.BigEndian.PutUint32(hdr[1:5], sid)
		binary.BigEndian.PutUint16(hdr[5:7], uint16(len(data)))
		if _, err := w.Write(hdr[:]); err != nil {
			return err
		}
		if len(data) > 0 {
			_, err := w.Write(data)
			return err
		}
		return nil
	}
	readAnyFrame := func(r io.Reader) (uint8, uint32, []byte, error) {
		var hdr [7]byte
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return 0, 0, nil, err
		}
		dlen := binary.BigEndian.Uint16(hdr[5:7])
		var data []byte
		if dlen > 0 {
			data = make([]byte, dlen)
			if _, err := io.ReadFull(r, data); err != nil {
				return 0, 0, nil, err
			}
		}
		return hdr[0], binary.BigEndian.Uint32(hdr[1:5]), data, nil
	}

	openAnySession := func(uuid string) *tls.Conn {
		c, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true})
		if err != nil {
			t.Fatalf("anytls dial: %v", err)
		}
		h := sha256.Sum256([]byte(uuid))
		var hs bytes.Buffer
		hs.Write(h[:])
		hs.Write([]byte{0x00, 0x08})
		hs.Write(bytes.Repeat([]byte("P"), 8))
		if _, err := c.Write(hs.Bytes()); err != nil {
			t.Fatal(err)
		}
		// cmdSettings (4)
		if err := writeAnyFrame(c, 4, 0, []byte("v=2\nclient=test/1.0\npadding-md5=outdated\n")); err != nil {
			t.Fatal(err)
		}
		// Expect cmdServerSettings (10) and cmdUpdatePaddingScheme (6)
		gotSrv, gotPad := false, false
		for i := 0; i < 2; i++ {
			cmd, _, data, err := readAnyFrame(c)
			if err != nil {
				t.Fatalf("read handshake frame %d: %v", i, err)
			}
			if cmd == 10 && strings.Contains(string(data), "v=2") {
				gotSrv = true
			}
			if cmd == 6 && strings.Contains(string(data), "stop=4") {
				gotPad = true
			}
		}
		if !gotSrv || !gotPad {
			t.Fatalf("expected cmdServerSettings & cmdUpdatePaddingScheme, got srv=%v pad=%v", gotSrv, gotPad)
		}
		return c
	}

	sessA := openAnySession(uuidA)
	defer sessA.Close()

	// 2. Heartbeat (cmdHeartRequest=8 -> cmdHeartResponse=9)
	_ = writeAnyFrame(sessA, 8, 0, nil)
	if cmd, _, _, err := readAnyFrame(sessA); err != nil || cmd != 9 {
		t.Fatalf("heartbeat failed: cmd=%d err=%v", cmd, err)
	}

	// 3. Stream 1: TCP echo via cmdSYN(1) + cmdPSH(2)
	var synData bytes.Buffer
	synData.WriteByte(0x01)
	synData.Write(echoTCP.IP.To4())
	synData.WriteByte(byte(echoTCP.Port >> 8))
	synData.WriteByte(byte(echoTCP.Port))
	synData.WriteString("anytls-v2-tcp-stream-1")
	_ = writeAnyFrame(sessA, 1, 1, nil)
	_ = writeAnyFrame(sessA, 2, 1, synData.Bytes())

	// Expect cmdSYNACK(7) + echoed cmdPSH(2)
	gotAck, gotEcho := false, false
	for !gotEcho {
		cmd, sid, data, err := readAnyFrame(sessA)
		if err != nil {
			t.Fatalf("read stream 1: %v", err)
		}
		if cmd == 7 && sid == 1 {
			if len(data) > 0 {
				t.Fatalf("unexpected SYNACK error: %q", string(data))
			}
			gotAck = true
		} else if cmd == 2 && sid == 1 {
			if string(data) != "anytls-v2-tcp-stream-1" {
				t.Fatalf("echo mismatch: %q", string(data))
			}
			gotEcho = true
		}
	}
	if !gotAck {
		t.Fatalf("expected cmdSYNACK for stream 1")
	}

	// 4. Stream 2: Spec-compliant UDP-over-TCP v2 (sp.v2.udp-over-tcp.arpa, isConnect=0)
	// Per official SagerNet/sing/common/uot/{protocol,conn}.go (CR-1):
	//   - Stream Header: [isConnect=0] [Initial Destination: RFC 1928 Socks5 ATYP 0x01=IPv4 0.0.0.0:0]
	//   - Per-Packet:    [UoT v2 AddrParser ATYP 0x00=IPv4][IP][Port][len:2][payload]
	uotHost := "sp.v2.udp-over-tcp.arpa"
	var uotInit bytes.Buffer
	uotInit.WriteByte(0x03) // RFC 1928 Domain for outer AnyTLS target
	uotInit.WriteByte(byte(len(uotHost)))
	uotInit.WriteString(uotHost)
	uotInit.Write([]byte{0x00, 0x00}) // port 0
	uotInit.WriteByte(0x00)           // isConnect=0
	// Mandatory initial Destination in UoT v2 stream header uses RFC 1928 ATYP=0x01 IPv4 0.0.0.0:0 (CR-1)!
	uotInit.Write([]byte{0x01, 0, 0, 0, 0, 0, 0})
	// First UDP packet: [UoT v2 ATYP 0x00][IPv4][Port][len:2][payload]
	udpMsg := []byte("anytls-uot-v2-udp-ok")
	uotInit.WriteByte(0x00) // UoT v2 per-packet IPv4 = 0x00 (NOT 0x01!)
	uotInit.Write(echoUDP.IP.To4())
	uotInit.WriteByte(byte(echoUDP.Port >> 8))
	uotInit.WriteByte(byte(echoUDP.Port))
	uotInit.WriteByte(byte(len(udpMsg) >> 8))
	uotInit.WriteByte(byte(len(udpMsg)))
	uotInit.Write(udpMsg)

	_ = writeAnyFrame(sessA, 1, 2, nil)
	_ = writeAnyFrame(sessA, 2, 2, uotInit.Bytes())

	gotUoT := false
	for !gotUoT {
		cmd, sid, data, err := readAnyFrame(sessA)
		if err != nil {
			t.Fatalf("read UoT stream 2: %v", err)
		}
		if cmd == 7 && sid == 2 {
			if len(data) > 0 {
				t.Fatalf("UoT SYNACK err: %q", string(data))
			}
		} else if cmd == 2 && sid == 2 {
			if !bytes.HasSuffix(data, udpMsg) {
				t.Fatalf("UoT echo mismatch: %q", string(data))
			}
			gotUoT = true
		}
	}

	// 5. Evict UserB while UserA stays alive!
	sessB := openAnySession(uuidB)
	defer sessB.Close()
	nd.ApplyUsersHot([]panel.User{{ID: 101, UUID: uuidA}})

	_ = sessB.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, _, _, err := readAnyFrame(sessB); err == nil {
		t.Fatalf("expected evicted UserB AnyTLS session to terminate")
	}

	// UserA heartbeat still works!
	_ = writeAnyFrame(sessA, 8, 0, nil)
	if cmd, _, _, err := readAnyFrame(sessA); err != nil || cmd != 9 {
		t.Fatalf("expected UserA to survive eviction: cmd=%d err=%v", cmd, err)
	}

	nd.Stop()
	tp.mu.Lock()
	u101 := tp.pushed["101"]
	tp.mu.Unlock()
	if u101[0] == 0 || u101[1] == 0 {
		t.Fatalf("expected non-zero AnyTLS traffic billing for User 101, got %+v", u101)
	}
	t.Logf("[PASS] Pure-Go AnyTLS v2 TCP+UoT+PaddingScheme+Fallback+Eviction+Billing(%+v) verified!", u101)
}

// --- Stage 2 Test 2: Official Hysteria2 v2.14.1 (Salamander + TCP/UDP + Per-User 2Mbps Limit + BT Block + Eviction) ---

func TestStage2_Hysteria2_OfficialClient_Salamander_RateLimit_BT_Eviction(t *testing.T) {
	echoTCP := startTCPEcho(t)
	echoUDP := startUDPEcho(t)
	port := freePort(t)
	cacheDir := t.TempDir()

	uuidA := "hy2-user-limited-2mbps"
	uuidB := "hy2-user-evictable"
	obfsPass := "salamander-stage2-key"

	tp := newTestPanel(t, map[string]any{
		"protocol":      "hysteria2",
		"listen_ip":     "127.0.0.1",
		"server_port":   port,
		"server_name":   "hy2.test.local",
		"obfs":          "salamander",
		"obfs_password": obfsPass,
		"up_mbps":       100,
		"down_mbps":     100,
		"base_config":   map[string]int{"pull_interval": 60, "push_interval": 60},
	}, []panel.User{
		{ID: 201, UUID: uuidA, SpeedLimit: 2}, // 2 Mbps per-user rate limit!
		{ID: 202, UUID: uuidB, SpeedLimit: 0},
	})

	boolTrue := true
	nd, err := node.New(config.NodeConfig{
		Name:             "hy2-1",
		PanelURL:         tp.srv.URL,
		PanelToken:       "tok",
		NodeID:           40,
		NodeType:         "hysteria2",
		ReportMode:       "v1",
		ListenIP:         "127.0.0.1",
		CertMode:         "selfsigned",
		TCPIdleTimeout:   "1m",
		UDPIdleTimeout:   "30s",
		BlockPrivateIP:   &boolTrue,
		BlockBT:          &boolTrue,
		EnforceDeviceLim: &boolTrue,
	}, newTestShared(t, cacheDir))
	if err != nil {
		t.Fatal(err)
	}
	nd.AllowLoopbackForTest()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := nd.Start(ctx); err != nil {
		t.Fatalf("hysteria2 Start: %v", err)
	}

	srvUDPAddr, _ := net.ResolveUDPAddr("udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	dialHy2 := func(auth string) hyclient.Client {
		cli, _, err := hyclient.NewClient(&hyclient.Config{
			ServerAddr:  srvUDPAddr,
			Auth:        auth,
			ConnFactory: testSalamanderFactory{psk: []byte(obfsPass)},
			TLSConfig: hyclient.TLSConfig{
				ServerName:         "hy2.test.local",
				InsecureSkipVerify: true,
			},
			BandwidthConfig: hyclient.BandwidthConfig{
				MaxTx: 100 * 125000,
				MaxRx: 100 * 125000,
			},
		})
		if err != nil {
			t.Fatalf("hy2 client dial (%s): %v", auth, err)
		}
		return cli
	}

	cliA := dialHy2(uuidA)
	defer cliA.Close()
	cliB := dialHy2(uuidB)
	defer cliB.Close()

	// 1. UDP Echo over official Hysteria2 Salamander!
	hyUDP, err := cliB.UDP()
	if err != nil {
		t.Fatalf("hy2 UDP open: %v", err)
	}
	if err := hyUDP.Send([]byte("hy2-udp-salamander-ok"), echoUDP.String()); err != nil {
		t.Fatalf("hy2 UDP send: %v", err)
	}
	gotU, _, err := hyUDP.Receive()
	if err != nil || string(gotU) != "hy2-udp-salamander-ok" {
		t.Fatalf("hy2 UDP echo mismatch: got=%q err=%v", string(gotU), err)
	}
	_ = hyUDP.Close()

	// 2. BitTorrent blocking via hy2Hook!
	btStream, err := cliB.TCP(echoTCP.String())
	if err == nil {
		_, _ = btStream.Write(append([]byte("\x13BitTorrent protocol"), make([]byte, 48)...))
		_ = btStream.SetReadDeadline(time.Now().Add(time.Second))
		tmp := make([]byte, 32)
		if n, rErr := btStream.Read(tmp); rErr == nil && n > 0 {
			t.Fatalf("expected Hysteria2 RequestHook to block BitTorrent, got %d bytes", n)
		}
		_ = btStream.Close()
	}

	// 3. Per-user 2 Mbps speed limit verification on UserA (512 KB echo => ~250 KB/s => >=1.4s)!
	sA, err := cliA.TCP(echoTCP.String())
	if err != nil {
		t.Fatalf("hy2 cliA TCP: %v", err)
	}
	defer sA.Close()
	chunk := bytes.Repeat([]byte("H"), 512*1024)
	t0 := time.Now()
	go func() {
		_, _ = sA.Write(chunk)
	}()
	rx := make([]byte, len(chunk))
	if _, err := io.ReadFull(sA, rx); err != nil {
		t.Fatalf("hy2 cliA read 512KB: %v", err)
	}
	elapsed := time.Since(t0)
	if elapsed < 1400*time.Millisecond {
		t.Fatalf("expected 2 Mbps per-user rate limit (>=1.4s for 512KB), finished too fast in %v", elapsed)
	}

	// 4. Evict UserB while UserA stays alive!
	sB, err := cliB.TCP(echoTCP.String())
	if err != nil {
		t.Fatalf("hy2 cliB TCP: %v", err)
	}
	_, _ = sB.Write([]byte("pingB"))
	pb := make([]byte, 5)
	_, _ = io.ReadFull(sB, pb)

	nd.ApplyUsersHot([]panel.User{{ID: 201, UUID: uuidA, SpeedLimit: 2}})

	_ = sB.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := sB.Read(pb); err == nil {
		t.Fatalf("expected evicted UserB Hysteria2 stream to close")
	}
	_ = sB.Close()

	// UserA still alive!
	_, _ = sA.Write([]byte("aliveA"))
	pa := make([]byte, 6)
	if _, err := io.ReadFull(sA, pa); err != nil || string(pa) != "aliveA" {
		t.Fatalf("expected UserA to survive eviction: %v", err)
	}

	nd.Stop()
	tp.mu.Lock()
	u201 := tp.pushed["201"]
	tp.mu.Unlock()
	if u201[0] < 512*1024 || u201[1] < 512*1024 {
		t.Fatalf("expected >=512KB up & down billing for User 201, got %+v", u201)
	}
	t.Logf("[PASS] Official Hysteria2 v2.14.1 Salamander + UDP + 2Mbps limit (%v) + BT block + Eviction + Billing(%+v) verified!", elapsed, u201)
}

// --- Stage 3 Test 1: VLESS + Vision + Official xtls/reality (Fallback + TLS 1.3 Direct Switch) + VLESS TLS + UDP ---

func TestStage3_VLESS_REALITY_Vision_DirectSwitch_And_TLS_UDP(t *testing.T) {
	decoyName := "decoy.vless.local"
	decoyAddr := startDecoyTLS13(t, decoyName, "REALITY-DECOY-OK")
	innerTLSAddr := startInnerTLS13Echo(t, "inner.target.local")
	echoUDP := startUDPEcho(t)
	realityPort := freePort(t)
	tlsPort := freePort(t)
	cacheDir := t.TempDir()

	privKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	shortID := [8]byte{0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89}
	uuidA := "33333333-4444-5555-6666-777777777777"
	uuidB := "88888888-4444-5555-6666-999999999999"

	tpReality := newTestPanel(t, map[string]any{
		"protocol":    "vless",
		"listen_ip":   "127.0.0.1",
		"server_port": realityPort,
		"tls":         2,
		"flow":        "xtls-rprx-vision",
		"tls_settings": map[string]any{
			"dest":        decoyAddr,
			"server_name": decoyName,
			"private_key": base64.RawURLEncoding.EncodeToString(privKey.Bytes()),
			"short_id":    hex.EncodeToString(shortID[:]),
		},
		"base_config": map[string]int{"pull_interval": 60, "push_interval": 60},
	}, []panel.User{
		{ID: 301, UUID: uuidA},
		{ID: 302, UUID: uuidB},
	})

	boolTrue := true
	shared := newTestShared(t, cacheDir)
	ndR, err := node.New(config.NodeConfig{
		Name:             "vless-reality-1",
		PanelURL:         tpReality.srv.URL,
		PanelToken:       "tok",
		NodeID:           50,
		NodeType:         "vless",
		ReportMode:       "v1",
		ListenIP:         "127.0.0.1",
		CertMode:         "reality",
		TCPIdleTimeout:   "1m",
		UDPIdleTimeout:   "30s",
		BlockPrivateIP:   &boolTrue,
		BlockBT:          &boolTrue,
		EnforceDeviceLim: &boolTrue,
	}, shared)
	if err != nil {
		t.Fatal(err)
	}
	ndR.AllowLoopbackForTest()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := ndR.Start(ctx); err != nil {
		t.Fatalf("vless reality Start: %v", err)
	}

	// Wait briefly for reality.DetectPostHandshakeRecordsLens startup probe.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if v, ok := reality.GlobalPostHandshakeRecordsLens.Load(decoyAddr + " " + decoyName + " 2"); ok {
			if _, ready := v.([]int); ready {
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
	}

	rAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(realityPort))

	// 1. Unauthorized prober MUST transparently mirror decoy TLS 1.3 site!
	probeConn, err := tls.Dial("tcp", rAddr, &tls.Config{
		ServerName:         decoyName,
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS13,
	})
	if err != nil {
		t.Fatalf("REALITY probe dial: %v", err)
	}
	_, _ = probeConn.Write([]byte("GET / HTTP/1.1\r\nHost: decoy.vless.local\r\n\r\n"))
	pResp, _ := io.ReadAll(probeConn)
	_ = probeConn.Close()
	if !bytes.Contains(pResp, []byte("REALITY-DECOY-OK")) {
		t.Fatalf("expected REALITY active probe to mirror decoy, got %q", string(pResp))
	}

	// 2. Authorized REALITY + VLESS + xtls-rprx-vision carrying REAL inner TLS 1.3 -> BOTH sides switch to raw direct TCP!
	uConn, err := dialAuthorizedReality(t, rAddr, decoyName, privKey.PublicKey(), shortID)
	if err != nil {
		t.Fatalf("authorized REALITY dial: %v", err)
	}
	defer uConn.Close()

	id16, _ := pvless.ParseUUID16(uuidA)
	// Build VLESS request header with protobuf Addons { field 1 = "xtls-rprx-vision" }
	flowStr := "xtls-rprx-vision"
	addons := append([]byte{0x0a, byte(len(flowStr))}, []byte(flowStr)...)
	var vhdr bytes.Buffer
	vhdr.WriteByte(0x00) // ver 0
	vhdr.Write(id16[:])
	vhdr.WriteByte(byte(len(addons)))
	vhdr.Write(addons)
	vhdr.WriteByte(0x01) // TCP
	vhdr.WriteByte(byte(innerTLSAddr.Port >> 8))
	vhdr.WriteByte(byte(innerTLSAddr.Port))
	vhdr.WriteByte(0x01) // VLESS IPv4 = 1
	vhdr.Write(innerTLSAddr.IP.To4())
	if _, err := uConn.Write(vhdr.Bytes()); err != nil {
		t.Fatal(err)
	}

	// Wrap uConn in a minimal Vision client net.Conn adapter to run a REAL Go crypto/tls 1.3 handshake inside!
	vClient := newTestVisionClientConn(uConn, id16)
	innerTLS := tls.Client(vClient, &tls.Config{
		ServerName:         "inner.target.local",
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS13,
		MaxVersion:         tls.VersionTLS13,
	})
	if err := innerTLS.Handshake(); err != nil {
		t.Fatalf("inner TLS 1.3 over VLESS+Vision+REALITY handshake failed: %v", err)
	}

	// Transfer 256 KB through inner TLS 1.3 -> triggers Vision CommandPaddingDirect on BOTH sides -> raw direct TCP!
	bigPayload := bytes.Repeat([]byte("V"), 256*1024)
	errCh := make(chan error, 1)
	go func() {
		_, wErr := innerTLS.Write(bigPayload)
		errCh <- wErr
	}()
	gotBig := make([]byte, len(bigPayload))
	if _, err := io.ReadFull(innerTLS, gotBig); err != nil {
		t.Fatalf("inner TLS 1.3 256KB echo read: %v", err)
	}
	if wErr := <-errCh; wErr != nil {
		t.Fatalf("inner TLS 1.3 256KB echo write: %v", wErr)
	}
	if !bytes.Equal(gotBig, bigPayload) {
		t.Fatalf("inner TLS 1.3 256KB echo payload corrupted")
	}
	if !vClient.readDirect.Load() || !vClient.writeDirect.Load() {
		t.Fatalf("expected BOTH Vision directions to switch to raw direct TCP (readDirect=%v, writeDirect=%v)",
			vClient.readDirect.Load(), vClient.writeDirect.Load())
	}
	_ = innerTLS.Close()

	ndR.Stop()
	tpReality.mu.Lock()
	u301 := tpReality.pushed["301"]
	tpReality.mu.Unlock()
	if u301[0] < 256*1024 || u301[1] < 256*1024 {
		t.Fatalf("expected >=256KB up & down billing for Vision direct splice, got %+v", u301)
	}

	// 3. Also verify VLESS+TLS UDP echo!
	tpTLS := newTestPanel(t, map[string]any{
		"protocol":    "vless",
		"listen_ip":   "127.0.0.1",
		"server_port": tlsPort,
		"tls":         1,
		"server_name": "vless-tls.test.local",
		"base_config": map[string]int{"pull_interval": 60, "push_interval": 60},
	}, []panel.User{{ID: 303, UUID: uuidA}})

	ndT, err := node.New(config.NodeConfig{
		Name: "vless-tls-1", PanelURL: tpTLS.srv.URL, PanelToken: "tok", NodeID: 51, NodeType: "vless",
		ReportMode: "v1", ListenIP: "127.0.0.1", CertMode: "selfsigned", TCPIdleTimeout: "1m", UDPIdleTimeout: "30s",
		BlockPrivateIP: &boolTrue, BlockBT: &boolTrue, EnforceDeviceLim: &boolTrue,
	}, shared)
	if err != nil {
		t.Fatal(err)
	}
	ndT.AllowLoopbackForTest()
	if err := ndT.Start(ctx); err != nil {
		t.Fatalf("vless tls Start: %v", err)
	}
	defer ndT.Stop()

	tc, err := tls.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(tlsPort)), &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	defer tc.Close()
	udpMsg := []byte("vless-udp-echo-ok")
	var uReq bytes.Buffer
	uReq.WriteByte(0x00)
	uReq.Write(id16[:])
	uReq.WriteByte(0x00) // addonsLen=0
	uReq.WriteByte(0x02) // UDP
	uReq.WriteByte(byte(echoUDP.Port >> 8))
	uReq.WriteByte(byte(echoUDP.Port))
	uReq.WriteByte(0x01)
	uReq.Write(echoUDP.IP.To4())
	uReq.WriteByte(byte(len(udpMsg) >> 8))
	uReq.WriteByte(byte(len(udpMsg)))
	uReq.Write(udpMsg)
	_, _ = tc.Write(uReq.Bytes())

	resp := make([]byte, 2+2+len(udpMsg))
	_ = tc.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(tc, resp); err != nil {
		t.Fatalf("vless UDP read: %v", err)
	}
	if string(resp[4:]) != string(udpMsg) {
		t.Fatalf("vless UDP mismatch: %q", string(resp[4:]))
	}
	t.Logf("[PASS] VLESS+REALITY fallback + Vision TLS 1.3 BOTH-SIDES Direct Switch (256KB, billing=%+v) + VLESS-TLS UDP verified!", u301)
}

// testVisionClientConn implements client-side xtls-rprx-vision framing over *utls.UConn
// so we can run a REAL crypto/tls 1.3 client handshake inside VLESS+Vision+REALITY!
type testVisionClientConn struct {
	uConn       *utls.UConn
	raw         net.Conn
	br          *bufio.Reader
	uuid        [16]byte
	writeMu     sync.Mutex
	writeFirst  bool
	writeDirect atomic.Bool
	readMu      sync.Mutex
	readFirst   bool
	readRespHdr bool
	readEnd     bool
	readDirect  atomic.Bool
	readBuf     bytes.Buffer
}

func newTestVisionClientConn(u *utls.UConn, uuid [16]byte) *testVisionClientConn {
	return &testVisionClientConn{
		uConn:      u,
		raw:        u.NetConn(),
		br:         bufio.NewReader(u),
		uuid:       uuid,
		writeFirst: true,
		readFirst:  true,
	}
}

func (c *testVisionClientConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.writeDirect.Load() {
		return c.raw.Write(p)
	}
	// Detect inner TLS 1.3 Application Data (0x17 0x03 0x03) -> emit CommandPaddingDirect (2) and switch to raw!
	cmd := uint8(0x00)
	if len(p) >= 3 && p[0] == 0x17 && p[1] == 0x03 && p[2] == 0x03 {
		cmd = 0x02
	}
	var pkt bytes.Buffer
	if c.writeFirst {
		pkt.Write(c.uuid[:])
		c.writeFirst = false
	}
	padLen := 64
	pkt.WriteByte(cmd)
	pkt.WriteByte(byte(len(p) >> 8))
	pkt.WriteByte(byte(len(p)))
	pkt.WriteByte(byte(padLen >> 8))
	pkt.WriteByte(byte(padLen))
	pkt.Write(p)
	pkt.Write(bytes.Repeat([]byte{0x42}, padLen))
	if _, err := c.uConn.Write(pkt.Bytes()); err != nil {
		return 0, err
	}
	if cmd == 0x01 {
		c.readEnd = true
	} else if cmd == 0x02 {
		c.writeDirect.Store(true)
	}
	return len(p), nil
}

func (c *testVisionClientConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if c.readBuf.Len() > 0 {
		return c.readBuf.Read(p)
	}
	if c.readDirect.Load() {
		return c.raw.Read(p)
	}
	if c.readEnd {
		return c.br.Read(p)
	}
	if !c.readRespHdr {
		var vh [2]byte
		if _, err := io.ReadFull(c.br, vh[:]); err != nil {
			return 0, err
		}
		c.readRespHdr = true
	}
	if c.readFirst {
		var id [16]byte
		if _, err := io.ReadFull(c.br, id[:]); err != nil {
			return 0, err
		}
		if id != c.uuid {
			return 0, errors.New("vision server UUID mismatch")
		}
		c.readFirst = false
	}
	var hdr [5]byte
	if _, err := io.ReadFull(c.br, hdr[:]); err != nil {
		return 0, err
	}
	cmd := hdr[0]
	cLen := int(binary.BigEndian.Uint16(hdr[1:3]))
	pLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	if cLen > 0 {
		content := make([]byte, cLen)
		if _, err := io.ReadFull(c.br, content); err != nil {
			return 0, err
		}
		c.readBuf.Write(content)
	}
	if pLen > 0 {
		if _, err := io.CopyN(io.Discard, c.br, int64(pLen)); err != nil {
			return 0, err
		}
	}
	if cmd == 0x01 {
		c.readEnd = true
	} else if cmd == 0x02 {
		// Server switched to direct raw TCP! Drain buffered bytes in br & uConn rawInput and switch!
		if c.br.Buffered() > 0 {
			extra := make([]byte, c.br.Buffered())
			_, _ = io.ReadFull(c.br, extra)
			c.readBuf.Write(extra)
		}
		if leftover := drainUConnReadBuffers(c.uConn); len(leftover) > 0 {
			c.readBuf.Write(leftover)
		}
		c.readDirect.Store(true)
	}
	if c.readBuf.Len() > 0 {
		return c.readBuf.Read(p)
	}
	return 0, nil
}

func (c *testVisionClientConn) Close() error                       { return c.uConn.Close() }
func (c *testVisionClientConn) LocalAddr() net.Addr                { return c.uConn.LocalAddr() }
func (c *testVisionClientConn) RemoteAddr() net.Addr               { return c.uConn.RemoteAddr() }
func (c *testVisionClientConn) SetDeadline(t time.Time) error      { return c.raw.SetDeadline(t) }
func (c *testVisionClientConn) SetReadDeadline(t time.Time) error  { return c.raw.SetReadDeadline(t) }
func (c *testVisionClientConn) SetWriteDeadline(t time.Time) error { return c.raw.SetWriteDeadline(t) }

type testSalamanderFactory struct{ psk []byte }

func (f testSalamanderFactory) New(_ net.Addr) (net.PacketConn, error) {
	raw, err := net.ListenUDP("udp", nil)
	if err != nil {
		return nil, err
	}
	return obfs.WrapPacketConnSalamander(raw, f.psk)
}

func drainUConnReadBuffers(u *utls.UConn) []byte {
	v := reflect.ValueOf(u.Conn).Elem()
	var out []byte
	if f := v.FieldByName("input"); f.IsValid() && f.CanAddr() {
		r := (*bytes.Reader)(unsafe.Pointer(f.UnsafeAddr()))
		if r.Len() > 0 {
			if b, err := io.ReadAll(r); err == nil {
				out = append(out, b...)
			}
		}
	}
	for _, name := range []string{"rawInput", "smallInput"} {
		f := v.FieldByName(name)
		if !f.IsValid() || !f.CanAddr() {
			continue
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
	return out
}

// --- Stage 3 Test 2: SOCKS5 Chain Outbound + SNI Sniffing + Global/Panel Audit Routes Merge ---

func TestStage3_SOCKS5Chain_SNISniff_PanelRoutesMerge(t *testing.T) {
	echoTCP := startTCPEcho(t)
	port := freePort(t)
	cacheDir := t.TempDir()

	// Start local mock RFC 1928 + RFC 1929 (user/pass) SOCKS5 server!
	var chainDialed atomic.Value
	s5Ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer s5Ln.Close()
	go func() {
		for {
			c, err := s5Ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				// Method negotiation
				var mHdr [2]byte
				if _, err := io.ReadFull(conn, mHdr[:]); err != nil {
					return
				}
				methods := make([]byte, mHdr[1])
				_, _ = io.ReadFull(conn, methods)
				_, _ = conn.Write([]byte{0x05, 0x02}) // require user/pass
				// RFC 1929 auth
				var aVer [2]byte
				_, _ = io.ReadFull(conn, aVer[:])
				u := make([]byte, aVer[1])
				_, _ = io.ReadFull(conn, u)
				var pLen [1]byte
				_, _ = io.ReadFull(conn, pLen[:])
				p := make([]byte, pLen[0])
				_, _ = io.ReadFull(conn, p)
				if string(u) != "chain-user" || string(p) != "chain-pass" {
					_, _ = conn.Write([]byte{0x01, 0x01})
					return
				}
				_, _ = conn.Write([]byte{0x01, 0x00})
				// CONNECT request
				var cHdr [4]byte
				_, _ = io.ReadFull(conn, cHdr[:])
				var dstHost string
				if cHdr[3] == 0x03 {
					var dl [1]byte
					_, _ = io.ReadFull(conn, dl[:])
					hb := make([]byte, dl[0])
					_, _ = io.ReadFull(conn, hb)
					dstHost = string(hb)
				}
				var pb [2]byte
				_, _ = io.ReadFull(conn, pb[:])
				dstPort := int(binary.BigEndian.Uint16(pb[:]))
				chainDialed.Store(dstHost + ":" + strconv.Itoa(dstPort))

				// Dial real local echoTCP and reply success
				up, err := net.Dial("tcp", echoTCP.String())
				if err != nil {
					_, _ = conn.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
					return
				}
				defer up.Close()
				_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})
				var wg sync.WaitGroup
				wg.Add(2)
				go func() { defer wg.Done(); _, _ = io.Copy(up, conn) }()
				go func() { defer wg.Done(); _, _ = io.Copy(conn, up) }()
				wg.Wait()
			}(c)
		}
	}()

	uuidA := "cccc3333-1111-2222-3333-cccccccccccc"
	tp := newTestPanel(t, map[string]any{
		"protocol":    "trojan",
		"listen_ip":   "127.0.0.1",
		"server_port": port,
		"routes": []map[string]any{
			{"id": 1, "action": "block", "match": []string{"panel-blocked.test"}},
		},
		"base_config": map[string]int{"pull_interval": 60, "push_interval": 60},
	}, []panel.User{{ID: 401, UUID: uuidA}})

	// Start local test UDP DNS responder so Fail-Closed SOCKS5 SSRF pre-check (H-9) resolves
	// api.chain-unlock.test -> public IP 93.184.216.34, evil-ssrf.chain-unlock.test -> 10.0.0.1,
	// and returns NXDOMAIN for unknown domains!
	mockDNSConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer mockDNSConn.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, raddr, rErr := mockDNSConn.ReadFrom(buf)
			if rErr != nil {
				return
			}
			var req dnsmessage.Message
			if uErr := req.Unpack(buf[:n]); uErr != nil || len(req.Questions) == 0 {
				continue
			}
			q := req.Questions[0]
			qName := strings.ToLower(q.Name.String())
			resp := dnsmessage.Message{
				Header: dnsmessage.Header{
					ID:                 req.Header.ID,
					Response:           true,
					RecursionDesired:   req.Header.RecursionDesired,
					RecursionAvailable: true,
					RCode:              dnsmessage.RCodeSuccess,
				},
				Questions: []dnsmessage.Question{q},
			}
			switch qName {
			case "api.chain-unlock.test.":
				resp.Answers = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
					Body:   &dnsmessage.AResource{A: [4]byte{93, 184, 216, 34}},
				}}
			case "evil-ssrf.chain-unlock.test.":
				resp.Answers = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
					Body:   &dnsmessage.AResource{A: [4]byte{10, 0, 0, 1}},
				}}
			default:
				resp.Header.RCode = dnsmessage.RCodeNameError
			}
			if wire, pErr := resp.Pack(); pErr == nil {
				_, _ = mockDNSConn.WriteTo(wire, raddr)
			}
		}
	}()

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	dnsRouter, _ := dns.NewRouter(config.DNSConfig{
		Strategy: "ipv4_only",
		Servers:  []string{mockDNSConn.LocalAddr().String()},
	}, logger)
	globalAudit, _ := audit.NewDomainMatcher([]audit.RuleSpec{
		{GroupID: 1, Name: "global-audit", Suffixes: []string{"global-blocked.test"}},
	}, logger)
	chainRouter, err := outbound.NewChainRouter([]config.OutboundConfig{{
		Name:         "res-socks5",
		Type:         "socks5",
		Address:      s5Ln.Addr().String(),
		Username:     "chain-user",
		Password:     "chain-pass",
		DomainSuffix: []string{"chain-unlock.test"},
	}}, logger)
	if err != nil {
		t.Fatal(err)
	}

	shared := node.SharedDeps{
		Runtime:          config.RuntimeConfig{MaxConns: 256, MaxConnsPerUser: 64, MaxUDPSessionsPerUser: 32, HandshakeTimeout: "5s"},
		CacheDir:         cacheDir,
		DNS:              dnsRouter,
		GlobalAuditMatch: globalAudit,
		ChainRouter:      chainRouter,
		Sniff:            true,
		Logger:           logger,
	}

	boolTrue := true
	nd, err := node.New(config.NodeConfig{
		Name: "chain-sniff-node", PanelURL: tp.srv.URL, PanelToken: "tok", NodeID: 60, NodeType: "trojan",
		ReportMode: "v1", ListenIP: "127.0.0.1", CertMode: "selfsigned", TCPIdleTimeout: "1m", UDPIdleTimeout: "30s",
		BlockPrivateIP: &boolTrue, BlockBT: &boolTrue, EnforceDeviceLim: &boolTrue,
	}, shared)
	if err != nil {
		t.Fatal(err)
	}
	nd.AllowLoopbackForTest()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := nd.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer nd.Stop()

	srvAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	dialTrojanDomain := func(host string, dstPort int) *tls.Conn {
		c, err := tls.Dial("tcp", srvAddr, &tls.Config{InsecureSkipVerify: true})
		if err != nil {
			t.Fatal(err)
		}
		var req bytes.Buffer
		req.WriteString(ptrojan.HashPassword(uuidA))
		req.WriteString("\r\n")
		req.WriteByte(0x01)
		if ip := net.ParseIP(host); ip != nil {
			req.WriteByte(0x01)
			req.Write(ip.To4())
		} else {
			req.WriteByte(0x03)
			req.WriteByte(byte(len(host)))
			req.WriteString(host)
		}
		req.WriteByte(byte(dstPort >> 8))
		req.WriteByte(byte(dstPort))
		req.WriteString("\r\n")
		_, _ = c.Write(req.Bytes())
		return c
	}

	// 1. Matched domain MUST route via authenticated SOCKS5 chain!
	cChain := dialTrojanDomain("api.chain-unlock.test", echoTCP.Port)
	_, _ = cChain.Write([]byte("via-socks5-chain"))
	rb := make([]byte, 16)
	_ = cChain.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(cChain, rb); err != nil || string(rb) != "via-socks5-chain" {
		t.Fatalf("SOCKS5 chain echo failed: %v", err)
	}
	_ = cChain.Close()
	if got := chainDialed.Load(); got != "api.chain-unlock.test:"+strconv.Itoa(echoTCP.Port) {
		t.Fatalf("expected SOCKS5 chain to receive domain, got %v", got)
	}

	// 1b. H-9 Fail-Closed: private-resolving AND unresolvable chain domains MUST be blocked BEFORE dialing SOCKS5!
	cSSRFChain := dialTrojanDomain("evil-ssrf.chain-unlock.test", echoTCP.Port)
	_, _ = cSSRFChain.Write([]byte("should-drop"))
	_ = cSSRFChain.SetReadDeadline(time.Now().Add(time.Second))
	if n, err := cSSRFChain.Read(rb); err == nil && n > 0 {
		t.Fatalf("expected private-resolving SOCKS5 chain domain to be blocked, got %d bytes", n)
	}
	_ = cSSRFChain.Close()

	cNXChain := dialTrojanDomain("nxdomain.chain-unlock.test", echoTCP.Port)
	_, _ = cNXChain.Write([]byte("should-drop"))
	_ = cNXChain.SetReadDeadline(time.Now().Add(time.Second))
	if n, err := cNXChain.Read(rb); err == nil && n > 0 {
		t.Fatalf("expected unresolvable SOCKS5 chain domain to be blocked Fail-Closed (H-9), got %d bytes", n)
	}
	_ = cNXChain.Close()

	// 2. Global audit rule MUST STILL block (panel routes merged, NOT overwritten)!
	cGlobal := dialTrojanDomain("sub.global-blocked.test", echoTCP.Port)
	_, _ = cGlobal.Write([]byte("should-drop"))
	_ = cGlobal.SetReadDeadline(time.Now().Add(time.Second))
	if n, err := cGlobal.Read(rb); err == nil && n > 0 {
		t.Fatalf("expected global-blocked.test to be blocked even when panel pushes routes")
	}
	_ = cGlobal.Close()

	// 3. Panel-pushed block route MUST block!
	cPanel := dialTrojanDomain("sub.panel-blocked.test", echoTCP.Port)
	_, _ = cPanel.Write([]byte("should-drop"))
	_ = cPanel.SetReadDeadline(time.Now().Add(time.Second))
	if n, err := cPanel.Read(rb); err == nil && n > 0 {
		t.Fatalf("expected panel-blocked.test to be blocked")
	}
	_ = cPanel.Close()

	// 4. Raw IP destination carrying TLS ClientHello with SNI=sub.panel-blocked.test MUST be caught by SniffHost!
	cSniff := dialTrojanDomain("127.0.0.1", echoTCP.Port)
	// Generate a real TLS ClientHello packet targeting sub.panel-blocked.test
	p1, p2 := net.Pipe()
	go func() {
		tc := tls.Client(p1, &tls.Config{ServerName: "sub.panel-blocked.test", InsecureSkipVerify: true})
		_ = tc.Handshake()
		_ = p1.Close()
	}()
	chBuf := make([]byte, 2048)
	nCH, _ := p2.Read(chBuf)
	_ = p2.Close()

	_, _ = cSniff.Write(chBuf[:nCH])
	_ = cSniff.SetReadDeadline(time.Now().Add(time.Second))
	if n, err := cSniff.Read(rb); err == nil && n > 0 {
		t.Fatalf("expected raw-IP TLS ClientHello with blocked SNI to be dropped by SniffHost, got %d bytes", n)
	}
	_ = cSniff.Close()

	t.Logf("[PASS] SOCKS5 Chain (RFC1929 auth) + Global/Panel Audit Routes Merge + Raw-IP SNI Sniff Blocking verified!")
}

// --- Stage 3 P0 Regression Test: VLESS+Vision+REALITY XUDP (cmd=0x03 FullCone) + VLESS-TLS Fallback + Network Reject ---

func TestStage3_VLESS_Vision_XUDP_FullCone_And_TLSFallback_And_NetworkCheck(t *testing.T) {
	decoyName := "decoy.xudp.local"
	decoyAddr := startDecoyTLS13(t, decoyName, "XUDP-DECOY-OK")
	httpDecoy := startHTTPDecoy(t)
	echoUDP1 := startUDPEcho(t)
	echoUDP2 := startUDPEcho(t)
	realityPort := freePort(t)
	tlsPort := freePort(t)
	cacheDir := t.TempDir()

	privKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	shortID := [8]byte{0xde, 0xad, 0xbe, 0xef, 0x11, 0x22, 0x33, 0x44}
	uuidA := "55555555-6666-7777-8888-999999999999"
	id16, _ := pvless.ParseUUID16(uuidA)
	boolTrue := true
	shared := newTestShared(t, cacheDir)

	// 1. Verify unsupported network="ws" fails loudly at Start!
	tpWS := newTestPanel(t, map[string]any{
		"protocol":    "vless",
		"network":     "ws",
		"listen_ip":   "127.0.0.1",
		"server_port": freePort(t),
		"tls":         1,
		"base_config": map[string]int{"pull_interval": 60, "push_interval": 60},
	}, []panel.User{{ID: 500, UUID: uuidA}})
	ndWS, err := node.New(config.NodeConfig{
		Name: "vless-ws-reject", PanelURL: tpWS.srv.URL, PanelToken: "tok", NodeID: 70, NodeType: "vless",
		ReportMode: "v1", ListenIP: "127.0.0.1", CertMode: "selfsigned",
		BlockPrivateIP: &boolTrue, BlockBT: &boolTrue, EnforceDeviceLim: &boolTrue,
	}, shared)
	if err != nil {
		t.Fatal(err)
	}
	if err := ndWS.Start(context.Background()); err == nil {
		ndWS.Stop()
		t.Fatalf("expected VLESS network=ws to fail loudly, but it started")
	}

	// 2. Start VLESS + Vision + REALITY node and test FullCone XUDP (cmd=0x03) wrapped in Vision padding!
	tpR := newTestPanel(t, map[string]any{
		"protocol":    "vless",
		"network":     "tcp",
		"listen_ip":   "127.0.0.1",
		"server_port": realityPort,
		"tls":         2,
		"flow":        "xtls-rprx-vision",
		"tls_settings": map[string]any{
			"dest":        decoyAddr,
			"server_name": decoyName,
			"server_port": 443, // numeric PHP style!
			"private_key": base64.RawURLEncoding.EncodeToString(privKey.Bytes()),
			"short_id":    hex.EncodeToString(shortID[:]),
			"xver":        0,
		},
		"base_config": map[string]int{"pull_interval": 60, "push_interval": 60},
	}, []panel.User{{ID: 501, UUID: uuidA}})

	ndR, err := node.New(config.NodeConfig{
		Name: "vless-xudp-node", PanelURL: tpR.srv.URL, PanelToken: "tok", NodeID: 71, NodeType: "vless",
		ReportMode: "v1", ListenIP: "127.0.0.1", CertMode: "reality", TCPIdleTimeout: "1m", UDPIdleTimeout: "30s",
		BlockPrivateIP: &boolTrue, BlockBT: &boolTrue, EnforceDeviceLim: &boolTrue,
	}, shared)
	if err != nil {
		t.Fatal(err)
	}
	ndR.AllowLoopbackForTest()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := ndR.Start(ctx); err != nil {
		t.Fatalf("vless reality Start: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if v, ok := reality.GlobalPostHandshakeRecordsLens.Load(decoyAddr + " " + decoyName + " 2"); ok {
			if _, ready := v.([]int); ready {
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
	}

	rAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(realityPort))
	uConn, err := dialAuthorizedReality(t, rAddr, decoyName, privKey.PublicKey(), shortID)
	if err != nil {
		t.Fatalf("authorized REALITY dial: %v", err)
	}
	defer uConn.Close()

	// Send VLESS header with flow="xtls-rprx-vision" and cmd=0x03 (CommandMux / XUDP — NO port/addr!)
	flowStr := "xtls-rprx-vision"
	addons := append([]byte{0x0a, byte(len(flowStr))}, []byte(flowStr)...)
	var vhdr bytes.Buffer
	vhdr.WriteByte(0x00)
	vhdr.Write(id16[:])
	vhdr.WriteByte(byte(len(addons)))
	vhdr.Write(addons)
	vhdr.WriteByte(0x03) // CommandMux (XUDP)
	if _, err := uConn.Write(vhdr.Bytes()); err != nil {
		t.Fatal(err)
	}

	vClient := newTestVisionClientConn(uConn, id16)

	// Build XUDP New frame targeting echoUDP1 (matching Xray-core common/xudp/xudp.go!)
	buildXUDPNew := func(sid uint16, dst *net.UDPAddr, payload []byte) []byte {
		var meta bytes.Buffer
		meta.WriteByte(byte(sid >> 8))
		meta.WriteByte(byte(sid))
		meta.WriteByte(1) // StatusNew
		meta.WriteByte(1) // OptData
		meta.WriteByte(2) // Network_UDP
		meta.WriteByte(byte(dst.Port >> 8))
		meta.WriteByte(byte(dst.Port))
		meta.WriteByte(0x01) // VLESS IPv4
		meta.Write(dst.IP.To4())
		meta.Write([]byte{1, 2, 3, 4, 5, 6, 7, 8}) // 8B GlobalID
		var out bytes.Buffer
		out.WriteByte(byte(meta.Len() >> 8))
		out.WriteByte(byte(meta.Len()))
		out.Write(meta.Bytes())
		out.WriteByte(byte(len(payload) >> 8))
		out.WriteByte(byte(len(payload)))
		out.Write(payload)
		return out.Bytes()
	}
	buildXUDPKeep := func(sid uint16, dst *net.UDPAddr, payload []byte) []byte {
		var meta bytes.Buffer
		meta.WriteByte(byte(sid >> 8))
		meta.WriteByte(byte(sid))
		meta.WriteByte(2) // StatusKeep
		meta.WriteByte(1) // OptData
		meta.WriteByte(2) // Network_UDP (FullCone per-packet target!)
		meta.WriteByte(byte(dst.Port >> 8))
		meta.WriteByte(byte(dst.Port))
		meta.WriteByte(0x01)
		meta.Write(dst.IP.To4())
		var out bytes.Buffer
		out.WriteByte(byte(meta.Len() >> 8))
		out.WriteByte(byte(meta.Len()))
		out.Write(meta.Bytes())
		out.WriteByte(byte(len(payload) >> 8))
		out.WriteByte(byte(len(payload)))
		out.Write(payload)
		return out.Bytes()
	}
	readXUDPReply := func(r io.Reader) (uint16, int, []byte, error) {
		var lBuf [2]byte
		if _, err := io.ReadFull(r, lBuf[:]); err != nil {
			return 0, 0, nil, err
		}
		mLen := int(binary.BigEndian.Uint16(lBuf[:]))
		meta := make([]byte, mLen)
		if _, err := io.ReadFull(r, meta); err != nil {
			return 0, 0, nil, err
		}
		sid := binary.BigEndian.Uint16(meta[0:2])
		srcPort := int(binary.BigEndian.Uint16(meta[5:7]))
		if _, err := io.ReadFull(r, lBuf[:]); err != nil {
			return 0, 0, nil, err
		}
		pLen := int(binary.BigEndian.Uint16(lBuf[:]))
		payload := make([]byte, pLen)
		if _, err := io.ReadFull(r, payload); err != nil {
			return 0, 0, nil, err
		}
		return sid, srcPort, payload, nil
	}

	// Send packet 1 to echoUDP1 via XUDP StatusNew (wrapped in Vision padding!)
	if _, err := vClient.Write(buildXUDPNew(0, echoUDP1, []byte("xudp-vision-pkt1"))); err != nil {
		t.Fatalf("write XUDP pkt1: %v", err)
	}
	_ = vClient.SetReadDeadline(time.Now().Add(3 * time.Second))
	sid, srcPort, got1, err := readXUDPReply(vClient)
	if err != nil || sid != 0 || srcPort != echoUDP1.Port || string(got1) != "xudp-vision-pkt1" {
		t.Fatalf("XUDP pkt1 reply mismatch: sid=%d port=%d(want %d) payload=%q err=%v", sid, srcPort, echoUDP1.Port, string(got1), err)
	}

	// Send packet 2 on SAME XUDP session to echoUDP2 via StatusKeep (proving FullCone multi-destination UDP!)
	if _, err := vClient.Write(buildXUDPKeep(0, echoUDP2, []byte("xudp-fullcone-pkt2"))); err != nil {
		t.Fatalf("write XUDP pkt2: %v", err)
	}
	sid2, srcPort2, got2, err := readXUDPReply(vClient)
	if err != nil || sid2 != 0 || srcPort2 != echoUDP2.Port || string(got2) != "xudp-fullcone-pkt2" {
		t.Fatalf("XUDP pkt2 FullCone reply mismatch: sid=%d port=%d(want %d) payload=%q err=%v", sid2, srcPort2, echoUDP2.Port, string(got2), err)
	}
	_ = uConn.Close()
	ndR.Stop()

	tpR.mu.Lock()
	u501 := tpR.pushed["501"]
	tpR.mu.Unlock()
	if u501[0] < 34 || u501[1] < 34 {
		t.Fatalf("expected XUDP traffic billing for User 501, got %+v", u501)
	}

	// 3. Verify VLESS+TLS unauthorized HTTP probe falls back cleanly to FallbackAddr!
	tpTLS := newTestPanel(t, map[string]any{
		"protocol":    "vless",
		"listen_ip":   "127.0.0.1",
		"server_port": tlsPort,
		"tls":         1,
		"base_config": map[string]int{"pull_interval": 60, "push_interval": 60},
	}, []panel.User{{ID: 502, UUID: uuidA}})
	ndTLS, err := node.New(config.NodeConfig{
		Name: "vless-tls-fb", PanelURL: tpTLS.srv.URL, PanelToken: "tok", NodeID: 72, NodeType: "vless",
		ReportMode: "v1", ListenIP: "127.0.0.1", CertMode: "selfsigned", FallbackAddr: httpDecoy,
		BlockPrivateIP: &boolTrue, BlockBT: &boolTrue, EnforceDeviceLim: &boolTrue,
	}, shared)
	if err != nil {
		t.Fatal(err)
	}
	ndTLS.AllowLoopbackForTest()
	if err := ndTLS.Start(ctx); err != nil {
		t.Fatalf("vless tls Start: %v", err)
	}
	defer ndTLS.Stop()

	probe, err := tls.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(tlsPort)), &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = probe.Write([]byte("GET / HTTP/1.1\r\nHost: vless-tls.local\r\n\r\n"))
	fbResp, _ := io.ReadAll(probe)
	_ = probe.Close()
	if !bytes.Contains(fbResp, []byte("TROJAN-DECOY")) {
		t.Fatalf("expected VLESS+TLS unauthorized probe to hit FallbackAddr decoy, got %q", string(fbResp))
	}

	t.Logf("[PASS] VLESS+Vision+REALITY FullCone XUDP (cmd=0x03, billing=%+v) + VLESS-TLS Fallback + WS Network Reject verified!", u501)
}

func TestStage3_VLESS_LocalRealityOverride_And_BuiltinFallback(t *testing.T) {
	decoyName := "local-decoy.test.local"
	decoyAddr := startDecoyTLS13(t, decoyName, "LOCAL-REALITY-OK")
	rPort := freePort(t)
	tlsPort := freePort(t)
	cacheDir := t.TempDir()

	privKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	shortID := [8]byte{0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80}
	uuidA := "99999999-1111-2222-3333-444444444444"
	boolTrue := true
	shared := newTestShared(t, cacheDir)

	// 1. Panel omits tls_settings completely (nil) -> node starts cleanly using local config.RealityConfig!
	tpR := newTestPanel(t, map[string]any{
		"protocol":    "vless",
		"listen_ip":   "127.0.0.1",
		"server_port": rPort,
		"tls":         2,
		"base_config": map[string]int{"pull_interval": 60, "push_interval": 60},
	}, []panel.User{{ID: 601, UUID: uuidA}})

	ndR, err := node.New(config.NodeConfig{
		Name: "vless-local-reality", PanelURL: tpR.srv.URL, PanelToken: "tok", NodeID: 80, NodeType: "vless",
		ReportMode: "v1", ListenIP: "127.0.0.1", CertMode: "reality", Flow: "xtls-rprx-vision",
		Reality: &config.RealityConfig{
			Dest:        decoyAddr,
			ServerNames: []string{decoyName},
			PrivateKey:  base64.RawURLEncoding.EncodeToString(privKey.Bytes()),
			ShortIDs:    []string{hex.EncodeToString(shortID[:])},
		},
		BlockPrivateIP: &boolTrue, BlockBT: &boolTrue, EnforceDeviceLim: &boolTrue,
	}, shared)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := ndR.Start(ctx); err != nil {
		t.Fatalf("local REALITY override Start failed: %v", err)
	}
	defer ndR.Stop()

	probeR, err := tls.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(rPort)), &tls.Config{
		ServerName: decoyName, InsecureSkipVerify: true, MinVersion: tls.VersionTLS13,
	})
	if err != nil {
		t.Fatalf("local REALITY probe failed: %v", err)
	}
	_, _ = probeR.Write([]byte("GET / HTTP/1.1\r\nHost: local-decoy.test.local\r\n\r\n"))
	rBody, _ := io.ReadAll(probeR)
	_ = probeR.Close()
	if !bytes.Contains(rBody, []byte("LOCAL-REALITY-OK")) {
		t.Fatalf("expected local REALITY decoy response, got %q", string(rBody))
	}

	// 2. VLESS+TLS with fallback_addr: "builtin" responds with nginx 404 without external web server!
	tpT := newTestPanel(t, map[string]any{
		"protocol":    "vless",
		"listen_ip":   "127.0.0.1",
		"server_port": tlsPort,
		"tls":         1,
		"base_config": map[string]int{"pull_interval": 60, "push_interval": 60},
	}, []panel.User{{ID: 602, UUID: uuidA}})

	ndT, err := node.New(config.NodeConfig{
		Name: "vless-builtin-fb", PanelURL: tpT.srv.URL, PanelToken: "tok", NodeID: 81, NodeType: "vless",
		ReportMode: "v1", ListenIP: "127.0.0.1", CertMode: "selfsigned", FallbackAddr: "builtin",
		BlockPrivateIP: &boolTrue, BlockBT: &boolTrue, EnforceDeviceLim: &boolTrue,
	}, shared)
	if err != nil {
		t.Fatal(err)
	}
	if err := ndT.Start(ctx); err != nil {
		t.Fatalf("builtin fallback Start failed: %v", err)
	}
	defer ndT.Stop()

	probeT, err := tls.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(tlsPort)), &tls.Config{
		InsecureSkipVerify: true,
		NextProtos:         []string{"http/1.1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = probeT.Write([]byte("GET / HTTP/1.1\r\nHost: builtin.local\r\n\r\n"))
	tBody, _ := io.ReadAll(probeT)
	_ = probeT.Close()
	if !bytes.Contains(tBody, []byte("404 Not Found")) || !bytes.Contains(tBody, []byte("Date:")) || bytes.Contains(tBody, []byte("Server: nginx")) {
		t.Fatalf("expected clean RFC-compliant builtin HTTP/1.1 404 response with Date and no forged Server header, got %q", string(tBody))
	}

	// 2b. Verify malformed HTTP garbage returns 400 Bad Request (P1-15) and returns in <1s (P0-5, no 10s cliff!)
	tStart := time.Now()
	probeBad, err := tls.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(tlsPort)), &tls.Config{
		InsecureSkipVerify: true,
		NextProtos:         []string{"http/1.1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = probeBad.Write([]byte("BADGARBAGE\r\n\r\n"))
	badBody, _ := io.ReadAll(probeBad)
	_ = probeBad.Close()
	if time.Since(tStart) > 2*time.Second {
		t.Fatalf("expected instant fallback (<2s) on short garbage probe, took %v", time.Since(tStart))
	}
	if !bytes.Contains(badBody, []byte("400 Bad Request")) {
		t.Fatalf("expected builtin HTTP/1.1 400 Bad Request on garbage probe, got %q", string(badBody))
	}

	// 3. Also verify HTTP/2 (ALPN: h2) probe against fallback_addr: "builtin" returns real HTTP/2 404 (zero PROTOCOL_ERROR!)
	h2Client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http2.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true,
				NextProtos:         []string{"h2"},
			},
		},
	}
	h2Resp, err := h2Client.Get("https://" + net.JoinHostPort("127.0.0.1", strconv.Itoa(tlsPort)) + "/")
	if err != nil {
		t.Fatalf("builtin HTTP/2 (ALPN h2) probe failed: %v", err)
	}
	h2Body, _ := io.ReadAll(h2Resp.Body)
	_ = h2Resp.Body.Close()
	if h2Resp.ProtoMajor != 2 || h2Resp.StatusCode != 404 || h2Resp.Header.Get("Server") != "" || !bytes.Contains(h2Body, []byte("404 page not found")) {
		t.Fatalf("unexpected builtin HTTP/2 decoy response: proto=%s status=%d server=%q body=%q",
			h2Resp.Proto, h2Resp.StatusCode, h2Resp.Header.Get("Server"), string(h2Body))
	}
	t.Logf("[PASS] Local nodes[].reality override + fallback_addr=builtin (both HTTP/1.1 AND HTTP/2 h2!) verified!")
}

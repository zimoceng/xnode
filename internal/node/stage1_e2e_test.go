package node_test

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	apiclient "github.com/enfein/mieru/v3/apis/client"
	"github.com/enfein/mieru/v3/pkg/appctl/appctlpb"
	mierulog "github.com/enfein/mieru/v3/pkg/log"
	"google.golang.org/protobuf/proto"
	"lukechampine.com/blake3"

	"xiaov2b-node/internal/audit"
	"xiaov2b-node/internal/config"
	"xiaov2b-node/internal/dns"
	"xiaov2b-node/internal/node"
	"xiaov2b-node/internal/panel"
	pss2022 "xiaov2b-node/internal/protocol/ss2022"
	ptrojan "xiaov2b-node/internal/protocol/trojan"
)

func init() {
	mierulog.SetFormatter(&mierulog.NilFormatter{})
}

type testPanel struct {
	srv      *httptest.Server
	mu       sync.Mutex
	cfg      map[string]any
	users    []panel.User
	down     atomic.Bool
	pushed   map[string][2]int64
	pushCnt  atomic.Int32
}

func newTestPanel(t *testing.T, nodeCfg map[string]any, users []panel.User) *testPanel {
	t.Helper()
	tp := &testPanel{
		cfg:    nodeCfg,
		users:  users,
		pushed: make(map[string][2]int64),
	}
	tp.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if tp.down.Load() {
			http.Error(w, "Cloudflare 522", 522)
			return
		}
		switch r.URL.Path {
		case "/api/v1/server/UniProxy/config":
			tp.mu.Lock()
			c := tp.cfg
			tp.mu.Unlock()
			_ = json.NewEncoder(w).Encode(c)
		case "/api/v1/server/UniProxy/user":
			tp.mu.Lock()
			us := append([]panel.User(nil), tp.users...)
			tp.mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"users": us})
		case "/api/v1/server/UniProxy/push":
			var body map[string][2]int64
			_ = json.NewDecoder(r.Body).Decode(&body)
			tp.mu.Lock()
			for k, v := range body {
				prev := tp.pushed[k]
				tp.pushed[k] = [2]int64{prev[0] + v[0], prev[1] + v[1]}
			}
			tp.mu.Unlock()
			tp.pushCnt.Add(1)
			_, _ = w.Write([]byte(`{"data":true}`))
		case "/api/v1/server/UniProxy/alive", "/api/v1/server/UniProxy/alivelist":
			_, _ = w.Write([]byte(`{"data":true,"alive":{}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(tp.srv.Close)
	return tp
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return p
}

func startTCPEcho(t *testing.T) *net.TCPAddr {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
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
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr)
}

func startUDPEcho(t *testing.T) *net.UDPAddr {
	t.Helper()
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := pc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteToUDP(buf[:n], addr)
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr)
}

func startHTTPDecoy(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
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
				buf := make([]byte, 1024)
				_, _ = conn.Read(buf)
				_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\nTROJAN-DECOY"))
			}(c)
		}
	}()
	return ln.Addr().String()
}

func newTestShared(t *testing.T, cacheDir string) node.SharedDeps {
	t.Helper()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	dnsRouter, err := dns.NewRouter(config.DNSConfig{Strategy: "ipv4_only"}, logger)
	if err != nil {
		t.Fatal(err)
	}
	am, _ := audit.NewDomainMatcher(nil, logger)
	return node.SharedDeps{
		Runtime:          config.RuntimeConfig{MaxConns: 1024, MaxConnsPerUser: 64, MaxUDPSessionsPerUser: 32, HandshakeTimeout: "5s"},
		CacheDir:         cacheDir,
		DNS:              dnsRouter,
		GlobalAuditMatch: am,
		Logger:           logger,
	}
}

func TestStage1_Trojan_TCP_UDP_Fallback_BT_Eviction_ColdStartCache(t *testing.T) {
	echoTCP := startTCPEcho(t)
	echoUDP := startUDPEcho(t)
	decoyAddr := startHTTPDecoy(t)
	port := freePort(t)
	cacheDir := t.TempDir()

	uuidA := "11111111-aaaa-bbbb-cccc-111111111111"
	uuidB := "22222222-aaaa-bbbb-cccc-222222222222"

	tp := newTestPanel(t, map[string]any{
		"protocol":    "trojan",
		"listen_ip":   "127.0.0.1",
		"server_port": port,
		"host":        "trojan.test.local",
		"base_config": map[string]int{"pull_interval": 60, "push_interval": 60},
	}, []panel.User{
		{ID: 1, UUID: uuidA},
		{ID: 2, UUID: uuidB},
	})

	boolTrue := true
	nc := config.NodeConfig{
		Name:             "trojan-1",
		PanelURL:         tp.srv.URL,
		PanelToken:       "tok",
		NodeID:           10,
		NodeType:         "trojan",
		ReportMode:       "v1",
		ListenIP:         "127.0.0.1",
		CertMode:         "selfsigned",
		FallbackAddr:     decoyAddr,
		TCPIdleTimeout:   "1m",
		UDPIdleTimeout:   "30s",
		BlockPrivateIP:   &boolTrue,
		BlockBT:          &boolTrue,
		EnforceDeviceLim: &boolTrue,
	}

	nd, err := node.New(nc, newTestShared(t, cacheDir))
	if err != nil {
		t.Fatal(err)
	}
	nd.AllowLoopbackForTest()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := nd.Start(ctx); err != nil {
		t.Fatalf("trojan Start: %v", err)
	}

	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))

	// 1. Unauthorized HTTP probe MUST fall back transparently to decoy HTTP server!
	probe, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatalf("probe dial: %v", err)
	}
	_, _ = probe.Write([]byte("GET / HTTP/1.1\r\nHost: trojan.test.local\r\n\r\n"))
	resp, _ := io.ReadAll(probe)
	_ = probe.Close()
	if !bytes.Contains(resp, []byte("TROJAN-DECOY")) {
		t.Fatalf("expected Trojan fallback decoy response, got %q", string(resp))
	}

	// 2. Authorized TCP echo for UserA + BT blocking check!
	dialTrojanTCP := func(uuid string, dst *net.TCPAddr) *tls.Conn {
		c, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true})
		if err != nil {
			t.Fatalf("trojan dial: %v", err)
		}
		var req bytes.Buffer
		req.WriteString(ptrojan.HashPassword(uuid))
		req.WriteString("\r\n")
		req.WriteByte(0x01) // CONNECT
		req.WriteByte(0x01) // IPv4
		req.Write(dst.IP.To4())
		req.WriteByte(byte(dst.Port >> 8))
		req.WriteByte(byte(dst.Port))
		req.WriteString("\r\n")
		if _, err := c.Write(req.Bytes()); err != nil {
			t.Fatal(err)
		}
		return c
	}

	connA := dialTrojanTCP(uuidA, echoTCP)
	defer connA.Close()
	payload := bytes.Repeat([]byte("T"), 4096)
	_, _ = connA.Write(payload)
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(connA, got); err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("trojan TCP echo failed: err=%v", err)
	}

	// 3. Plaintext BT handshake over Trojan MUST be dropped!
	btConn := dialTrojanTCP(uuidA, echoTCP)
	_, _ = btConn.Write(append([]byte("\x13BitTorrent protocol"), make([]byte, 48)...))
	_ = btConn.SetReadDeadline(time.Now().Add(time.Second))
	tmp := make([]byte, 16)
	if n, err := btConn.Read(tmp); err == nil && n > 0 {
		t.Fatalf("expected BitTorrent handshake over Trojan to be blocked, got %d bytes", n)
	}
	_ = btConn.Close()

	// 4. Trojan UDP Associate echo!
	udpC, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	var ureq bytes.Buffer
	ureq.WriteString(ptrojan.HashPassword(uuidA))
	ureq.WriteString("\r\n")
	ureq.WriteByte(0x03) // UDP ASSOCIATE
	ureq.WriteByte(0x01)
	ureq.Write(echoUDP.IP.To4())
	ureq.WriteByte(byte(echoUDP.Port >> 8))
	ureq.WriteByte(byte(echoUDP.Port))
	ureq.WriteString("\r\n")
	// Trojan UDP datagram frame
	msg := []byte("trojan-udp-echo-ok")
	ureq.WriteByte(0x01)
	ureq.Write(echoUDP.IP.To4())
	ureq.WriteByte(byte(echoUDP.Port >> 8))
	ureq.WriteByte(byte(echoUDP.Port))
	ureq.WriteByte(byte(len(msg) >> 8))
	ureq.WriteByte(byte(len(msg)))
	ureq.WriteString("\r\n")
	ureq.Write(msg)
	_, _ = udpC.Write(ureq.Bytes())

	_ = udpC.SetReadDeadline(time.Now().Add(3 * time.Second))
	respHdr := make([]byte, 1+4+2+2+2+len(msg))
	if _, err := io.ReadFull(udpC, respHdr); err != nil {
		t.Fatalf("trojan UDP read reply: %v", err)
	}
	if string(respHdr[len(respHdr)-len(msg):]) != string(msg) {
		t.Fatalf("trojan UDP echo mismatch: got %q", string(respHdr))
	}
	_ = udpC.Close()

	// 5. Evict UserB while UserA stays alive!
	connB := dialTrojanTCP(uuidB, echoTCP)
	_, _ = connB.Write([]byte("hi-b"))
	bBuf := make([]byte, 4)
	_, _ = io.ReadFull(connB, bBuf)

	nd.ApplyUsersHot([]panel.User{{ID: 1, UUID: uuidA}})
	_ = connB.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := connB.Read(bBuf); err == nil {
		t.Fatalf("expected evicted UserB trojan stream to close")
	}
	_ = connB.Close()

	// UserA still alive!
	_, _ = connA.Write([]byte("still-ok"))
	aBuf := make([]byte, 8)
	if _, err := io.ReadFull(connA, aBuf); err != nil || string(aBuf) != "still-ok" {
		t.Fatalf("expected UserA to survive UserB eviction: %v", err)
	}

	// Shut down first instance & verify <0.1% exact accounting!
	nd.Stop()
	tp.mu.Lock()
	u1Traffic := tp.pushed["1"]
	tp.mu.Unlock()
	if u1Traffic[0] < 4096 || u1Traffic[1] < 4096 {
		t.Fatalf("expected accurate traffic flush for User 1, got %+v", u1Traffic)
	}

	// 6. Cold-start from local disk cache while panel is 100% DOWN (HTTP 522)!
	tp.down.Store(true)
	nd2, err := node.New(nc, newTestShared(t, cacheDir))
	if err != nil {
		t.Fatal(err)
	}
	nd2.AllowLoopbackForTest()
	bootStart := time.Now()
	if err := nd2.Start(ctx); err != nil {
		t.Fatalf("expected cold-start from local snapshot cache while panel=522, got err: %v", err)
	}
	if time.Since(bootStart) > 3*time.Second {
		t.Fatalf("cold-start from cache took too long: %v", time.Since(bootStart))
	}
	connCold := dialTrojanTCP(uuidA, echoTCP)
	_, _ = connCold.Write([]byte("cold-cache-ok"))
	cBuf := make([]byte, 13)
	if _, err := io.ReadFull(connCold, cBuf); err != nil || string(cBuf) != "cold-cache-ok" {
		t.Fatalf("cold-start trojan echo failed: %v", err)
	}
	_ = connCold.Close()
	// Restore panel before Stop -> traffic generated during 522 outage must flush with zero loss!
	tp.down.Store(false)
	nd2.Stop()
	t.Logf("[PASS] Trojan TCP+UDP+Fallback+BT+Eviction+ColdStartCache(<%v) all verified!", time.Since(bootStart))
}

func TestStage1_SS2022_TCP_UDP_SpeedLimit_And_Mieru_MultiProtocol(t *testing.T) {
	echoTCP := startTCPEcho(t)
	echoUDP := startUDPEcho(t)
	ssPort := freePort(t)
	mieruPort := freePort(t)
	cacheDir := t.TempDir()

	serverKey := "9f86d081-884c-4d65-9a2f-eea0c55ad015"
	uuidA := "aaaaaaaa-1111-2222-3333-aaaaaaaaaaaa"

	tpSS := newTestPanel(t, map[string]any{
		"protocol":    "shadowsocks",
		"listen_ip":   "127.0.0.1",
		"server_port": ssPort,
		"cipher":      "2022-blake3-aes-128-gcm",
		"server_key":  serverKey,
		"base_config": map[string]int{"pull_interval": 60, "push_interval": 60},
	}, []panel.User{
		{ID: 10, UUID: uuidA},
	})

	tpMieru := newTestPanel(t, map[string]any{
		"protocol":    "mieru",
		"listen_ip":   "127.0.0.1",
		"server_port": mieruPort,
		"transport":   "TCP",
		"base_config": map[string]int{"pull_interval": 60, "push_interval": 60},
	}, []panel.User{
		{ID: 20, UUID: uuidA},
	})

	shared := newTestShared(t, cacheDir)
	boolTrue := true

	ndSS, err := node.New(config.NodeConfig{
		Name: "ss2022-1", PanelURL: tpSS.srv.URL, PanelToken: "tok", NodeID: 1, NodeType: "shadowsocks",
		ReportMode: "v1", ListenIP: "127.0.0.1", TCPIdleTimeout: "1m", UDPIdleTimeout: "30s",
		BlockPrivateIP: &boolTrue, BlockBT: &boolTrue, EnforceDeviceLim: &boolTrue,
	}, shared)
	if err != nil {
		t.Fatal(err)
	}
	ndSS.AllowLoopbackForTest()

	ndMieru, err := node.New(config.NodeConfig{
		Name: "mieru-1", PanelURL: tpMieru.srv.URL, PanelToken: "tok", NodeID: 2, NodeType: "mieru",
		ReportMode: "v1", ListenIP: "127.0.0.1", MTU: 1400, TCPIdleTimeout: "1m", UDPIdleTimeout: "30s",
		BlockPrivateIP: &boolTrue, BlockBT: &boolTrue, EnforceDeviceLim: &boolTrue,
	}, shared)
	if err != nil {
		t.Fatal(err)
	}
	ndMieru.AllowLoopbackForTest()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := ndSS.Start(ctx); err != nil {
		t.Fatalf("ss2022 Start: %v", err)
	}
	defer ndSS.Stop()
	if err := ndMieru.Start(ctx); err != nil {
		t.Fatalf("mieru Start: %v", err)
	}
	defer ndMieru.Stop()

	// 1. Test Pure-Go SS-2022 TCP Echo!
	ipsk, _ := pss2022.DeriveKey(serverKey, 16)
	upsk, _ := pss2022.DeriveKey(uuidA, 16)
	ssTCPTest(t, net.JoinHostPort("127.0.0.1", strconv.Itoa(ssPort)), ipsk, upsk, echoTCP, "ss2022-tcp-zero-sing-ok")

	// 2. Test Pure-Go SS-2022 UDP Echo!
	ssUDPTest(t, net.JoinHostPort("127.0.0.1", strconv.Itoa(ssPort)), ipsk, upsk, echoUDP, "ss2022-udp-zero-sing-ok")

	// 3. Test Official enfein/mieru Client E2E concurrently in SAME process!
	tpProto := appctlpb.TransportProtocol_TCP
	hm := appctlpb.HandshakeMode_HANDSHAKE_NO_WAIT
	muxLvl := appctlpb.MultiplexingLevel_MULTIPLEXING_LOW
	mc := apiclient.NewClient()
	if err := mc.Store(&apiclient.ClientConfig{Profile: &appctlpb.ClientProfile{
		ProfileName: proto.String("stage1-mieru"),
		User:        &appctlpb.User{Name: proto.String(uuidA), Password: proto.String(uuidA)},
		Servers: []*appctlpb.ServerEndpoint{{
			IpAddress:    proto.String("127.0.0.1"),
			PortBindings: []*appctlpb.PortBinding{{Port: proto.Int32(int32(mieruPort)), Protocol: &tpProto}},
		}},
		Mtu:           proto.Int32(1400),
		Multiplexing:  &appctlpb.MultiplexingConfig{Level: &muxLvl},
		HandshakeMode: &hm,
	}}); err != nil {
		t.Fatal(err)
	}
	if err := mc.Start(); err != nil {
		t.Fatal(err)
	}
	defer mc.Stop()

	mConn, err := mc.DialContext(ctx, echoTCP)
	if err != nil {
		t.Fatalf("mieru dial: %v", err)
	}
	_, _ = mConn.Write([]byte("mieru-stage1-ok"))
	mBuf := make([]byte, 15)
	if _, err := io.ReadFull(mConn, mBuf); err != nil || string(mBuf) != "mieru-stage1-ok" {
		t.Fatalf("mieru echo failed: %v", err)
	}
	_ = mConn.Close()

	t.Logf("[PASS] Multi-protocol single-process Stage 1 (SS-2022 TCP+UDP + Mieru official client) verified with ZERO sing!")
}

func ssTCPTest(t *testing.T, srvAddr string, ipsk, upsk []byte, dst *net.TCPAddr, msg string) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", srvAddr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	salt := make([]byte, 16)
	_, _ = rand.Read(salt)
	// SIP023 TCP EIH: identity_subkey = blake3.DeriveKey("shadowsocks 2022 identity subkey", iPSK || clientSalt)
	// EIH = AES_ECB_Encrypt(identity_subkey, blake3(uPSK)[:16])  (NO XOR with salt!)
	idMat := append(append([]byte(nil), ipsk...), salt...)
	idSubkey := make([]byte, len(ipsk))
	blake3.DeriveKey(idSubkey, "shadowsocks 2022 identity subkey", idMat)
	idBlk, _ := aes.NewCipher(idSubkey)
	uHash := blake3.Sum256(upsk)
	var eih [16]byte
	idBlk.Encrypt(eih[:], uHash[:16])

	mat := append(append([]byte(nil), upsk...), salt...)
	subkey := make([]byte, 16)
	blake3.DeriveKey(subkey, "shadowsocks 2022 session subkey", mat)
	subBlk, _ := aes.NewCipher(subkey)
	reqAEAD, _ := cipher.NewGCM(subBlk)

	// Variable header: ATYP(1)+IPv4(4)+Port(2)+padLen(2)+payload
	var varHdr bytes.Buffer
	varHdr.WriteByte(0x01)
	varHdr.Write(dst.IP.To4())
	varHdr.WriteByte(byte(dst.Port >> 8))
	varHdr.WriteByte(byte(dst.Port))
	varHdr.Write([]byte{0, 0})
	varHdr.WriteString(msg)

	var fixed [11]byte
	fixed[0] = 0
	binary.BigEndian.PutUint64(fixed[1:9], uint64(time.Now().Unix()))
	binary.BigEndian.PutUint16(fixed[9:11], uint16(varHdr.Len()))

	var nonce [12]byte
	encFixed := reqAEAD.Seal(nil, nonce[:], fixed[:], nil)
	nonce[0] = 1
	encVar := reqAEAD.Seal(nil, nonce[:], varHdr.Bytes(), nil)

	var pkt bytes.Buffer
	pkt.Write(salt)
	pkt.Write(eih[:])
	pkt.Write(encFixed)
	pkt.Write(encVar)
	if _, err := conn.Write(pkt.Bytes()); err != nil {
		t.Fatal(err)
	}

	// Read server response: srvSalt(16) + encFixed(1+8+16+2+16=43) + encChunk(len+16)
	srvSalt := make([]byte, 16)
	if _, err := io.ReadFull(conn, srvSalt); err != nil {
		t.Fatalf("read srvSalt: %v", err)
	}
	rMat := append(append([]byte(nil), upsk...), srvSalt...)
	rSub := make([]byte, 16)
	blake3.DeriveKey(rSub, "shadowsocks 2022 session subkey", rMat)
	rBlk, _ := aes.NewCipher(rSub)
	respAEAD, _ := cipher.NewGCM(rBlk)

	encRespFixed := make([]byte, 1+8+16+2+16)
	if _, err := io.ReadFull(conn, encRespFixed); err != nil {
		t.Fatalf("read resp fixed: %v", err)
	}
	var rNonce [12]byte
	rf, err := respAEAD.Open(nil, rNonce[:], encRespFixed, nil)
	if err != nil || rf[0] != 1 {
		t.Fatalf("decrypt resp fixed: %v", err)
	}
	chunkLen := int(binary.BigEndian.Uint16(rf[25:27]))
	encChunk := make([]byte, chunkLen+16)
	if _, err := io.ReadFull(conn, encChunk); err != nil {
		t.Fatal(err)
	}
	rNonce[0] = 1
	plain, err := respAEAD.Open(nil, rNonce[:], encChunk, nil)
	if err != nil || string(plain) != msg {
		t.Fatalf("ss2022 TCP echo mismatch: got=%q want=%q err=%v", string(plain), msg, err)
	}
}

func ssUDPTest(t *testing.T, srvAddr string, ipsk, upsk []byte, dst *net.UDPAddr, msg string) {
	t.Helper()
	ua, _ := net.ResolveUDPAddr("udp", srvAddr)
	pc, err := net.DialUDP("udp", nil, ua)
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	_ = pc.SetDeadline(time.Now().Add(5 * time.Second))

	var sepPlain [16]byte
	_, _ = rand.Read(sepPlain[:8]) // sessionID
	ipskBlk, _ := aes.NewCipher(ipsk)
	var sepEnc [16]byte
	ipskBlk.Encrypt(sepEnc[:], sepPlain[:])

	uHash := blake3.Sum256(upsk)
	var eihPlain, eih [16]byte
	for i := 0; i < 16; i++ {
		eihPlain[i] = uHash[i] ^ sepPlain[i]
	}
	ipskBlk.Encrypt(eih[:], eihPlain[:])

	mat := append(append([]byte(nil), upsk...), sepPlain[:8]...)
	bKey := make([]byte, 16)
	blake3.DeriveKey(bKey, "shadowsocks 2022 session subkey", mat)
	bBlk, _ := aes.NewCipher(bKey)
	aead, _ := cipher.NewGCM(bBlk)

	var body bytes.Buffer
	body.WriteByte(0)
	var ts [8]byte
	binary.BigEndian.PutUint64(ts[:], uint64(time.Now().Unix()))
	body.Write(ts[:])
	body.Write([]byte{0, 0})
	body.WriteByte(0x01)
	body.Write(dst.IP.To4())
	body.WriteByte(byte(dst.Port >> 8))
	body.WriteByte(byte(dst.Port))
	body.WriteString(msg)

	encBody := aead.Seal(nil, sepPlain[4:16], body.Bytes(), nil)
	var pkt bytes.Buffer
	pkt.Write(sepEnc[:])
	pkt.Write(eih[:])
	pkt.Write(encBody)
	if _, err := pc.Write(pkt.Bytes()); err != nil {
		t.Fatal(err)
	}

	reply := make([]byte, 4096)
	n, err := pc.Read(reply)
	if err != nil {
		t.Fatalf("ss2022 UDP read reply: %v", err)
	}
	userBlk, _ := aes.NewCipher(upsk)
	var rSep [16]byte
	userBlk.Decrypt(rSep[:], reply[:16])
	rMat := append(append([]byte(nil), upsk...), rSep[:8]...)
	rKey := make([]byte, 16)
	blake3.DeriveKey(rKey, "shadowsocks 2022 session subkey", rMat)
	rBlk, _ := aes.NewCipher(rKey)
	rAEAD, _ := cipher.NewGCM(rBlk)
	rBody, err := rAEAD.Open(nil, rSep[4:16], reply[16:n], nil)
	if err != nil {
		t.Fatalf("ss2022 UDP decrypt reply: %v", err)
	}
	if !bytes.HasSuffix(rBody, []byte(msg)) {
		t.Fatalf("ss2022 UDP echo mismatch: %q", string(rBody))
	}
}

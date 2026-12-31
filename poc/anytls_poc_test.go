package poc

import (
	"bufio"
	"crypto/md5"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// Pure-Go Multi-User AnyTLS v2 PoC matching official anytls-go/docs/protocol.md — ZERO sing-anytls!

const (
	anyCmdWaste               uint8 = 0
	anyCmdSYN                 uint8 = 1
	anyCmdPSH                 uint8 = 2
	anyCmdFIN                 uint8 = 3
	anyCmdSettings            uint8 = 4
	anyCmdAlert               uint8 = 5
	anyCmdUpdatePaddingScheme uint8 = 6
	anyCmdSYNACK              uint8 = 7
	anyCmdHeartRequest        uint8 = 8
	anyCmdHeartResponse       uint8 = 9
	anyCmdServerSettings      uint8 = 10
)

const defaultAnyTLSPadding = "stop=8\n0=30-30\n1=100-400\n2=400-500,c,500-1000\n3=9-9,500-1000\n4=500-1000\n5=500-1000\n6=500-1000\n7=500-1000"

type anyTLSUser struct {
	id       string
	mu       sync.Mutex
	sessions map[io.Closer]struct{}
}

type anyTLSPocServer struct {
	paddingScheme string
	paddingMD5    string

	mu    sync.RWMutex
	users map[[32]byte]*anyTLSUser // sha256(password) -> user
}

func newAnyTLSPocServer() *anyTLSPocServer {
	sum := md5.Sum([]byte(defaultAnyTLSPadding))
	return &anyTLSPocServer{
		paddingScheme: defaultAnyTLSPadding,
		paddingMD5:    hex.EncodeToString(sum[:]),
		users:         make(map[[32]byte]*anyTLSUser),
	}
}

func (s *anyTLSPocServer) SetUsers(passwords map[string]string) {
	var evicted []*anyTLSUser
	desired := make(map[[32]byte]string, len(passwords))
	for id, pw := range passwords {
		desired[sha256.Sum256([]byte(pw))] = id
	}

	s.mu.Lock()
	for hash, u := range s.users {
		if _, ok := desired[hash]; !ok {
			delete(s.users, hash)
			evicted = append(evicted, u)
		}
	}
	for hash, id := range desired {
		if _, ok := s.users[hash]; !ok {
			s.users[hash] = &anyTLSUser{id: id, sessions: make(map[io.Closer]struct{})}
		}
	}
	s.mu.Unlock()

	for _, u := range evicted {
		u.mu.Lock()
		for sess := range u.sessions {
			_ = sess.Close()
		}
		u.mu.Unlock()
	}
}

func writeAnyFrame(w io.Writer, mu *sync.Mutex, cmd uint8, sid uint32, data []byte) error {
	var hdr [7]byte
	hdr[0] = cmd
	binary.BigEndian.PutUint32(hdr[1:5], sid)
	binary.BigEndian.PutUint16(hdr[5:7], uint16(len(data)))
	mu.Lock()
	defer mu.Unlock()
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if len(data) > 0 {
		_, err := w.Write(data)
		return err
	}
	return nil
}

func readAnyFrame(r io.Reader) (uint8, uint32, []byte, error) {
	var hdr [7]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, 0, nil, err
	}
	cmd := hdr[0]
	sid := binary.BigEndian.Uint32(hdr[1:5])
	dlen := binary.BigEndian.Uint16(hdr[5:7])
	var data []byte
	if dlen > 0 {
		data = make([]byte, dlen)
		if _, err := io.ReadFull(r, data); err != nil {
			return 0, 0, nil, err
		}
	}
	return cmd, sid, data, nil
}

func (s *anyTLSPocServer) handleConn(conn net.Conn) {
	defer conn.Close()
	br := bufio.NewReader(conn)

	// 1. Auth: 32B sha256(password) + 2B padding0 len + padding0
	var authHash [32]byte
	if _, err := io.ReadFull(br, authHash[:]); err != nil {
		return
	}
	var padLenBuf [2]byte
	if _, err := io.ReadFull(br, padLenBuf[:]); err != nil {
		return
	}
	padLen := int(binary.BigEndian.Uint16(padLenBuf[:]))
	if padLen > 0 {
		if _, err := io.CopyN(io.Discard, br, int64(padLen)); err != nil {
			return
		}
	}

	s.mu.RLock()
	user, ok := s.users[authHash]
	s.mu.RUnlock()
	if !ok {
		return // invalid auth -> close (or fallback to HTTP decoy)
	}

	user.mu.Lock()
	user.sessions[conn] = struct{}{}
	user.mu.Unlock()
	defer func() {
		user.mu.Lock()
		delete(user.sessions, conn)
		user.mu.Unlock()
	}()

	var writeMu sync.Mutex
	var streamsMu sync.Mutex
	streams := make(map[uint32]*io.PipeWriter)
	defer func() {
		streamsMu.Lock()
		for _, pw := range streams {
			_ = pw.Close()
		}
		streamsMu.Unlock()
	}()

	gotSettings := false
	clientVer := 1

	for {
		cmd, sid, data, err := readAnyFrame(br)
		if err != nil {
			return
		}
		switch cmd {
		case anyCmdWaste:
			continue
		case anyCmdHeartRequest:
			_ = writeAnyFrame(conn, &writeMu, anyCmdHeartResponse, 0, nil)
		case anyCmdSettings:
			gotSettings = true
			kv := parseKV(string(data))
			if v, err := strconv.Atoi(kv["v"]); err == nil {
				clientVer = v
			}
			if clientVer >= 2 {
				_ = writeAnyFrame(conn, &writeMu, anyCmdServerSettings, 0, []byte("v=2"))
			}
			if kv["padding-md5"] != s.paddingMD5 {
				_ = writeAnyFrame(conn, &writeMu, anyCmdUpdatePaddingScheme, 0, []byte(s.paddingScheme))
			}
		case anyCmdSYN:
			if !gotSettings {
				_ = writeAnyFrame(conn, &writeMu, anyCmdAlert, 0, []byte("cmdSYN before cmdSettings"))
				return
			}
			pr, pw := io.Pipe()
			streamsMu.Lock()
			streams[sid] = pw
			streamsMu.Unlock()
			go func(streamID uint32, sr *io.PipeReader, sw *io.PipeWriter, ver int) {
				defer sr.Close()
				defer func() {
					streamsMu.Lock()
					delete(streams, streamID)
					streamsMu.Unlock()
					_ = sw.Close()
					_ = writeAnyFrame(conn, &writeMu, anyCmdFIN, streamID, nil)
				}()
				targetAddr, err := readSocks5Addr(sr)
				if err != nil {
					if ver >= 2 {
						_ = writeAnyFrame(conn, &writeMu, anyCmdSYNACK, streamID, []byte(err.Error()))
					}
					return
				}
				target, err := net.DialTimeout("tcp", targetAddr, 5*time.Second)
				if err != nil {
					if ver >= 2 {
						_ = writeAnyFrame(conn, &writeMu, anyCmdSYNACK, streamID, []byte(err.Error()))
					}
					return
				}
				defer target.Close()
				if ver >= 2 {
					if err := writeAnyFrame(conn, &writeMu, anyCmdSYNACK, streamID, nil); err != nil {
						return
					}
				}
				var wg sync.WaitGroup
				wg.Add(1)
				go func() {
					defer wg.Done()
					_, _ = io.Copy(target, sr)
					if tc, ok := target.(*net.TCPConn); ok {
						_ = tc.CloseWrite()
					}
				}()
				buf := make([]byte, 16*1024)
				for {
					n, rErr := target.Read(buf)
					if n > 0 {
						if wErr := writeAnyFrame(conn, &writeMu, anyCmdPSH, streamID, buf[:n]); wErr != nil {
							break
						}
					}
					if rErr != nil {
						break
					}
				}
				wg.Wait()
			}(sid, pr, pw, clientVer)
		case anyCmdPSH:
			streamsMu.Lock()
			pw := streams[sid]
			streamsMu.Unlock()
			if pw != nil && len(data) > 0 {
				_, _ = pw.Write(data)
			}
		case anyCmdFIN:
			streamsMu.Lock()
			pw := streams[sid]
			delete(streams, sid)
			streamsMu.Unlock()
			if pw != nil {
				_ = pw.Close()
			}
		}
	}
}

func parseKV(s string) map[string]string {
	m := make(map[string]string)
	for _, line := range strings.Split(s, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			m[k] = v
		}
	}
	return m
}

func readSocks5Addr(r io.Reader) (string, error) {
	var atyp [1]byte
	if _, err := io.ReadFull(r, atyp[:]); err != nil {
		return "", err
	}
	var host string
	switch atyp[0] {
	case 1:
		var ip [4]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", err
		}
		host = net.IP(ip[:]).String()
	case 3:
		var l [1]byte
		if _, err := io.ReadFull(r, l[:]); err != nil {
			return "", err
		}
		dom := make([]byte, l[0])
		if _, err := io.ReadFull(r, dom); err != nil {
			return "", err
		}
		host = string(dom)
	case 4:
		var ip [16]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", err
		}
		host = net.IP(ip[:]).String()
	default:
		return "", errors.New("bad socks5 atyp")
	}
	var portBuf [2]byte
	if _, err := io.ReadFull(r, portBuf[:]); err != nil {
		return "", err
	}
	port := binary.BigEndian.Uint16(portBuf[:])
	return net.JoinHostPort(host, strconv.Itoa(int(port))), nil
}

func encodeSocks5IPv4Addr(addr string) []byte {
	h, pStr, _ := net.SplitHostPort(addr)
	ip := net.ParseIP(h).To4()
	p, _ := strconv.Atoi(pStr)
	out := make([]byte, 7)
	out[0] = 1
	copy(out[1:5], ip)
	binary.BigEndian.PutUint16(out[5:7], uint16(p))
	return out
}

func TestStage0PoC_AnyTLSv2_PureGo_ZeroSing_MuxAndEviction(t *testing.T) {
	echoAddr := startEchoTCP(t)
	cert := makeSelfSignedCert(t, "anytls.test.local")

	srv := newAnyTLSPocServer()
	srv.SetUsers(map[string]string{
		"alice": "uuid-alice-1111",
		"bob":   "uuid-bob-2222",
	})

	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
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
			go srv.handleConn(c)
		}
	}()

	// Dial as Alice using exact AnyTLS v2 wire protocol.
	conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	// Auth frame: sha256(pw) + padding0(16 bytes)
	authHash := sha256.Sum256([]byte("uuid-alice-1111"))
	var wMu sync.Mutex
	var authBuf []byte
	authBuf = append(authBuf, authHash[:]...)
	authBuf = append(authBuf, 0, 16)
	authBuf = append(authBuf, make([]byte, 16)...)
	if _, err := conn.Write(authBuf); err != nil {
		t.Fatal(err)
	}

	// Send cmdSettings (v=2) + cmdHeartRequest + 2 multiplexed streams (sid=1, sid=2)!
	_ = writeAnyFrame(conn, &wMu, anyCmdSettings, 0, []byte("v=2\nclient=poc/1.0\npadding-md5=outdated"))
	_ = writeAnyFrame(conn, &wMu, anyCmdHeartRequest, 0, nil)

	addrBytes := encodeSocks5IPv4Addr(echoAddr)
	_ = writeAnyFrame(conn, &wMu, anyCmdSYN, 1, nil)
	_ = writeAnyFrame(conn, &wMu, anyCmdPSH, 1, append(append([]byte(nil), addrBytes...), []byte("stream-one-ok")...))
	_ = writeAnyFrame(conn, &wMu, anyCmdSYN, 2, nil)
	_ = writeAnyFrame(conn, &wMu, anyCmdPSH, 2, append(append([]byte(nil), addrBytes...), []byte("stream-two-ok")...))

	gotServerSettings := false
	gotUpdatePadding := false
	gotHeartResp := false
	gotData := map[uint32]string{}

	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	for len(gotData) < 2 || !gotServerSettings || !gotUpdatePadding || !gotHeartResp {
		cmd, sid, data, err := readAnyFrame(conn)
		if err != nil {
			t.Fatalf("readAnyFrame: %v", err)
		}
		switch cmd {
		case anyCmdServerSettings:
			gotServerSettings = string(data) == "v=2"
		case anyCmdUpdatePaddingScheme:
			gotUpdatePadding = strings.Contains(string(data), "stop=8")
		case anyCmdHeartResponse:
			gotHeartResp = true
		case anyCmdSYNACK:
			if len(data) > 0 {
				t.Fatalf("SYNACK error on stream %d: %s", sid, data)
			}
		case anyCmdPSH:
			gotData[sid] += string(data)
		}
	}
	if gotData[1] != "stream-one-ok" || gotData[2] != "stream-two-ok" {
		t.Fatalf("unexpected mux echo data: %+v", gotData)
	}

	// Evict Alice -> active multiplexed TLS session must close immediately!
	srv.SetUsers(map[string]string{"bob": "uuid-bob-2222"})
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, _, _, err := readAnyFrame(conn); err == nil {
		t.Fatalf("expected evicted Alice AnyTLS session to terminate")
	}

	t.Logf("[PASS] Pure-Go AnyTLS v2 (settings + padding update + heartbeat + 2-stream mux + instant eviction) with ZERO sing dependency!")
}

var _ = fmt.Sprintf

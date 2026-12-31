package audit

import (
	"crypto/tls"
	"net"
	"testing"
	"time"
)

func TestSniffHost_TLSClientHelloAndHTTP(t *testing.T) {
	// Capture a real Go crypto/tls ClientHello containing SNI!
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	go func() {
		tc := tls.Client(c1, &tls.Config{
			ServerName:         "Api.OpenAI.com",
			InsecureSkipVerify: true,
		})
		_ = tc.Handshake()
	}()

	_ = c2.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 2048)
	n, err := c2.Read(buf)
	if err != nil || n == 0 {
		t.Fatalf("failed to capture TLS ClientHello: n=%d err=%v", n, err)
	}

	host, proto := SniffHost(buf[:n])
	if host != "api.openai.com" || proto != "tls" {
		t.Fatalf("expected (api.openai.com, tls), got (%q, %q)", host, proto)
	}

	// HTTP Host header with port
	httpReq := []byte("GET /video/123 HTTP/1.1\r\nUser-Agent: test\r\nHost: Stream.Netflix.COM:8080\r\n\r\n")
	host, proto = SniffHost(httpReq)
	if host != "stream.netflix.com" || proto != "http" {
		t.Fatalf("expected (stream.netflix.com, http), got (%q, %q)", host, proto)
	}

	// Non-TLS / Non-HTTP binary data
	host, proto = SniffHost([]byte{0x13, 'B', 'i', 't', 'T', 'o', 'r', 'r', 'e', 'n', 't'})
	if host != "" || proto != "" {
		t.Fatalf("expected empty sniff for BT bytes, got (%q, %q)", host, proto)
	}
}

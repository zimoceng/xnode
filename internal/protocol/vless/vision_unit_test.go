package vless

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestTLSRecordEnd_BoundariesAndCoalescedHandshake(t *testing.T) {
	makeRec := func(typ byte, bodyLen int) []byte {
		b := make([]byte, 5+bodyLen)
		b[0], b[1], b[2] = typ, 0x03, 0x03
		binary.BigEndian.PutUint16(b[3:5], uint16(bodyLen))
		return b
	}

	// 1. Coalesced ServerHello (0x16) + CCS (0x14) + EncryptedExtensions (0x17) -> end MUST be 0 (contains handshake!)
	coalesced := append(makeRec(0x16, 80), makeRec(0x14, 1)...)
	coalesced = append(coalesced, makeRec(0x17, 200)...)
	if end, rem, _ := tlsRecordEnd(coalesced, 0, 0); end != 0 || rem != 0 {
		t.Fatalf("expected end=0 rem=0 for coalesced handshake+appdata, got end=%d rem=%d", end, rem)
	}

	// 2. Complete 0x17 (100B payload = 105B) + trailing partial 0x17 (declares 200B, only 50B arrived)
	rec1 := makeRec(0x17, 100)
	rec2Full := makeRec(0x17, 200)
	combined := append(rec1, rec2Full[:55]...)
	end, rem, lastTyp := tlsRecordEnd(combined, 0, 0)
	if end != 105 || rem != 150 || lastTyp != 0x17 {
		t.Fatalf("expected end=105 rem=150 typ=0x17, got end=%d rem=%d typ=0x%02x", end, rem, lastTyp)
	}
}

func TestTLSFilter_TLS13_CipherExclusion_And_TLS12(t *testing.T) {
	buildServerHello := func(cipher uint16, tls13 bool) []byte {
		var sh bytes.Buffer
		sh.Write([]byte{0x16, 0x03, 0x03, 0x00, 0x00}) // TLS record hdr
		sh.Write([]byte{0x02, 0x00, 0x00, 0x00})       // ServerHello hdr
		sh.Write([]byte{0x03, 0x03})                   // legacy version
		sh.Write(make([]byte, 32))                     // random
		sh.WriteByte(32)                               // session_id len
		sh.Write(make([]byte, 32))                     // session_id
		sh.WriteByte(byte(cipher >> 8))
		sh.WriteByte(byte(cipher))
		sh.WriteByte(0x00) // compression
		if tls13 {
			sh.Write([]byte{0x00, 0x06})
			sh.Write(tls13SupportedVerExt)
		} else {
			sh.Write([]byte{0x00, 0x00})
		}
		out := sh.Bytes()
		binary.BigEndian.PutUint16(out[3:5], uint16(len(out)-5))
		return out
	}

	// TLS 1.3 with TLS_AES_128_GCM_SHA256 (0x1301) -> enableXTLS=true
	f1 := newTLSFilter()
	f1.inspect(buildServerHello(0x1301, true))
	if !f1.isTLS || !f1.isTLS12orAbove || !f1.enableXTLS {
		t.Fatalf("expected TLS 1.3 0x1301 to enable XTLS, got %+v", f1)
	}

	// TLS 1.3 with TLS_AES_128_CCM_8_SHA256 (0x1305) -> MUST NOT enable XTLS!
	f2 := newTLSFilter()
	f2.inspect(buildServerHello(0x1305, true))
	if f2.enableXTLS {
		t.Fatalf("expected 0x1305 CCM_8 to NOT enable XTLS")
	}

	// TLS 1.2 -> isTLS12orAbove=true, enableXTLS=false
	f3 := newTLSFilter()
	f3.inspect(buildServerHello(0xc02f, false))
	if !f3.isTLS12orAbove || f3.enableXTLS {
		t.Fatalf("expected TLS 1.2 to disable XTLS, got %+v", f3)
	}
}

func TestVisionReshapeAndMaxBlockSize8192(t *testing.T) {
	var uuid [16]byte
	big := bytes.Repeat([]byte("A"), 32*1024)
	pieces := reshapeVisionChunks(big)
	if len(pieces) < 4 {
		t.Fatalf("expected >=4 pieces for 32KB, got %d", len(pieces))
	}
	for i, p := range pieces {
		framed := encodeVisionPacket(p, uuid, false, i == 0, visionCmdContinue, true)
		if len(framed) > visionMaxBlockSize {
			t.Fatalf("piece %d exceeded max Vision block size 8192: got %d bytes", i, len(framed))
		}
	}
}

package poc

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"sync"
	"testing"
	"time"

	"lukechampine.com/blake3"
)

// Pure-Go SIP022 (Shadowsocks 2022) Multi-User EIH PoC — ZERO sing-shadowsocks!
// Implements 2022-blake3-aes-128-gcm (16B key) and 2022-blake3-aes-256-gcm (32B key).

const (
	ss2022Context         = "shadowsocks 2022 session subkey"
	ss2022IdentityContext = "shadowsocks 2022 identity subkey"
	ss2022TypeClientReq   = 0
	ss2022TypeServerResp  = 1
	ss2022MaxTimeDiffSec  = 30
)

func deriveSS2022IdentitySubkey(ipsk, salt []byte, keySize int) []byte {
	material := make([]byte, len(ipsk)+len(salt))
	copy(material, ipsk)
	copy(material[len(ipsk):], salt)
	subkey := make([]byte, keySize)
	blake3.DeriveKey(subkey, ss2022IdentityContext, material)
	return subkey
}

// DeriveXboardSS2022Key matches Xboard/xiaoV2b server & user PSK derivation from UUID/server_key.
// Xboard takes the first keySize bytes of the UTF-8 UUID string (padded/truncated or base64-encoded).
func DeriveXboardSS2022Key(rawSecret string, keySize int) ([]byte, error) {
	// If already valid base64 of exact keySize bytes, decode directly.
	if dec, err := base64.StdEncoding.DecodeString(rawSecret); err == nil && len(dec) == keySize {
		return dec, nil
	}
	// Xboard / V2Board convention: raw UTF-8 bytes of UUID sliced to keySize (16 for aes-128, 32 for aes-256).
	if len(rawSecret) < keySize {
		return nil, fmt.Errorf("secret length %d < keySize %d", len(rawSecret), keySize)
	}
	key := make([]byte, keySize)
	copy(key, rawSecret[:keySize])
	return key, nil
}

func deriveSS2022SessionSubkey(psk, salt []byte, keySize int) []byte {
	material := make([]byte, len(psk)+len(salt))
	copy(material, psk)
	copy(material[len(psk):], salt)
	subkey := make([]byte, keySize)
	blake3.DeriveKey(subkey, ss2022Context, material)
	return subkey
}

func computeUPSKHash(upsk []byte) [16]byte {
	sum := blake3.Sum256(upsk)
	var out [16]byte
	copy(out[:], sum[:16])
	return out
}

type ss2022User struct {
	id   string
	upsk []byte
	hash [16]byte
}

type ss2022MultiServer struct {
	keySize int
	ipsk    []byte
	ipskAES cipher.Block

	mu    sync.RWMutex
	users map[[16]byte]*ss2022User // O(1) lookup by blake3(uPSK)[:16]
}

func newSS2022MultiServer(keySize int, ipsk []byte) (*ss2022MultiServer, error) {
	blk, err := aes.NewCipher(ipsk)
	if err != nil {
		return nil, err
	}
	return &ss2022MultiServer{
		keySize: keySize,
		ipsk:    append([]byte(nil), ipsk...),
		ipskAES: blk,
		users:   make(map[[16]byte]*ss2022User),
	}, nil
}

func (s *ss2022MultiServer) UpdateUsers(userSecrets map[string]string) error {
	next := make(map[[16]byte]*ss2022User, len(userSecrets))
	for id, secret := range userSecrets {
		upsk, err := DeriveXboardSS2022Key(secret, s.keySize)
		if err != nil {
			return err
		}
		h := computeUPSKHash(upsk)
		next[h] = &ss2022User{id: id, upsk: upsk, hash: h}
	}
	s.mu.Lock()
	s.users = next
	s.mu.Unlock()
	return nil
}

// ClientEncryptRequest builds a SIP023 multi-user TCP request:
// [clientSalt(keySize)] [EIH(16B = AES-ECB(identity_subkey, blake3(uPSK)[:16]))] [FixedHeader(11B+16B tag)] [VariableHeader(len+16B tag)]
func ss2022ClientBuildRequest(keySize int, ipsk, upsk, payload []byte) ([]byte, []byte, error) {
	salt := make([]byte, keySize)
	if _, err := rand.Read(salt); err != nil {
		return nil, nil, err
	}
	// 1. SIP023 EIH: AES-ECB(blake3_derive("shadowsocks 2022 identity subkey", iPSK || salt), blake3(uPSK)[:16])
	idSubkey := deriveSS2022IdentitySubkey(ipsk, salt, keySize)
	idBlk, err := aes.NewCipher(idSubkey)
	if err != nil {
		return nil, nil, err
	}
	uHash := computeUPSKHash(upsk)
	var eih [16]byte
	idBlk.Encrypt(eih[:], uHash[:])

	// 2. Session subkey derived from uPSK + salt
	subkey := deriveSS2022SessionSubkey(upsk, salt, keySize)
	subBlk, _ := aes.NewCipher(subkey)
	aead, _ := cipher.NewGCM(subBlk)

	// 3. Fixed header: type(1)=0 | timestamp(8) | length(2)
	var fixed [11]byte
	fixed[0] = ss2022TypeClientReq
	binary.BigEndian.PutUint64(fixed[1:9], uint64(time.Now().Unix()))
	binary.BigEndian.PutUint16(fixed[9:11], uint16(len(payload)))

	var nonce [12]byte
	encFixed := aead.Seal(nil, nonce[:], fixed[:], nil)
	nonce[0] = 1
	encVar := aead.Seal(nil, nonce[:], payload, nil)

	var out bytes.Buffer
	out.Write(salt)
	out.Write(eih[:])
	out.Write(encFixed)
	out.Write(encVar)
	return out.Bytes(), salt, nil
}

// ServerDecodeRequest authenticates EIH in O(1), validates ±30s timestamp, and decrypts request payload.
func (s *ss2022MultiServer) DecodeRequest(r io.Reader) (userID string, payload []byte, err error) {
	salt := make([]byte, s.keySize)
	if _, err := io.ReadFull(r, salt); err != nil {
		return "", nil, err
	}
	var eih [16]byte
	if _, err := io.ReadFull(r, eih[:]); err != nil {
		return "", nil, err
	}
	idSubkey := deriveSS2022IdentitySubkey(s.ipsk, salt, s.keySize)
	idBlk, err := aes.NewCipher(idSubkey)
	if err != nil {
		return "", nil, err
	}
	var uHash [16]byte
	idBlk.Decrypt(uHash[:], eih[:])

	s.mu.RLock()
	user, ok := s.users[uHash]
	s.mu.RUnlock()
	if !ok {
		return "", nil, errors.New("unknown ss2022 user (EIH mismatch)")
	}

	subkey := deriveSS2022SessionSubkey(user.upsk, salt, s.keySize)
	subBlk, _ := aes.NewCipher(subkey)
	aead, _ := cipher.NewGCM(subBlk)

	encFixed := make([]byte, 11+16)
	if _, err := io.ReadFull(r, encFixed); err != nil {
		return "", nil, err
	}
	var nonce [12]byte
	fixed, err := aead.Open(nil, nonce[:], encFixed, nil)
	if err != nil {
		return "", nil, fmt.Errorf("decrypt fixed header: %w", err)
	}
	if fixed[0] != ss2022TypeClientReq {
		return "", nil, fmt.Errorf("bad header type: %d", fixed[0])
	}
	ts := int64(binary.BigEndian.Uint64(fixed[1:9]))
	if math.Abs(float64(time.Now().Unix()-ts)) > ss2022MaxTimeDiffSec {
		return "", nil, errors.New("timestamp out of replay window")
	}
	varLen := int(binary.BigEndian.Uint16(fixed[9:11]))
	encVar := make([]byte, varLen+16)
	if _, err := io.ReadFull(r, encVar); err != nil {
		return "", nil, err
	}
	nonce[0] = 1
	plain, err := aead.Open(nil, nonce[:], encVar, nil)
	if err != nil {
		return "", nil, fmt.Errorf("decrypt variable header: %w", err)
	}
	return user.id, plain, nil
}

func TestStage0PoC_SS2022_PureGo_ZeroSing_MultiUserEIH(t *testing.T) {
	for _, keySize := range []int{16, 32} {
		t.Run(fmt.Sprintf("aes-%d-gcm", keySize*8), func(t *testing.T) {
			ipsk, err := DeriveXboardSS2022Key("9f86d081-884c-4d65-9a2f-eea0c55ad015", keySize)
			if err != nil {
				t.Fatal(err)
			}
			srv, err := newSS2022MultiServer(keySize, ipsk)
			if err != nil {
				t.Fatal(err)
			}

			// Load 500 users (simulating real airport scale) -> O(1) EIH lookup!
			users := make(map[string]string, 500)
			for i := 0; i < 498; i++ {
				users[fmt.Sprintf("uid-%d", i)] = fmt.Sprintf("%08x-1111-2222-3333-444444444444", i)
			}
			uuidAlice := "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
			uuidBob := "12345678-90ab-cdef-1234-567890abcdef"
			users["alice"] = uuidAlice
			users["bob"] = uuidBob

			if err := srv.UpdateUsers(users); err != nil {
				t.Fatal(err)
			}

			upskAlice, _ := DeriveXboardSS2022Key(uuidAlice, keySize)
			upskBob, _ := DeriveXboardSS2022Key(uuidBob, keySize)

			reqA, _, err := ss2022ClientBuildRequest(keySize, ipsk, upskAlice, []byte("hello-alice-ss2022"))
			if err != nil {
				t.Fatal(err)
			}
			gotUser, gotPayload, err := srv.DecodeRequest(bytes.NewReader(reqA))
			if err != nil || gotUser != "alice" || string(gotPayload) != "hello-alice-ss2022" {
				t.Fatalf("alice decode failed: user=%q payload=%q err=%v", gotUser, gotPayload, err)
			}

			// Hot-remove Bob while keeping Alice intact
			delete(users, "bob")
			if err := srv.UpdateUsers(users); err != nil {
				t.Fatal(err)
			}

			reqB, _, _ := ss2022ClientBuildRequest(keySize, ipsk, upskBob, []byte("hello-bob"))
			if _, _, err := srv.DecodeRequest(bytes.NewReader(reqB)); err == nil {
				t.Fatalf("expected evicted bob to be rejected by EIH lookup")
			}

			t.Logf("[PASS] Pure-Go SS-2022 (%d-bit) 500-user O(1) EIH auth + hot eviction with ZERO sing dependency!", keySize*8)
		})
	}
}

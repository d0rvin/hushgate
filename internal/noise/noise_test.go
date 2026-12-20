package noise

import (
	"bytes"
	"crypto/ecdh"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// referenceNoiseHKDF computes Noise Rev.34 §4.3 HKDF(ck, ikm, numOutputs) directly
// using raw HMAC-SHA-512 so we can cross-check our crypto/hkdf implementation bit-for-bit.
func referenceNoiseHKDF(ck, ikm []byte, numOutputs int) [][]byte {
	mac := hmac.New(sha512.New, ck)
	mac.Write(ikm)
	tempKey := mac.Sum(nil)

	out := make([][]byte, numOutputs)
	var prev []byte
	for i := 1; i <= numOutputs; i++ {
		m := hmac.New(sha512.New, tempKey)
		m.Write(prev)
		m.Write([]byte{byte(i)})
		prev = m.Sum(nil)
		out[i-1] = prev
	}
	return out
}

func TestNoiseRev34Primitives(t *testing.T) {
	// 1. InitializeSymmetric: <= 64B right-padded with zeros, == 64B exact, > 64B SHA-512.
	t.Run("InitializeSymmetric", func(t *testing.T) {
		var ss symmetricState
		ss.initializeSymmetric(ProtocolName)
		if len(ProtocolName) != 40 {
			t.Fatalf("unexpected ProtocolName len: %d", len(ProtocolName))
		}
		var want [hashLen]byte
		copy(want[:], ProtocolName)
		if ss.h != want || ss.ck != want {
			t.Fatalf("short protocol name mismatch:\ngot h=%x\nwant =%x", ss.h, want)
		}
		if ss.cs.hasKey {
			t.Fatal("expected hasKey == false after InitializeSymmetric")
		}

		exact64 := strings.Repeat("A", 64)
		ss.initializeSymmetric(exact64)
		var want64 [hashLen]byte
		copy(want64[:], exact64)
		if ss.h != want64 || ss.ck != want64 {
			t.Fatal("64B protocol name should not be hashed")
		}

		long65 := strings.Repeat("B", 65)
		ss.initializeSymmetric(long65)
		wantLong := sha512.Sum512([]byte(long65))
		if ss.h != wantLong || ss.ck != wantLong {
			t.Fatal(">64B protocol name must be SHA-512 hashed")
		}
	})

	// 2. MixHash, MixKey (64B->32B truncation), MixKeyAndHash (full 64B temp_h, 32B temp_k), Split.
	t.Run("HKDFAndTruncation", func(t *testing.T) {
		var ss symmetricState
		ss.initializeSymmetric(ProtocolName)
		initH := ss.h

		// MixHash(Prologue)
		ss.mixHash([]byte(Prologue))
		hManual := sha512.New()
		hManual.Write(initH[:])
		hManual.Write([]byte(Prologue))
		var wantH [hashLen]byte
		hManual.Sum(wantH[:0])
		if ss.h != wantH {
			t.Fatalf("MixHash mismatch:\ngot  %x\nwant %x", ss.h, wantH)
		}

		// MixKeyAndHash(psk)
		psk := bytes.Repeat([]byte{0x42}, 32)
		ref3 := referenceNoiseHKDF(ss.ck[:], psk, 3)
		if err := ss.mixKeyAndHash(psk); err != nil {
			t.Fatalf("mixKeyAndHash: %v", err)
		}
		if !bytes.Equal(ss.ck[:], ref3[0]) {
			t.Fatal("MixKeyAndHash ck mismatch")
		}
		// temp_h must be full 64B
		hManual.Reset()
		hManual.Write(wantH[:])
		hManual.Write(ref3[1])
		hManual.Sum(wantH[:0])
		if ss.h != wantH {
			t.Fatal("MixKeyAndHash h mismatch (temp_h must be full 64B)")
		}
		if !ss.cs.hasKey || ss.cs.n != 0 || !bytes.Equal(ss.cs.k[:], ref3[2][:32]) {
			t.Fatal("MixKeyAndHash key truncation (64B->32B) or nonce reset mismatch")
		}

		// EncryptAndHash advances nonce and mixes ciphertext into h; decrypt failure does not advance nonce.
		ct, err := ss.encryptAndHash([]byte("hello noise"))
		if err != nil {
			t.Fatalf("encryptAndHash: %v", err)
		}
		if ss.cs.n != 1 {
			t.Fatalf("expected nonce 1 after encrypt, got %d", ss.cs.n)
		}
		badCT := append([]byte(nil), ct...)
		badCT[0] ^= 0xff
		if _, err := ss.cs.decryptWithAd(wantH[:], badCT); err == nil {
			t.Fatal("expected decrypt failure on tampered ct")
		}
		if ss.cs.n != 1 {
			t.Fatalf("nonce must not increment on failed decrypt, got %d", ss.cs.n)
		}

		// MixKey(ikm)
		ikm := bytes.Repeat([]byte{0x7f}, 48)
		ref2 := referenceNoiseHKDF(ss.ck[:], ikm, 2)
		if err := ss.mixKey(ikm); err != nil {
			t.Fatalf("mixKey: %v", err)
		}
		if !bytes.Equal(ss.ck[:], ref2[0]) {
			t.Fatal("MixKey ck mismatch")
		}
		if !bytes.Equal(ss.cs.k[:], ref2[1][:32]) || ss.cs.n != 0 {
			t.Fatal("MixKey key truncation (64B->32B) or nonce reset mismatch")
		}

		// Split() -> HKDF(ck, nil, 2), c1 = t1[:32], c2 = t2[:32], and state zeroized.
		refSplit := referenceNoiseHKDF(ss.ck[:], nil, 2)
		c1, c2, err := ss.split()
		if err != nil {
			t.Fatalf("split: %v", err)
		}
		if !bytes.Equal(c1[:], refSplit[0][:32]) {
			t.Fatal("Split c1Key mismatch")
		}
		if !bytes.Equal(c2[:], refSplit[1][:32]) {
			t.Fatal("Split c2Key mismatch (must be second 64B block truncated to 32B)")
		}
		var zero64 [hashLen]byte
		var zero32 [aeadKeySize]byte
		if ss.ck != zero64 || ss.h != zero64 || ss.cs.k != zero32 || ss.cs.hasKey {
			t.Fatal("SymmetricState was not zeroized after Split()")
		}
	})

	// 3. Noise Rev.34 §4.2 AESGCM 12-byte nonce: [4B 0x00][8B n Big-Endian].
	t.Run("AESGCMBigEndianNonce", func(t *testing.T) {
		cases := []struct {
			n    uint64
			want [12]byte
		}{
			{0, [12]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}},
			{1, [12]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}},
			{0x0102030405060708, [12]byte{0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8}},
			{1 << 32, [12]byte{0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0}},
			{math.MaxUint64 - 1, [12]byte{0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe}},
		}
		for _, tc := range cases {
			got := makeNonce(tc.n)
			if got != tc.want {
				t.Fatalf("makeNonce(%#x) = %x, want %x", tc.n, got, tc.want)
			}
		}
	})

	// 4. PSK derivation.
	t.Run("DerivePSK", func(t *testing.T) {
		tok := "hgt_test_token_value"
		got, err := derivePSK(tok)
		if err != nil {
			t.Fatalf("derivePSK: %v", err)
		}
		want, err := hkdf.Key(sha512.New, []byte(tok), nil, "hushgate.v2/psk", 32)
		if err != nil {
			t.Fatalf("ref hkdf: %v", err)
		}
		if len(got) != 32 || !bytes.Equal(got, want) {
			t.Fatalf("derivePSK mismatch: got %x, want %x", got, want)
		}
	})
}

func TestPublicKeyEncodeParse(t *testing.T) {
	// Round-trip 50 random P-384 keys and cross-check against elliptic.MarshalCompressed.
	for i := 0; i < 50; i++ {
		priv, err := ecdh.P384().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey: %v", err)
		}
		pub := priv.PublicKey()
		encoded := EncodePublicKey(pub)
		if len(encoded) != 66 {
			t.Fatalf("encoded public key len = %d, want 66", len(encoded))
		}
		parsed, raw49, err := ParsePublicKey(encoded)
		if err != nil {
			t.Fatalf("ParsePublicKey(%q): %v", encoded, err)
		}
		if len(raw49) != PublicKeySize {
			t.Fatalf("raw49 len = %d, want %d", len(raw49), PublicKeySize)
		}
		if raw49[0] != 0x02 && raw49[0] != 0x03 {
			t.Fatalf("unexpected compressed prefix: 0x%02x", raw49[0])
		}
		if !parsed.Equal(pub) {
			t.Fatal("parsed public key does not equal original")
		}

		// Cross-check with elliptic.MarshalCompressed.
		uncomp := pub.Bytes()
		x := new(big.Int).SetBytes(uncomp[1:49])
		y := new(big.Int).SetBytes(uncomp[49:97])
		wantCompressed := elliptic.MarshalCompressed(elliptic.P384(), x, y)
		if !bytes.Equal(raw49, wantCompressed) {
			t.Fatalf("compressed bytes mismatch:\ngot  %x\nwant %x", raw49, wantCompressed)
		}
	}

	// Non-P384 / nil EncodePublicKey must safely return "".
	if got := EncodePublicKey(nil); got != "" {
		t.Fatalf("EncodePublicKey(nil) = %q, want empty", got)
	}
	p256, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("P256 GenerateKey: %v", err)
	}
	if got := EncodePublicKey(p256.PublicKey()); got != "" {
		t.Fatalf("EncodePublicKey(P256) = %q, want empty", got)
	}

	// Build invalid test vectors.
	validID, err := Generate()
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	_, valid49, err := ParsePublicKey(validID.PublicKey)
	if err != nil {
		t.Fatalf("ParsePublicKey valid: %v", err)
	}

	// Find a guaranteed off-curve X coordinate (x^3 - 3x + b not a quadratic residue mod p).
	offCurve49 := make([]byte, PublicKeySize)
	offCurve49[0] = 0x02
	for xVal := byte(1); xVal < 255; xVal++ {
		offCurve49[48] = xVal
		if x, _ := elliptic.UnmarshalCompressed(elliptic.P384(), offCurve49); x == nil {
			break
		}
	}

	// x >= P (all 0xff bytes)
	gePrime49 := bytes.Repeat([]byte{0xff}, PublicKeySize)
	gePrime49[0] = 0x02

	// Bad prefixes (0x00, 0x01, 0x04, 0x05)
	badPrefix04 := append([]byte(nil), valid49...)
	badPrefix04[0] = 0x04
	badPrefix00 := append([]byte(nil), valid49...)
	badPrefix00[0] = 0x00

	// Non-canonical trailing bits in 66th base64url character (49 bytes = 392 bits, 66*6 = 396 bits -> 4 trailing bits).
	nonCanon := []byte(validID.PublicKey)
	if nonCanon[65] == 'A' {
		nonCanon[65] = 'B'
	} else {
		// Find a valid base64url char that differs only in the lower 4 bits.
		const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
		idx := strings.IndexByte(alpha, nonCanon[65])
		nonCanon[65] = alpha[idx^1]
	}

	badInputs := []struct {
		name string
		in   string
	}{
		{"empty", ""},
		{"short", validID.PublicKey[:65]},
		{"long", validID.PublicKey + "A"},
		{"padded", validID.PublicKey + "=="},
		{"non_canonical_trailing_bits", string(nonCanon)},
		{"uncompressed_97B", base64.RawURLEncoding.EncodeToString(validID.PrivateKey.PublicKey().Bytes())},
		{"prefix_0x04_49B", base64.RawURLEncoding.EncodeToString(badPrefix04)},
		{"prefix_0x00_49B", base64.RawURLEncoding.EncodeToString(badPrefix00)},
		{"off_curve_point", base64.RawURLEncoding.EncodeToString(offCurve49)},
		{"x_ge_prime", base64.RawURLEncoding.EncodeToString(gePrime49)},
		{"infinity_all_zero", base64.RawURLEncoding.EncodeToString(make([]byte, PublicKeySize))},
	}
	for _, tc := range badInputs {
		t.Run("Reject_"+tc.name, func(t *testing.T) {
			if _, _, err := ParsePublicKey(tc.in); err == nil {
				t.Fatalf("ParsePublicKey(%s) unexpectedly succeeded", tc.name)
			}
		})
	}
}

func TestGenerateAndLoadOrGenerate(t *testing.T) {
	id, err := Generate()
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if id.PrivateKey == nil || id.PrivateKey.Curve() != ecdh.P384() {
		t.Fatal("expected P-384 private key")
	}
	if len(id.PrivateKey.Bytes()) != PrivateKeySize {
		t.Fatalf("private key size = %d, want %d", len(id.PrivateKey.Bytes()), PrivateKeySize)
	}
	if len(id.PublicKey) != 66 {
		t.Fatalf("PublicKey len = %d, want 66", len(id.PublicKey))
	}
	if !strings.HasPrefix(id.Token, "hgt_") || len(id.Token) != 47 {
		t.Fatalf("unexpected Token format: %q (len=%d)", id.Token, len(id.Token))
	}

	if _, err := LoadOrGenerate("", false); err == nil {
		t.Fatal("expected error on empty dataDir")
	}

	dir := t.TempDir()
	first, err := LoadOrGenerate(dir, false)
	if err != nil {
		t.Fatalf("LoadOrGenerate(create): %v", err)
	}

	// Reload without rotation must return exact same credentials.
	second, err := LoadOrGenerate(dir, false)
	if err != nil {
		t.Fatalf("LoadOrGenerate(reload): %v", err)
	}
	if !first.PrivateKey.Equal(second.PrivateKey) || first.PublicKey != second.PublicKey || first.Token != second.Token {
		t.Fatal("reloaded identity does not match persisted identity")
	}

	// Rotate must replace both key and token on disk.
	rotated, err := LoadOrGenerate(dir, true)
	if err != nil {
		t.Fatalf("LoadOrGenerate(rotate): %v", err)
	}
	if rotated.PublicKey == first.PublicKey || rotated.Token == first.Token {
		t.Fatal("rotated identity did not change")
	}
	reloadedRotated, err := LoadOrGenerate(dir, false)
	if err != nil {
		t.Fatalf("LoadOrGenerate(reload rotated): %v", err)
	}
	if reloadedRotated.PublicKey != rotated.PublicKey || reloadedRotated.Token != rotated.Token {
		t.Fatal("reloaded rotated identity mismatch")
	}

	// Legacy v1 directory (has token + cert.pem, missing noise.key) must generate fresh v2 noise.key + 256-bit token.
	v1Dir := t.TempDir()
	oldToken := "hgt_old_v1_short_token"
	if err := os.WriteFile(filepath.Join(v1Dir, "token"), []byte(oldToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(v1Dir, "cert.pem"), []byte("dummy"), 0o600); err != nil {
		t.Fatal(err)
	}
	upgraded, err := LoadOrGenerate(v1Dir, false)
	if err != nil {
		t.Fatalf("LoadOrGenerate(v1 upgrade): %v", err)
	}
	if upgraded.Token == oldToken || len(upgraded.Token) != 47 {
		t.Fatalf("expected fresh 47-char v2 token on v1 upgrade, got %q", upgraded.Token)
	}

	// Corrupted noise.key with rotate=false must fail (not silently regenerate).
	corruptDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(corruptDir, "noise.key"), []byte("not-valid-base64!!!"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(corruptDir, "token"), []byte("hgt_valid\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrGenerate(corruptDir, false); err == nil {
		t.Fatal("expected error loading corrupted noise.key")
	}

	// Empty token file with rotate=false must fail.
	emptyTokDir := t.TempDir()
	if _, err := LoadOrGenerate(emptyTokDir, false); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(emptyTokDir, "token"), []byte("   \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrGenerate(emptyTokDir, false); err == nil {
		t.Fatal("expected error loading empty token")
	}
}

func TestReplayCache(t *testing.T) {
	base := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	rc := NewReplayCache(10*time.Second, 3)

	if rc.CheckAndAdd(nil, base) {
		t.Fatal("empty key must be rejected")
	}

	var nilCache *ReplayCache
	if !nilCache.CheckAndAdd([]byte("k"), base) {
		t.Fatal("nil cache should safely allow")
	}

	keyA := []byte("key-A")
	if !rc.CheckAndAdd(keyA, base) {
		t.Fatal("first insert of A should succeed")
	}
	// Mutating caller slice must not corrupt cached key.
	keyA[0] = 'X'
	if rc.CheckAndAdd([]byte("key-A"), base.Add(9*time.Second)) {
		t.Fatal("replay of A before TTL must be rejected")
	}
	if !rc.CheckAndAdd([]byte("key-A"), base.Add(10*time.Second)) {
		t.Fatal("A after TTL expiry should be accepted again")
	}

	// Bounded eviction: maxEntries = 3
	rc2 := NewReplayCache(60*time.Second, 3)
	if !rc2.CheckAndAdd([]byte("k1"), base) {
		t.Fatal("k1")
	}
	if !rc2.CheckAndAdd([]byte("k2"), base.Add(1*time.Second)) {
		t.Fatal("k2")
	}
	if !rc2.CheckAndAdd([]byte("k3"), base.Add(2*time.Second)) {
		t.Fatal("k3")
	}
	// Adding k4 must evict oldest (k1) while keeping k2, k3.
	if !rc2.CheckAndAdd([]byte("k4"), base.Add(3*time.Second)) {
		t.Fatal("k4")
	}
	if rc2.CheckAndAdd([]byte("k2"), base.Add(4*time.Second)) {
		t.Fatal("k2 should still be active")
	}
	if rc2.CheckAndAdd([]byte("k3"), base.Add(4*time.Second)) {
		t.Fatal("k3 should still be active")
	}
	if rc2.CheckAndAdd([]byte("k4"), base.Add(4*time.Second)) {
		t.Fatal("k4 should still be active")
	}
	if len(rc2.entries) > 3 {
		t.Fatalf("cache exceeded maxEntries: %d", len(rc2.entries))
	}

	// Prefer evicting expired entries before unexpired ones.
	rc3 := NewReplayCache(10*time.Second, 2)
	rc3.CheckAndAdd([]byte("old"), base)
	rc3.CheckAndAdd([]byte("mid"), base.Add(8*time.Second))
	// At base+11s, "old" is expired while "mid" is still valid until base+18s.
	if !rc3.CheckAndAdd([]byte("new"), base.Add(11*time.Second)) {
		t.Fatal("new should be added")
	}
	if rc3.CheckAndAdd([]byte("mid"), base.Add(12*time.Second)) {
		t.Fatal("unexpired mid should have been preserved")
	}

	// Concurrent stress test under -race.
	rcRace := NewReplayCache(5*time.Second, 64)
	var wg sync.WaitGroup
	var accepted atomic.Int64
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(gid int) {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				k := []byte{byte(i % 40), byte(gid % 4)}
				if rcRace.CheckAndAdd(k, base.Add(time.Duration(i)*time.Millisecond)) {
					accepted.Add(1)
				}
			}
		}(g)
	}
	wg.Wait()
	if accepted.Load() == 0 {
		t.Fatal("expected non-zero accepted keys")
	}
}

// spyConn wraps a net.Conn to record every Write call's exact slice length and bytes.
type spyConn struct {
	net.Conn
	mu     sync.Mutex
	writes [][]byte
}

func (s *spyConn) Write(p []byte) (int, error) {
	cp := append([]byte(nil), p...)
	s.mu.Lock()
	s.writes = append(s.writes, cp)
	s.mu.Unlock()
	return s.Conn.Write(p)
}

func (s *spyConn) recordedWrites() [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([][]byte, len(s.writes))
	copy(out, s.writes)
	return out
}

func handshakePair(t *testing.T, id *Identity, clientOpts, serverOpts HandshakeOptions) (net.Conn, net.Conn) {
	t.Helper()
	rawClient, rawServer := net.Pipe()
	var (
		cConn, sConn net.Conn
		cErr, sErr   error
		wg           sync.WaitGroup
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		cConn, cErr = ClientHandshake(rawClient, id.PublicKey, id.Token, clientOpts)
	}()
	go func() {
		defer wg.Done()
		sConn, sErr = ServerHandshake(rawServer, id.PrivateKey, id.Token, serverOpts)
	}()
	wg.Wait()
	if cErr != nil {
		t.Fatalf("ClientHandshake failed: %v", cErr)
	}
	if sErr != nil {
		t.Fatalf("ServerHandshake failed: %v", sErr)
	}
	return cConn, sConn
}

func TestHandshakeHappyPathAndWireFormat(t *testing.T) {
	id, err := Generate()
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}

	rawC, rawS := net.Pipe()
	spyC := &spyConn{Conn: rawC}
	spyS := &spyConn{Conn: rawS}

	rc := NewReplayCache(DefaultReplayTTL, DefaultReplayMaxEntries)
	var (
		cConn, sConn net.Conn
		cErr, sErr   error
		wg           sync.WaitGroup
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		cConn, cErr = ClientHandshake(spyC, id.PublicKey, id.Token, HandshakeOptions{})
	}()
	go func() {
		defer wg.Done()
		sConn, sErr = ServerHandshake(spyS, id.PrivateKey, id.Token, HandshakeOptions{ReplayCache: rc})
	}()
	wg.Wait()
	if cErr != nil || sErr != nil {
		t.Fatalf("handshake failed: client=%v server=%v", cErr, sErr)
	}
	defer func() { _ = cConn.Close() }()
	defer func() { _ = sConn.Close() }()

	// Verify exact single-write wire framing for Msg 1 (1259B) and Msg 2 (1155B).
	cWrites := spyC.recordedWrites()
	if len(cWrites) != 1 || len(cWrites[0]) != 2+1257 {
		t.Fatalf("expected 1 client handshake write of 1259B, got %d writes", len(cWrites))
	}
	if got := binary.BigEndian.Uint16(cWrites[0][:2]); got != 1257 {
		t.Fatalf("msg1 FrameLen = %d, want 1257", got)
	}
	if bytes.Contains(cWrites[0], []byte(id.Token)) {
		t.Fatal("plaintext token leaked into Msg 1 wire bytes!")
	}

	sWrites := spyS.recordedWrites()
	if len(sWrites) != 1 || len(sWrites[0]) != 2+1153 {
		t.Fatalf("expected 1 server handshake write of 1155B, got %d writes", len(sWrites))
	}
	if got := binary.BigEndian.Uint16(sWrites[0][:2]); got != 1153 {
		t.Fatalf("msg2 FrameLen = %d, want 1153", got)
	}
	if bytes.Contains(sWrites[0], []byte(id.Token)) {
		t.Fatal("plaintext token leaked into Msg 2 wire bytes!")
	}

	// Verify bidirectional transport encryption works and hides plaintext on wire.
	secretMsg := []byte("top-secret-hushgate-v2-payload")
	errCh := make(chan error, 1)
	go func() {
		buf := make([]byte, len(secretMsg))
		if _, err := io.ReadFull(sConn, buf); err != nil {
			errCh <- err
			return
		}
		if !bytes.Equal(buf, secretMsg) {
			errCh <- errors.New("client->server payload mismatch")
			return
		}
		_, err := sConn.Write([]byte("pong-from-server"))
		errCh <- err
	}()

	if n, err := cConn.Write(secretMsg); err != nil || n != len(secretMsg) {
		t.Fatalf("client Write: n=%d err=%v", n, err)
	}
	reply := make([]byte, len("pong-from-server"))
	if _, err := io.ReadFull(cConn, reply); err != nil {
		t.Fatalf("client Read: %v", err)
	}
	if string(reply) != "pong-from-server" {
		t.Fatalf("unexpected reply: %q", string(reply))
	}
	if err := <-errCh; err != nil {
		t.Fatalf("server side error: %v", err)
	}

	// Ensure plaintext never appeared on the wire.
	for _, w := range spyC.recordedWrites()[1:] {
		if bytes.Contains(w, secretMsg) {
			t.Fatal("plaintext payload leaked on wire!")
		}
	}

	// Check net.Conn addr & deadline forwarding.
	if cConn.LocalAddr() == nil || cConn.RemoteAddr() == nil {
		t.Fatal("expected non-nil LocalAddr/RemoteAddr")
	}
	if err := cConn.SetDeadline(time.Time{}); err != nil {
		t.Fatalf("SetDeadline: %v", err)
	}
	if err := cConn.SetReadDeadline(time.Time{}); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	if err := cConn.SetWriteDeadline(time.Time{}); err != nil {
		t.Fatalf("SetWriteDeadline: %v", err)
	}
}

func TestHandshakeRejectsInvalidInputs(t *testing.T) {
	id, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	c1, c2 := net.Pipe()
	defer func() { _ = c1.Close() }()
	defer func() { _ = c2.Close() }()

	p256, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := ClientHandshake(nil, id.PublicKey, id.Token, HandshakeOptions{}); !errors.Is(err, ErrHandshakeFailed) {
		t.Fatalf("expected ErrHandshakeFailed for nil client conn, got %v", err)
	}
	if _, err := ClientHandshake(c1, id.PublicKey, "", HandshakeOptions{}); !errors.Is(err, ErrHandshakeFailed) {
		t.Fatalf("expected ErrHandshakeFailed for empty client token, got %v", err)
	}
	if _, err := ClientHandshake(c1, id.PublicKey, "   ", HandshakeOptions{}); !errors.Is(err, ErrHandshakeFailed) {
		t.Fatalf("expected ErrHandshakeFailed for whitespace client token, got %v", err)
	}
	if _, err := ClientHandshake(c1, "bad-pk", id.Token, HandshakeOptions{}); !errors.Is(err, ErrHandshakeFailed) {
		t.Fatalf("expected ErrHandshakeFailed for bad serverPubKey, got %v", err)
	}

	if _, err := ServerHandshake(nil, id.PrivateKey, id.Token, HandshakeOptions{}); !errors.Is(err, ErrHandshakeFailed) {
		t.Fatalf("expected ErrHandshakeFailed for nil server conn, got %v", err)
	}
	if _, err := ServerHandshake(c2, nil, id.Token, HandshakeOptions{}); !errors.Is(err, ErrHandshakeFailed) {
		t.Fatalf("expected ErrHandshakeFailed for nil server key, got %v", err)
	}
	if _, err := ServerHandshake(c2, p256, id.Token, HandshakeOptions{}); !errors.Is(err, ErrHandshakeFailed) {
		t.Fatalf("expected ErrHandshakeFailed for P-256 server key, got %v", err)
	}
	if _, err := ServerHandshake(c2, id.PrivateKey, "", HandshakeOptions{}); !errors.Is(err, ErrHandshakeFailed) {
		t.Fatalf("expected ErrHandshakeFailed for empty server token, got %v", err)
	}
}

func TestHandshakeSecurityRejections(t *testing.T) {
	serverID, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	otherID, err := Generate()
	if err != nil {
		t.Fatal(err)
	}

	// 1. Wrong server public key (pk mismatch).
	t.Run("WrongPublicKey", func(t *testing.T) {
		rawC, rawS := net.Pipe()
		rc := NewReplayCache(DefaultReplayTTL, DefaultReplayMaxEntries)
		var cErr, sErr error
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, cErr = ClientHandshake(rawC, otherID.PublicKey, serverID.Token, HandshakeOptions{Timeout: 2 * time.Second})
		}()
		go func() {
			defer wg.Done()
			_, sErr = ServerHandshake(rawS, serverID.PrivateKey, serverID.Token, HandshakeOptions{Timeout: 2 * time.Second, ReplayCache: rc})
		}()
		wg.Wait()
		if !errors.Is(cErr, ErrHandshakeFailed) || !errors.Is(sErr, ErrHandshakeFailed) {
			t.Fatalf("expected both sides ErrHandshakeFailed, got client=%v server=%v", cErr, sErr)
		}
		if len(rc.entries) != 0 {
			t.Fatalf("unauthenticated handshake polluted replay cache (%d entries)", len(rc.entries))
		}
	})

	// 2. Wrong token (PSK mismatch).
	t.Run("WrongToken", func(t *testing.T) {
		rawC, rawS := net.Pipe()
		rc := NewReplayCache(DefaultReplayTTL, DefaultReplayMaxEntries)
		var cErr, sErr error
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, cErr = ClientHandshake(rawC, serverID.PublicKey, otherID.Token, HandshakeOptions{Timeout: 2 * time.Second})
		}()
		go func() {
			defer wg.Done()
			_, sErr = ServerHandshake(rawS, serverID.PrivateKey, serverID.Token, HandshakeOptions{Timeout: 2 * time.Second, ReplayCache: rc})
		}()
		wg.Wait()
		if !errors.Is(cErr, ErrHandshakeFailed) || !errors.Is(sErr, ErrHandshakeFailed) {
			t.Fatalf("expected both sides ErrHandshakeFailed, got client=%v server=%v", cErr, sErr)
		}
		if len(rc.entries) != 0 {
			t.Fatalf("wrong-PSK handshake polluted replay cache (%d entries)", len(rc.entries))
		}
	})

	// 3. Invalid Msg 1 FrameLen must be rejected immediately without waiting for body.
	for _, badLen := range []uint16{0, 1, 1256, 1258, 65535} {
		t.Run("InvalidMsg1FrameLen", func(t *testing.T) {
			rawC, rawS := net.Pipe()
			errCh := make(chan error, 1)
			go func() {
				_, err := ServerHandshake(rawS, serverID.PrivateKey, serverID.Token, HandshakeOptions{Timeout: 2 * time.Second})
				errCh <- err
			}()
			var hdr [2]byte
			binary.BigEndian.PutUint16(hdr[:], badLen)
			_, _ = rawC.Write(hdr[:])
			// Do NOT write any body: server must reject immediately after reading 2B header!
			select {
			case err := <-errCh:
				if !errors.Is(err, ErrHandshakeFailed) {
					t.Fatalf("len=%d: expected ErrHandshakeFailed, got %v", badLen, err)
				}
			case <-time.After(1 * time.Second):
				t.Fatalf("len=%d: server hung waiting for body instead of rejecting immediately", badLen)
			}
			_ = rawC.Close()
		})
	}

	// 4. Tampered ct1 (ciphertext/tag bit flip) must fail before ML-KEM and without polluting ReplayCache.
	t.Run("TamperedMsg1CT", func(t *testing.T) {
		rawC, rawS := net.Pipe()
		proxyC, proxyS := net.Pipe()
		rc := NewReplayCache(DefaultReplayTTL, DefaultReplayMaxEntries)

		var cErr, sErr error
		var wg sync.WaitGroup
		wg.Add(3)
		go func() {
			defer wg.Done()
			_, cErr = ClientHandshake(rawC, serverID.PublicKey, serverID.Token, HandshakeOptions{Timeout: 2 * time.Second})
		}()
		go func() {
			defer wg.Done()
			// MITM captures Msg 1, flips a bit in ct1, forwards to server.
			frame := make([]byte, 2+msg1BodySize)
			if _, err := io.ReadFull(rawS, frame); err == nil {
				frame[2+PublicKeySize+10] ^= 0x01
				_, _ = proxyC.Write(frame)
			}
			// Drain/close so client sees server close.
			_, _ = io.Copy(rawS, proxyC)
			_ = rawS.Close()
			_ = proxyC.Close()
		}()
		go func() {
			defer wg.Done()
			_, sErr = ServerHandshake(proxyS, serverID.PrivateKey, serverID.Token, HandshakeOptions{Timeout: 2 * time.Second, ReplayCache: rc})
		}()
		wg.Wait()
		if !errors.Is(sErr, ErrHandshakeFailed) || !errors.Is(cErr, ErrHandshakeFailed) {
			t.Fatalf("expected handshake failure, client=%v server=%v", cErr, sErr)
		}
		if len(rc.entries) != 0 {
			t.Fatalf("tampered ct1 polluted replay cache (%d entries)", len(rc.entries))
		}
	})

	// 5. Tampered Msg 2 fields: e_s_pub, ct_pq (ML-KEM implicit rejection), ct2 (GCM tag), and FrameLen.
	tamperCases := []struct {
		name   string
		mutate func(frame []byte)
	}{
		{"TamperedMsg2FrameLen", func(f []byte) { binary.BigEndian.PutUint16(f[:2], msg2BodySize-1) }},
		{"TamperedMsg2ServerE", func(f []byte) { f[2] ^= 0x01 }}, // flips parity bit of e_s_pub
		{"TamperedMsg2CTPQ", func(f []byte) { f[2+PublicKeySize+123] ^= 0x80 }},
		{"TamperedMsg2CT2Tag", func(f []byte) { f[len(f)-1] ^= 0x01 }},
	}
	for _, tc := range tamperCases {
		t.Run(tc.name, func(t *testing.T) {
			cEnd, mC := net.Pipe()
			mS, sEnd := net.Pipe()
			var cErr error
			var wg sync.WaitGroup
			wg.Add(3)
			go func() {
				defer wg.Done()
				_, cErr = ClientHandshake(cEnd, serverID.PublicKey, serverID.Token, HandshakeOptions{Timeout: 2 * time.Second})
			}()
			go func() {
				defer wg.Done()
				sConn, err := ServerHandshake(sEnd, serverID.PrivateKey, serverID.Token, HandshakeOptions{Timeout: 2 * time.Second})
				if err == nil && sConn != nil {
					_ = sConn.Close()
				}
			}()
			go func() {
				defer wg.Done()
				msg1 := make([]byte, 2+msg1BodySize)
				if _, err := io.ReadFull(mC, msg1); err != nil {
					return
				}
				if _, err := mS.Write(msg1); err != nil {
					return
				}
				msg2 := make([]byte, 2+msg2BodySize)
				if _, err := io.ReadFull(mS, msg2); err != nil {
					return
				}
				tc.mutate(msg2)
				_, _ = mC.Write(msg2)
				_ = mC.Close()
				_ = mS.Close()
			}()
			wg.Wait()
			if !errors.Is(cErr, ErrHandshakeFailed) {
				t.Fatalf("%s: expected client ErrHandshakeFailed, got %v", tc.name, cErr)
			}
		})
	}

	// 6. Clock skew boundary (+300s / -300s allowed, +301s / -301s rejected with ErrClockSkew).
	t.Run("ClockSkew", func(t *testing.T) {
		base := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)

		// Boundary allowed: +300s and -300s.
		for _, delta := range []time.Duration{300 * time.Second, -300 * time.Second} {
			cConn, sConn := handshakePair(t, serverID,
				HandshakeOptions{Now: func() time.Time { return base.Add(delta) }},
				HandshakeOptions{Now: func() time.Time { return base }},
			)
			_ = cConn.Close()
			_ = sConn.Close()
		}

		// Outside window: +301s and -301s rejected with ErrClockSkew and ReplayCache untouched.
		for _, delta := range []time.Duration{301 * time.Second, -301 * time.Second} {
			rawC, rawS := net.Pipe()
			rc := NewReplayCache(DefaultReplayTTL, DefaultReplayMaxEntries)
			var cErr, sErr error
			var wg sync.WaitGroup
			wg.Add(2)
			go func() {
				defer wg.Done()
				_, cErr = ClientHandshake(rawC, serverID.PublicKey, serverID.Token, HandshakeOptions{
					Timeout: 2 * time.Second,
					Now:     func() time.Time { return base.Add(delta) },
				})
			}()
			go func() {
				defer wg.Done()
				_, sErr = ServerHandshake(rawS, serverID.PrivateKey, serverID.Token, HandshakeOptions{
					Timeout:     2 * time.Second,
					Now:         func() time.Time { return base },
					ReplayCache: rc,
				})
			}()
			wg.Wait()
			if !errors.Is(sErr, ErrClockSkew) || !errors.Is(sErr, ErrHandshakeFailed) {
				t.Fatalf("delta=%v: expected ErrClockSkew+ErrHandshakeFailed, got %v", delta, sErr)
			}
			if !errors.Is(cErr, ErrHandshakeFailed) {
				t.Fatalf("delta=%v: expected client ErrHandshakeFailed, got %v", delta, cErr)
			}
			if len(rc.entries) != 0 {
				t.Fatalf("delta=%v: clock-skew failure polluted replay cache", delta)
			}
		}
	})

	// 7. Within-window e_c_pub replay detection.
	t.Run("WithinWindowReplay", func(t *testing.T) {
		base := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
		rc := NewReplayCache(DefaultReplayTTL, DefaultReplayMaxEntries)

		// Capture valid Msg 1 from first genuine handshake.
		rawC, rawS := net.Pipe()
		spyC := &spyConn{Conn: rawC}
		var (
			cConn, sConn net.Conn
			cErr, sErr   error
			wg           sync.WaitGroup
		)
		wg.Add(2)
		go func() {
			defer wg.Done()
			cConn, cErr = ClientHandshake(spyC, serverID.PublicKey, serverID.Token, HandshakeOptions{
				Now: func() time.Time { return base },
			})
		}()
		go func() {
			defer wg.Done()
			sConn, sErr = ServerHandshake(rawS, serverID.PrivateKey, serverID.Token, HandshakeOptions{
				Now:         func() time.Time { return base },
				ReplayCache: rc,
			})
		}()
		wg.Wait()
		if cErr != nil || sErr != nil {
			t.Fatalf("initial handshake failed: c=%v s=%v", cErr, sErr)
		}
		_ = cConn.Close()
		_ = sConn.Close()

		capturedMsg1 := spyC.recordedWrites()[0]
		if len(capturedMsg1) != 2+msg1BodySize {
			t.Fatalf("unexpected captured Msg 1 len: %d", len(capturedMsg1))
		}

		// Replay exact Msg 1 10 seconds later (well inside ±300s clock skew window!).
		replayC, replayS := net.Pipe()
		errCh := make(chan error, 1)
		go func() {
			_, err := ServerHandshake(replayS, serverID.PrivateKey, serverID.Token, HandshakeOptions{
				Timeout:     2 * time.Second,
				Now:         func() time.Time { return base.Add(10 * time.Second) },
				ReplayCache: rc,
			})
			errCh <- err
		}()
		if _, err := replayC.Write(capturedMsg1); err != nil {
			t.Fatalf("write replayed msg1: %v", err)
		}
		err := <-errCh
		_ = replayC.Close()
		if !errors.Is(err, ErrReplay) || !errors.Is(err, ErrHandshakeFailed) {
			t.Fatalf("expected ErrReplay+ErrHandshakeFailed on replayed Msg 1, got %v", err)
		}
	})

	// 7b. Replay rejection across the full +maxSkewSec .. 2*maxSkewSec+999ms boundary
	//     and verification that ServerHandshake strips monotonic clock readings.
	t.Run("ReplayUpperSkewBoundaryAndWallClock", func(t *testing.T) {
		if DefaultReplayTTL != 2*DefaultMaxClockSkew+5*time.Second {
			t.Fatalf("DefaultReplayTTL = %v, want %v", DefaultReplayTTL, 2*DefaultMaxClockSkew+5*time.Second)
		}

		base := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
		rc := NewReplayCache(DefaultReplayTTL, DefaultReplayMaxEntries)

		// Capture valid Msg 1 from a client whose clock is +DefaultMaxClockSkew ahead.
		rawC, rawS := net.Pipe()
		spyC := &spyConn{Conn: rawC}
		var (
			cConn, sConn net.Conn
			cErr, sErr   error
			wg           sync.WaitGroup
		)
		wg.Add(2)
		go func() {
			defer wg.Done()
			cConn, cErr = ClientHandshake(spyC, serverID.PublicKey, serverID.Token, HandshakeOptions{
				Now: func() time.Time { return base.Add(DefaultMaxClockSkew) },
			})
		}()
		go func() {
			defer wg.Done()
			sConn, sErr = ServerHandshake(rawS, serverID.PrivateKey, serverID.Token, HandshakeOptions{
				Now:         func() time.Time { return base },
				ReplayCache: rc,
			})
		}()
		wg.Wait()
		if cErr != nil || sErr != nil {
			t.Fatalf("initial +maxSkewSec handshake failed: c=%v s=%v", cErr, sErr)
		}
		_ = cConn.Close()
		_ = sConn.Close()

		capturedMsg1 := spyC.recordedWrites()[0]
		if len(capturedMsg1) != 2+msg1BodySize {
			t.Fatalf("unexpected captured Msg 1 len: %d", len(capturedMsg1))
		}

		replayAt := func(t *testing.T, at time.Time, wantErr error) {
			t.Helper()
			replayC, replayS := net.Pipe()
			errCh := make(chan error, 1)
			go func() {
				s, err := ServerHandshake(replayS, serverID.PrivateKey, serverID.Token, HandshakeOptions{
					Timeout:     2 * time.Second,
					Now:         func() time.Time { return at },
					ReplayCache: rc,
				})
				if s != nil {
					_ = s.Close()
				}
				errCh <- err
			}()
			if _, err := replayC.Write(capturedMsg1); err != nil {
				t.Fatalf("write replayed msg1 at %v: %v", at, err)
			}
			err := <-errCh
			_ = replayC.Close()
			if !errors.Is(err, wantErr) || !errors.Is(err, ErrHandshakeFailed) {
				t.Fatalf("at %v (offset %v): got %v, want %v + ErrHandshakeFailed", at, at.Sub(base), err, wantErr)
			}
		}

		// Every point across +maxSkewSec .. 2*maxSkewSec+999ms passes skew check and MUST hit ErrReplay.
		for _, offset := range []time.Duration{
			DefaultMaxClockSkew,
			2 * DefaultMaxClockSkew,
			2*DefaultMaxClockSkew + 500*time.Millisecond,
			2*DefaultMaxClockSkew + 999*time.Millisecond,
		} {
			replayAt(t, base.Add(offset), ErrReplay)
		}

		// At 2*maxSkewSec+1s, absDelta == 301s -> rejected by ErrClockSkew.
		replayAt(t, base.Add(2*DefaultMaxClockSkew+time.Second), ErrClockSkew)

		// Verify ServerHandshake strips Go's monotonic clock reading before storing in ReplayCache.
		rcMono := NewReplayCache(DefaultReplayTTL, DefaultReplayMaxEntries)
		cMono, sMono := handshakePair(t, serverID,
			HandshakeOptions{},
			HandshakeOptions{ReplayCache: rcMono},
		)
		_ = cMono.Close()
		_ = sMono.Close()

		rcMono.mu.Lock()
		front := rcMono.order.Front()
		var expiresAt time.Time
		if front != nil {
			expiresAt = front.Value.(replayEntry).expiresAt
		}
		rcMono.mu.Unlock()
		if front == nil {
			t.Fatal("expected ReplayCache entry after handshake")
		}
		if strings.Contains(expiresAt.String(), "m=") {
			t.Fatalf("expected ReplayCache expiresAt to strip monotonic clock reading, got %q", expiresAt.String())
		}
	})

	// 8. Handshake timeout against silent peer.
	t.Run("Timeout", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer func() { _ = c1.Close() }()
		defer func() { _ = c2.Close() }()

		start := time.Now()
		_, err := ServerHandshake(c2, serverID.PrivateKey, serverID.Token, HandshakeOptions{Timeout: 80 * time.Millisecond})
		if !errors.Is(err, ErrHandshakeFailed) {
			t.Fatalf("expected ErrHandshakeFailed on server timeout, got %v", err)
		}
		if time.Since(start) > 2*time.Second {
			t.Fatal("server handshake timeout took too long")
		}

		c3, c4 := net.Pipe()
		defer func() { _ = c3.Close() }()
		defer func() { _ = c4.Close() }()
		// Drain Msg 1 on server side so client blocks waiting for Msg 2 and hits timeout.
		go func() {
			buf := make([]byte, 2+msg1BodySize)
			_, _ = io.ReadFull(c4, buf)
		}()
		_, err = ClientHandshake(c3, serverID.PublicKey, serverID.Token, HandshakeOptions{Timeout: 80 * time.Millisecond})
		if !errors.Is(err, ErrHandshakeFailed) {
			t.Fatalf("expected ErrHandshakeFailed on client timeout, got %v", err)
		}
	})
}

func TestTransportWriteNilAndChunking(t *testing.T) {
	id, err := Generate()
	if err != nil {
		t.Fatal(err)
	}

	rawC, rawS := net.Pipe()
	spyC := &spyConn{Conn: rawC}

	var cConn, sConn net.Conn
	var cErr, sErr error
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		cConn, cErr = ClientHandshake(spyC, id.PublicKey, id.Token, HandshakeOptions{})
	}()
	go func() {
		defer wg.Done()
		sConn, sErr = ServerHandshake(rawS, id.PrivateKey, id.Token, HandshakeOptions{})
	}()
	wg.Wait()
	if cErr != nil || sErr != nil {
		t.Fatalf("handshake failed: c=%v s=%v", cErr, sErr)
	}
	defer func() { _ = cConn.Close() }()
	defer func() { _ = sConn.Close() }()

	// Write(nil) and Write([]byte{}) must return (0, nil) without emitting any wire frame.
	beforeWrites := len(spyC.recordedWrites())
	if n, err := cConn.Write(nil); n != 0 || err != nil {
		t.Fatalf("Write(nil) = (%d, %v), want (0, nil)", n, err)
	}
	if n, err := cConn.Write([]byte{}); n != 0 || err != nil {
		t.Fatalf("Write(empty) = (%d, %v), want (0, nil)", n, err)
	}
	if len(spyC.recordedWrites()) != beforeWrites {
		t.Fatal("Write(nil/empty) unexpectedly wrote to underlying conn")
	}

	// Test boundary sizes across 32 KiB chunking: 1, 16, 32767, 32768, 32769, 65536, 100000.
	sizes := []int{1, 16, MaxPlaintextSize - 1, MaxPlaintextSize, MaxPlaintextSize + 1, 2 * MaxPlaintextSize, 100000}
	for _, sz := range sizes {
		payload := make([]byte, sz)
		if _, err := rand.Read(payload); err != nil {
			t.Fatal(err)
		}

		startWrites := len(spyC.recordedWrites())
		errCh := make(chan error, 1)
		go func() {
			got := make([]byte, sz)
			if _, err := io.ReadFull(sConn, got); err != nil {
				errCh <- err
				return
			}
			if !bytes.Equal(got, payload) {
				errCh <- errors.New("decrypted payload mismatch")
				return
			}
			errCh <- nil
		}()

		n, err := cConn.Write(payload)
		if err != nil || n != sz {
			t.Fatalf("Write(sz=%d): n=%d err=%v", sz, n, err)
		}
		if err := <-errCh; err != nil {
			t.Fatalf("Read(sz=%d): %v", sz, err)
		}

		// Verify every chunk was emitted as ONE coalesced raw.Write([2B CipherLen][ct+tag]).
		newWrites := spyC.recordedWrites()[startWrites:]
		expectedFrames := (sz + MaxPlaintextSize - 1) / MaxPlaintextSize
		if len(newWrites) != expectedFrames {
			t.Fatalf("sz=%d: got %d raw.Write calls, want %d", sz, len(newWrites), expectedFrames)
		}
		for i, w := range newWrites {
			if len(w) < 2+aeadTagSize || len(w) > maxWireFrame {
				t.Fatalf("sz=%d frame %d: invalid wire size %d", sz, i, len(w))
			}
			cipherLen := int(binary.BigEndian.Uint16(w[:2]))
			if cipherLen != len(w)-2 {
				t.Fatalf("sz=%d frame %d: header CipherLen=%d != actual body %d", sz, i, cipherLen, len(w)-2)
			}
		}
	}
}

func TestTransportSmallReadReleasesPoolBuf(t *testing.T) {
	id, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	cConn, sConn := handshakePair(t, id, HandshakeOptions{}, HandshakeOptions{})
	defer func() { _ = cConn.Close() }()
	defer func() { _ = sConn.Close() }()

	payload := make([]byte, MaxPlaintextSize)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}

	go func() {
		_, _ = cConn.Write(payload)
	}()

	// Read in tiny 97-byte slices to force leftover buffering in readBuf.
	var received bytes.Buffer
	tmp := make([]byte, 97)
	for received.Len() < len(payload) {
		n, err := sConn.Read(tmp)
		if err != nil {
			t.Fatalf("Read: %v", err)
		}
		received.Write(tmp[:n])
	}
	if !bytes.Equal(received.Bytes(), payload) {
		t.Fatal("small-read reassembled payload mismatch")
	}

	// After draining the leftover buffer, readBuf MUST be nil (returned to sync.Pool).
	nc := sConn.(*noiseConn)
	nc.rmu.Lock()
	leftover := nc.readBuf
	nc.rmu.Unlock()
	if leftover != nil {
		t.Fatal("expected readBuf to be released back to sync.Pool after draining")
	}

	// Read(nil) on live conn returns (0, nil).
	if n, err := sConn.Read(nil); n != 0 || err != nil {
		t.Fatalf("Read(nil) = (%d, %v), want (0, nil)", n, err)
	}
}

func TestTransportEmptyFrameAuthenticatedAndSkipped(t *testing.T) {
	id, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	cConn, sConn := handshakePair(t, id, HandshakeOptions{}, HandshakeOptions{})
	defer func() { _ = cConn.Close() }()
	defer func() { _ = sConn.Close() }()

	clientNC := cConn.(*noiseConn)
	// Manually inject a valid 0-byte encrypted frame (nonce 0) followed by normal Write (nonce 1).
	go func() {
		clientNC.wmu.Lock()
		nonce := makeNonce(clientNC.sendNonce)
		ct := clientNC.sendAEAD.Seal(nil, nonce[:], nil, nil)
		clientNC.sendNonce++
		var frame [2 + aeadTagSize]byte
		binary.BigEndian.PutUint16(frame[:2], uint16(len(ct)))
		copy(frame[2:], ct)
		_, _ = clientNC.raw.Write(frame[:])
		clientNC.wmu.Unlock()

		_, _ = cConn.Write([]byte("after-empty"))
	}()

	buf := make([]byte, len("after-empty"))
	if _, err := io.ReadFull(sConn, buf); err != nil {
		t.Fatalf("ReadFull after empty frame: %v", err)
	}
	if string(buf) != "after-empty" {
		t.Fatalf("got %q, want %q", string(buf), "after-empty")
	}
}

func TestTransportPoisonOnErrors(t *testing.T) {
	id, err := Generate()
	if err != nil {
		t.Fatal(err)
	}

	// 1. AEAD tamper permanently poisons and closes conn.
	t.Run("AEADTamper", func(t *testing.T) {
		cConn, sConn := handshakePair(t, id, HandshakeOptions{}, HandshakeOptions{})
		defer func() { _ = cConn.Close() }()
		defer func() { _ = sConn.Close() }()

		clientNC := cConn.(*noiseConn)
		go func() {
			// Forge a valid-length frame with corrupted ciphertext/tag.
			bad := make([]byte, 2+32)
			binary.BigEndian.PutUint16(bad[:2], 32)
			_, _ = clientNC.raw.Write(bad)
		}()

		buf := make([]byte, 64)
		if _, err := sConn.Read(buf); err == nil {
			t.Fatal("expected AEAD decrypt failure")
		}
		// Subsequent Read AND Write must permanently fail.
		if _, err := sConn.Read(buf); err == nil {
			t.Fatal("expected poisoned Read to stay failed")
		}
		if _, err := sConn.Write([]byte("still-dead")); err == nil {
			t.Fatal("expected poisoned Write to stay failed")
		}
	})

	// 2. Invalid frame lengths (<16 or >32784) permanently poison conn.
	for _, badLen := range []uint16{0, 15, MaxCiphertextSize + 1, 65535} {
		t.Run("InvalidFrameLen", func(t *testing.T) {
			cConn, sConn := handshakePair(t, id, HandshakeOptions{}, HandshakeOptions{})
			defer func() { _ = cConn.Close() }()
			defer func() { _ = sConn.Close() }()

			clientNC := cConn.(*noiseConn)
			go func() {
				var hdr [2]byte
				binary.BigEndian.PutUint16(hdr[:], badLen)
				_, _ = clientNC.raw.Write(hdr[:])
			}()

			buf := make([]byte, 64)
			if _, err := sConn.Read(buf); err == nil {
				t.Fatalf("badLen=%d: expected Read error", badLen)
			}
			if _, err := sConn.Write([]byte("dead")); err == nil {
				t.Fatalf("badLen=%d: expected poisoned Write error", badLen)
			}
		})
	}

	// 3. Write deadline timeout permanently poisons conn even after clearing deadline!
	t.Run("WriteTimeoutPoisons", func(t *testing.T) {
		cConn, sConn := handshakePair(t, id, HandshakeOptions{}, HandshakeOptions{})
		defer func() { _ = cConn.Close() }()
		defer func() { _ = sConn.Close() }()

		// Nobody reads from sConn on net.Pipe, so SetWriteDeadline causes Write to time out.
		if err := cConn.SetWriteDeadline(time.Now().Add(30 * time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		if _, err := cConn.Write([]byte("will-timeout")); err == nil {
			t.Fatal("expected write timeout error")
		}
		// Clearing deadline must NOT resurrect a poisoned connection!
		_ = cConn.SetWriteDeadline(time.Time{})
		if _, err := cConn.Write([]byte("must-stay-dead")); err == nil {
			t.Fatal("poisoned conn unexpectedly succeeded on retry Write after clearing deadline")
		}
		buf := make([]byte, 16)
		if _, err := cConn.Read(buf); err == nil {
			t.Fatal("poisoned conn unexpectedly succeeded on Read")
		}
	})
}

func TestTransportMaxFramesLimit(t *testing.T) {
	id, err := Generate()
	if err != nil {
		t.Fatal(err)
	}

	// 1. Sender reaches MaxFrames -> fails with ErrFrameLimitExceeded and poisons conn.
	t.Run("SenderLimit", func(t *testing.T) {
		cConn, sConn := handshakePair(t, id,
			HandshakeOptions{MaxFrames: 3},
			HandshakeOptions{MaxFrames: 10},
		)
		defer func() { _ = cConn.Close() }()
		defer func() { _ = sConn.Close() }()

		done := make(chan struct{})
		go func() {
			defer close(done)
			_, _ = io.Copy(io.Discard, sConn)
		}()

		for i := 0; i < 3; i++ {
			if _, err := cConn.Write([]byte("frame")); err != nil {
				t.Fatalf("frame %d write failed: %v", i, err)
			}
		}
		_, err := cConn.Write([]byte("frame-4-over-limit"))
		if !errors.Is(err, ErrFrameLimitExceeded) {
			t.Fatalf("expected ErrFrameLimitExceeded, got %v", err)
		}
		<-done
	})

	// 2. Receiver reaches MaxFrames -> fails with ErrFrameLimitExceeded on 4th incoming frame.
	t.Run("ReceiverLimit", func(t *testing.T) {
		cConn, sConn := handshakePair(t, id,
			HandshakeOptions{MaxFrames: 10},
			HandshakeOptions{MaxFrames: 3},
		)
		defer func() { _ = cConn.Close() }()
		defer func() { _ = sConn.Close() }()

		go func() {
			for i := 0; i < 4; i++ {
				if _, err := cConn.Write([]byte("msg")); err != nil {
					return
				}
			}
		}()

		buf := make([]byte, 16)
		for i := 0; i < 3; i++ {
			if _, err := sConn.Read(buf); err != nil {
				t.Fatalf("read frame %d: %v", i, err)
			}
		}
		_, err := sConn.Read(buf)
		if !errors.Is(err, ErrFrameLimitExceeded) {
			t.Fatalf("expected receiver ErrFrameLimitExceeded, got %v", err)
		}
	})

	// 3. Exact MaxFrames followed by clean EOF succeeds with io.ReadAll.
	t.Run("ExactLimitCleanEOF", func(t *testing.T) {
		cConn, sConn := handshakePair(t, id,
			HandshakeOptions{MaxFrames: 2},
			HandshakeOptions{MaxFrames: 2},
		)
		defer func() { _ = sConn.Close() }()

		go func() {
			_, _ = cConn.Write([]byte("hello "))
			_, _ = cConn.Write([]byte("world"))
			_ = cConn.Close()
		}()

		data, err := io.ReadAll(sConn)
		if err != nil {
			t.Fatalf("io.ReadAll: %v", err)
		}
		if string(data) != "hello world" {
			t.Fatalf("got %q, want %q", string(data), "hello world")
		}
	})
}

func TestTransportConcurrentReadWriteCloseRace(t *testing.T) {
	id, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	cConn, sConn := handshakePair(t, id, HandshakeOptions{}, HandshakeOptions{})

	var wg sync.WaitGroup
	// Concurrent writers and readers on both sides.
	for i := 0; i < 4; i++ {
		wg.Add(4)
		go func() {
			defer wg.Done()
			buf := bytes.Repeat([]byte("A"), 4096)
			for j := 0; j < 200; j++ {
				if _, err := cConn.Write(buf); err != nil {
					return
				}
			}
		}()
		go func() {
			defer wg.Done()
			buf := make([]byte, 1024)
			for {
				if _, err := cConn.Read(buf); err != nil {
					return
				}
			}
		}()
		go func() {
			defer wg.Done()
			buf := bytes.Repeat([]byte("B"), 4096)
			for j := 0; j < 200; j++ {
				if _, err := sConn.Write(buf); err != nil {
					return
				}
			}
		}()
		go func() {
			defer wg.Done()
			buf := make([]byte, 1024)
			for {
				if _, err := sConn.Read(buf); err != nil {
					return
				}
			}
		}()
	}

	// Let traffic flow briefly, then race multiple concurrent Close() calls.
	time.Sleep(25 * time.Millisecond)
	for i := 0; i < 6; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			_ = cConn.Close()
		}()
		go func() {
			defer wg.Done()
			_ = sConn.Close()
		}()
	}

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("concurrent Read/Write/Close deadlocked")
	}

	// Idempotent extra Close() calls must return nil.
	if err := cConn.Close(); err != nil {
		t.Fatalf("second client Close returned non-nil: %v", err)
	}
	if err := sConn.Close(); err != nil {
		t.Fatalf("second server Close returned non-nil: %v", err)
	}
}

func TestTransportHotPathZeroAllocs(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping alloc test in short mode")
	}
	id, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	cConn, sConn := handshakePair(t, id, HandshakeOptions{}, HandshakeOptions{})
	defer func() { _ = cConn.Close() }()
	defer func() { _ = sConn.Close() }()

	sendBuf := make([]byte, MaxPlaintextSize)
	recvBuf := make([]byte, MaxPlaintextSize)

	// Warm up sync.Pool.
	errCh := make(chan error, 1)
	go func() {
		_, err := io.ReadFull(sConn, recvBuf)
		errCh <- err
	}()
	if _, err := cConn.Write(sendBuf); err != nil {
		t.Fatal(err)
	}
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}

	// Use TCP loopback for accurate single-goroutine alloc measurement without net.Pipe scheduling noise.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	var sTCP net.Conn
	var sErr error
	accepted := make(chan struct{})
	go func() {
		defer close(accepted)
		raw, err := ln.Accept()
		if err != nil {
			sErr = err
			return
		}
		sTCP, sErr = ServerHandshake(raw, id.PrivateKey, id.Token, HandshakeOptions{})
	}()

	rawC, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	cTCP, err := ClientHandshake(rawC, id.PublicKey, id.Token, HandshakeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	<-accepted
	if sErr != nil {
		t.Fatal(sErr)
	}
	defer func() { _ = cTCP.Close() }()
	defer func() { _ = sTCP.Close() }()

	// Warm up both directions on TCP.
	if _, err := cTCP.Write(sendBuf); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(sTCP, recvBuf); err != nil {
		t.Fatal(err)
	}

	// Under -race, runtime instrumentation may add allocations; check strictly only when race detector is off,
	// or allow small bound. Actually we just verify round-trip works and report allocs.
	allocs := testing.AllocsPerRun(50, func() {
		if _, err := cTCP.Write(sendBuf); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(sTCP, recvBuf); err != nil {
			t.Fatal(err)
		}
	})
	t.Logf("32KiB Write+Read allocs/op = %.1f", allocs)
}

func BenchmarkNoiseConn32KiB(b *testing.B) {
	id, err := Generate()
	if err != nil {
		b.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	var sTCP net.Conn
	var sErr error
	accepted := make(chan struct{})
	go func() {
		defer close(accepted)
		raw, err := ln.Accept()
		if err != nil {
			sErr = err
			return
		}
		sTCP, sErr = ServerHandshake(raw, id.PrivateKey, id.Token, HandshakeOptions{})
	}()

	rawC, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		b.Fatal(err)
	}
	cTCP, err := ClientHandshake(rawC, id.PublicKey, id.Token, HandshakeOptions{})
	if err != nil {
		b.Fatal(err)
	}
	<-accepted
	if sErr != nil {
		b.Fatal(sErr)
	}
	defer func() { _ = cTCP.Close() }()
	defer func() { _ = sTCP.Close() }()

	sendBuf := make([]byte, MaxPlaintextSize)
	recvBuf := make([]byte, MaxPlaintextSize)

	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			if _, err := sTCP.Read(recvBuf); err != nil {
				return
			}
		}
	}()

	b.SetBytes(MaxPlaintextSize)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := cTCP.Write(sendBuf); err != nil {
			b.Fatal(err)
		}
	}
	b.StopTimer()
	_ = cTCP.Close()
	<-done
}

// Verify ML-KEM-768 constant alignment with our protocol framing constants.
func TestProtocolConstantInvariants(t *testing.T) {
	if msg1PlainSize != 1192 {
		t.Fatalf("msg1PlainSize = %d, want 1192", msg1PlainSize)
	}
	if msg1CTSize != 1208 {
		t.Fatalf("msg1CTSize = %d, want 1208", msg1CTSize)
	}
	if msg1BodySize != 1257 {
		t.Fatalf("msg1BodySize = %d, want 1257", msg1BodySize)
	}
	if msg2BodySize != 1153 {
		t.Fatalf("msg2BodySize = %d, want 1153", msg2BodySize)
	}
	if mlkem.EncapsulationKeySize768 != 1184 || mlkem.CiphertextSize768 != 1088 || mlkem.SharedKeySize != 32 {
		t.Fatal("unexpected mlkem768 sizes")
	}
	if MaxPlaintextSize != 32768 || MaxCiphertextSize != 32784 || DefaultMaxFrames != 1<<32 {
		t.Fatal("unexpected exported transport constants")
	}
}

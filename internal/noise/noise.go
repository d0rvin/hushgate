package noise

import (
	"container/list"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// ProtocolName is the Noise Protocol Framework Rev.34 + HFS protocol name.
	ProtocolName = "Noise_NKpsk0_P384+MLKEM768_AESGCM_SHA512"
	// Prologue is the fixed protocol prologue mixed into the handshake hash.
	Prologue = "hushgate.v2"

	// PublicKeySize is the size of a SEC 1 compressed P-384 public key ([0x02|0x03][48B X]).
	PublicKeySize = 49
	// PrivateKeySize is the size of a raw P-384 private scalar.
	PrivateKeySize = 48

	// MaxPlaintextSize is the maximum plaintext payload per transport frame (32 KiB).
	MaxPlaintextSize = 32768
	// MaxCiphertextSize is the maximum encrypted payload + 16B GCM tag per transport frame.
	MaxCiphertextSize = MaxPlaintextSize + 16

	// DefaultMaxFrames is the conservative AES-256-GCM frame ceiling per Noise session.
	DefaultMaxFrames uint64 = 1 << 32

	// DefaultHandshakeTimeout is the default timeout for Noise handshakes.
	DefaultHandshakeTimeout = 10 * time.Second
	// DefaultMaxClockSkew is the maximum permitted client/server UTC clock difference.
	DefaultMaxClockSkew = 300 * time.Second
	// DefaultReplayTTL is the default retention window for seen client ephemeral keys.
	// Exceeds 2*DefaultMaxClockSkew + 1s to cover the full closed integer-second skew window.
	DefaultReplayTTL = 2*DefaultMaxClockSkew + 5*time.Second
	// DefaultReplayMaxEntries is the default maximum number of entries in ReplayCache.
	DefaultReplayMaxEntries = 10000
)

const (
	hashLen        = sha512.Size // 64
	aeadKeySize    = 32          // AES-256
	aeadNonceSize  = 12          // 96-bit GCM nonce
	aeadTagSize    = 16          // 128-bit GCM tag
	pskInfo        = "hushgate.v2/psk"
	pskSize        = 32
	tokenRawSize   = 32
	tokenPrefix    = "hgt_"
	keyFileName    = "noise.key"
	tokenFileName  = "token"
	p384CoordSize  = 48
	p384UncompSize = 1 + 2*p384CoordSize // 97

	timestampSize   = 8
	msg1PlainSize   = timestampSize + mlkem.EncapsulationKeySize768         // 8 + 1184 = 1192
	msg1CTSize      = msg1PlainSize + aeadTagSize                           // 1208
	msg1BodySize    = PublicKeySize + msg1CTSize                            // 49 + 1208 = 1257
	msg2BodySize    = PublicKeySize + mlkem.CiphertextSize768 + aeadTagSize // 49 + 1088 + 16 = 1153
	frameHeaderSize = 2
	maxWireFrame    = frameHeaderSize + MaxCiphertextSize // 32786
)

var (
	// ErrHandshakeFailed is wrapped into all Noise handshake errors.
	ErrHandshakeFailed = errors.New("noise: handshake failed")
	// ErrClockSkew indicates the client timestamp exceeded MaxClockSkew.
	ErrClockSkew = errors.New("noise: clock skew exceeded")
	// ErrReplay indicates a duplicate client ephemeral key was seen within ReplayTTL.
	ErrReplay = errors.New("noise: replay detected")
	// ErrFrameLimitExceeded indicates the session reached MaxFrames and was closed to force rekeying.
	ErrFrameLimitExceeded = errors.New("noise: frame limit exceeded")
)

var frameBufPool = sync.Pool{
	New: func() any {
		return new([maxWireFrame]byte)
	},
}

// Identity holds the persistent server P-384 static Noise keypair and 256-bit pre-shared token.
type Identity struct {
	PrivateKey *ecdh.PrivateKey
	PublicKey  string
	Token      string
}

// Generate creates a fresh P-384 static Noise keypair and 256-bit bearer/PSK token.
func Generate() (*Identity, error) {
	priv, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("noise: generate P-384 key: %w", err)
	}
	pubStr := EncodePublicKey(priv.PublicKey())
	if pubStr == "" {
		return nil, errors.New("noise: encode generated public key failed")
	}

	tokRaw := make([]byte, tokenRawSize)
	defer clear(tokRaw)
	if _, err := rand.Read(tokRaw); err != nil {
		return nil, fmt.Errorf("noise: generate token: %w", err)
	}
	token := tokenPrefix + base64.RawURLEncoding.EncodeToString(tokRaw)

	return &Identity{
		PrivateKey: priv,
		PublicKey:  pubStr,
		Token:      token,
	}, nil
}

// LoadOrGenerate loads persisted server Noise credentials (noise.key and token) from dataDir,
// or generates and atomically persists fresh ones if either file is missing or rotate is true.
func LoadOrGenerate(dataDir string, rotate bool) (*Identity, error) {
	dataDir = strings.TrimSpace(dataDir)
	if dataDir == "" {
		return nil, errors.New("noise: empty data directory")
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("noise: create data dir: %w", err)
	}

	keyPath := filepath.Join(dataDir, keyFileName)
	tokenPath := filepath.Join(dataDir, tokenFileName)

	if !rotate && fileExists(keyPath) && fileExists(tokenPath) {
		rawKey, err := os.ReadFile(keyPath)
		if err != nil {
			return nil, fmt.Errorf("noise: read %s: %w", keyFileName, err)
		}
		keyStr := strings.TrimSpace(string(rawKey))
		clear(rawKey)

		privBytes, err := base64.RawURLEncoding.Strict().DecodeString(keyStr)
		if err != nil {
			return nil, fmt.Errorf("noise: decode %s: %w", keyFileName, err)
		}
		defer clear(privBytes)
		if len(privBytes) != PrivateKeySize {
			return nil, fmt.Errorf("noise: invalid %s length %d (want %d)", keyFileName, len(privBytes), PrivateKeySize)
		}
		priv, err := ecdh.P384().NewPrivateKey(privBytes)
		if err != nil {
			return nil, fmt.Errorf("noise: parse %s: %w", keyFileName, err)
		}

		rawTok, err := os.ReadFile(tokenPath)
		if err != nil {
			return nil, fmt.Errorf("noise: read %s: %w", tokenFileName, err)
		}
		tok := strings.TrimSpace(string(rawTok))
		clear(rawTok)
		if tok == "" {
			return nil, fmt.Errorf("noise: stored %s is empty", tokenFileName)
		}

		pubStr := EncodePublicKey(priv.PublicKey())
		if pubStr == "" {
			return nil, errors.New("noise: encode stored public key failed")
		}
		return &Identity{
			PrivateKey: priv,
			PublicKey:  pubStr,
			Token:      tok,
		}, nil
	}

	id, err := Generate()
	if err != nil {
		return nil, err
	}

	privBytes := id.PrivateKey.Bytes()
	encodedKey := base64.RawURLEncoding.EncodeToString(privBytes)
	clear(privBytes)

	keyData := []byte(encodedKey + "\n")
	defer clear(keyData)
	if err := writeFileAtomic(keyPath, keyData, 0o600); err != nil {
		return nil, fmt.Errorf("noise: persist %s: %w", keyFileName, err)
	}

	tokData := []byte(id.Token + "\n")
	defer clear(tokData)
	if err := writeFileAtomic(tokenPath, tokData, 0o600); err != nil {
		return nil, fmt.Errorf("noise: persist %s: %w", tokenFileName, err)
	}
	return id, nil
}

// EncodePublicKey encodes a P-384 ECDH public key into its canonical 66-character
// base64.RawURLEncoding representation of the 49-byte SEC 1 compressed point.
// It returns "" if pub is nil or not a P-384 key.
func EncodePublicKey(pub *ecdh.PublicKey) string {
	compressed, err := compressPublicKey(pub)
	if err != nil {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(compressed[:])
}

// ParsePublicKey strictly decodes and validates a 66-character base64url-encoded
// 49-byte SEC 1 compressed P-384 public key.
func ParsePublicKey(encoded string) (*ecdh.PublicKey, []byte, error) {
	encoded = strings.TrimSpace(encoded)
	expectedChars := base64.RawURLEncoding.EncodedLen(PublicKeySize) // 66
	if len(encoded) != expectedChars {
		return nil, nil, fmt.Errorf("noise: invalid public key length %d (want %d)", len(encoded), expectedChars)
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil {
		return nil, nil, fmt.Errorf("noise: invalid public key base64url: %w", err)
	}
	if len(raw) != PublicKeySize {
		return nil, nil, fmt.Errorf("noise: invalid decoded public key size %d (want %d)", len(raw), PublicKeySize)
	}
	pub, err := parseCompressedPublicKey(raw)
	if err != nil {
		return nil, nil, err
	}
	return pub, raw, nil
}

func compressPublicKey(pub *ecdh.PublicKey) ([PublicKeySize]byte, error) {
	var out [PublicKeySize]byte
	if pub == nil || pub.Curve() != ecdh.P384() {
		return out, errors.New("noise: expected non-nil P-384 public key")
	}
	raw := pub.Bytes()
	if len(raw) != p384UncompSize || raw[0] != 0x04 {
		return out, errors.New("noise: unexpected uncompressed P-384 public key encoding")
	}
	// SEC 1 compressed point: 0x02 if Y is even, 0x03 if Y is odd, followed by 48-byte big-endian X.
	out[0] = 0x02 | (raw[p384UncompSize-1] & 1)
	copy(out[1:], raw[1:1+p384CoordSize])
	return out, nil
}

func parseCompressedPublicKey(b []byte) (*ecdh.PublicKey, error) {
	if len(b) != PublicKeySize {
		return nil, fmt.Errorf("noise: invalid compressed public key size %d (want %d)", len(b), PublicKeySize)
	}
	if b[0] != 0x02 && b[0] != 0x03 {
		return nil, fmt.Errorf("noise: invalid compressed point prefix 0x%02x", b[0])
	}
	x, y := elliptic.UnmarshalCompressed(elliptic.P384(), b)
	if x == nil || y == nil {
		return nil, errors.New("noise: invalid P-384 compressed point")
	}
	if x.Sign() < 0 || y.Sign() < 0 || x.BitLen() > p384CoordSize*8 || y.BitLen() > p384CoordSize*8 {
		return nil, errors.New("noise: P-384 point coordinate out of range")
	}

	var uncompressed [p384UncompSize]byte
	uncompressed[0] = 0x04
	x.FillBytes(uncompressed[1 : 1+p384CoordSize])
	y.FillBytes(uncompressed[1+p384CoordSize : p384UncompSize])

	pub, err := ecdh.P384().NewPublicKey(uncompressed[:])
	if err != nil {
		return nil, fmt.Errorf("noise: reject invalid P-384 key: %w", err)
	}

	roundTrip, err := compressPublicKey(pub)
	if err != nil || subtle.ConstantTimeCompare(roundTrip[:], b) != 1 {
		return nil, errors.New("noise: non-canonical P-384 compressed point")
	}
	return pub, nil
}

// ReplayCache is a thread-safe, bounded TTL cache used to reject replayed
// client ephemeral public keys (e_c_pub) within the replay window.
type ReplayCache struct {
	mu         sync.Mutex
	ttl        time.Duration
	maxEntries int
	entries    map[string]*list.Element
	order      *list.List
}

type replayEntry struct {
	key       string
	expiresAt time.Time
}

// NewReplayCache creates a bounded TTL replay cache.
// Non-positive ttl or maxEntries fall back to DefaultReplayTTL and DefaultReplayMaxEntries.
func NewReplayCache(ttl time.Duration, maxEntries int) *ReplayCache {
	if ttl <= 0 {
		ttl = DefaultReplayTTL
	}
	if maxEntries <= 0 {
		maxEntries = DefaultReplayMaxEntries
	}
	return &ReplayCache{
		ttl:        ttl,
		maxEntries: maxEntries,
		entries:    make(map[string]*list.Element),
		order:      list.New(),
	}
}

// CheckAndAdd atomically checks whether key is already active within the TTL window
// and records it if fresh. It returns true if key was fresh and added, or false if
// key was already seen within TTL (replay) or is empty.
func (c *ReplayCache) CheckAndAdd(key []byte, now time.Time) bool {
	if len(key) == 0 {
		return false
	}
	if c == nil {
		return true
	}
	if now.IsZero() {
		now = time.Now().UTC().Round(0)
	}

	k := string(key)

	c.mu.Lock()
	defer c.mu.Unlock()

	if elem, exists := c.entries[k]; exists {
		entry := elem.Value.(replayEntry)
		if now.Before(entry.expiresAt) {
			return false
		}
		c.order.Remove(elem)
		delete(c.entries, k)
	}

	// Evict expired entries from the front (oldest first).
	for front := c.order.Front(); front != nil; {
		next := front.Next()
		entry := front.Value.(replayEntry)
		if !now.Before(entry.expiresAt) {
			c.order.Remove(front)
			delete(c.entries, entry.key)
			front = next
		} else {
			break
		}
	}

	// If still at capacity (e.g. non-monotonic clock left expired items further in the list),
	// prefer sweeping expired entries before evicting the oldest active entry.
	if len(c.entries) >= c.maxEntries {
		for elem := c.order.Front(); elem != nil && len(c.entries) >= c.maxEntries; {
			next := elem.Next()
			entry := elem.Value.(replayEntry)
			if !now.Before(entry.expiresAt) {
				c.order.Remove(elem)
				delete(c.entries, entry.key)
			}
			elem = next
		}
	}
	for len(c.entries) >= c.maxEntries {
		front := c.order.Front()
		if front == nil {
			break
		}
		entry := front.Value.(replayEntry)
		c.order.Remove(front)
		delete(c.entries, entry.key)
	}

	elem := c.order.PushBack(replayEntry{
		key:       k,
		expiresAt: now.Add(c.ttl),
	})
	c.entries[k] = elem
	return true
}

// HandshakeOptions configures timeouts, replay protection, clock skew checks, and frame limits.
type HandshakeOptions struct {
	Timeout      time.Duration
	MaxClockSkew time.Duration
	ReplayCache  *ReplayCache
	Now          func() time.Time
	MaxFrames    uint64
}

func (o HandshakeOptions) timeout() time.Duration {
	if o.Timeout <= 0 {
		return DefaultHandshakeTimeout
	}
	return o.Timeout
}

func (o HandshakeOptions) maxClockSkew() time.Duration {
	if o.MaxClockSkew <= 0 {
		return DefaultMaxClockSkew
	}
	return o.MaxClockSkew
}

func (o HandshakeOptions) now() time.Time {
	if o.Now != nil {
		return o.Now()
	}
	return time.Now()
}

func (o HandshakeOptions) maxFrames() uint64 {
	if o.MaxFrames == 0 {
		return DefaultMaxFrames
	}
	return o.MaxFrames
}

// ClientHandshake performs the 1-RTT Noise_NKpsk0_P384+MLKEM768_AESGCM_SHA512 handshake
// as the initiator and returns an encrypted net.Conn on success.
func ClientHandshake(raw net.Conn, serverPubKey string, token string, opts HandshakeOptions) (net.Conn, error) {
	if raw == nil {
		return nil, fmt.Errorf("%w: nil connection", ErrHandshakeFailed)
	}
	if strings.TrimSpace(token) == "" {
		return nil, fmt.Errorf("%w: empty token", ErrHandshakeFailed)
	}
	serverPub, serverPub49, err := ParsePublicKey(serverPubKey)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid server public key: %w", ErrHandshakeFailed, err)
	}

	psk, err := derivePSK(token)
	if err != nil {
		return nil, fmt.Errorf("%w: derive psk: %w", ErrHandshakeFailed, err)
	}
	defer clear(psk)

	if err := raw.SetDeadline(time.Now().Add(opts.timeout())); err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("%w: set handshake deadline: %w", ErrHandshakeFailed, err)
	}

	fail := func(err error) (net.Conn, error) {
		_ = raw.Close()
		return nil, err
	}

	var ss symmetricState
	defer ss.zeroize()
	ss.initializeSymmetric(ProtocolName)
	ss.mixHash([]byte(Prologue))
	ss.mixHash(serverPub49)

	// Message 1: -> psk, e, es, [UnixSec || ek_c]
	if err := ss.mixKeyAndHash(psk); err != nil {
		return fail(fmt.Errorf("%w: mix psk: %w", ErrHandshakeFailed, err))
	}

	ecPriv, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		return fail(fmt.Errorf("%w: generate client ephemeral key: %w", ErrHandshakeFailed, err))
	}
	defer func() { ecPriv = nil }()

	ecPub49, err := compressPublicKey(ecPriv.PublicKey())
	if err != nil {
		return fail(fmt.Errorf("%w: compress client ephemeral key: %w", ErrHandshakeFailed, err))
	}

	dkC, err := mlkem.GenerateKey768()
	if err != nil {
		return fail(fmt.Errorf("%w: generate mlkem768 key: %w", ErrHandshakeFailed, err))
	}
	defer func() { dkC = nil }()

	// Noise Rev.34 §9.2 PSK rule: every e token mixes e into both h and ck.
	ss.mixHash(ecPub49[:])
	if err := ss.mixKey(ecPub49[:]); err != nil {
		return fail(fmt.Errorf("%w: mix client e: %w", ErrHandshakeFailed, err))
	}

	es, err := ecPriv.ECDH(serverPub)
	if err != nil {
		return fail(fmt.Errorf("%w: compute es: %w", ErrHandshakeFailed, err))
	}
	err = ss.mixKey(es)
	clear(es)
	if err != nil {
		return fail(fmt.Errorf("%w: mix es: %w", ErrHandshakeFailed, err))
	}

	var pt1 [msg1PlainSize]byte
	defer clear(pt1[:])
	binary.BigEndian.PutUint64(pt1[0:timestampSize], uint64(opts.now().UTC().Unix()))
	copy(pt1[timestampSize:], dkC.EncapsulationKey().Bytes())

	ct1, err := ss.encryptAndHash(pt1[:])
	if err != nil {
		return fail(fmt.Errorf("%w: encrypt msg1: %w", ErrHandshakeFailed, err))
	}
	if len(ct1) != msg1CTSize {
		return fail(fmt.Errorf("%w: unexpected msg1 ciphertext size %d", ErrHandshakeFailed, len(ct1)))
	}

	var frame1 [frameHeaderSize + msg1BodySize]byte
	binary.BigEndian.PutUint16(frame1[0:frameHeaderSize], msg1BodySize)
	copy(frame1[frameHeaderSize:frameHeaderSize+PublicKeySize], ecPub49[:])
	copy(frame1[frameHeaderSize+PublicKeySize:], ct1)

	if err := writeFull(raw, frame1[:]); err != nil {
		return fail(fmt.Errorf("%w: write msg1: %w", ErrHandshakeFailed, err))
	}

	// Message 2: <- e, ee, ekem, []
	var hdr2 [frameHeaderSize]byte
	if _, err := io.ReadFull(raw, hdr2[:]); err != nil {
		return fail(fmt.Errorf("%w: read msg2 header: %w", ErrHandshakeFailed, err))
	}
	frame2Len := int(binary.BigEndian.Uint16(hdr2[:]))
	if frame2Len != msg2BodySize {
		return fail(fmt.Errorf("%w: invalid msg2 length %d (want %d)", ErrHandshakeFailed, frame2Len, msg2BodySize))
	}

	var body2 [msg2BodySize]byte
	if _, err := io.ReadFull(raw, body2[:]); err != nil {
		return fail(fmt.Errorf("%w: read msg2 body: %w", ErrHandshakeFailed, err))
	}

	esPub49 := body2[:PublicKeySize]
	ctPQ := body2[PublicKeySize : PublicKeySize+mlkem.CiphertextSize768]
	ct2 := body2[PublicKeySize+mlkem.CiphertextSize768:]

	esPub, err := parseCompressedPublicKey(esPub49)
	if err != nil {
		return fail(fmt.Errorf("%w: invalid server ephemeral key: %w", ErrHandshakeFailed, err))
	}

	// Noise Rev.34 §9.2 PSK rule: MixHash(e_s_pub) followed by MixKey(e_s_pub).
	ss.mixHash(esPub49)
	if err := ss.mixKey(esPub49); err != nil {
		return fail(fmt.Errorf("%w: mix server e: %w", ErrHandshakeFailed, err))
	}

	ee, err := ecPriv.ECDH(esPub)
	if err != nil {
		return fail(fmt.Errorf("%w: compute ee: %w", ErrHandshakeFailed, err))
	}
	err = ss.mixKey(ee)
	clear(ee)
	if err != nil {
		return fail(fmt.Errorf("%w: mix ee: %w", ErrHandshakeFailed, err))
	}

	ss.mixHash(ctPQ)
	ssPQ, err := dkC.Decapsulate(ctPQ)
	if err != nil {
		return fail(fmt.Errorf("%w: mlkem768 decapsulate: %w", ErrHandshakeFailed, err))
	}
	err = ss.mixKey(ssPQ)
	clear(ssPQ)
	if err != nil {
		return fail(fmt.Errorf("%w: mix ss_pq: %w", ErrHandshakeFailed, err))
	}

	pt2, err := ss.decryptAndHash(ct2)
	if err != nil {
		return fail(fmt.Errorf("%w: verify msg2 tag: %w", ErrHandshakeFailed, err))
	}
	if len(pt2) != 0 {
		return fail(fmt.Errorf("%w: unexpected msg2 plaintext size %d", ErrHandshakeFailed, len(pt2)))
	}

	c2sKey, s2cKey, err := ss.split()
	defer clear(c2sKey[:])
	defer clear(s2cKey[:])
	if err != nil {
		return fail(fmt.Errorf("%w: split transport keys: %w", ErrHandshakeFailed, err))
	}

	conn, err := newNoiseConn(raw, c2sKey[:], s2cKey[:], opts.maxFrames())
	if err != nil {
		return fail(fmt.Errorf("%w: init transport cipher: %w", ErrHandshakeFailed, err))
	}
	if err := raw.SetDeadline(time.Time{}); err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("%w: clear handshake deadline: %w", ErrHandshakeFailed, err)
	}
	return conn, nil
}

// ServerHandshake performs the 1-RTT Noise_NKpsk0_P384+MLKEM768_AESGCM_SHA512 handshake
// as the responder and returns an encrypted net.Conn on success.
func ServerHandshake(raw net.Conn, serverPrivKey *ecdh.PrivateKey, token string, opts HandshakeOptions) (net.Conn, error) {
	if raw == nil {
		return nil, fmt.Errorf("%w: nil connection", ErrHandshakeFailed)
	}
	if serverPrivKey == nil || serverPrivKey.Curve() != ecdh.P384() {
		return nil, fmt.Errorf("%w: invalid server P-384 private key", ErrHandshakeFailed)
	}
	if strings.TrimSpace(token) == "" {
		return nil, fmt.Errorf("%w: empty token", ErrHandshakeFailed)
	}

	serverPub49, err := compressPublicKey(serverPrivKey.PublicKey())
	if err != nil {
		return nil, fmt.Errorf("%w: compress server public key: %w", ErrHandshakeFailed, err)
	}

	psk, err := derivePSK(token)
	if err != nil {
		return nil, fmt.Errorf("%w: derive psk: %w", ErrHandshakeFailed, err)
	}
	defer clear(psk)

	if err := raw.SetDeadline(time.Now().Add(opts.timeout())); err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("%w: set handshake deadline: %w", ErrHandshakeFailed, err)
	}

	fail := func(err error) (net.Conn, error) {
		_ = raw.Close()
		return nil, err
	}

	// Step 1: Strictly verify fixed Msg 1 length before allocating or reading body.
	var hdr1 [frameHeaderSize]byte
	if _, err := io.ReadFull(raw, hdr1[:]); err != nil {
		return fail(fmt.Errorf("%w: read msg1 header: %w", ErrHandshakeFailed, err))
	}
	frame1Len := int(binary.BigEndian.Uint16(hdr1[:]))
	if frame1Len != msg1BodySize {
		return fail(fmt.Errorf("%w: invalid msg1 length %d (want %d)", ErrHandshakeFailed, frame1Len, msg1BodySize))
	}

	var body1 [msg1BodySize]byte
	if _, err := io.ReadFull(raw, body1[:]); err != nil {
		return fail(fmt.Errorf("%w: read msg1 body: %w", ErrHandshakeFailed, err))
	}

	ecPub49 := body1[:PublicKeySize]
	ct1 := body1[PublicKeySize:]

	// Step 2: Validate client ephemeral P-384 compressed point.
	ecPub, err := parseCompressedPublicKey(ecPub49)
	if err != nil {
		return fail(fmt.Errorf("%w: invalid client ephemeral key: %w", ErrHandshakeFailed, err))
	}

	var ss symmetricState
	defer ss.zeroize()
	ss.initializeSymmetric(ProtocolName)
	ss.mixHash([]byte(Prologue))
	ss.mixHash(serverPub49[:])

	// Step 3: Mix PSK, client e (MixHash + MixKey per Rev.34 §9.2), and es.
	if err := ss.mixKeyAndHash(psk); err != nil {
		return fail(fmt.Errorf("%w: mix psk: %w", ErrHandshakeFailed, err))
	}
	ss.mixHash(ecPub49)
	if err := ss.mixKey(ecPub49); err != nil {
		return fail(fmt.Errorf("%w: mix client e: %w", ErrHandshakeFailed, err))
	}

	es, err := serverPrivKey.ECDH(ecPub)
	if err != nil {
		return fail(fmt.Errorf("%w: compute es: %w", ErrHandshakeFailed, err))
	}
	err = ss.mixKey(es)
	clear(es)
	if err != nil {
		return fail(fmt.Errorf("%w: mix es: %w", ErrHandshakeFailed, err))
	}

	// Step 4: Authenticate and decrypt Msg 1 BEFORE any ML-KEM work or replay-cache mutation.
	pt1, err := ss.decryptAndHash(ct1)
	if err != nil {
		return fail(fmt.Errorf("%w: decrypt msg1: %w", ErrHandshakeFailed, err))
	}
	defer clear(pt1)
	if len(pt1) != msg1PlainSize {
		return fail(fmt.Errorf("%w: unexpected msg1 plaintext size %d", ErrHandshakeFailed, len(pt1)))
	}

	// Step 5: Verify UTC timestamp within ±MaxClockSkew.
	// Strip monotonic reading so wall-clock skew checks and ReplayCache TTL stay consistent across NTP steps.
	clientSec := int64(binary.BigEndian.Uint64(pt1[0:timestampSize]))
	serverNow := opts.now().UTC().Round(0)
	serverSec := serverNow.Unix()
	maxSkewSec := int64(opts.maxClockSkew() / time.Second)

	var absDelta uint64
	var neg bool
	if clientSec >= serverSec {
		absDelta = uint64(clientSec) - uint64(serverSec)
	} else {
		absDelta = uint64(serverSec) - uint64(clientSec)
		neg = true
	}
	if absDelta > uint64(maxSkewSec) {
		sign := "+"
		if neg {
			sign = "-"
		}
		return fail(fmt.Errorf("%w: %w (client=%d, server=%d, delta=%s%ds)",
			ErrHandshakeFailed, ErrClockSkew, clientSec, serverSec, sign, absDelta))
	}

	// Step 6: Check bounded replay cache on e_c_pub (only after AEAD & skew pass).
	if opts.ReplayCache != nil && !opts.ReplayCache.CheckAndAdd(ecPub49, serverNow) {
		return fail(fmt.Errorf("%w: %w", ErrHandshakeFailed, ErrReplay))
	}

	// Step 7: Parse client ML-KEM-768 encapsulation key.
	ekC, err := mlkem.NewEncapsulationKey768(pt1[timestampSize:msg1PlainSize])
	if err != nil {
		return fail(fmt.Errorf("%w: parse mlkem768 encapsulation key: %w", ErrHandshakeFailed, err))
	}

	// Message 2: <- e, ee, ekem, []
	esPriv, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		return fail(fmt.Errorf("%w: generate server ephemeral key: %w", ErrHandshakeFailed, err))
	}
	defer func() { esPriv = nil }()

	esPub49, err := compressPublicKey(esPriv.PublicKey())
	if err != nil {
		return fail(fmt.Errorf("%w: compress server ephemeral key: %w", ErrHandshakeFailed, err))
	}

	// Noise Rev.34 §9.2 PSK rule: MixHash(e_s_pub) followed by MixKey(e_s_pub).
	ss.mixHash(esPub49[:])
	if err := ss.mixKey(esPub49[:]); err != nil {
		return fail(fmt.Errorf("%w: mix server e: %w", ErrHandshakeFailed, err))
	}

	ee, err := esPriv.ECDH(ecPub)
	if err != nil {
		return fail(fmt.Errorf("%w: compute ee: %w", ErrHandshakeFailed, err))
	}
	err = ss.mixKey(ee)
	clear(ee)
	if err != nil {
		return fail(fmt.Errorf("%w: mix ee: %w", ErrHandshakeFailed, err))
	}

	ssPQ, ctPQ := ekC.Encapsulate()
	ss.mixHash(ctPQ)
	err = ss.mixKey(ssPQ)
	clear(ssPQ)
	if err != nil {
		return fail(fmt.Errorf("%w: mix ss_pq: %w", ErrHandshakeFailed, err))
	}

	ct2, err := ss.encryptAndHash(nil)
	if err != nil {
		return fail(fmt.Errorf("%w: encrypt msg2 tag: %w", ErrHandshakeFailed, err))
	}
	if len(ct2) != aeadTagSize {
		return fail(fmt.Errorf("%w: unexpected msg2 tag size %d", ErrHandshakeFailed, len(ct2)))
	}

	var frame2 [frameHeaderSize + msg2BodySize]byte
	binary.BigEndian.PutUint16(frame2[0:frameHeaderSize], msg2BodySize)
	copy(frame2[frameHeaderSize:frameHeaderSize+PublicKeySize], esPub49[:])
	copy(frame2[frameHeaderSize+PublicKeySize:frameHeaderSize+PublicKeySize+mlkem.CiphertextSize768], ctPQ)
	copy(frame2[frameHeaderSize+PublicKeySize+mlkem.CiphertextSize768:], ct2)

	if err := writeFull(raw, frame2[:]); err != nil {
		return fail(fmt.Errorf("%w: write msg2: %w", ErrHandshakeFailed, err))
	}

	c2sKey, s2cKey, err := ss.split()
	defer clear(c2sKey[:])
	defer clear(s2cKey[:])
	if err != nil {
		return fail(fmt.Errorf("%w: split transport keys: %w", ErrHandshakeFailed, err))
	}

	// Responder sends with s2cKey (t2[:32]) and receives with c2sKey (t1[:32]).
	conn, err := newNoiseConn(raw, s2cKey[:], c2sKey[:], opts.maxFrames())
	if err != nil {
		return fail(fmt.Errorf("%w: init transport cipher: %w", ErrHandshakeFailed, err))
	}
	if err := raw.SetDeadline(time.Time{}); err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("%w: clear handshake deadline: %w", ErrHandshakeFailed, err)
	}
	return conn, nil
}

// --- Noise Rev.34 SymmetricState & CipherState (SHA-512, AES-256-GCM) ---

func derivePSK(token string) ([]byte, error) {
	return hkdf.Key(sha512.New, []byte(token), nil, pskInfo, pskSize)
}

func newAESGCM(key []byte) (cipher.AEAD, error) {
	if len(key) != aeadKeySize {
		return nil, fmt.Errorf("noise: invalid AEAD key size %d", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// makeNonce encodes the 96-bit AESGCM nonce per Noise Rev.34 §4.2:
// 4 zero bytes followed by 8-byte big-endian nonce counter n.
func makeNonce(n uint64) [aeadNonceSize]byte {
	var nonce [aeadNonceSize]byte
	binary.BigEndian.PutUint64(nonce[4:12], n)
	return nonce
}

type cipherState struct {
	k      [aeadKeySize]byte
	hasKey bool
	aead   cipher.AEAD
	n      uint64
}

func (cs *cipherState) initializeKey(key []byte) error {
	clear(cs.k[:])
	cs.aead = nil
	cs.hasKey = false
	cs.n = 0
	if len(key) == 0 {
		return nil
	}
	if len(key) < aeadKeySize {
		return fmt.Errorf("noise: key too short: %d", len(key))
	}
	copy(cs.k[:], key[:aeadKeySize])
	aead, err := newAESGCM(cs.k[:])
	if err != nil {
		clear(cs.k[:])
		return err
	}
	cs.aead = aead
	cs.hasKey = true
	return nil
}

func (cs *cipherState) encryptWithAd(ad, plaintext []byte) ([]byte, error) {
	if !cs.hasKey {
		out := make([]byte, len(plaintext))
		copy(out, plaintext)
		return out, nil
	}
	if cs.n == math.MaxUint64 {
		return nil, errors.New("noise: cipher nonce exhausted")
	}
	nonce := makeNonce(cs.n)
	ct := cs.aead.Seal(nil, nonce[:], plaintext, ad)
	cs.n++
	return ct, nil
}

func (cs *cipherState) decryptWithAd(ad, ciphertext []byte) ([]byte, error) {
	if !cs.hasKey {
		out := make([]byte, len(ciphertext))
		copy(out, ciphertext)
		return out, nil
	}
	if cs.n == math.MaxUint64 {
		return nil, errors.New("noise: cipher nonce exhausted")
	}
	nonce := makeNonce(cs.n)
	pt, err := cs.aead.Open(nil, nonce[:], ciphertext, ad)
	if err != nil {
		return nil, err
	}
	cs.n++
	return pt, nil
}

func (cs *cipherState) zeroize() {
	clear(cs.k[:])
	cs.aead = nil
	cs.hasKey = false
	cs.n = 0
}

type symmetricState struct {
	cs cipherState
	ck [hashLen]byte
	h  [hashLen]byte
}

func (ss *symmetricState) initializeSymmetric(protocolName string) {
	clear(ss.h[:])
	if len(protocolName) <= hashLen {
		copy(ss.h[:], protocolName)
	} else {
		ss.h = sha512.Sum512([]byte(protocolName))
	}
	ss.ck = ss.h
	_ = ss.cs.initializeKey(nil)
}

func (ss *symmetricState) mixHash(data []byte) {
	h := sha512.New()
	_, _ = h.Write(ss.h[:])
	_, _ = h.Write(data)
	h.Sum(ss.h[:0])
}

func (ss *symmetricState) mixKey(ikm []byte) error {
	out, err := hkdf.Key(sha512.New, ikm, ss.ck[:], "", 2*hashLen)
	if err != nil {
		return err
	}
	defer clear(out)
	copy(ss.ck[:], out[:hashLen])
	// Noise Rev.34 §5.2 (HASHLEN = 64): truncate 64B temp_k to first 32B.
	return ss.cs.initializeKey(out[hashLen : hashLen+aeadKeySize])
}

func (ss *symmetricState) mixKeyAndHash(ikm []byte) error {
	out, err := hkdf.Key(sha512.New, ikm, ss.ck[:], "", 3*hashLen)
	if err != nil {
		return err
	}
	defer clear(out)
	copy(ss.ck[:], out[:hashLen])
	ss.mixHash(out[hashLen : 2*hashLen])
	// Noise Rev.34 §5.2 (HASHLEN = 64): truncate 64B temp_k to first 32B.
	return ss.cs.initializeKey(out[2*hashLen : 2*hashLen+aeadKeySize])
}

func (ss *symmetricState) encryptAndHash(plaintext []byte) ([]byte, error) {
	ct, err := ss.cs.encryptWithAd(ss.h[:], plaintext)
	if err != nil {
		return nil, err
	}
	ss.mixHash(ct)
	return ct, nil
}

func (ss *symmetricState) decryptAndHash(ciphertext []byte) ([]byte, error) {
	pt, err := ss.cs.decryptWithAd(ss.h[:], ciphertext)
	if err != nil {
		return nil, err
	}
	ss.mixHash(ciphertext)
	return pt, nil
}

func (ss *symmetricState) split() (c1Key, c2Key [aeadKeySize]byte, err error) {
	out, err := hkdf.Key(sha512.New, nil, ss.ck[:], "", 2*hashLen)
	if err != nil {
		return c1Key, c2Key, err
	}
	defer clear(out)
	// Noise Rev.34 §5.2 (HASHLEN = 64): truncate each 64B output to its first 32B.
	copy(c1Key[:], out[:aeadKeySize])
	copy(c2Key[:], out[hashLen:hashLen+aeadKeySize])
	ss.zeroize()
	return c1Key, c2Key, nil
}

func (ss *symmetricState) zeroize() {
	clear(ss.ck[:])
	clear(ss.h[:])
	ss.cs.zeroize()
}

// --- Encrypted Transport net.Conn ---

type noiseConn struct {
	raw       net.Conn
	maxFrames uint64

	wmu          sync.Mutex
	sendAEAD     cipher.AEAD
	sendNonce    uint64
	sendNonceBuf [aeadNonceSize]byte

	rmu          sync.Mutex
	recvAEAD     cipher.AEAD
	recvNonce    uint64
	recvNonceBuf [aeadNonceSize]byte
	recvHdrBuf   [frameHeaderSize]byte
	readBuf      *[maxWireFrame]byte
	readOff      int
	readEnd      int

	stateMu  sync.Mutex
	err      error
	closed   bool
	deadFlag atomic.Bool
}

func newNoiseConn(raw net.Conn, sendKey, recvKey []byte, maxFrames uint64) (*noiseConn, error) {
	sendAEAD, err := newAESGCM(sendKey)
	if err != nil {
		return nil, err
	}
	recvAEAD, err := newAESGCM(recvKey)
	if err != nil {
		return nil, err
	}
	if maxFrames == 0 {
		maxFrames = DefaultMaxFrames
	}
	return &noiseConn{
		raw:       raw,
		maxFrames: maxFrames,
		sendAEAD:  sendAEAD,
		recvAEAD:  recvAEAD,
	}, nil
}

func (c *noiseConn) loadErr() error {
	if !c.deadFlag.Load() {
		return nil
	}
	c.stateMu.Lock()
	err := c.err
	c.stateMu.Unlock()
	if err != nil {
		return err
	}
	return net.ErrClosed
}

func (c *noiseConn) poison(err error) error {
	if err == nil {
		err = errors.New("noise: connection poisoned")
	}
	c.stateMu.Lock()
	if c.err == nil {
		c.err = err
	}
	firstErr := c.err
	shouldClose := !c.closed
	c.closed = true
	c.deadFlag.Store(true)
	c.stateMu.Unlock()

	if shouldClose {
		_ = c.raw.Close()
	}
	return firstErr
}

func (c *noiseConn) releaseReadBufLocked() {
	if c.readBuf != nil {
		clear(c.readBuf[:c.readEnd])
		frameBufPool.Put(c.readBuf)
		c.readBuf = nil
		c.readOff = 0
		c.readEnd = 0
	}
}

func (c *noiseConn) Write(p []byte) (int, error) {
	if err := c.loadErr(); err != nil {
		return 0, err
	}
	if len(p) == 0 {
		return 0, nil
	}

	c.wmu.Lock()
	defer c.wmu.Unlock()

	if err := c.loadErr(); err != nil {
		return 0, err
	}

	bufPtr := frameBufPool.Get().(*[maxWireFrame]byte)
	defer frameBufPool.Put(bufPtr)

	written := 0
	for len(p) > 0 {
		if c.sendNonce >= c.maxFrames || c.sendNonce == math.MaxUint64 {
			return written, c.poison(ErrFrameLimitExceeded)
		}

		chunkLen := len(p)
		if chunkLen > MaxPlaintextSize {
			chunkLen = MaxPlaintextSize
		}
		cipherLen := chunkLen + aeadTagSize
		binary.BigEndian.PutUint16(bufPtr[0:frameHeaderSize], uint16(cipherLen))

		binary.BigEndian.PutUint64(c.sendNonceBuf[4:12], c.sendNonce)
		c.sendAEAD.Seal(bufPtr[frameHeaderSize:frameHeaderSize], c.sendNonceBuf[:], p[:chunkLen], nil)
		c.sendNonce++

		frame := bufPtr[:frameHeaderSize+cipherLen]
		if err := writeFull(c.raw, frame); err != nil {
			return written, c.poison(err)
		}

		written += chunkLen
		p = p[chunkLen:]
	}
	return written, nil
}

func (c *noiseConn) Read(p []byte) (int, error) {
	if err := c.loadErr(); err != nil {
		return 0, err
	}
	if len(p) == 0 {
		return 0, nil
	}

	c.rmu.Lock()
	defer c.rmu.Unlock()

	if err := c.loadErr(); err != nil {
		c.releaseReadBufLocked()
		return 0, err
	}

	if c.readBuf != nil {
		n := copy(p, c.readBuf[c.readOff:c.readEnd])
		c.readOff += n
		if c.readOff == c.readEnd {
			c.releaseReadBufLocked()
		}
		return n, nil
	}

	bufPtr := frameBufPool.Get().(*[maxWireFrame]byte)
	keepBuf := false
	defer func() {
		if !keepBuf {
			frameBufPool.Put(bufPtr)
		}
	}()

	for {
		if _, err := io.ReadFull(c.raw, c.recvHdrBuf[:]); err != nil {
			return 0, c.poison(err)
		}
		cipherLen := int(binary.BigEndian.Uint16(c.recvHdrBuf[:]))
		if cipherLen < aeadTagSize || cipherLen > MaxCiphertextSize {
			return 0, c.poison(fmt.Errorf("noise: invalid frame length %d", cipherLen))
		}
		if c.recvNonce >= c.maxFrames || c.recvNonce == math.MaxUint64 {
			return 0, c.poison(ErrFrameLimitExceeded)
		}

		ct := bufPtr[:cipherLen]
		if _, err := io.ReadFull(c.raw, ct); err != nil {
			if errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
			return 0, c.poison(err)
		}

		binary.BigEndian.PutUint64(c.recvNonceBuf[4:12], c.recvNonce)
		plainLen := cipherLen - aeadTagSize

		if len(p) >= plainLen {
			plain, err := c.recvAEAD.Open(p[:0], c.recvNonceBuf[:], ct, nil)
			if err != nil {
				return 0, c.poison(fmt.Errorf("noise: decrypt frame: %w", err))
			}
			c.recvNonce++
			if len(plain) == 0 {
				continue
			}
			if &plain[0] != &p[0] {
				copy(p, plain)
			}
			return len(plain), nil
		}

		plain, err := c.recvAEAD.Open(bufPtr[:0], c.recvNonceBuf[:], ct, nil)
		if err != nil {
			return 0, c.poison(fmt.Errorf("noise: decrypt frame: %w", err))
		}
		c.recvNonce++
		n := copy(p, plain)
		c.readBuf = bufPtr
		c.readOff = n
		c.readEnd = len(plain)
		keepBuf = true
		return n, nil
	}
}

func (c *noiseConn) Close() error {
	c.stateMu.Lock()
	if c.err == nil {
		c.err = net.ErrClosed
	}
	shouldClose := !c.closed
	c.closed = true
	c.deadFlag.Store(true)
	c.stateMu.Unlock()

	var closeErr error
	if shouldClose {
		closeErr = c.raw.Close()
	}
	if c.rmu.TryLock() {
		c.releaseReadBufLocked()
		c.rmu.Unlock()
	}
	return closeErr
}

func (c *noiseConn) LocalAddr() net.Addr {
	return c.raw.LocalAddr()
}

func (c *noiseConn) RemoteAddr() net.Addr {
	return c.raw.RemoteAddr()
}

func (c *noiseConn) SetDeadline(t time.Time) error {
	return c.raw.SetDeadline(t)
}

func (c *noiseConn) SetReadDeadline(t time.Time) error {
	return c.raw.SetReadDeadline(t)
}

func (c *noiseConn) SetWriteDeadline(t time.Time) error {
	return c.raw.SetWriteDeadline(t)
}

// --- I/O and filesystem helpers ---

func writeFull(w io.Writer, frame []byte) error {
	n, err := w.Write(frame)
	if err != nil {
		return err
	}
	if n != len(frame) {
		return io.ErrShortWrite
	}
	return nil
}

func fileExists(p string) bool {
	info, err := os.Stat(p)
	return err == nil && !info.IsDir()
}

// writeFileAtomic writes data to a temporary sibling file and renames it into place,
// retrying briefly to tolerate transient antivirus/indexer locks on Windows.
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("create tmp %s: %w", filepath.Base(path), err)
	}
	tmp := f.Name()

	cleanup := func() {
		_ = os.Remove(tmp)
	}

	if err := f.Chmod(perm); err != nil {
		_ = f.Close()
		cleanup()
		return fmt.Errorf("chmod tmp %s: %w", filepath.Base(path), err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		cleanup()
		return fmt.Errorf("write tmp %s: %w", filepath.Base(path), err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		cleanup()
		return fmt.Errorf("sync tmp %s: %w", filepath.Base(path), err)
	}
	if err := f.Close(); err != nil {
		cleanup()
		return fmt.Errorf("close tmp %s: %w", filepath.Base(path), err)
	}

	var renameErr error
	for attempt := 0; attempt < 5; attempt++ {
		if renameErr = os.Rename(tmp, path); renameErr == nil {
			return nil
		}
		time.Sleep(25 * time.Millisecond)
	}
	cleanup()
	return renameErr
}

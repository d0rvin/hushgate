package protocol_test

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/d0rvin/hushgate/internal/noise"
	"github.com/d0rvin/hushgate/internal/protocol"
)

func testNoiseIdentity(t *testing.T) (pk, tk string) {
	t.Helper()
	id, err := noise.Generate()
	if err != nil {
		t.Fatalf("noise.Generate: %v", err)
	}
	return id.PublicKey, id.Token
}

func isURLSafeTokenChar(c byte) bool {
	return (c >= 'a' && c <= 'z') ||
		(c >= 'A' && c <= 'Z') ||
		(c >= '0' && c <= '9') ||
		c == '-' || c == '_'
}

func TestSubprotocolV2(t *testing.T) {
	if protocol.Subprotocol != "hushgate.v2" {
		t.Fatalf("Subprotocol = %q, want hushgate.v2", protocol.Subprotocol)
	}
}

func TestPairingCodeRoundTrip(t *testing.T) {
	pk, tk := testNoiseIdentity(t)

	cases := []struct {
		name     string
		in       protocol.PairingInfo
		wantPath string
	}{
		{
			name:     "default ws path",
			in:       protocol.PairingInfo{Path: "/ws", PublicKey: pk, Token: tk},
			wantPath: "/ws",
		},
		{
			name:     "empty path defaults to /ws",
			in:       protocol.PairingInfo{Path: "", PublicKey: pk, Token: tk},
			wantPath: "/ws",
		},
		{
			name:     "custom random path preserved",
			in:       protocol.PairingInfo{Path: "/ws-9f3a", PublicKey: pk, Token: tk},
			wantPath: "/ws-9f3a",
		},
		{
			name:     "nested custom path preserved",
			in:       protocol.PairingInfo{Path: "/custom/ws", PublicKey: pk, Token: tk},
			wantPath: "/custom/ws",
		},
		{
			name:     "path without leading slash normalized",
			in:       protocol.PairingInfo{Path: "ws-edge", PublicKey: pk, Token: tk},
			wantPath: "/ws-edge",
		},
		{
			name:     "root path preserved",
			in:       protocol.PairingInfo{Path: "/", PublicKey: pk, Token: tk},
			wantPath: "/",
		},
	}

	var defaultCode, customCode string
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code := protocol.FormatPairingCode(tc.in)
			if !strings.HasPrefix(code, protocol.PairingCodePrefix) {
				t.Fatalf("FormatPairingCode = %q, want %q prefix", code, protocol.PairingCodePrefix)
			}
			for i := 0; i < len(code); i++ {
				if !isURLSafeTokenChar(code[i]) {
					t.Fatalf("FormatPairingCode contains non-token byte %q at %d in %q", code[i], i, code)
				}
			}
			got, err := protocol.ParsePairingCode(code)
			if err != nil {
				t.Fatalf("ParsePairingCode(%q): %v", code, err)
			}
			if got.Path != tc.wantPath || got.PublicKey != pk || got.Token != tk {
				t.Fatalf("mismatch: got %+v want path=%q pk=%q tk=%q", got, tc.wantPath, pk, tk)
			}
			if tc.name == "default ws path" {
				defaultCode = code
			}
			if tc.name == "custom random path preserved" {
				customCode = code
			}
		})
	}

	// Default "/ws" omits path bytes so it is strictly shorter than a custom path.
	if len(defaultCode) >= len(customCode) {
		t.Fatalf("expected default /ws pairing code (%d chars) to be shorter than custom path (%d chars)", len(defaultCode), len(customCode))
	}

	// Terminal line-wrapped copy-paste with whitespace/newlines must decode identically.
	wrapped := "  " + defaultCode[:40] + "\r\n" + defaultCode[40:90] + "\n  " + defaultCode[90:] + "  "
	got, err := protocol.ParsePairingCode(wrapped)
	if err != nil {
		t.Fatalf("ParsePairingCode(wrapped): %v", err)
	}
	if got.Path != "/ws" || got.PublicKey != pk || got.Token != tk {
		t.Fatalf("wrapped parse mismatch: %+v", got)
	}

	// FormatPairingCode returns "" for invalid inputs.
	if s := protocol.FormatPairingCode(protocol.PairingInfo{PublicKey: "not-a-key", Token: tk}); s != "" {
		t.Fatalf("expected empty code for invalid pubkey, got %q", s)
	}
	if s := protocol.FormatPairingCode(protocol.PairingInfo{PublicKey: pk, Token: ""}); s != "" {
		t.Fatalf("expected empty code for empty token, got %q", s)
	}
	if s := protocol.FormatPairingCode(protocol.PairingInfo{PublicKey: pk, Token: tk, Path: "/bad?q=1"}); s != "" {
		t.Fatalf("expected empty code for invalid path, got %q", s)
	}
}

func TestParsePairingCodeValidationErrors(t *testing.T) {
	pk, tk := testNoiseIdentity(t)
	validCode := protocol.FormatPairingCode(protocol.PairingInfo{Path: "/ws", PublicKey: pk, Token: tk})
	rawValid, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(validCode, protocol.PairingCodePrefix))
	if err != nil {
		t.Fatalf("decode valid code: %v", err)
	}

	makeRawCode := func(b []byte) string {
		return protocol.PairingCodePrefix + base64.RawURLEncoding.EncodeToString(b)
	}

	// Wrong format version byte
	badVer := append([]byte(nil), rawValid...)
	badVer[0] = 0x03

	// Trailing extra byte
	trailingByte := append(append([]byte(nil), rawValid...), 0x00)

	// Invalid P-384 key bytes (0x04 uncompressed prefix / invalid curve point)
	badKey := append([]byte(nil), rawValid...)
	badKey[1] = 0x04

	// Empty token (tokenLen = 0)
	emptyTok := make([]byte, 1+noise.PublicKeySize+2+2)
	emptyTok[0] = rawValid[0]
	copy(emptyTok[1:1+noise.PublicKeySize], rawValid[1:1+noise.PublicKeySize])

	// Whitespace token ("   ")
	wsTok := make([]byte, 0, 64)
	wsTok = append(wsTok, rawValid[0])
	wsTok = append(wsTok, rawValid[1:1+noise.PublicKeySize]...)
	wsTok = binary.BigEndian.AppendUint16(wsTok, 3)
	wsTok = append(wsTok, "   "...)
	wsTok = binary.BigEndian.AppendUint16(wsTok, 0)

	// Invalid path without leading slash
	badPathNoSlash := make([]byte, 0, 128)
	badPathNoSlash = append(badPathNoSlash, rawValid[:len(rawValid)-2]...)
	badPathNoSlash = binary.BigEndian.AppendUint16(badPathNoSlash, 2)
	badPathNoSlash = append(badPathNoSlash, "ws"...)

	// Invalid path with query string
	badPathQuery := make([]byte, 0, 128)
	badPathQuery = append(badPathQuery, rawValid[:len(rawValid)-2]...)
	badPathQuery = binary.BigEndian.AppendUint16(badPathQuery, 7)
	badPathQuery = append(badPathQuery, "/ws?a=1"...)

	invalid := []struct {
		name string
		raw  string
	}{
		{"empty", ""},
		{"whitespace only", "   \n\t  "},
		{"prefix only", protocol.PairingCodePrefix},
		{"https url", "https://example.com/ws"},
		{"hg scheme url", "hg://1.2.3.4:8443/ws?pk=" + pk + "&tk=" + tk},
		{"wrong prefix", "hg2_" + strings.TrimPrefix(validCode, protocol.PairingCodePrefix)},
		{"padded base64", validCode + "="},
		{"invalid base64 chars", protocol.PairingCodePrefix + "not!valid+base64/chars"},
		{"truncated code", validCode[:40]},
		{"truncated binary", makeRawCode(rawValid[:20])},
		{"wrong version", makeRawCode(badVer)},
		{"trailing byte", makeRawCode(trailingByte)},
		{"invalid p384 pubkey", makeRawCode(badKey)},
		{"empty token", makeRawCode(emptyTok)},
		{"whitespace token", makeRawCode(wsTok)},
		{"path missing leading slash", makeRawCode(badPathNoSlash)},
		{"path with query", makeRawCode(badPathQuery)},
	}

	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			_, err := protocol.ParsePairingCode(tc.raw)
			if err == nil {
				t.Fatalf("expected ParsePairingCode(%q) to fail", tc.raw)
			}
		})
	}
}

func TestParseGatewayAddress(t *testing.T) {
	valid := []struct {
		raw          string
		wantEndpoint string
		wantPath     string
	}{
		{"jump.corp.internal:8443", "jump.corp.internal:8443", ""},
		{"tunnel.example.com", "tunnel.example.com", ""},
		{"tunnel.example.com/proxy-ws", "tunnel.example.com", "/proxy-ws"},
		{"tunnel.example.com:443/custom/ws", "tunnel.example.com:443", "/custom/ws"},
		{"tunnel.example.com/", "tunnel.example.com", "/"},
		{"10.0.0.1:9000", "10.0.0.1:9000", ""},
		{"1.2.3.4", "1.2.3.4", ""},
		{"[::1]:8443", "[::1]:8443", ""},
		{"[2001:db8::1]", "[2001:db8::1]", ""},
		{"[2001:db8::1]:443/ws-v6", "[2001:db8::1]:443", "/ws-v6"},
		{"%5B2001:db8::1%5D:8443", "[2001:db8::1]:8443", ""},
		{"%5b2001:db8::1%5d/ws-v6", "[2001:db8::1]", "/ws-v6"},
		{"  127.0.0.1:8443  ", "127.0.0.1:8443", ""},
		{"wss", "wss", ""},
	}
	for _, tc := range valid {
		ep, pathOv, err := protocol.ParseGatewayAddress(tc.raw)
		if err != nil {
			t.Fatalf("ParseGatewayAddress(%q): %v", tc.raw, err)
		}
		if ep != tc.wantEndpoint || pathOv != tc.wantPath {
			t.Fatalf("ParseGatewayAddress(%q) = (%q, %q), want (%q, %q)", tc.raw, ep, pathOv, tc.wantEndpoint, tc.wantPath)
		}
	}

	invalid := []struct {
		name string
		raw  string
	}{
		{"empty", ""},
		{"whitespace", "   "},
		{"internal space", "1.2.3.4 :8443"},
		{"https scheme", "https://example.com"},
		{"ws scheme", "ws://1.2.3.4:8443/ws"},
		{"wss scheme", "wss://1.2.3.4:8443/ws"},
		{"hg scheme", "hg://1.2.3.4:8443/ws"},
		{"opaque scheme", "hg:1.2.3.4:8443"},
		{"path only", "/ws"},
		{"port without host", ":8443"},
		{"userinfo user", "user@1.2.3.4:8443"},
		{"userinfo user:pass", "user:pass@example.com"},
		{"empty userinfo", "@example.com"},
		{"query", "example.com/ws?pk=1"},
		{"fragment", "1.2.3.4:8443#frag"},
		{"trailing hash", "1.2.3.4:8443#"},
		{"port zero", "1.2.3.4:0"},
		{"port leading zero", "1.2.3.4:0443"},
		{"port over 65535", "1.2.3.4:65536"},
		{"port non-numeric", "example.com:abc"},
		{"port negative", "example.com:-1"},
		{"port plus sign", "example.com:+443"},
		{"port empty colon", "example.com:"},
		{"ipv6 port zero", "[::1]:0"},
		{"ipv6 port overflow", "[::1]:70000"},
		{"ipv6 port empty colon", "[::1]:"},
		{"ipv6 unbracketed loopback", "::1"},
		{"ipv6 unbracketed addr", "2001:db8::1"},
		{"ipv6 unbracketed with port", "2001:db8::1:8443"},
		{"bracketed domain", "[example.com]"},
		{"bracketed ipv4", "[1.2.3.4]:8443"},
		{"empty brackets", "[]"},
		{"unclosed bracket", "[2001:db8::1"},
		{"malformed ipv4", "999.999.999.999"},
		{"leading hyphen host", "-bad.example.com"},
		{"trailing hyphen host", "bad-.example.com"},
		{"empty dns label", "a..b"},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			if ep, p, err := protocol.ParseGatewayAddress(tc.raw); err == nil {
				t.Fatalf("expected ParseGatewayAddress(%q) to fail, got (%q, %q)", tc.raw, ep, p)
			}
		})
	}
}

func TestResolvePairingPath(t *testing.T) {
	if got := protocol.ResolvePairingPath("/ws", ""); got != "/ws" {
		t.Fatalf("got %q want /ws", got)
	}
	if got := protocol.ResolvePairingPath("/ws-custom", ""); got != "/ws-custom" {
		t.Fatalf("got %q want /ws-custom", got)
	}
	if got := protocol.ResolvePairingPath("/ws-custom", "/proxy-ws"); got != "/proxy-ws" {
		t.Fatalf("got %q want /proxy-ws", got)
	}
	if got := protocol.ResolvePairingPath("", ""); got != "/ws" {
		t.Fatalf("got %q want /ws", got)
	}
}

func TestEndpointPort(t *testing.T) {
	cases := []struct {
		endpoint string
		want     string
	}{
		{"tunnel.example.com", ""},
		{"tunnel.example.com:443", "443"},
		{"1.2.3.4:8443", "8443"},
		{"1.2.3.4", ""},
		{"[2001:db8::1]", ""},
		{"[2001:db8::1]:443", "443"},
		{"  [::1]:8443  ", "8443"},
		{"", ""},
		{":8443", ""},
		{"2001:db8::1", ""},
	}
	for _, tc := range cases {
		if got := protocol.EndpointPort(tc.endpoint); got != tc.want {
			t.Fatalf("EndpointPort(%q) = %q, want %q", tc.endpoint, got, tc.want)
		}
	}
}

func TestCanonicalKey(t *testing.T) {
	// Equivalent TLS endpoints: omitted port == :443, case-insensitive host, default path.
	kTLSDefault := protocol.CanonicalKey("a.com", "/ws", true)
	kTLS443 := protocol.CanonicalKey("A.COM:443", "", true)
	if kTLSDefault != kTLS443 {
		t.Fatalf("expected TLS canonical equivalence: %q != %q", kTLSDefault, kTLS443)
	}

	// Equivalent non-TLS endpoints: omitted port == :80.
	kPlainDefault := protocol.CanonicalKey("a.com", "/ws", false)
	kPlain80 := protocol.CanonicalKey("a.com:80", "ws", false)
	if kPlainDefault != kPlain80 {
		t.Fatalf("expected non-TLS canonical equivalence: %q != %q", kPlainDefault, kPlain80)
	}

	// Same address with TLS true vs false must remain distinct.
	if kTLSDefault == kPlainDefault {
		t.Fatalf("TLS=true and TLS=false must produce distinct keys: %q", kTLSDefault)
	}
	if protocol.CanonicalKey("a.com:8443", "/ws", true) == protocol.CanonicalKey("a.com:8443", "/ws", false) {
		t.Fatalf("explicit port with TLS=true vs TLS=false must produce distinct keys")
	}

	// Distinct ports must produce distinct keys.
	if protocol.CanonicalKey("a.com:8443", "/ws", true) == kTLSDefault {
		t.Fatalf("different ports must produce distinct keys")
	}

	// IPv6 canonical equivalence (uppercase/leading zeros + default port).
	kV6A := protocol.CanonicalKey("[2001:0DB8::1]", "/ws", true)
	kV6B := protocol.CanonicalKey("[2001:db8::1]:443", "", true)
	if kV6A != kV6B {
		t.Fatalf("expected IPv6 TLS equivalence: %q != %q", kV6A, kV6B)
	}
	kV6PlainA := protocol.CanonicalKey("[::1]", "/ws", false)
	kV6PlainB := protocol.CanonicalKey("[0:0::1]:80", "/ws", false)
	if kV6PlainA != kV6PlainB {
		t.Fatalf("expected IPv6 plain equivalence: %q != %q", kV6PlainA, kV6PlainB)
	}
	if protocol.CanonicalKey("[::1]:8443", "/ws", true) == protocol.CanonicalKey("[::1]:8443", "/ws", false) {
		t.Fatalf("IPv6 TLS=true vs TLS=false must be distinct")
	}

	// Paths are case-sensitive and distinct.
	if protocol.CanonicalKey("a.com", "/ws", true) == protocol.CanonicalKey("a.com", "/ws2", true) {
		t.Fatalf("different paths must produce distinct keys")
	}
	if protocol.CanonicalKey("a.com", "/ws", true) == protocol.CanonicalKey("a.com", "/WS", true) {
		t.Fatalf("path case difference must produce distinct keys")
	}
}

func TestStreamControlAndUDPFraming(t *testing.T) {
	var buf bytes.Buffer
	if err := protocol.WriteRequest(&buf, protocol.CmdTCPDial, "[2001:db8::1]:9030"); err != nil {
		t.Fatalf("WriteRequest: %v", err)
	}
	cmd, addr, err := protocol.ReadRequest(&buf)
	if err != nil || cmd != protocol.CmdTCPDial || addr != "[2001:db8::1]:9030" {
		t.Fatalf("ReadRequest mismatch: cmd=%d addr=%q err=%v", cmd, addr, err)
	}

	buf.Reset()
	if err := protocol.WriteResponse(&buf, protocol.StatusOK, nil); err != nil {
		t.Fatalf("WriteResponse(nil): %v", err)
	}
	st, extra, err := protocol.ReadResponse(&buf)
	if err != nil || st != protocol.StatusOK || len(extra) != 0 {
		t.Fatalf("ReadResponse(nil) mismatch: st=%d extra=%q err=%v", st, string(extra), err)
	}

	buf.Reset()
	if err := protocol.WriteResponse(&buf, protocol.StatusDialFailed, []byte("connection refused")); err != nil {
		t.Fatalf("WriteResponse(extra): %v", err)
	}
	st, extra, err = protocol.ReadResponse(&buf)
	if err != nil || st != protocol.StatusDialFailed || string(extra) != "connection refused" {
		t.Fatalf("ReadResponse(extra) mismatch: st=%d extra=%q err=%v", st, string(extra), err)
	}

	// UDP framing round-trip + max-size enforcement
	buf.Reset()
	scratch := make([]byte, 128)
	payload := []byte("hello-udp-frame")
	if err := protocol.WriteUDPFrame(&buf, scratch, 99, payload); err != nil {
		t.Fatalf("WriteUDPFrame: %v", err)
	}
	dst := make([]byte, 128)
	peerID, n, err := protocol.ReadUDPFrame(&buf, dst)
	if err != nil || peerID != 99 || string(dst[:n]) != string(payload) {
		t.Fatalf("ReadUDPFrame mismatch: peer=%d data=%q err=%v", peerID, string(dst[:n]), err)
	}

	oversize := make([]byte, protocol.MaxUDPDatagramSize+1)
	if err := protocol.WriteUDPFrame(&buf, nil, 1, oversize); err == nil {
		t.Fatalf("expected oversize UDP datagram to fail")
	}

	// WriteRequest must reject empty and oversized targetAddr without writing bytes.
	buf.Reset()
	if err := protocol.WriteRequest(&buf, protocol.CmdTCPDial, ""); err == nil {
		t.Fatalf("expected WriteRequest with empty targetAddr to fail")
	}
	if buf.Len() != 0 {
		t.Fatalf("expected empty targetAddr WriteRequest to write 0 bytes, wrote %d", buf.Len())
	}
	if err := protocol.WriteRequest(&buf, protocol.CmdTCPDial, strings.Repeat("a", protocol.MaxTargetAddrLen+1)); err == nil {
		t.Fatalf("expected WriteRequest with oversized targetAddr to fail")
	}
	if buf.Len() != 0 {
		t.Fatalf("expected oversized targetAddr WriteRequest to write 0 bytes, wrote %d", buf.Len())
	}
	maxTarget := strings.Repeat("a", protocol.MaxTargetAddrLen)
	if err := protocol.WriteRequest(&buf, protocol.CmdTCPDial, maxTarget); err != nil {
		t.Fatalf("WriteRequest(maxTarget): %v", err)
	}
	cmd, addr, err = protocol.ReadRequest(&buf)
	if err != nil || cmd != protocol.CmdTCPDial || addr != maxTarget {
		t.Fatalf("ReadRequest(maxTarget) mismatch: cmd=%d len=%d err=%v", cmd, len(addr), err)
	}
}

func TestFramingTruncatedBodyReturnsUnexpectedEOF(t *testing.T) {
	// Clean EOF at frame boundary still returns io.EOF.
	if _, _, err := protocol.ReadRequest(bytes.NewReader(nil)); !errors.Is(err, io.EOF) {
		t.Fatalf("ReadRequest(empty) = %v, want io.EOF", err)
	}
	if _, _, err := protocol.ReadResponse(bytes.NewReader(nil)); !errors.Is(err, io.EOF) {
		t.Fatalf("ReadResponse(empty) = %v, want io.EOF", err)
	}
	if _, _, err := protocol.ReadUDPFrame(bytes.NewReader(nil), make([]byte, 16)); !errors.Is(err, io.EOF) {
		t.Fatalf("ReadUDPFrame(empty) = %v, want io.EOF", err)
	}

	// Header-only truncated frames (non-zero body length, 0 body bytes before EOF) must return io.ErrUnexpectedEOF.
	reqHdr := []byte{protocol.Version, protocol.CmdTCPDial, 0x00, 0x0a}
	if _, _, err := protocol.ReadRequest(bytes.NewReader(reqHdr)); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("ReadRequest(header-only) = %v, want io.ErrUnexpectedEOF", err)
	}
	if _, _, err := protocol.ReadRequest(bytes.NewReader(append(append([]byte(nil), reqHdr...), "123"...))); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("ReadRequest(partial-body) = %v, want io.ErrUnexpectedEOF", err)
	}

	respHdr := []byte{protocol.StatusDialFailed, 0x00, 0x08}
	if _, _, err := protocol.ReadResponse(bytes.NewReader(respHdr)); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("ReadResponse(header-only) = %v, want io.ErrUnexpectedEOF", err)
	}
	if _, _, err := protocol.ReadResponse(bytes.NewReader(append(append([]byte(nil), respHdr...), "err"...))); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("ReadResponse(partial-body) = %v, want io.ErrUnexpectedEOF", err)
	}

	udpHdr := []byte{0x00, 0x00, 0x00, 0x01, 0x00, 0x10}
	dst := make([]byte, 32)
	if _, _, err := protocol.ReadUDPFrame(bytes.NewReader(udpHdr), dst); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("ReadUDPFrame(header-only) = %v, want io.ErrUnexpectedEOF", err)
	}
	if _, _, err := protocol.ReadUDPFrame(bytes.NewReader(append(append([]byte(nil), udpHdr...), "abc"...)), dst); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("ReadUDPFrame(partial-body) = %v, want io.ErrUnexpectedEOF", err)
	}
}

func TestValidateWSPath(t *testing.T) {
	valid := []string{
		"/",
		"/ws",
		"/ws-9f3a2c8e",
		"/custom/ws/v2",
		"/" + strings.Repeat("a", 511),
	}
	for _, p := range valid {
		if err := protocol.ValidateWSPath(p); err != nil {
			t.Fatalf("ValidateWSPath(%q) unexpected error: %v", p, err)
		}
	}

	invalid := []struct {
		name string
		path string
	}{
		{"empty", ""},
		{"no leading slash", "ws"},
		{"exceeds max len", "/" + strings.Repeat("a", 512)},
		{"space", "/my ws"},
		{"tab", "/ws\t1"},
		{"cr", "/ws\r"},
		{"lf", "/ws\n"},
		{"query", "/ws?a=1"},
		{"fragment", "/ws#frag"},
		{"backslash", "/ws\\sub"},
		{"nul", "/ws\x00"},
		{"ctrl 0x1f", "/ws\x1f"},
		{"del 0x7f", "/ws\x7f"},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			if err := protocol.ValidateWSPath(tc.path); err == nil {
				t.Fatalf("expected ValidateWSPath(%q) to fail", tc.path)
			}
		})
	}
}

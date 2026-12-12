package protocol

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"github.com/d0rvin/hushgate/internal/noise"
)

const (
	Subprotocol = "hushgate.v2"

	Version byte = 0x01

	// PairingCodePrefix is the prefix for HushGate pure-credential pairing codes.
	// The payload uses unpadded base64url ([A-Za-z0-9_-] only) so double-clicking
	// in any terminal selects the entire code in one click.
	PairingCodePrefix        = "hg_"
	pairingCodeFormatVersion = byte(0x01)
	maxPairingTokenLen       = 512
	maxPairingPathLen        = 512

	// Stream control commands (first frame on every new yamux.Stream).
	CmdTCPDial   byte = 0x01
	CmdUDPStream byte = 0x02
	CmdProbeTCP  byte = 0x03
	CmdProbeUDP  byte = 0x04

	// Stream control response status codes.
	StatusOK         byte = 0x00
	StatusDialFailed byte = 0x01
	StatusDeniedACL  byte = 0x02
	StatusBadRequest byte = 0x03

	MaxTargetAddrLen   = 512
	MaxResponseExtra   = 1024
	UDPFrameHeaderSize = 6     // 4-byte PeerID + 2-byte PayloadLen
	MaxUDPDatagramSize = 65527 // covers both IPv4 (65507) and IPv6 (65527) max UDP payloads
)

// ErrLegacyV1PairingURI is returned when ParsePairingCode detects a legacy v1 pairing URI
// (e.g. hg://wss/...?fp=... without a v2 pk parameter).
var ErrLegacyV1PairingURI = errors.New("legacy v1 pairing URI is not supported")

// PairingInfo encodes the server-issued credentials for a HushGate v2 gateway.
// The server address (host[:port]) and outer TLS flag are configured separately
// on the client so pairing codes never need manual IP substitution.
type PairingInfo struct {
	Path      string // WebSocket path, e.g. /ws (omitted on the wire when "/ws")
	PublicKey string // 66-char base64url P-384 compressed public key
	Token     string // pre-shared bearer/PSK token
}

// FormatPairingCode encodes server-issued credentials into a compact single-token
// pairing code: "hg_" + base64url([0x01][49B P-384 pk][2B tkLen][tk][2B pathLen][path]).
// When Path is empty or "/ws", pathLen is encoded as 0 to keep the code compact.
// Returns "" if info contains an invalid public key, token, or path.
func FormatPairingCode(info PairingInfo) string {
	_, pkRaw, err := noise.ParsePublicKey(strings.TrimSpace(info.PublicKey))
	if err != nil || len(pkRaw) != noise.PublicKeySize {
		return ""
	}
	tk := strings.TrimSpace(info.Token)
	if tk == "" || len(tk) > maxPairingTokenLen || hasControlChars(tk) {
		return ""
	}
	wsPath := normalizePath(info.Path)
	if wsPath == "/ws" {
		wsPath = ""
	} else if err := validateWSPath(wsPath); err != nil {
		return ""
	}

	buf := make([]byte, 1+noise.PublicKeySize+2+len(tk)+2+len(wsPath))
	buf[0] = pairingCodeFormatVersion
	copy(buf[1:1+noise.PublicKeySize], pkRaw)
	off := 1 + noise.PublicKeySize
	binary.BigEndian.PutUint16(buf[off:off+2], uint16(len(tk)))
	off += 2
	copy(buf[off:off+len(tk)], tk)
	off += len(tk)
	binary.BigEndian.PutUint16(buf[off:off+2], uint16(len(wsPath)))
	off += 2
	copy(buf[off:], wsPath)

	return PairingCodePrefix + base64.RawURLEncoding.EncodeToString(buf)
}

// ParsePairingCode decodes and validates a pairing code ("hg_<base64url>")
// produced by hushgate-server. Embedded ASCII whitespace/newlines from wrapped
// terminal copy-paste are ignored.
func ParsePairingCode(raw string) (PairingInfo, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return PairingInfo{}, errors.New("pairing code is empty")
	}
	if isLegacyV1PairingURI(trimmed) {
		return PairingInfo{}, ErrLegacyV1PairingURI
	}

	compact := stripASCIIWhitespace(trimmed)
	if !strings.HasPrefix(compact, PairingCodePrefix) {
		return PairingInfo{}, errors.New("pairing code must start with hg_")
	}

	encoded := compact[len(PairingCodePrefix):]
	if encoded == "" {
		return PairingInfo{}, errors.New("pairing code payload is empty")
	}
	buf, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil {
		return PairingInfo{}, fmt.Errorf("invalid pairing code encoding: %w", err)
	}

	const minSize = 1 + noise.PublicKeySize + 2 + 2
	if len(buf) < minSize {
		return PairingInfo{}, errors.New("pairing code is truncated")
	}
	if buf[0] != pairingCodeFormatVersion {
		return PairingInfo{}, fmt.Errorf("unsupported pairing code version: 0x%02x", buf[0])
	}

	pkRaw := buf[1 : 1+noise.PublicKeySize]
	pkStr := base64.RawURLEncoding.EncodeToString(pkRaw)
	if _, _, err := noise.ParsePublicKey(pkStr); err != nil {
		return PairingInfo{}, fmt.Errorf("invalid public key in pairing code: %w", err)
	}

	off := 1 + noise.PublicKeySize
	tkLen := int(binary.BigEndian.Uint16(buf[off : off+2]))
	off += 2
	if tkLen == 0 || tkLen > maxPairingTokenLen || off+tkLen+2 > len(buf) {
		return PairingInfo{}, errors.New("invalid token length in pairing code")
	}
	tk := string(buf[off : off+tkLen])
	if strings.TrimSpace(tk) != tk || tk == "" || hasControlChars(tk) {
		return PairingInfo{}, errors.New("invalid token in pairing code")
	}
	off += tkLen

	pathLen := int(binary.BigEndian.Uint16(buf[off : off+2]))
	off += 2
	if pathLen > maxPairingPathLen || off+pathLen != len(buf) {
		return PairingInfo{}, errors.New("invalid path length in pairing code")
	}

	wsPath := "/ws"
	if pathLen > 0 {
		wsPath = string(buf[off : off+pathLen])
		if err := validateWSPath(wsPath); err != nil {
			return PairingInfo{}, fmt.Errorf("invalid path in pairing code: %w", err)
		}
	}

	return PairingInfo{
		Path:      wsPath,
		PublicKey: pkStr,
		Token:     tk,
	}, nil
}

// ParseGatewayAddress parses and validates a user-entered server address of the form
// host[:port][/path] (domain, IPv4, or bracketed IPv6, with optional port and optional
// reverse-proxy path override). Percent-encoded IPv6 brackets (%5B / %5D) are normalized.
// URL schemes, userinfo, queries, and fragments are rejected.
func ParseGatewayAddress(raw string) (endpoint, pathOverride string, err error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", "", errors.New("server address is empty")
	}
	if strings.ContainsAny(s, " \t\r\n") || hasControlChars(s) {
		return "", "", errors.New("server address must not contain whitespace")
	}
	if strings.Contains(s, "://") {
		return "", "", errors.New("server address must not include a URL scheme")
	}
	if strings.ContainsAny(s, "?#") {
		return "", "", errors.New("server address must not contain query or fragment")
	}
	if strings.Contains(s, "@") {
		return "", "", errors.New("server address must not contain userinfo")
	}

	auth := s
	if slashIdx := strings.IndexByte(s, '/'); slashIdx >= 0 {
		auth = s[:slashIdx]
		pathOverride = s[slashIdx:]
		if err := validateWSPath(pathOverride); err != nil {
			return "", "", fmt.Errorf("invalid path %q: %w", pathOverride, err)
		}
	}

	endpoint = normalizeIPv6Brackets(auth)
	if _, _, _, err := parseEndpoint(endpoint); err != nil {
		return "", "", fmt.Errorf("invalid endpoint %q: %w", endpoint, err)
	}
	return endpoint, pathOverride, nil
}

// ResolvePairingPath returns addrPathOverride if non-empty, otherwise the normalized pairingPath.
func ResolvePairingPath(pairingPath, addrPathOverride string) string {
	if strings.TrimSpace(addrPathOverride) != "" {
		return normalizePath(addrPathOverride)
	}
	return normalizePath(pairingPath)
}

func isLegacyV1PairingURI(s string) bool {
	lower := strings.ToLower(s)
	if !strings.HasPrefix(lower, "hg://") {
		return false
	}
	if qIdx := strings.IndexByte(s, '?'); qIdx >= 0 {
		rawQuery := s[qIdx+1:]
		if hashIdx := strings.IndexByte(rawQuery, '#'); hashIdx >= 0 {
			rawQuery = rawQuery[:hashIdx]
		}
		if q, err := url.ParseQuery(rawQuery); err == nil {
			fp := strings.TrimSpace(q.Get("fp"))
			pk := strings.TrimSpace(q.Get("pk"))
			if fp != "" && pk == "" {
				return true
			}
		}
	}
	return strings.HasPrefix(lower, "hg://wss/")
}

func stripASCIIWhitespace(s string) string {
	if !strings.ContainsAny(s, " \t\r\n") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case ' ', '\t', '\r', '\n':
			continue
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

func hasControlChars(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func validateWSPath(p string) error {
	if p == "" || !strings.HasPrefix(p, "/") {
		return errors.New("path must start with /")
	}
	if len(p) > maxPairingPathLen {
		return fmt.Errorf("path exceeds max length %d", maxPairingPathLen)
	}
	if strings.ContainsAny(p, " \t\r\n?#\\") || hasControlChars(p) {
		return errors.New("path contains invalid characters")
	}
	return nil
}

// EndpointPort returns the explicit numeric port string from endpoint, or "" if omitted/invalid.
func EndpointPort(endpoint string) string {
	_, port, _, err := parseEndpoint(strings.TrimSpace(endpoint))
	if err != nil {
		return ""
	}
	return port
}

// CanonicalKey returns a normalized deduplication key for a gateway endpoint, path, and TLS flag.
// Hostnames are lowercased (without brackets for IPv6, canonical RFC 5952 IPv6 form),
// omitted ports default to 443 when useTLS is true or 80 when false, and empty paths default to "/ws".
func CanonicalKey(endpoint, path string, useTLS bool) string {
	scheme := "ws"
	defaultPort := "80"
	if useTLS {
		scheme = "wss"
		defaultPort = "443"
	}

	ep := strings.TrimSpace(endpoint)
	var host, port string
	if h, p, isIPv6, err := parseEndpoint(ep); err == nil {
		if isIPv6 {
			if addr, parseErr := netip.ParseAddr(h); parseErr == nil {
				host = addr.String()
			} else {
				host = strings.ToLower(h)
			}
		} else {
			host = strings.TrimSuffix(strings.ToLower(h), ".")
		}
		if p != "" {
			if n, convErr := strconv.Atoi(p); convErr == nil {
				port = strconv.Itoa(n)
			} else {
				port = p
			}
		} else {
			port = defaultPort
		}
	} else {
		// Graceful fallback for unvalidated/legacy endpoint strings.
		if h, p, splitErr := net.SplitHostPort(ep); splitErr == nil {
			host = strings.ToLower(strings.Trim(h, "[]"))
			port = p
		} else {
			host = strings.ToLower(strings.Trim(ep, "[]"))
			port = defaultPort
		}
		if port == "" {
			port = defaultPort
		}
	}

	return scheme + "|" + host + "|" + port + "|" + normalizePath(path)
}

func normalizePath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return "/ws"
	}
	if !strings.HasPrefix(p, "/") {
		return "/" + p
	}
	return p
}

func normalizeIPv6Brackets(auth string) string {
	if !strings.Contains(auth, "%") {
		return auth
	}
	var b strings.Builder
	b.Grow(len(auth))
	for i := 0; i < len(auth); {
		if auth[i] == '%' && i+2 < len(auth) {
			esc := auth[i : i+3]
			if strings.EqualFold(esc, "%5B") {
				b.WriteByte('[')
				i += 3
				continue
			}
			if strings.EqualFold(esc, "%5D") {
				b.WriteByte(']')
				i += 3
				continue
			}
		}
		b.WriteByte(auth[i])
		i++
	}
	return b.String()
}

// parseEndpoint validates domain, domain:port, IPv4, IPv4:port, [IPv6], or [IPv6]:port.
// Returns unbracketed host, explicit port ("" if omitted), isIPv6, and error.
func parseEndpoint(endpoint string) (host, port string, isIPv6 bool, err error) {
	if endpoint == "" {
		return "", "", false, errors.New("empty endpoint")
	}
	if strings.HasPrefix(endpoint, "[") {
		closeIdx := strings.IndexByte(endpoint, ']')
		if closeIdx < 0 {
			return "", "", false, fmt.Errorf("missing closing bracket in %q", endpoint)
		}
		host = endpoint[1:closeIdx]
		rest := endpoint[closeIdx+1:]
		if rest != "" {
			if !strings.HasPrefix(rest, ":") {
				return "", "", false, fmt.Errorf("unexpected trailing characters in %q", endpoint)
			}
			port = rest[1:]
			if err := validatePort(port); err != nil {
				return "", "", false, err
			}
		}
		addr, parseErr := netip.ParseAddr(host)
		if parseErr != nil || !addr.Is6() || addr.Zone() != "" {
			return "", "", false, fmt.Errorf("invalid IPv6 address %q", host)
		}
		return host, port, true, nil
	}

	if strings.ContainsAny(endpoint, "[]") {
		return "", "", false, fmt.Errorf("unexpected brackets in %q", endpoint)
	}

	firstColon := strings.IndexByte(endpoint, ':')
	if firstColon >= 0 {
		if strings.LastIndexByte(endpoint, ':') != firstColon {
			return "", "", false, fmt.Errorf("unbracketed IPv6 or malformed endpoint %q", endpoint)
		}
		host = endpoint[:firstColon]
		port = endpoint[firstColon+1:]
		if err := validatePort(port); err != nil {
			return "", "", false, err
		}
	} else {
		host = endpoint
	}

	if host == "" {
		return "", "", false, errors.New("missing host")
	}
	if !isValidHost(host) {
		return "", "", false, fmt.Errorf("invalid host %q", host)
	}
	return host, port, false, nil
}

func validatePort(port string) error {
	if port == "" || port[0] == '0' {
		return fmt.Errorf("invalid port %q", port)
	}
	for i := 0; i < len(port); i++ {
		if port[i] < '0' || port[i] > '9' {
			return fmt.Errorf("invalid port %q", port)
		}
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("port %q out of range 1..65535", port)
	}
	return nil
}

func isValidHost(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Is4()
	}
	h := strings.TrimSuffix(host, ".")
	if h == "" {
		return false
	}
	labels := strings.Split(h, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
			isDigit := c >= '0' && c <= '9'
			if !isAlpha && !isDigit && c != '-' {
				return false
			}
		}
	}
	// Reject all-numeric final label (catches malformed IPv4 like "999.999.999.999" or "1.2.3").
	last := labels[len(labels)-1]
	allDigits := true
	for i := 0; i < len(last); i++ {
		if last[i] < '0' || last[i] > '9' {
			allDigits = false
			break
		}
	}
	return !allDigits
}

// WriteRequest writes a compact binary stream control header:
// [1B Version][1B Cmd][2B TargetAddrLen BE][TargetAddr bytes].
func WriteRequest(w io.Writer, cmd byte, targetAddr string) error {
	if len(targetAddr) > MaxTargetAddrLen {
		return fmt.Errorf("target address too long: %d", len(targetAddr))
	}
	buf := make([]byte, 4+len(targetAddr))
	buf[0] = Version
	buf[1] = cmd
	binary.BigEndian.PutUint16(buf[2:4], uint16(len(targetAddr)))
	copy(buf[4:], targetAddr)
	_, err := w.Write(buf)
	return err
}

// ReadRequest decodes a stream control request header.
func ReadRequest(r io.Reader) (cmd byte, targetAddr string, err error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, "", err
	}
	if hdr[0] != Version {
		return 0, "", fmt.Errorf("unsupported protocol version: 0x%02x", hdr[0])
	}
	addrLen := int(binary.BigEndian.Uint16(hdr[2:4]))
	if addrLen == 0 || addrLen > MaxTargetAddrLen {
		return 0, "", fmt.Errorf("invalid target address length: %d", addrLen)
	}
	addrBuf := make([]byte, addrLen)
	if _, err := io.ReadFull(r, addrBuf); err != nil {
		return 0, "", err
	}
	return hdr[1], string(addrBuf), nil
}

// WriteResponse writes a stream control response header:
// [1B Status][2B ExtraLen BE][Extra bytes].
func WriteResponse(w io.Writer, status byte, extra []byte) error {
	if len(extra) > MaxResponseExtra {
		extra = extra[:MaxResponseExtra]
	}
	buf := make([]byte, 3+len(extra))
	buf[0] = status
	binary.BigEndian.PutUint16(buf[1:3], uint16(len(extra)))
	copy(buf[3:], extra)
	_, err := w.Write(buf)
	return err
}

// ReadResponse decodes a stream control response header.
func ReadResponse(r io.Reader) (status byte, extra []byte, err error) {
	var hdr [3]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	extraLen := int(binary.BigEndian.Uint16(hdr[1:3]))
	if extraLen > MaxResponseExtra {
		return 0, nil, fmt.Errorf("response extra too large: %d", extraLen)
	}
	if extraLen == 0 {
		return hdr[0], nil, nil
	}
	extra = make([]byte, extraLen)
	if _, err := io.ReadFull(r, extra); err != nil {
		return 0, nil, err
	}
	return hdr[0], extra, nil
}

// WriteUDPFrame encodes a single UDP datagram into a zero-reflection binary frame:
// [4B PeerID BE][2B PayloadLen BE][Payload].
// Callers must serialize concurrent writes to w (e.g. via a mutex).
func WriteUDPFrame(w io.Writer, scratch []byte, peerID uint32, payload []byte) error {
	if len(payload) > MaxUDPDatagramSize {
		return fmt.Errorf("udp payload exceeds max size (%d > %d)", len(payload), MaxUDPDatagramSize)
	}
	total := UDPFrameHeaderSize + len(payload)
	var frame []byte
	if cap(scratch) >= total {
		frame = scratch[:total]
	} else {
		frame = make([]byte, total)
	}
	binary.BigEndian.PutUint32(frame[0:4], peerID)
	binary.BigEndian.PutUint16(frame[4:6], uint16(len(payload)))
	copy(frame[6:], payload)
	_, err := w.Write(frame)
	return err
}

// ReadUDPFrame decodes one UDP frame from r into dst and returns (peerID, payloadLen).
func ReadUDPFrame(r io.Reader, dst []byte) (peerID uint32, n int, err error) {
	var hdr [UDPFrameHeaderSize]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, 0, err
	}
	peerID = binary.BigEndian.Uint32(hdr[0:4])
	n = int(binary.BigEndian.Uint16(hdr[4:6]))
	if n > MaxUDPDatagramSize || n > len(dst) {
		return 0, 0, fmt.Errorf("udp frame payload length %d exceeds buffer (%d)", n, len(dst))
	}
	if n > 0 {
		if _, err := io.ReadFull(r, dst[:n]); err != nil {
			return 0, 0, err
		}
	}
	return peerID, n, nil
}

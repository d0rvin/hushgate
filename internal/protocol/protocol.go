package protocol

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"

	"github.com/d0rvin/hushgate/internal/cert"
)

const (
	Subprotocol = "hushgate.v1"

	Version byte = 0x01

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
	UDPFrameHeaderSize = 6 // 4-byte PeerID + 2-byte PayloadLen
	MaxUDPDatagramSize = 65527 // covers both IPv4 (65507) and IPv6 (65527) max UDP payloads
)

// PairingInfo encodes all client-side connection parameters for a WSS gateway.
type PairingInfo struct {
	Endpoint    string // host:port
	Path        string // e.g. /ws
	Fingerprint string // sha256:<64-hex>
	Token       string
}

// FormatPairingURI builds a shareable hg://wss/... pairing string.
func FormatPairingURI(info PairingInfo) string {
	path := info.Path
	if path == "" {
		path = "/ws"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	q := url.Values{}
	q.Set("fp", strings.ToLower(strings.TrimSpace(info.Fingerprint)))
	q.Set("tk", strings.TrimSpace(info.Token))
	return fmt.Sprintf("hg://wss/%s%s?%s", strings.TrimSpace(info.Endpoint), path, q.Encode())
}

// ParsePairingURI parses and validates a pairing string produced by hushgate-server.
func ParsePairingURI(raw string) (PairingInfo, error) {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil {
		return PairingInfo{}, fmt.Errorf("invalid pairing URI: %w", err)
	}
	if u.Scheme != "hg" || u.Host != "wss" {
		return PairingInfo{}, errors.New("pairing URI must start with hg://wss/")
	}

	trimmed := strings.TrimPrefix(u.Path, "/")
	if trimmed == "" {
		return PairingInfo{}, errors.New("pairing URI missing endpoint host:port")
	}
	var endpoint, wsPath string
	if idx := strings.IndexByte(trimmed, '/'); idx >= 0 {
		endpoint = trimmed[:idx]
		wsPath = trimmed[idx:]
	} else {
		endpoint = trimmed
		wsPath = "/ws"
	}
	if _, _, err := net.SplitHostPort(endpoint); err != nil {
		return PairingInfo{}, fmt.Errorf("invalid endpoint %q: %w", endpoint, err)
	}

	q := u.Query()
	fp := strings.TrimSpace(strings.ToLower(q.Get("fp")))
	if _, err := cert.ParseFingerprint(fp); err != nil {
		return PairingInfo{}, fmt.Errorf("invalid fp parameter: %w", err)
	}
	tk := strings.TrimSpace(q.Get("tk"))
	if tk == "" {
		return PairingInfo{}, errors.New("pairing URI missing tk parameter")
	}

	return PairingInfo{
		Endpoint:    endpoint,
		Path:        wsPath,
		Fingerprint: fp,
		Token:       tk,
	}, nil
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

func EncodeRTT(ms uint16) []byte {
	b := make([]byte, 2)
	binary.BigEndian.PutUint16(b, ms)
	return b
}

func DecodeRTT(b []byte) (uint16, bool) {
	if len(b) < 2 {
		return 0, false
	}
	return binary.BigEndian.Uint16(b[:2]), true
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

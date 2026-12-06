package protocol_test

import (
	"bytes"
	"strings"
	"testing"

	"github.com/d0rvin/hushgate/internal/protocol"
)

func TestPairingURIRoundTripAndValidation(t *testing.T) {
	fp := "sha256:" + strings.Repeat("a1", 32)
	cases := []protocol.PairingInfo{
		{Endpoint: "jump.corp.internal:8443", Path: "/ws", Fingerprint: fp, Token: "hgt_tok123"},
		{Endpoint: "[::1]:8443", Path: "/custom/ws", Fingerprint: fp, Token: "hgt_v6tok"},
		{Endpoint: "10.0.0.1:9000", Path: "", Fingerprint: fp, Token: "hgt_defaultpath"},
	}

	for _, tc := range cases {
		uri := protocol.FormatPairingURI(tc)
		got, err := protocol.ParsePairingURI(uri)
		if err != nil {
			t.Fatalf("ParsePairingURI(%q): %v", uri, err)
		}
		wantPath := tc.Path
		if wantPath == "" {
			wantPath = "/ws"
		}
		if got.Endpoint != tc.Endpoint || got.Path != wantPath || got.Fingerprint != fp || got.Token != tc.Token {
			t.Fatalf("mismatch: got %+v want endpoint=%q path=%q", got, tc.Endpoint, wantPath)
		}
	}

	invalid := []string{
		"",
		"https://example.com/ws",
		"hg://wss/",
		"hg://wss/no-port/ws?fp=" + fp + "&tk=abc",
		"hg://wss/1.2.3.4:8443/ws?fp=sha256:short&tk=abc",
		"hg://wss/1.2.3.4:8443/ws?fp=" + fp,
	}
	for _, raw := range invalid {
		if _, err := protocol.ParsePairingURI(raw); err == nil {
			t.Fatalf("expected ParsePairingURI(%q) to fail", raw)
		}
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
	if err := protocol.WriteResponse(&buf, protocol.StatusOK, protocol.EncodeRTT(42)); err != nil {
		t.Fatalf("WriteResponse: %v", err)
	}
	st, extra, err := protocol.ReadResponse(&buf)
	if err != nil || st != protocol.StatusOK {
		t.Fatalf("ReadResponse mismatch: st=%d err=%v", st, err)
	}
	if rtt, ok := protocol.DecodeRTT(extra); !ok || rtt != 42 {
		t.Fatalf("DecodeRTT mismatch: rtt=%d ok=%v", rtt, ok)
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
}

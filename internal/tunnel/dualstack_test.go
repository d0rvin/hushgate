package tunnel_test

import (
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/d0rvin/hushgate/internal/model"
	"github.com/d0rvin/hushgate/internal/noise"
	"github.com/d0rvin/hushgate/internal/protocol"
	"github.com/d0rvin/hushgate/internal/tunnel"
)

func requireIPv6Loopback(t *testing.T) {
	t.Helper()
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback [::1] unavailable in this environment: %v", err)
	}
	_ = ln.Close()
}

// TestIPv6PairingCodeAndGateway verifies IPv6 bracketed gateway addresses (both raw and
// percent-encoded), host-independent hg_ pairing codes, and full WS+Noise+Yamux connectivity
// over an IPv6-only gateway socket.
func TestIPv6PairingCodeAndGateway(t *testing.T) {
	requireIPv6Loopback(t)

	id, err := noise.Generate()
	if err != nil {
		t.Fatalf("noise.Generate: %v", err)
	}
	srv := tunnel.NewServer(tunnel.ServerConfig{
		ListenAddr: "[::1]:0",
		Path:       "/ws",
		Token:      id.Token,
		NoiseKey:   id.PrivateKey,
		KeepAlive:  5 * time.Second,
	})
	boundAddr, err := srv.Start()
	if err != nil {
		t.Fatalf("srv.Start on [::1]:0: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})

	code := protocol.FormatPairingCode(protocol.PairingInfo{
		Path:      "/ws",
		PublicKey: id.PublicKey,
		Token:     id.Token,
	})
	parsed, err := protocol.ParsePairingCode(code)
	if err != nil {
		t.Fatalf("ParsePairingCode(%q): %v", code, err)
	}
	endpoint, pathOv, err := protocol.ParseGatewayAddress(boundAddr.String())
	if err != nil || endpoint != boundAddr.String() || pathOv != "" {
		t.Fatalf("ParseGatewayAddress(%q): ep=%q pathOv=%q err=%v", boundAddr.String(), endpoint, pathOv, err)
	}

	// Also accept percent-encoded brackets from chat/browser copy-paste.
	encodedAddr := strings.ReplaceAll(strings.ReplaceAll(boundAddr.String(), "[", "%5B"), "]", "%5D")
	endpointEnc, _, err := protocol.ParseGatewayAddress(encodedAddr)
	if err != nil || endpointEnc != boundAddr.String() {
		t.Fatalf("ParseGatewayAddress(percent-encoded): got %q err=%v", endpointEnc, err)
	}

	// Connect client GatewaySession over IPv6 WS+Noise.
	sess, err := tunnel.NewGatewaySession(model.GatewayConfig{
		ID:        "gw-v6",
		Name:      "IPv6 GW",
		TLS:       false,
		Endpoint:  endpoint,
		Path:      protocol.ResolvePairingPath(parsed.Path, pathOv),
		PublicKey: parsed.PublicKey,
		Token:     parsed.Token,
	}, tunnel.SessionOptions{
		KeepAlive:      5 * time.Second,
		MinBackoff:     50 * time.Millisecond,
		ReconnectGrace: 3 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewGatewaySession: %v", err)
	}
	sess.Start()
	t.Cleanup(sess.Close)

	if _, err := sess.WaitSession(context.Background(), 3*time.Second); err != nil {
		t.Fatalf("WaitSession over IPv6 WSS: %v", err)
	}

	// Verify TCP probe against an IPv6 target via the IPv6 gateway.
	v6Target, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Fatalf("listen tcp6 target: %v", err)
	}
	defer func() { _ = v6Target.Close() }()
	go func() {
		for {
			c, err := v6Target.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	rtt, err := sess.ProbeTarget(context.Background(), model.ProtoTCP, v6Target.Addr().String())
	if err != nil || rtt < 1 {
		t.Fatalf("ProbeTarget over IPv6 failed: rtt=%d err=%v", rtt, err)
	}
}

// TestDualStackEndToEndAllProtocolsAndCrossStack tests the complete IPv4/IPv6 x TCP/UDP
// matrix including cross-stack forwarding (local IPv6 -> remote IPv4, local IPv4 -> remote IPv6)
// in BOTH default localhost mode (127.0.0.1 + [::1]) and AllowLAN dual-stack wildcard mode (:port).
func TestDualStackEndToEndAllProtocolsAndCrossStack(t *testing.T) {
	requireIPv6Loopback(t)

	// Start WS+Noise relay server on dual-stack ":0" (same default pattern as cmd/server --listen :8080).
	id, err := noise.Generate()
	if err != nil {
		t.Fatalf("noise.Generate: %v", err)
	}
	srv := tunnel.NewServer(tunnel.ServerConfig{
		ListenAddr: ":0",
		Path:       "/ws",
		Token:      id.Token,
		NoiseKey:   id.PrivateKey,
		KeepAlive:  5 * time.Second,
	})
	boundSrv, err := srv.Start()
	if err != nil {
		t.Fatalf("srv.Start(:0): %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})
	srvPort := boundSrv.(*net.TCPAddr).Port

	// Spin up pure IPv4 TCP+UDP echo target and pure IPv6 TCP+UDP echo target.
	v4TargetAddr := startEchoDualProtoTarget(t, "tcp4", "udp4", "127.0.0.1")
	v6TargetAddr := startEchoDualProtoTarget(t, "tcp6", "udp6", "::1")

	localPortToV4 := reserveFreeDualStackPort(t)
	localPortToV6 := reserveFreeDualStackPort(t)

	cfg := model.DefaultConfig()
	cfg.Gateways = []model.GatewayConfig{{
		ID:        "gw-ds",
		Name:      "DualStack GW",
		TLS:       false,
		Endpoint:  fmt.Sprintf("[::1]:%d", srvPort), // connect to dual-stack server via IPv6!
		Path:      "/ws",
		PublicKey: id.PublicKey,
		Token:     id.Token,
	}}
	cfg.Groups = []model.GroupConfig{{
		ID:        "grp-ds",
		Name:      "DualStack Group",
		GatewayID: "gw-ds",
		Enabled:   true,
		Rules: []model.RuleConfig{
			{
				ID: "r-to-v4", Name: "To IPv4 Target", Proto: model.ProtoBoth,
				LocalHost: "127.0.0.1", LocalPort: localPortToV4, RemoteAddr: v4TargetAddr, Enabled: true,
			},
			{
				ID: "r-to-v6", Name: "To IPv6 Target", Proto: model.ProtoBoth,
				LocalHost: "127.0.0.1", LocalPort: localPortToV6, RemoteAddr: v6TargetAddr, Enabled: true,
			},
		},
	}}

	eng := tunnel.NewEngine(cfg, nil)
	eng.Start()
	defer eng.Stop()

	waitEngineRulesListening(t, eng, "r-to-v4", "r-to-v6")

	verifyFullMatrix := func(modeLabel string) {
		t.Helper()
		// Rule 1 -> Remote IPv4 target: reach via BOTH local IPv4 and local IPv6 (TCP & UDP)
		verifyTCPEcho(t, "tcp4", fmt.Sprintf("127.0.0.1:%d", localPortToV4), modeLabel+"-4to4-tcp")
		verifyTCPEcho(t, "tcp6", fmt.Sprintf("[::1]:%d", localPortToV4), modeLabel+"-6to4-tcp")
		verifyUDPEcho(t, "udp4", fmt.Sprintf("127.0.0.1:%d", localPortToV4), modeLabel+"-4to4-udp")
		verifyUDPEcho(t, "udp6", fmt.Sprintf("[::1]:%d", localPortToV4), modeLabel+"-6to4-udp")

		// Rule 2 -> Remote IPv6 target: reach via BOTH local IPv4 and local IPv6 (TCP & UDP)
		verifyTCPEcho(t, "tcp4", fmt.Sprintf("127.0.0.1:%d", localPortToV6), modeLabel+"-4to6-tcp")
		verifyTCPEcho(t, "tcp6", fmt.Sprintf("[::1]:%d", localPortToV6), modeLabel+"-6to6-tcp")
		verifyUDPEcho(t, "udp4", fmt.Sprintf("127.0.0.1:%d", localPortToV6), modeLabel+"-4to6-udp")
		verifyUDPEcho(t, "udp6", fmt.Sprintf("[::1]:%d", localPortToV6), modeLabel+"-6to6-udp")
	}

	// Phase 1: Default localhost mode (dual-stack 127.0.0.1 + [::1]).
	verifyFullMatrix("localhost")

	// Phase 2: Live switch to AllowLAN=true (dual-stack wildcard :port accepting both IPv4 & IPv6).
	if err := eng.SetAllowLAN(true); err != nil {
		t.Fatalf("SetAllowLAN(true): %v", err)
	}
	waitEngineRulesListening(t, eng, "r-to-v4", "r-to-v6")
	verifyFullMatrix("allow-lan")

	// Phase 3: Live switch back to AllowLAN=false.
	if err := eng.SetAllowLAN(false); err != nil {
		t.Fatalf("SetAllowLAN(false): %v", err)
	}
	waitEngineRulesListening(t, eng, "r-to-v4", "r-to-v6")
	verifyFullMatrix("localhost-restored")
}

// TestDualStackHostnameFallbackAndIPv6ACL verifies that when a dual-stack hostname (like
// "localhost") resolves to both ::1 and 127.0.0.1, the server automatically falls back across
// families if the target service only listens on IPv4 or only listens on IPv6. Also tests
// IPv6 CIDR allowlist enforcement and IPv6 Zone preservation on UDP addresses.
func TestDualStackHostnameFallbackAndIPv6ACL(t *testing.T) {
	requireIPv6Loopback(t)

	_, id, srvAddr := startTestServer(t, "")
	sess := startConnectedGateway(t, srvAddr, id)

	// 1. Target listens ONLY on IPv4 127.0.0.1, but rule targets dual-stack hostname "localhost:<port>".
	v4Only, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp4: %v", err)
	}
	defer func() { _ = v4Only.Close() }()
	go echoTCPAcceptLoop(v4Only)
	v4Port := v4Only.Addr().(*net.TCPAddr).Port

	ln1, err := tunnel.StartTCPListener("127.0.0.1:0", fmt.Sprintf("localhost:%d", v4Port), sess)
	if err != nil {
		t.Fatalf("StartTCPListener localhost->v4: %v", err)
	}
	defer func() { _ = ln1.Close() }()
	verifyTCPEcho(t, "tcp4", ln1.Addr(), "hostname-fallback-v4")
	if _, err := sess.ProbeTarget(context.Background(), model.ProtoTCP, fmt.Sprintf("localhost:%d", v4Port)); err != nil {
		t.Fatalf("ProbeTarget localhost->v4-only failed: %v", err)
	}

	// 2. Target listens ONLY on IPv6 [::1], and rule targets dual-stack hostname "localhost:<port>".
	v6Only, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Fatalf("listen tcp6: %v", err)
	}
	defer func() { _ = v6Only.Close() }()
	go echoTCPAcceptLoop(v6Only)
	v6Port := v6Only.Addr().(*net.TCPAddr).Port

	ln2, err := tunnel.StartTCPListener("[::1]:0", fmt.Sprintf("localhost:%d", v6Port), sess)
	if err != nil {
		t.Fatalf("StartTCPListener localhost->v6: %v", err)
	}
	defer func() { _ = ln2.Close() }()
	verifyTCPEcho(t, "tcp6", ln2.Addr(), "hostname-fallback-v6")
	if _, err := sess.ProbeTarget(context.Background(), model.ProtoTCP, fmt.Sprintf("localhost:%d", v6Port)); err != nil {
		t.Fatalf("ProbeTarget localhost->v6-only failed: %v", err)
	}

	// 3. IPv6 CIDR allowlist: allow ::1/128 only -> [::1] succeeds, 127.0.0.1 denied.
	_, idACL, srvACLAddr := startTestServer(t, "::1/128")
	sessACL := startConnectedGateway(t, srvACLAddr, idACL)
	if _, err := sessACL.ProbeTarget(context.Background(), model.ProtoTCP, v6Only.Addr().String()); err != nil {
		t.Fatalf("IPv6 target should be allowed by ::1/128: %v", err)
	}
	if _, err := sessACL.ProbeTarget(context.Background(), model.ProtoTCP, v4Only.Addr().String()); err == nil {
		t.Fatalf("IPv4 target should be denied by ::1/128 allowlist")
	}

	// 4. Verify IPv6 link-local Zone is preserved in UDP resolution.
	al, err := tunnel.ParseCIDRAllowlist("fe80::/10")
	if err != nil {
		t.Fatalf("ParseCIDRAllowlist(fe80::/10): %v", err)
	}
	_, udpAddr, denied, err := al.ResolveAndCheck(context.Background(), "udp", "[fe80::1%eth0]:5353")
	if err != nil || denied {
		t.Fatalf("ResolveAndCheck link-local with zone failed: denied=%v err=%v", denied, err)
	}
	if udpAddr == nil || udpAddr.Zone != "eth0" || udpAddr.Port != 5353 {
		t.Fatalf("expected IPv6 Zone 'eth0' and Port 5353 preserved, got %+v", udpAddr)
	}
}

func startEchoDualProtoTarget(t *testing.T, tcpNet, udpNet, ipStr string) string {
	t.Helper()
	for attempt := 0; attempt < 20; attempt++ {
		tcpLn, err := net.Listen(tcpNet, net.JoinHostPort(ipStr, "0"))
		if err != nil {
			t.Fatalf("listen %s %s: %v", tcpNet, ipStr, err)
		}
		port := tcpLn.Addr().(*net.TCPAddr).Port
		udpConn, err := net.ListenUDP(udpNet, &net.UDPAddr{IP: net.ParseIP(ipStr), Port: port})
		if err != nil {
			_ = tcpLn.Close()
			continue
		}
		t.Cleanup(func() {
			_ = tcpLn.Close()
			_ = udpConn.Close()
		})
		go echoTCPAcceptLoop(tcpLn)
		go func() {
			buf := make([]byte, 4096)
			for {
				n, addr, err := udpConn.ReadFromUDPAddrPort(buf)
				if err != nil {
					return
				}
				_, _ = udpConn.WriteToUDPAddrPort(buf[:n], addr)
			}
		}()
		return net.JoinHostPort(ipStr, fmt.Sprintf("%d", port))
	}
	t.Fatalf("failed to bind matching TCP+UDP target port on %s", ipStr)
	return ""
}

func echoTCPAcceptLoop(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func(conn net.Conn) {
			defer func() { _ = conn.Close() }()
			_, _ = io.Copy(conn, conn)
		}(c)
	}
}

func reserveFreeDualStackPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatalf("reserve free port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func waitEngineRulesListening(t *testing.T, eng *tunnel.Engine, ruleIDs ...string) {
	t.Helper()
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		snap := eng.Snapshot()
		if snap.Health == model.HealthActive {
			allUp := true
			for _, id := range ruleIDs {
				if !snap.Rules[id].Listening {
					allUp = false
					break
				}
			}
			if allUp {
				return
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("engine rules %v did not enter Listening state: %+v", ruleIDs, eng.Snapshot().Rules)
}

func verifyTCPEcho(t *testing.T, network, addr, payload string) {
	t.Helper()
	c, err := net.DialTimeout(network, addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial %s %s (%s): %v", network, addr, payload, err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write([]byte(payload)); err != nil {
		t.Fatalf("write %s %s: %v", network, addr, err)
	}
	_ = c.(*net.TCPConn).CloseWrite()
	got, err := io.ReadAll(c)
	if err != nil || string(got) != payload {
		t.Fatalf("TCP echo %s %s mismatch: got %q want %q err=%v", network, addr, string(got), payload, err)
	}
}

func verifyUDPEcho(t *testing.T, network, addr, payload string) {
	t.Helper()
	c, err := net.DialTimeout(network, addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial %s %s (%s): %v", network, addr, payload, err)
	}
	defer func() { _ = c.Close() }()
	if _, err := c.Write([]byte(payload)); err != nil {
		t.Fatalf("write %s %s: %v", network, addr, err)
	}
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 512)
	n, err := c.Read(buf)
	if err != nil || string(buf[:n]) != payload {
		t.Fatalf("UDP echo %s %s mismatch: got %q want %q err=%v", network, addr, string(buf[:n]), payload, err)
	}
}

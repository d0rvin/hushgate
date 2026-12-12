package tunnel_test

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/d0rvin/hushgate/internal/model"
	"github.com/d0rvin/hushgate/internal/noise"
	"github.com/d0rvin/hushgate/internal/protocol"
	"github.com/d0rvin/hushgate/internal/tunnel"
)

func TestNoisePersistenceAndPairingCode(t *testing.T) {
	dir := t.TempDir()
	id1, err := noise.LoadOrGenerate(dir, false)
	if err != nil {
		t.Fatalf("first LoadOrGenerate: %v", err)
	}
	id2, err := noise.LoadOrGenerate(dir, false)
	if err != nil {
		t.Fatalf("second LoadOrGenerate: %v", err)
	}
	if id1.PublicKey != id2.PublicKey || id1.Token != id2.Token {
		t.Fatalf("credentials changed across restart: %+v vs %+v", id1, id2)
	}

	code := protocol.FormatPairingCode(protocol.PairingInfo{
		Path:      "/ws",
		PublicKey: id1.PublicKey,
		Token:     id1.Token,
	})
	parsed, err := protocol.ParsePairingCode(code)
	if err != nil {
		t.Fatalf("ParsePairingCode failed: %v", err)
	}
	if parsed.Path != "/ws" || parsed.PublicKey != id1.PublicKey || parsed.Token != id1.Token {
		t.Fatalf("parsed mismatch: %+v", parsed)
	}

	id3, err := noise.LoadOrGenerate(dir, true)
	if err != nil {
		t.Fatalf("rotate LoadOrGenerate: %v", err)
	}
	if id3.PublicKey == id1.PublicKey || id3.Token == id1.Token {
		t.Fatalf("rotate did not change credentials")
	}
}

func startTestServer(t *testing.T, allowCIDR string) (*tunnel.Server, *noise.Identity, string) {
	t.Helper()
	id, err := noise.Generate()
	if err != nil {
		t.Fatalf("noise.Generate: %v", err)
	}
	al, err := tunnel.ParseCIDRAllowlist(allowCIDR)
	if err != nil {
		t.Fatalf("ParseCIDRAllowlist: %v", err)
	}
	srv := tunnel.NewServer(tunnel.ServerConfig{
		ListenAddr: "127.0.0.1:0",
		Path:       "/ws",
		Token:      id.Token,
		NoiseKey:   id.PrivateKey,
		Allowlist:  al,
		KeepAlive:  2 * time.Second,
	})
	addr, err := srv.Start()
	if err != nil {
		t.Fatalf("srv.Start: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})
	return srv, id, addr.String()
}

func startConnectedGateway(t *testing.T, endpoint string, id *noise.Identity) *tunnel.GatewaySession {
	t.Helper()
	gw := model.GatewayConfig{
		ID:        "gw-test",
		Name:      "Test Gateway",
		TLS:       false,
		Endpoint:  endpoint,
		Path:      "/ws",
		PublicKey: id.PublicKey,
		Token:     id.Token,
	}
	sess, err := tunnel.NewGatewaySession(gw, tunnel.SessionOptions{
		KeepAlive:      2 * time.Second,
		MinBackoff:     50 * time.Millisecond,
		MaxBackoff:     200 * time.Millisecond,
		ReconnectGrace: 3 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewGatewaySession: %v", err)
	}
	sess.Start()
	t.Cleanup(sess.Close)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, err := sess.WaitSession(ctx, 3*time.Second); err != nil {
		t.Fatalf("gateway failed to connect: %v", err)
	}
	return sess
}

func TestTCPForwardingHalfCloseAndProbe(t *testing.T) {
	_, id, srvAddr := startTestServer(t, "")
	sess := startConnectedGateway(t, srvAddr, id)

	// Target TCP server: reads until client CloseWrite EOF, then sends response + closes.
	targetLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen target tcp: %v", err)
	}
	defer func() { _ = targetLn.Close() }()

	go func() {
		for {
			c, err := targetLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				req, err := io.ReadAll(conn)
				if err != nil {
					return
				}
				_, _ = conn.Write(append([]byte("ECHO:"), req...))
			}(c)
		}
	}()

	tcpLn, err := tunnel.StartTCPListener("127.0.0.1:0", targetLn.Addr().String(), sess)
	if err != nil {
		t.Fatalf("StartTCPListener: %v", err)
	}
	defer func() { _ = tcpLn.Close() }()

	// Send 128 KiB payload, trigger TCP half-close (CloseWrite), verify complete response.
	payload := bytes.Repeat([]byte("doris-query-row-0123456789\n"), 5000)
	c, err := net.DialTimeout("tcp", tcpLn.Addr(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial local tcp listener: %v", err)
	}
	defer func() { _ = c.Close() }()

	if _, err := c.Write(payload); err != nil {
		t.Fatalf("write payload: %v", err)
	}
	if err := c.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}
	resp, err := io.ReadAll(c)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	want := append([]byte("ECHO:"), payload...)
	if !bytes.Equal(resp, want) {
		t.Fatalf("half-close echo mismatch: got %d bytes, want %d bytes", len(resp), len(want))
	}

	// Probe live target -> OK
	rtt, err := sess.ProbeTarget(context.Background(), model.ProtoTCP, targetLn.Addr().String())
	if err != nil || rtt < 1 {
		t.Fatalf("expected live TCP probe to succeed, got rtt=%d err=%v", rtt, err)
	}

	// Probe closed port -> error
	deadLn, _ := net.Listen("tcp", "127.0.0.1:0")
	deadAddr := deadLn.Addr().String()
	_ = deadLn.Close()
	if _, err := sess.ProbeTarget(context.Background(), model.ProtoTCP, deadAddr); err == nil {
		t.Fatalf("expected dead TCP probe to fail")
	}
}

func TestUDPConcurrentNATIsolationAndLargeDatagrams(t *testing.T) {
	_, id, srvAddr := startTestServer(t, "")
	sess := startConnectedGateway(t, srvAddr, id)

	// Remote UDP echo server records observed source ports and echoes "SRC=<port>|<payload>".
	remoteUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("listen remote udp: %v", err)
	}
	defer func() { _ = remoteUDP.Close() }()

	var seenMu sync.Mutex
	seenSrcPorts := map[int]struct{}{}
	go func() {
		buf := make([]byte, 16384)
		for {
			n, addr, err := remoteUDP.ReadFromUDP(buf)
			if err != nil {
				return
			}
			seenMu.Lock()
			seenSrcPorts[addr.Port] = struct{}{}
			seenMu.Unlock()
			reply := append([]byte(fmt.Sprintf("P=%d|", addr.Port)), buf[:n]...)
			_, _ = remoteUDP.WriteToUDP(reply, addr)
		}
	}()

	udpLn, err := tunnel.StartUDPListener("127.0.0.1:0", remoteUDP.LocalAddr().String(), sess, tunnel.UDPOptions{
		MaxSessions: 64,
		IdleTimeout: 10 * time.Second,
		SweepPeriod: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("StartUDPListener: %v", err)
	}
	defer func() { _ = udpLn.Close() }()

	// Spawn 10 concurrent UDP clients sending multiple datagrams each (including 4KB payloads).
	const numClients = 10
	const msgsPerClient = 5
	var wg sync.WaitGroup
	errCh := make(chan error, numClients)

	for i := 0; i < numClients; i++ {
		wg.Add(1)
		go func(clientIdx int) {
			defer wg.Done()
			c, err := net.Dial("udp", udpLn.Addr())
			if err != nil {
				errCh <- fmt.Errorf("client %d dial: %w", clientIdx, err)
				return
			}
			defer func() { _ = c.Close() }()

			buf := make([]byte, 16384)
			for m := 0; m < msgsPerClient; m++ {
				tag := fmt.Sprintf("client-%d-msg-%d:", clientIdx, m)
				body := tag + strings.Repeat("X", 4096)
				if _, err := c.Write([]byte(body)); err != nil {
					errCh <- fmt.Errorf("client %d write: %w", clientIdx, err)
					return
				}
				_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
				n, err := c.Read(buf)
				if err != nil {
					errCh <- fmt.Errorf("client %d read msg %d: %w", clientIdx, m, err)
					return
				}
				got := string(buf[:n])
				if !strings.HasSuffix(got, body) {
					errCh <- fmt.Errorf("client %d payload corruption (len %d)", clientIdx, n)
					return
				}
			}
		}(i)
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	// Confirm true NAT isolation: server opened distinct outbound UDP ports per client.
	seenMu.Lock()
	uniquePorts := len(seenSrcPorts)
	seenMu.Unlock()
	if uniquePorts != numClients {
		t.Fatalf("expected %d isolated outbound UDP sockets, observed %d", numClients, uniquePorts)
	}

	// Probe UDP target -> OK
	if rtt, err := sess.ProbeTarget(context.Background(), model.ProtoUDP, remoteUDP.LocalAddr().String()); err != nil || rtt < 1 {
		t.Fatalf("expected UDP probe to succeed, got rtt=%d err=%v", rtt, err)
	}
}

func TestSleepWakeReconnectAndSeamlessRecovery(t *testing.T) {
	_, id, srvAddr := startTestServer(t, "")
	sess := startConnectedGateway(t, srvAddr, id)

	// Start both a TCP and a UDP echo backend.
	tcpTarget, _ := net.Listen("tcp", "127.0.0.1:0")
	defer func() { _ = tcpTarget.Close() }()
	go func() {
		for {
			c, err := tcpTarget.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	udpTarget, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	defer func() { _ = udpTarget.Close() }()
	go func() {
		b := make([]byte, 2048)
		for {
			n, a, err := udpTarget.ReadFromUDP(b)
			if err != nil {
				return
			}
			_, _ = udpTarget.WriteToUDP(b[:n], a)
		}
	}()

	tcpLn, err := tunnel.StartTCPListener("127.0.0.1:0", tcpTarget.Addr().String(), sess)
	if err != nil {
		t.Fatalf("StartTCPListener: %v", err)
	}
	defer func() { _ = tcpLn.Close() }()

	udpLn, err := tunnel.StartUDPListener("127.0.0.1:0", udpTarget.LocalAddr().String(), sess, tunnel.UDPOptions{})
	if err != nil {
		t.Fatalf("StartUDPListener: %v", err)
	}
	defer func() { _ = udpLn.Close() }()

	// Warm up UDP stream before sleep/wake.
	uc, _ := net.Dial("udp", udpLn.Addr())
	defer func() { _ = uc.Close() }()
	_, _ = uc.Write([]byte("before-sleep"))
	_ = uc.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 64)
	n, err := uc.Read(buf)
	if err != nil || string(buf[:n]) != "before-sleep" {
		t.Fatalf("pre-sleep UDP failed: %v", err)
	}

	// Simulate OS sleep/wake forcing teardown + reconnect.
	sess.TriggerReconnect("unit-test sleep/wake")
	time.Sleep(150 * time.Millisecond)

	// Verify TCP works seamlessly through the same local listener without rebinding.
	tc, err := net.DialTimeout("tcp", tcpLn.Addr(), 3*time.Second)
	if err != nil {
		t.Fatalf("post-wake TCP dial: %v", err)
	}
	_, _ = tc.Write([]byte("after-wake-tcp"))
	_ = tc.(*net.TCPConn).CloseWrite()
	out, err := io.ReadAll(tc)
	_ = tc.Close()
	if err != nil || string(out) != "after-wake-tcp" {
		t.Fatalf("post-wake TCP echo mismatch: got %q err=%v", string(out), err)
	}

	// Verify UDP seamlessly reopens a fresh Yamux UDP stream on the SAME local UDP socket.
	var udpRecovered bool
	for attempt := 0; attempt < 5; attempt++ {
		_, _ = uc.Write([]byte("after-wake-udp"))
		_ = uc.SetReadDeadline(time.Now().Add(600 * time.Millisecond))
		n, err = uc.Read(buf)
		if err == nil && string(buf[:n]) == "after-wake-udp" {
			udpRecovered = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !udpRecovered {
		t.Fatalf("UDP listener did not recover after sleep/wake reconnect")
	}
}

func TestNoiseAuthAndCIDRAllowlistSecurity(t *testing.T) {
	// 1. PublicKey mismatch must fail Noise handshake.
	_, id, srvAddr := startTestServer(t, "10.0.0.0/8")
	wrongID, err := noise.Generate()
	if err != nil {
		t.Fatalf("noise.Generate wrongID: %v", err)
	}
	badSess, err := tunnel.NewGatewaySession(model.GatewayConfig{
		ID:        "bad-pk",
		Name:      "Bad PK",
		TLS:       false,
		Endpoint:  srvAddr,
		Path:      "/ws",
		PublicKey: wrongID.PublicKey,
		Token:     id.Token,
	}, tunnel.SessionOptions{
		HandshakeTimeout: 1 * time.Second,
		MinBackoff:       100 * time.Millisecond,
		ReconnectGrace:   400 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewGatewaySession bad pk: %v", err)
	}
	badSess.Start()
	defer badSess.Close()

	time.Sleep(300 * time.Millisecond)
	if st := badSess.Status(); st.State == model.GatewayConnected {
		t.Fatalf("expected mismatched public key to be rejected, got connected")
	}

	// 2. Valid Noise public key + token, but target 127.0.0.1 is outside --allow-cidr 10.0.0.0/8 -> must be denied!
	goodSess := startConnectedGateway(t, srvAddr, id)
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer func() { _ = ln.Close() }()
	if _, err := goodSess.OpenTCP(context.Background(), ln.Addr().String()); err == nil || !strings.Contains(err.Error(), "denied") {
		t.Fatalf("expected ACL denial for 127.0.0.1 under 10.0.0.0/8 allowlist, got err=%v", err)
	}
}

func TestServerValidationStealthAndLegacyGateway(t *testing.T) {
	id, err := noise.Generate()
	if err != nil {
		t.Fatalf("noise.Generate: %v", err)
	}

	// Server.Start must reject missing NoiseKey, non-P-384 NoiseKey, or empty Token.
	if _, err := tunnel.NewServer(tunnel.ServerConfig{ListenAddr: "127.0.0.1:0", Token: id.Token}).Start(); err == nil {
		t.Fatalf("expected Start to fail with nil NoiseKey")
	}
	p256Key, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("P256 GenerateKey: %v", err)
	}
	if _, err := tunnel.NewServer(tunnel.ServerConfig{ListenAddr: "127.0.0.1:0", NoiseKey: p256Key, Token: id.Token}).Start(); err == nil {
		t.Fatalf("expected Start to fail with non-P-384 NoiseKey")
	}
	if _, err := tunnel.NewServer(tunnel.ServerConfig{ListenAddr: "127.0.0.1:0", NoiseKey: id.PrivateKey, Token: "   "}).Start(); err == nil {
		t.Fatalf("expected Start to fail with empty Token")
	}

	// Legacy v1 gateway (empty PublicKey) must fail with ErrLegacyV1Gateway.
	if _, err := tunnel.NewGatewaySession(model.GatewayConfig{
		ID: "legacy", Name: "Legacy", Endpoint: "127.0.0.1:8443", Path: "/ws", Token: id.Token,
	}, tunnel.SessionOptions{}); !errors.Is(err, tunnel.ErrLegacyV1Gateway) {
		t.Fatalf("expected ErrLegacyV1Gateway, got %v", err)
	}

	// Stealth HTTP 404 checks + semaphore release verification (MaxConcurrentHandshakes=1 allows >=2 live sessions).
	srv := tunnel.NewServer(tunnel.ServerConfig{
		ListenAddr:              "127.0.0.1:0",
		Path:                    "/ws-secret",
		Token:                   id.Token,
		NoiseKey:                id.PrivateKey,
		KeepAlive:               2 * time.Second,
		MaxConcurrentHandshakes: 1,
	})
	addr, err := srv.Start()
	if err != nil {
		t.Fatalf("srv.Start: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := srv.Shutdown(ctx); err != nil {
			t.Errorf("srv.Shutdown: %v", err)
		}
	})

	baseURL := "http://" + addr.String()
	tr := &http.Transport{DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	httpClient := &http.Client{Timeout: 2 * time.Second, Transport: tr}
	stealthCases := []struct {
		name    string
		path    string
		headers map[string]string
	}{
		{name: "plain GET on ws path", path: "/ws-secret"},
		{name: "wrong path", path: "/other", headers: map[string]string{
			"Upgrade": "websocket", "Connection": "Upgrade", "Sec-WebSocket-Protocol": protocol.Subprotocol,
		}},
		{name: "missing subprotocol", path: "/ws-secret", headers: map[string]string{
			"Upgrade": "websocket", "Connection": "Upgrade",
		}},
		{name: "v1 subprotocol", path: "/ws-secret", headers: map[string]string{
			"Upgrade": "websocket", "Connection": "Upgrade", "Sec-WebSocket-Protocol": "hushgate.v1",
		}},
		{name: "missing upgrade header", path: "/ws-secret", headers: map[string]string{
			"Connection": "Upgrade", "Sec-WebSocket-Protocol": protocol.Subprotocol,
		}},
		{name: "missing Sec-WebSocket-Key and Version", path: "/ws-secret", headers: map[string]string{
			"Upgrade": "websocket", "Connection": "Upgrade", "Sec-WebSocket-Protocol": protocol.Subprotocol,
		}},
		{name: "missing Sec-WebSocket-Key only", path: "/ws-secret", headers: map[string]string{
			"Upgrade": "websocket", "Connection": "Upgrade", "Sec-WebSocket-Protocol": protocol.Subprotocol,
			"Sec-WebSocket-Version": "13",
		}},
		{name: "invalid Sec-WebSocket-Key length", path: "/ws-secret", headers: map[string]string{
			"Upgrade": "websocket", "Connection": "Upgrade", "Sec-WebSocket-Protocol": protocol.Subprotocol,
			"Sec-WebSocket-Version": "13", "Sec-WebSocket-Key": "dG9vLXNob3J0",
		}},
		{name: "wrong Sec-WebSocket-Version", path: "/ws-secret", headers: map[string]string{
			"Upgrade": "websocket", "Connection": "Upgrade", "Sec-WebSocket-Protocol": protocol.Subprotocol,
			"Sec-WebSocket-Version": "8", "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==",
		}},
	}
	for _, tc := range stealthCases {
		req, _ := http.NewRequest(http.MethodGet, baseURL+tc.path, nil)
		for k, v := range tc.headers {
			req.Header.Set(k, v)
		}
		resp, err := httpClient.Do(req)
		if err != nil {
			t.Fatalf("%s: http error: %v", tc.name, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("%s: expected 404 Not Found, got %d", tc.name, resp.StatusCode)
		}
		if resp.Header.Get("Sec-WebSocket-Version") != "" || resp.Header.Get("Upgrade") != "" {
			t.Fatalf("%s: leaked WS headers on 404: %v", tc.name, resp.Header)
		}
	}

	// Verify MaxConcurrentHandshakes=1 is released right after handshake so 2 concurrent sessions connect cleanly.
	mkSess := func(gid string) *tunnel.GatewaySession {
		s, err := tunnel.NewGatewaySession(model.GatewayConfig{
			ID: gid, Name: gid, TLS: false, Endpoint: addr.String(), Path: "/ws-secret",
			PublicKey: id.PublicKey, Token: id.Token,
		}, tunnel.SessionOptions{
			KeepAlive: 2 * time.Second, MinBackoff: 50 * time.Millisecond, ReconnectGrace: 3 * time.Second,
		})
		if err != nil {
			t.Fatalf("NewGatewaySession(%s): %v", gid, err)
		}
		s.Start()
		t.Cleanup(s.Close)
		if _, err := s.WaitSession(context.Background(), 3*time.Second); err != nil {
			t.Fatalf("WaitSession(%s): %v", gid, err)
		}
		return s
	}
	_ = mkSess("gw-sem-1")
	_ = mkSess("gw-sem-2")
}

func TestServerPreAuthSemaphoreAndShutdownCancelsStalledHandshake(t *testing.T) {
	id, err := noise.Generate()
	if err != nil {
		t.Fatalf("noise.Generate: %v", err)
	}
	srv := tunnel.NewServer(tunnel.ServerConfig{
		ListenAddr:              "127.0.0.1:0",
		Path:                    "/ws",
		Token:                   id.Token,
		NoiseKey:                id.PrivateKey,
		HandshakeTimeout:        10 * time.Second,
		MaxConcurrentHandshakes: 1,
	})
	addr, err := srv.Start()
	if err != nil {
		t.Fatalf("srv.Start: %v", err)
	}

	// 1. Open one WS connection and stall before sending Noise Msg 1 -> holds the single semaphore slot.
	dialCtx, cancelDial := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancelDial()
	ws1, resp1, err := websocket.Dial(dialCtx, "ws://"+addr.String()+"/ws", &websocket.DialOptions{
		Subprotocols: []string{protocol.Subprotocol},
	})
	if resp1 != nil && resp1.Body != nil {
		_ = resp1.Body.Close()
	}
	if err != nil {
		t.Fatalf("ws1 dial: %v", err)
	}
	defer func() { _ = ws1.CloseNow() }()

	// 2. While ws1 holds the only pre-auth slot, a second WS dial MUST be rejected with 404 immediately.
	ws2, resp2, err := websocket.Dial(dialCtx, "ws://"+addr.String()+"/ws", &websocket.DialOptions{
		Subprotocols: []string{protocol.Subprotocol},
	})
	if resp2 != nil && resp2.Body != nil {
		_ = resp2.Body.Close()
	}
	if err == nil {
		_ = ws2.CloseNow()
		t.Fatalf("expected second concurrent pre-auth handshake to be rejected when semaphore is full")
	}
	if resp2 == nil || resp2.StatusCode != http.StatusNotFound {
		status := 0
		if resp2 != nil {
			status = resp2.StatusCode
		}
		t.Fatalf("expected 404 rejection when pre-auth semaphore full, got status=%d err=%v", status, err)
	}

	// 3. Server.Shutdown MUST cancel the stalled handshake promptly (far below the 10s HandshakeTimeout).
	start := time.Now()
	shutCtx, cancelShut := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancelShut()
	if err := srv.Shutdown(shutCtx); err != nil {
		t.Fatalf("srv.Shutdown: %v", err)
	}

	readCtx, cancelRead := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancelRead()
	if _, _, err := ws1.Read(readCtx); err == nil {
		t.Fatalf("expected stalled handshake WS conn to close on Server.Shutdown")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("stalled handshake teardown took too long: %v", elapsed)
	}
}

func TestInvalidMsg1ReleasesSemaphoreImmediatelyWithoutCloseHandshakeStall(t *testing.T) {
	id, err := noise.Generate()
	if err != nil {
		t.Fatalf("noise.Generate: %v", err)
	}
	srv := tunnel.NewServer(tunnel.ServerConfig{
		ListenAddr:              "127.0.0.1:0",
		Path:                    "/ws",
		Token:                   id.Token,
		NoiseKey:                id.PrivateKey,
		HandshakeTimeout:        5 * time.Second,
		MaxConcurrentHandshakes: 1,
	})
	addr, err := srv.Start()
	if err != nil {
		t.Fatalf("srv.Start: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})

	// Rogue peer completes WS Upgrade, sends invalid 2-byte Msg 1 length [0x00, 0x05],
	// and intentionally NEVER sends a WS Close frame or closes its TCP socket.
	dialCtx, cancelDial := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancelDial()
	rogueWS, rogueResp, err := websocket.Dial(dialCtx, "ws://"+addr.String()+"/ws", &websocket.DialOptions{
		Subprotocols: []string{protocol.Subprotocol},
	})
	if rogueResp != nil && rogueResp.Body != nil {
		_ = rogueResp.Body.Close()
	}
	if err != nil {
		t.Fatalf("rogue ws dial: %v", err)
	}
	defer func() { _ = rogueWS.CloseNow() }()

	start := time.Now()
	if err := rogueWS.Write(dialCtx, websocket.MessageBinary, []byte{0x00, 0x05}); err != nil {
		t.Fatalf("rogue write invalid msg1: %v", err)
	}

	// Server MUST drop rogueWS silently and release MaxConcurrentHandshakes=1 in <500ms
	// (no 5-second WebSocket close-handshake stall), allowing a legitimate client to connect.
	goodSess, err := tunnel.NewGatewaySession(model.GatewayConfig{
		ID: "gw-good", Name: "Good GW", TLS: false, Endpoint: addr.String(), Path: "/ws",
		PublicKey: id.PublicKey, Token: id.Token,
	}, tunnel.SessionOptions{
		KeepAlive:      2 * time.Second,
		MinBackoff:     20 * time.Millisecond,
		MaxBackoff:     50 * time.Millisecond,
		ReconnectGrace: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewGatewaySession: %v", err)
	}
	goodSess.Start()
	t.Cleanup(goodSess.Close)

	waitCtx, cancelWait := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancelWait()
	if _, err := goodSess.WaitSession(waitCtx, 500*time.Millisecond); err != nil {
		t.Fatalf("valid client blocked after invalid Msg1 (semaphore likely pinned by 5s WS close handshake): %v", err)
	}
	if elapsed := time.Since(start); elapsed >= 500*time.Millisecond {
		t.Fatalf("expected semaphore release + valid connect in <500ms, took %v", elapsed)
	}
}

func TestUpgradeIdleLegacyGatewayClearsStaleError(t *testing.T) {
	id, err := noise.Generate()
	if err != nil {
		t.Fatalf("noise.Generate: %v", err)
	}
	cfg := model.DefaultConfig()
	cfg.Gateways = []model.GatewayConfig{{
		ID:       "gw-legacy",
		Name:     "Legacy GW",
		Endpoint: "127.0.0.1:8443",
		Path:     "/ws",
		Token:    "old-token",
	}}
	cfg.Groups = []model.GroupConfig{{
		ID:        "grp-legacy",
		Name:      "Legacy Grp",
		GatewayID: "gw-legacy",
		Enabled:   true,
	}}

	eng := tunnel.NewEngine(cfg, nil)
	eng.Start()
	defer eng.Stop()

	// Initial reconcile records ErrLegacyV1Gateway on the legacy gateway.
	st := eng.Snapshot().Gateways["gw-legacy"]
	if st.State != model.GatewayUnreachable || !strings.Contains(st.LastError, "legacy v1") {
		t.Fatalf("expected legacy v1 unreachable error, got %+v", st)
	}

	// Pause all so gateway is idle (not started during upgrade), then upgrade to v2 pairing code.
	eng.SetPausedAll(true)
	v2Code := protocol.FormatPairingCode(protocol.PairingInfo{
		Path:      "/ws",
		PublicKey: id.PublicKey,
		Token:     id.Token,
	})
	if _, err := eng.UpdateGatewayFromPairing("gw-legacy", "Upgraded GW", "127.0.0.1:8443", v2Code, false, false); err != nil {
		t.Fatalf("UpdateGatewayFromPairing: %v", err)
	}

	after := eng.Snapshot().Gateways["gw-legacy"]
	if after.State != model.GatewayStandby || after.LastError != "" {
		t.Fatalf("expected stale legacy v1 error cleared on idle upgrade, got %+v", after)
	}
}

func TestEngineUpdateAdvancedSettingsValidationAndHotUpdate(t *testing.T) {
	cfg := model.DefaultConfig()
	cfg.Settings.Language = "en"
	cfg.Settings.AllowLAN = true

	eng := tunnel.NewEngine(cfg, nil)
	eng.Start()
	defer eng.Stop()

	// Invalid out-of-range settings must be rejected without mutating current config.
	bad := model.DefaultSettings()
	bad.HandshakeTimeoutSec = 1
	if err := eng.UpdateAdvancedSettings(bad); err == nil {
		t.Fatalf("expected out-of-range HandshakeTimeoutSec to fail")
	}
	badProbe := model.DefaultSettings()
	badProbe.ProbeIntervalSec = 5
	if err := eng.UpdateAdvancedSettings(badProbe); err == nil {
		t.Fatalf("expected ProbeIntervalSec=5 to fail (must be 0 or 10..300)")
	}

	// Valid update must apply and preserve Language & AllowLAN.
	next := model.Settings{
		Language:            "zh", // ignored by UpdateAdvancedSettings
		AllowLAN:            false,
		HandshakeTimeoutSec: 18,
		KeepAliveSec:        10,
		MaxBackoffSec:       60,
		ReconnectGraceSec:   8,
		DialTimeoutSec:      20,
		ProbeIntervalSec:    0,
		UDPIdleTimeoutSec:   90,
	}
	if err := eng.UpdateAdvancedSettings(next); err != nil {
		t.Fatalf("UpdateAdvancedSettings: %v", err)
	}

	got := eng.Snapshot().Config.Settings
	if got.Language != "en" || !got.AllowLAN {
		t.Fatalf("expected Language/AllowLAN preserved, got %+v", got)
	}
	if got.HandshakeTimeoutSec != 18 || got.KeepAliveSec != 10 || got.MaxBackoffSec != 60 ||
		got.ReconnectGraceSec != 8 || got.DialTimeoutSec != 20 || got.ProbeIntervalSec != 0 ||
		got.UDPIdleTimeoutSec != 90 {
		t.Fatalf("updated advanced settings mismatch: %+v", got)
	}
}

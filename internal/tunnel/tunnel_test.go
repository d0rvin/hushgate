package tunnel_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/d0rvin/hushgate/internal/cert"
	"github.com/d0rvin/hushgate/internal/model"
	"github.com/d0rvin/hushgate/internal/protocol"
	"github.com/d0rvin/hushgate/internal/tunnel"
)

func TestCertPersistenceAndPairingURI(t *testing.T) {
	dir := t.TempDir()
	id1, _, err := cert.LoadOrGenerate(dir, false)
	if err != nil {
		t.Fatalf("first LoadOrGenerate: %v", err)
	}
	id2, _, err := cert.LoadOrGenerate(dir, false)
	if err != nil {
		t.Fatalf("second LoadOrGenerate: %v", err)
	}
	if id1.Fingerprint != id2.Fingerprint || id1.Token != id2.Token {
		t.Fatalf("credentials changed across restart: %+v vs %+v", id1, id2)
	}

	uri := protocol.FormatPairingURI(protocol.PairingInfo{
		Endpoint:    "jump.corp.internal:8443",
		Path:        "/ws",
		Fingerprint: id1.Fingerprint,
		Token:       id1.Token,
	})
	parsed, err := protocol.ParsePairingURI(uri)
	if err != nil {
		t.Fatalf("ParsePairingURI failed: %v", err)
	}
	if parsed.Endpoint != "jump.corp.internal:8443" || parsed.Fingerprint != id1.Fingerprint || parsed.Token != id1.Token {
		t.Fatalf("parsed mismatch: %+v", parsed)
	}

	id3, _, err := cert.LoadOrGenerate(dir, true)
	if err != nil {
		t.Fatalf("rotate LoadOrGenerate: %v", err)
	}
	if id3.Fingerprint == id1.Fingerprint || id3.Token == id1.Token {
		t.Fatalf("rotate did not change credentials")
	}
}

func startTestServer(t *testing.T, allowCIDR string) (*tunnel.Server, *cert.Identity, string) {
	t.Helper()
	id, tlsCert, err := cert.Generate()
	if err != nil {
		t.Fatalf("cert.Generate: %v", err)
	}
	al, err := tunnel.ParseCIDRAllowlist(allowCIDR)
	if err != nil {
		t.Fatalf("ParseCIDRAllowlist: %v", err)
	}
	srv := tunnel.NewServer(tunnel.ServerConfig{
		ListenAddr: "127.0.0.1:0",
		Path:       "/ws",
		Token:      id.Token,
		TLSCert:    tlsCert,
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

func startConnectedGateway(t *testing.T, endpoint string, id *cert.Identity) *tunnel.GatewaySession {
	t.Helper()
	gw := model.GatewayConfig{
		ID:          "gw-test",
		Name:        "Test Gateway",
		Endpoint:    endpoint,
		Path:        "/ws",
		Fingerprint: id.Fingerprint,
		Token:       id.Token,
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
	defer targetLn.Close()

	go func() {
		for {
			c, err := targetLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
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
	defer tcpLn.Close()

	// Send 128 KiB payload, trigger TCP half-close (CloseWrite), verify complete response.
	payload := bytes.Repeat([]byte("doris-query-row-0123456789\n"), 5000)
	c, err := net.DialTimeout("tcp", tcpLn.Addr(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial local tcp listener: %v", err)
	}
	defer c.Close()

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
	defer remoteUDP.Close()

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
	defer udpLn.Close()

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
			defer c.Close()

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
	defer tcpTarget.Close()
	go func() {
		for {
			c, err := tcpTarget.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	udpTarget, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	defer udpTarget.Close()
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
	defer tcpLn.Close()

	udpLn, err := tunnel.StartUDPListener("127.0.0.1:0", udpTarget.LocalAddr().String(), sess, tunnel.UDPOptions{})
	if err != nil {
		t.Fatalf("StartUDPListener: %v", err)
	}
	defer udpLn.Close()

	// Warm up UDP stream before sleep/wake.
	uc, _ := net.Dial("udp", udpLn.Addr())
	defer uc.Close()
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

func TestCertPinningAndCIDRAllowlistSecurity(t *testing.T) {
	// 1. Fingerprint mismatch must fail TLS handshake.
	_, id, srvAddr := startTestServer(t, "10.0.0.0/8")
	badFP := "sha256:" + strings.Repeat("0", 64)
	badSess, err := tunnel.NewGatewaySession(model.GatewayConfig{
		ID:          "bad-fp",
		Name:        "Bad FP",
		Endpoint:    srvAddr,
		Path:        "/ws",
		Fingerprint: badFP,
		Token:       id.Token,
	}, tunnel.SessionOptions{
		HandshakeTimeout: 1 * time.Second,
		MinBackoff:       100 * time.Millisecond,
		ReconnectGrace:   400 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewGatewaySession bad fp: %v", err)
	}
	badSess.Start()
	defer badSess.Close()

	time.Sleep(300 * time.Millisecond)
	if st := badSess.Status(); st.State == model.GatewayConnected {
		t.Fatalf("expected tampered fingerprint to be rejected, got connected")
	}

	// 2. Valid cert + token, but target 127.0.0.1 is outside --allow-cidr 10.0.0.0/8 -> must be denied!
	goodSess := startConnectedGateway(t, srvAddr, id)
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	if _, err := goodSess.OpenTCP(context.Background(), ln.Addr().String()); err == nil || !strings.Contains(err.Error(), "denied") {
		t.Fatalf("expected ACL denial for 127.0.0.1 under 10.0.0.0/8 allowlist, got err=%v", err)
	}
}

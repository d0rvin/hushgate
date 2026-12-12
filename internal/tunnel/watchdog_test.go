package tunnel

import (
	"bytes"
	"io"
	"log"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/d0rvin/hushgate/internal/model"
	"github.com/d0rvin/hushgate/internal/noise"
)

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

func TestNotifyNetworkOrWakePreservesHealthySession(t *testing.T) {
	// Start a local TCP echo target.
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer func() { _ = echoLn.Close() }()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	// Start a HushGate relay server with captured logs to count accepted sessions.
	id, err := noise.LoadOrGenerate(t.TempDir(), false)
	if err != nil {
		t.Fatalf("noise: %v", err)
	}
	srvLogs := &syncBuffer{}
	srv := NewServer(ServerConfig{
		ListenAddr: "127.0.0.1:0",
		Path:       "/ws",
		Token:      id.Token,
		NoiseKey:   id.PrivateKey,
		KeepAlive:  5 * time.Second,
		Logger:     log.New(srvLogs, "", 0),
	})
	boundAddr, err := srv.Start()
	if err != nil {
		t.Fatalf("start server: %v", err)
	}
	defer func() { _ = srv.Shutdown(t.Context()) }()

	// Pick a free local port for the forwarding rule.
	tmpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("free port: %v", err)
	}
	localPort := tmpLn.Addr().(*net.TCPAddr).Port
	_ = tmpLn.Close()

	cfg := model.DefaultConfig()
	cfg.Gateways = []model.GatewayConfig{{
		ID:        "gw-1",
		Name:      "local-gw",
		TLS:       false,
		Endpoint:  boundAddr.String(),
		Path:      "/ws",
		PublicKey: id.PublicKey,
		Token:     id.Token,
	}}
	cfg.Groups = []model.GroupConfig{{
		ID:        "grp-1",
		Name:      "test-group",
		GatewayID: "gw-1",
		Enabled:   true,
		Rules: []model.RuleConfig{{
			ID:         "r-1",
			Name:       "echo",
			Proto:      model.ProtoTCP,
			LocalPort:  localPort,
			RemoteAddr: echoLn.Addr().String(),
			Enabled:    true,
		}},
	}}

	eng := NewEngine(cfg, nil)
	eng.Start()
	defer eng.Stop()

	// Wait for gateway to connect and local listener to bind.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		snap := eng.Snapshot()
		if snap.Gateways["gw-1"].State == model.GatewayConnected && snap.ActivePortCount == 1 {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if st := eng.Snapshot().Gateways["gw-1"].State; st != model.GatewayConnected {
		t.Fatalf("gateway never connected, state=%v", st)
	}

	// Open a long-lived forwarded TCP connection.
	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(localPort)), 3*time.Second)
	if err != nil {
		t.Fatalf("dial forwarded port: %v", err)
	}
	defer func() { _ = conn.Close() }()

	assertEcho := func(msg string) {
		t.Helper()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := conn.Write([]byte(msg)); err != nil {
			t.Fatalf("write %q failed: %v", msg, err)
		}
		buf := make([]byte, len(msg))
		if _, err := io.ReadFull(conn, buf); err != nil {
			t.Fatalf("read %q failed (connection dropped!): %v", msg, err)
		}
		if string(buf) != msg {
			t.Fatalf("echo mismatch: got %q, want %q", string(buf), msg)
		}
	}

	assertEcho("before-flap")

	// Trigger multiple spurious network/wake notifications while the tunnel is healthy.
	eng.NotifyNetworkOrWake("OS network online")
	eng.NotifyNetworkOrWake("sleep/wake detected")
	time.Sleep(300 * time.Millisecond)

	// The active TCP stream MUST survive, server MUST stay on session#1, and no spurious reconnect log is added.
	assertEcho("after-flap")
	if logs := srvLogs.String(); strings.Contains(logs, "session#2") {
		t.Fatalf("healthy session was unnecessarily reconnected! server logs:\n%s", logs)
	}
	for _, entry := range eng.Snapshot().Logs {
		if strings.Contains(entry.Message, "Network/wake change") {
			t.Fatalf("unexpected reconnect warning logged for healthy session: %q", entry.Message)
		}
	}
}

func TestProbeOrReconnectWakesBackoffImmediately(t *testing.T) {
	// Reserve an address that initially refuses connections, then later hosts the server.
	tmpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve port: %v", err)
	}
	addr := tmpLn.Addr().String()
	_ = tmpLn.Close()

	id, err := noise.LoadOrGenerate(t.TempDir(), false)
	if err != nil {
		t.Fatalf("noise: %v", err)
	}

	gwCfg := model.GatewayConfig{
		ID:        "gw-backoff",
		Name:      "backoff-gw",
		TLS:       false,
		Endpoint:  addr,
		Path:      "/ws",
		PublicKey: id.PublicKey,
		Token:     id.Token,
	}
	sess, err := NewGatewaySession(gwCfg, SessionOptions{
		KeepAlive:        5 * time.Second,
		HandshakeTimeout: 2 * time.Second,
		MinBackoff:       10 * time.Second, // long backoff so wake-up speed is unmistakable
		MaxBackoff:       15 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewGatewaySession: %v", err)
	}
	sess.Start()
	defer sess.Close()

	// Wait until the initial dial fails and session enters unreachable/backoff state.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && sess.Status().State != model.GatewayUnreachable {
		time.Sleep(20 * time.Millisecond)
	}
	if st := sess.Status().State; st != model.GatewayUnreachable {
		t.Fatalf("expected GatewayUnreachable, got %v", st)
	}

	// Now bring the server online on that address.
	srv := NewServer(ServerConfig{
		ListenAddr: addr,
		Path:       "/ws",
		Token:      id.Token,
		NoiseKey:   id.PrivateKey,
		KeepAlive:  5 * time.Second,
	})
	if _, err := srv.Start(); err != nil {
		t.Fatalf("start server: %v", err)
	}
	defer func() { _ = srv.Shutdown(t.Context()) }()

	start := time.Now()
	if !sess.ProbeOrReconnect("OS network online", 500*time.Millisecond) {
		t.Fatalf("expected ProbeOrReconnect to return true when disconnected")
	}

	// Must reconnect well before the 10s backoff timer.
	waitDeadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(waitDeadline) && sess.Status().State != model.GatewayConnected {
		time.Sleep(20 * time.Millisecond)
	}
	if st := sess.Status().State; st != model.GatewayConnected {
		t.Fatalf("gateway did not wake from backoff in time, state=%v", st)
	}
	if elapsed := time.Since(start); elapsed > 2500*time.Millisecond {
		t.Fatalf("wake-up took too long (%v); backoff may not have been interrupted", elapsed)
	}
}

func TestProbeOrReconnectTearsDownBlackholedSession(t *testing.T) {
	id, err := noise.LoadOrGenerate(t.TempDir(), false)
	if err != nil {
		t.Fatalf("noise: %v", err)
	}
	srvLogs := &syncBuffer{}
	srv := NewServer(ServerConfig{
		ListenAddr: "127.0.0.1:0",
		Path:       "/ws",
		Token:      id.Token,
		NoiseKey:   id.PrivateKey,
		KeepAlive:  30 * time.Second, // long keepalive so only ProbeOrReconnect detects the blackhole
		Logger:     log.New(srvLogs, "", 0),
	})
	srvAddr, err := srv.Start()
	if err != nil {
		t.Fatalf("start server: %v", err)
	}
	defer func() { _ = srv.Shutdown(t.Context()) }()

	// Transparent TCP proxy that can blackhole the first connection (simulating a half-open socket after sleep).
	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("proxy listen: %v", err)
	}
	defer func() { _ = proxyLn.Close() }()

	var connNum atomic.Int32
	blackholeFirst := make(chan struct{})
	releaseFirst := make(chan struct{})
	defer close(releaseFirst)

	go func() {
		for {
			c, err := proxyLn.Accept()
			if err != nil {
				return
			}
			n := connNum.Add(1)
			go func(client net.Conn, id int32) {
				defer func() { _ = client.Close() }()
				upstream, err := net.DialTimeout("tcp", srvAddr.String(), 3*time.Second)
				if err != nil {
					return
				}
				defer func() { _ = upstream.Close() }()

				copyWithBlackhole := func(dst, src net.Conn) {
					buf := make([]byte, 4096)
					for {
						nr, rerr := src.Read(buf)
						if nr > 0 {
							if id == 1 {
								select {
								case <-blackholeFirst:
									// Silently stall the first connection without sending FIN/RST.
									<-releaseFirst
									return
								default:
								}
							}
							if _, werr := dst.Write(buf[:nr]); werr != nil {
								return
							}
						}
						if rerr != nil {
							return
						}
					}
				}

				var wg sync.WaitGroup
				wg.Add(2)
				go func() { defer wg.Done(); copyWithBlackhole(upstream, client) }()
				go func() { defer wg.Done(); copyWithBlackhole(client, upstream) }()
				wg.Wait()
			}(c, n)
		}
	}()

	gwCfg := model.GatewayConfig{
		ID:        "gw-bh",
		Name:      "blackhole-gw",
		TLS:       false,
		Endpoint:  proxyLn.Addr().String(),
		Path:      "/ws",
		PublicKey: id.PublicKey,
		Token:     id.Token,
	}
	sess, err := NewGatewaySession(gwCfg, SessionOptions{
		KeepAlive:        30 * time.Second,
		HandshakeTimeout: 3 * time.Second,
		MinBackoff:       100 * time.Millisecond,
		MaxBackoff:       1 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewGatewaySession: %v", err)
	}
	sess.Start()
	defer sess.Close()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && sess.Status().State != model.GatewayConnected {
		time.Sleep(20 * time.Millisecond)
	}
	if st := sess.Status().State; st != model.GatewayConnected {
		t.Fatalf("gateway never connected, state=%v", st)
	}

	// Sanity check: while healthy, ProbeOrReconnect must return false and keep conn#1.
	if sess.ProbeOrReconnect("healthy-check", 500*time.Millisecond) {
		t.Fatalf("expected healthy session not to reconnect")
	}
	if got := connNum.Load(); got != 1 {
		t.Fatalf("expected 1 proxy connection while healthy, got %d", got)
	}

	// Now blackhole conn#1 (half-open socket) and invoke ProbeOrReconnect with a short timeout.
	close(blackholeFirst)
	start := time.Now()
	if !sess.ProbeOrReconnect("sleep/wake detected", 300*time.Millisecond) {
		t.Fatalf("expected ProbeOrReconnect to detect blackholed session and return true")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("blackhole detection stalled too long (%v)", elapsed)
	}

	// Client must open conn#2 through the proxy and reach GatewayConnected again.
	reconnectDeadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(reconnectDeadline) {
		if connNum.Load() >= 2 && sess.Status().State == model.GatewayConnected {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("session did not reconnect after blackhole teardown (conns=%d, state=%v)", connNum.Load(), sess.Status().State)
}

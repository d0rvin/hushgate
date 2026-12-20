package tunnel

import (
	"bytes"
	"context"
	"io"
	"log"
	"net"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/d0rvin/hushgate/internal/model"
	"github.com/d0rvin/hushgate/internal/noise"
	"github.com/d0rvin/hushgate/internal/protocol"
	"github.com/hashicorp/yamux"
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

	// Client must open conn#2 through the proxy and reach GatewayConnected again
	// without any stale trigger tearing down conn#2 to open conn#3.
	reconnectDeadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(reconnectDeadline) {
		if connNum.Load() >= 2 && sess.Status().State == model.GatewayConnected {
			time.Sleep(150 * time.Millisecond)
			if got := connNum.Load(); got != 2 {
				t.Fatalf("stale trigger caused extra reconnect after blackhole teardown: got %d conns, want 2", got)
			}
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("session did not reconnect after blackhole teardown (conns=%d, state=%v)", connNum.Load(), sess.Status().State)
}

func TestProbeOrReconnectClosedAndMidDialDoesNotKillNewSession(t *testing.T) {
	id, err := noise.LoadOrGenerate(t.TempDir(), false)
	if err != nil {
		t.Fatalf("noise: %v", err)
	}
	srv := NewServer(ServerConfig{
		ListenAddr: "127.0.0.1:0",
		Path:       "/ws",
		Token:      id.Token,
		NoiseKey:   id.PrivateKey,
		KeepAlive:  5 * time.Second,
	})
	srvAddr, err := srv.Start()
	if err != nil {
		t.Fatalf("start server: %v", err)
	}
	defer func() { _ = srv.Shutdown(t.Context()) }()

	// Proxy delays forwarding the first connection so ProbeOrReconnect runs mid-dialOnce.
	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("proxy listen: %v", err)
	}
	defer func() { _ = proxyLn.Close() }()

	var connCount atomic.Int32
	midDial := make(chan struct{}, 1)
	releaseDial := make(chan struct{})
	go func() {
		for {
			c, err := proxyLn.Accept()
			if err != nil {
				return
			}
			n := connCount.Add(1)
			go func(cli net.Conn, idx int32) {
				defer func() { _ = cli.Close() }()
				if idx == 1 {
					select {
					case midDial <- struct{}{}:
					default:
					}
					<-releaseDial
				}
				up, err := net.DialTimeout("tcp", srvAddr.String(), 3*time.Second)
				if err != nil {
					return
				}
				defer func() { _ = up.Close() }()
				var wg sync.WaitGroup
				wg.Add(2)
				go func() { defer wg.Done(); _, _ = io.Copy(up, cli) }()
				go func() { defer wg.Done(); _, _ = io.Copy(cli, up) }()
				wg.Wait()
			}(c, n)
		}
	}()

	sess, err := NewGatewaySession(model.GatewayConfig{
		ID: "gw-mid", Name: "mid-dial", TLS: false, Endpoint: proxyLn.Addr().String(),
		Path: "/ws", PublicKey: id.PublicKey, Token: id.Token,
	}, SessionOptions{
		KeepAlive:        5 * time.Second,
		HandshakeTimeout: 4 * time.Second,
		MinBackoff:       100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewGatewaySession: %v", err)
	}
	sess.Start()

	// Wait until dialOnce() is actively in flight (g.session == nil), then fire ProbeOrReconnect.
	select {
	case <-midDial:
	case <-time.After(3 * time.Second):
		close(releaseDial)
		sess.Close()
		t.Fatalf("proxy never received initial dial")
	}
	if !sess.ProbeOrReconnect("OS network online", 500*time.Millisecond) {
		close(releaseDial)
		sess.Close()
		t.Fatalf("expected ProbeOrReconnect to return true while dialing (sess==nil)")
	}
	close(releaseDial)

	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) && sess.Status().State != model.GatewayConnected {
		time.Sleep(20 * time.Millisecond)
	}
	if st := sess.Status().State; st != model.GatewayConnected {
		sess.Close()
		t.Fatalf("gateway did not connect, state=%v", st)
	}
	// Freshly established session#1 MUST NOT be torn down by the mid-dial ProbeOrReconnect.
	time.Sleep(200 * time.Millisecond)
	if got := connCount.Load(); got != 1 {
		sess.Close()
		t.Fatalf("mid-dial ProbeOrReconnect tore down newly connected session: conns=%d, want 1", got)
	}

	// Closed session must return false from ProbeOrReconnect without queueing triggers.
	sess.Close()
	if sess.ProbeOrReconnect("after-close", 200*time.Millisecond) {
		t.Fatalf("expected ProbeOrReconnect on closed GatewaySession to return false")
	}
}

func TestWaitSessionClosedReadyChNoSpinAndTimingUpdate(t *testing.T) {
	id, err := noise.LoadOrGenerate(t.TempDir(), false)
	if err != nil {
		t.Fatalf("noise: %v", err)
	}
	g, err := NewGatewaySession(model.GatewayConfig{
		ID: "gw-wait", Name: "wait-gw", Endpoint: "127.0.0.1:1", Path: "/ws",
		PublicKey: id.PublicKey, Token: id.Token,
	}, SessionOptions{
		ReconnectGrace: 80 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewGatewaySession: %v", err)
	}
	defer g.cancel()

	// Attach an already-closed yamux.Session so g.session != nil && g.session.IsClosed()
	// while g.readyCh is already closed (simulating the window before detachSession runs).
	c1, c2 := net.Pipe()
	defer func() { _ = c1.Close(); _ = c2.Close() }()
	ymCfg := yamux.DefaultConfig()
	ymCfg.EnableKeepAlive = false
	ymCfg.LogOutput = io.Discard
	ymSess, err := yamux.Client(c1, ymCfg)
	if err != nil {
		t.Fatalf("yamux.Client: %v", err)
	}
	_ = ymSess.Close()

	g.started.Store(true)
	g.attachSession(ymSess, nil)

	// Concurrently update timing options to exercise synchronized ReconnectGrace access.
	stopUpdate := make(chan struct{})
	var updWG sync.WaitGroup
	updWG.Add(1)
	go func() {
		defer updWG.Done()
		for {
			select {
			case <-stopUpdate:
				return
			default:
				g.UpdateTimingOptions(SessionOptions{ReconnectGrace: 80 * time.Millisecond})
			}
		}
	}()

	start := time.Now()
	_, err = g.WaitSession(context.Background(), 0)
	elapsed := time.Since(start)
	close(stopUpdate)
	updWG.Wait()

	if err == nil || !strings.Contains(err.Error(), "timeout") {
		t.Fatalf("expected reconnect timeout when attached session stays closed, got err=%v", err)
	}
	if elapsed < 50*time.Millisecond || elapsed > 1*time.Second {
		t.Fatalf("WaitSession elapsed=%v out of expected bounded grace window (~80ms)", elapsed)
	}
}

func TestOnGatewayStateChangeReadsAuthoritativeState(t *testing.T) {
	id, err := noise.LoadOrGenerate(t.TempDir(), false)
	if err != nil {
		t.Fatalf("noise: %v", err)
	}
	srv := NewServer(ServerConfig{
		ListenAddr: "127.0.0.1:0",
		Path:       "/ws",
		Token:      id.Token,
		NoiseKey:   id.PrivateKey,
		KeepAlive:  5 * time.Second,
	})
	boundAddr, err := srv.Start()
	if err != nil {
		t.Fatalf("start server: %v", err)
	}
	defer func() { _ = srv.Shutdown(t.Context()) }()

	tmpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("free port: %v", err)
	}
	localPort := tmpLn.Addr().(*net.TCPAddr).Port
	_ = tmpLn.Close()

	cfg := model.DefaultConfig()
	cfg.Gateways = []model.GatewayConfig{{
		ID: "gw-auth", Name: "auth-gw", Endpoint: boundAddr.String(), Path: "/ws",
		PublicKey: id.PublicKey, Token: id.Token,
	}}
	cfg.Groups = []model.GroupConfig{{
		ID: "grp-auth", Name: "auth-grp", GatewayID: "gw-auth", Enabled: true,
		Rules: []model.RuleConfig{{
			ID: "r-auth", Name: "r", Proto: model.ProtoTCP,
			LocalPort: localPort, RemoteAddr: "127.0.0.1:9", Enabled: true,
		}},
	}}

	eng := NewEngine(cfg, nil)
	eng.Start()
	defer eng.Stop()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		snap := eng.Snapshot()
		if snap.Gateways["gw-auth"].State == model.GatewayConnected && snap.Rules["r-auth"].Listening {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if snap := eng.Snapshot(); snap.Gateways["gw-auth"].State != model.GatewayConnected || !snap.Rules["r-auth"].Listening {
		t.Fatalf("expected connected gateway + listening rule, got gw=%+v rule=%+v", snap.Gateways["gw-auth"], snap.Rules["r-auth"])
	}

	eng.mu.Lock()
	sess := eng.sessions["gw-auth"]
	// Even if gwStatus was transiently older, onGatewayStateChange must read authoritative sess.Status().
	eng.gwStatus["gw-auth"] = model.GatewayStatus{ID: "gw-auth", State: model.GatewayConnecting}
	eng.mu.Unlock()

	eng.onGatewayStateChange("gw-auth", sess)
	after := eng.Snapshot()
	if after.Gateways["gw-auth"].State != model.GatewayConnected || !after.Rules["r-auth"].Listening {
		t.Fatalf("expected authoritative Connected state and active listener preserved, got gw=%+v rule=%+v",
			after.Gateways["gw-auth"], after.Rules["r-auth"])
	}
}

type localizedErrnoErr struct {
	msg   string
	errno syscall.Errno
}

func (e localizedErrnoErr) Error() string { return e.msg }
func (e localizedErrnoErr) Unwrap() error { return e.errno }

func TestIsHardBindErrorLocaleIndependentErrno(t *testing.T) {
	if runtime.GOOS == "windows" {
		if !isHardBindError(localizedErrnoErr{msg: "通常每个套接字地址只允许使用一次。", errno: syscall.Errno(10048)}) {
			t.Fatalf("expected localized Windows WSAEADDRINUSE (10048) to be treated as hard bind error")
		}
		if !isHardBindError(localizedErrnoErr{msg: "以一种访问权限不允许的方式做了一个访问套接字的尝试。", errno: syscall.Errno(10013)}) {
			t.Fatalf("expected localized Windows WSAEACCES (10013) to be treated as hard bind error")
		}
		if isHardBindError(localizedErrnoErr{msg: "在其上下文中，该请求的地址无效。", errno: syscall.Errno(10049)}) {
			t.Fatalf("expected WSAEADDRNOTAVAIL (10049) NOT to be treated as hard bind error")
		}
	} else {
		for _, errno := range []syscall.Errno{syscall.EADDRINUSE, syscall.EACCES, syscall.EPERM} {
			if !isHardBindError(localizedErrnoErr{msg: "localized bind error", errno: errno}) {
				t.Fatalf("expected POSIX errno %v to be treated as hard bind error", errno)
			}
		}
	}
}

func TestReconcileStoppedGuardAndDeleteGatewayStatusCleanup(t *testing.T) {
	id, err := noise.LoadOrGenerate(t.TempDir(), false)
	if err != nil {
		t.Fatalf("noise: %v", err)
	}
	code := protocol.FormatPairingCode(protocol.PairingInfo{
		Path: "/ws", PublicKey: id.PublicKey, Token: id.Token,
	})

	cfg := model.DefaultConfig()
	cfg.Gateways = []model.GatewayConfig{{
		ID: "gw-del", Name: "del-gw", Endpoint: "127.0.0.1:1", Path: "/ws",
		PublicKey: id.PublicKey, Token: id.Token,
	}}
	cfg.Groups = []model.GroupConfig{{
		ID: "grp-del", Name: "del-grp", GatewayID: "gw-del", Enabled: true,
	}}

	eng := NewEngine(cfg, nil)
	eng.Start()

	// Wait briefly so session exists, then delete gateway and verify gwStatus entry is removed.
	eng.mu.Lock()
	_, hadSess := eng.sessions["gw-del"]
	eng.mu.Unlock()
	if !hadSess {
		eng.Stop()
		t.Fatalf("expected active session for gw-del")
	}
	if err := eng.DeleteGateway("gw-del"); err != nil {
		eng.Stop()
		t.Fatalf("DeleteGateway: %v", err)
	}
	eng.mu.Lock()
	_, hasStaleStatus := eng.gwStatus["gw-del"]
	eng.mu.Unlock()
	if hasStaleStatus {
		eng.Stop()
		t.Fatalf("DeleteGateway left stale gwStatus entry after stopping active session")
	}

	// Stop the engine, then invoke mutators; reconcileLocked must NOT resurrect sessions or listeners.
	eng.Stop()
	gw, err := eng.AddGatewayFromPairing("post-stop", "127.0.0.1:1", code, false, false)
	if err != nil {
		t.Fatalf("AddGatewayFromPairing: %v", err)
	}
	if _, err := eng.UpsertGroup("", "post-stop-grp", gw.ID); err != nil {
		t.Fatalf("UpsertGroup: %v", err)
	}
	eng.SetPausedAll(false)

	eng.mu.Lock()
	sessCount := len(eng.sessions)
	lnCount := len(eng.listeners)
	eng.mu.Unlock()
	if sessCount != 0 || lnCount != 0 {
		t.Fatalf("post-Stop mutators leaked resources: sessions=%d listeners=%d", sessCount, lnCount)
	}
}

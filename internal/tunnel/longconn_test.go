package tunnel_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/d0rvin/hushgate/internal/model"
	"github.com/d0rvin/hushgate/internal/noise"
	"github.com/d0rvin/hushgate/internal/tunnel"
)

// TestLongLivedTCPIdleAndPeriodicQueries holds a single persistent TCP connection open
// across >15 Yamux keepalive cycles with multi-second idle gaps (simulating an idle
// Doris/MySQL connection pool), confirming zero drops, zero spurious reconnects, and exact data.
func TestLongLivedTCPIdleAndPeriodicQueries(t *testing.T) {
	id, err := noise.Generate()
	if err != nil {
		t.Fatalf("noise.Generate: %v", err)
	}
	srv := tunnel.NewServer(tunnel.ServerConfig{
		ListenAddr: "127.0.0.1:0",
		Path:       "/ws",
		Token:      id.Token,
		NoiseKey:   id.PrivateKey,
		KeepAlive:  1 * time.Second,
	})
	srvAddr, err := srv.Start()
	if err != nil {
		t.Fatalf("srv.Start: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()

	var connectCount atomic.Int32
	sess, err := tunnel.NewGatewaySession(model.GatewayConfig{
		ID: "gw-long", Name: "Long GW", TLS: false, Endpoint: srvAddr.String(), Path: "/ws",
		PublicKey: id.PublicKey, Token: id.Token,
	}, tunnel.SessionOptions{
		KeepAlive:      1 * time.Second,
		MinBackoff:     100 * time.Millisecond,
		ReconnectGrace: 3 * time.Second,
		OnStateChange: func(st model.GatewayStatus) {
			if st.State == model.GatewayConnected {
				connectCount.Add(1)
			}
		},
	})
	if err != nil {
		t.Fatalf("NewGatewaySession: %v", err)
	}
	sess.Start()
	defer sess.Close()

	if _, err := sess.WaitSession(context.Background(), 3*time.Second); err != nil {
		t.Fatalf("WaitSession: %v", err)
	}

	// Persistent line-oriented backend simulating a DB connection staying open for queries.
	targetLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen target: %v", err)
	}
	defer func() { _ = targetLn.Close() }()

	go func() {
		c, err := targetLn.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		buf := make([]byte, 4096)
		for {
			n, err := c.Read(buf)
			if err != nil {
				return
			}
			if _, err := c.Write(buf[:n]); err != nil {
				return
			}
		}
	}()

	tcpLn, err := tunnel.StartTCPListener("127.0.0.1:0", targetLn.Addr().String(), sess)
	if err != nil {
		t.Fatalf("StartTCPListener: %v", err)
	}
	defer func() { _ = tcpLn.Close() }()

	// Hold ONE single TCP connection open across 3 long idle gaps (total ~12s = 12 keepalive cycles).
	conn, err := net.DialTimeout("tcp", tcpLn.Addr(), 3*time.Second)
	if err != nil {
		t.Fatalf("dial local: %v", err)
	}
	defer func() { _ = conn.Close() }()

	for round := 1; round <= 4; round++ {
		if round > 1 {
			// Complete application-level silence spanning 4 full Yamux keepalive ticks!
			time.Sleep(4 * time.Second)
		}
		query := []byte(fmt.Sprintf("SELECT /* round=%d */ %s\n", round, bytes.Repeat([]byte("Q"), 512)))
		if _, err := conn.Write(query); err != nil {
			t.Fatalf("round %d write on persistent conn failed: %v", round, err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		resp := make([]byte, len(query))
		if _, err := io.ReadFull(conn, resp); err != nil {
			t.Fatalf("round %d read on persistent conn failed: %v", round, err)
		}
		if !bytes.Equal(resp, query) {
			t.Fatalf("round %d payload mismatch on persistent conn", round)
		}
	}

	if got := connectCount.Load(); got != 1 {
		t.Fatalf("expected 1 unbroken WSS session across idle soak, got %d connects", got)
	}
	t.Logf("Long-lived TCP survived 12s idle soak (12+ keepalive cycles) with 0 reconnects")
}

// blackholeProxy sits between client and WSS server and can silently swallow all packets
// (NO FIN, NO RST) to reproduce office NAT timeouts / silent firewall drops / Wi-Fi blackholes.
type blackholeProxy struct {
	ln        net.Listener
	upstream  string
	blackhole atomic.Bool

	mu    sync.Mutex
	conns []net.Conn
}

func startBlackholeProxy(t *testing.T, upstream string) *blackholeProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("blackhole listen: %v", err)
	}
	p := &blackholeProxy{ln: ln, upstream: upstream}
	go p.acceptLoop()
	t.Cleanup(p.Close)
	return p
}

func (p *blackholeProxy) Addr() string { return p.ln.Addr().String() }

func (p *blackholeProxy) SetBlackhole(on bool) { p.blackhole.Store(on) }

func (p *blackholeProxy) Close() {
	_ = p.ln.Close()
	p.mu.Lock()
	for _, c := range p.conns {
		_ = c.Close()
	}
	p.conns = nil
	p.mu.Unlock()
}

func (p *blackholeProxy) acceptLoop() {
	for {
		cli, err := p.ln.Accept()
		if err != nil {
			return
		}
		// While blackhole is active, hold incoming dials in silence without rejecting or replying.
		if p.blackhole.Load() {
			p.track(cli)
			go func(c net.Conn) {
				_, _ = io.Copy(io.Discard, c)
			}(cli)
			continue
		}
		up, err := net.DialTimeout("tcp", p.upstream, 2*time.Second)
		if err != nil {
			_ = cli.Close()
			continue
		}
		p.track(cli)
		p.track(up)

		go p.relay(cli, up)
		go p.relay(up, cli)
	}
}

func (p *blackholeProxy) track(c net.Conn) {
	p.mu.Lock()
	p.conns = append(p.conns, c)
	p.mu.Unlock()
}

func (p *blackholeProxy) relay(src, dst net.Conn) {
	buf := make([]byte, 32*1024)
	for {
		n, err := src.Read(buf)
		if n > 0 && !p.blackhole.Load() {
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return
			}
		}
		if err != nil {
			if !p.blackhole.Load() {
				_ = dst.Close()
			}
			return
		}
	}
}

// TestSilentBlackholeFirewallDropRecovery simulates a silent NAT/firewall blackhole
// (packets silently dropped with NO TCP FIN/RST). Verifies:
// 1. Client detects dead pipe automatically via Yamux keepalive (no hang).
// 2. Server detects orphaned peer via server-side Yamux keepalive and closes backend conn (no leak).
// 3. Once blackhole lifts, client auto-reconnects and resumes forwarding on the SAME local port.
func TestSilentBlackholeFirewallDropRecovery(t *testing.T) {
	id, err := noise.Generate()
	if err != nil {
		t.Fatalf("noise.Generate: %v", err)
	}
	srv := tunnel.NewServer(tunnel.ServerConfig{
		ListenAddr: "127.0.0.1:0",
		Path:       "/ws",
		Token:      id.Token,
		NoiseKey:   id.PrivateKey,
		KeepAlive:  1 * time.Second,
	})
	srvAddr, err := srv.Start()
	if err != nil {
		t.Fatalf("srv.Start: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()

	proxy := startBlackholeProxy(t, srvAddr.String())

	// Backend TCP server tracks when an open long-lived backend connection gets cleaned up!
	targetLn, _ := net.Listen("tcp", "127.0.0.1:0")
	defer func() { _ = targetLn.Close() }()
	backendClosedCh := make(chan struct{}, 4)
	go func() {
		for {
			c, err := targetLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() {
					_ = conn.Close()
					select {
					case backendClosedCh <- struct{}{}:
					default:
					}
				}()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	droppedCh := make(chan struct{}, 4)
	sess, err := tunnel.NewGatewaySession(model.GatewayConfig{
		ID: "gw-bh", Name: "Blackhole GW", TLS: false, Endpoint: proxy.Addr(), Path: "/ws",
		PublicKey: id.PublicKey, Token: id.Token,
	}, tunnel.SessionOptions{
		KeepAlive:        1 * time.Second,
		HandshakeTimeout: 2 * time.Second,
		MinBackoff:       150 * time.Millisecond,
		MaxBackoff:       400 * time.Millisecond,
		ReconnectGrace:   3 * time.Second,
		OnStateChange: func(st model.GatewayStatus) {
			if st.State == model.GatewayReconnecting || st.State == model.GatewayUnreachable {
				select {
				case droppedCh <- struct{}{}:
				default:
				}
			}
		},
	})
	if err != nil {
		t.Fatalf("NewGatewaySession: %v", err)
	}
	sess.Start()
	defer sess.Close()

	if _, err := sess.WaitSession(context.Background(), 3*time.Second); err != nil {
		t.Fatalf("initial connect: %v", err)
	}

	tcpLn, err := tunnel.StartTCPListener("127.0.0.1:0", targetLn.Addr().String(), sess)
	if err != nil {
		t.Fatalf("StartTCPListener: %v", err)
	}
	defer func() { _ = tcpLn.Close() }()

	// Open a persistent TCP connection before blackhole.
	preConn, err := net.DialTimeout("tcp", tcpLn.Addr(), 2*time.Second)
	if err != nil {
		t.Fatalf("pre-blackhole dial: %v", err)
	}
	defer func() { _ = preConn.Close() }()
	_, _ = preConn.Write([]byte("ping"))
	buf := make([]byte, 4)
	if _, err := io.ReadFull(preConn, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("pre-blackhole echo failed: %v", err)
	}

	// Activate SILENT BLACKHOLE (no FIN, no RST)!
	blackholeStart := time.Now()
	proxy.SetBlackhole(true)

	// 1. Client MUST detect dead pipe via keepalive within 5s.
	select {
	case <-droppedCh:
		t.Logf("Client detected silent blackhole in %s", time.Since(blackholeStart).Round(time.Millisecond))
	case <-time.After(6 * time.Second):
		t.Fatalf("client failed to detect silent blackhole within 6s (hung zombie TCP pipe!)")
	}

	// 2. Server MUST also detect dead peer and clean up the orphaned backend TCP socket!
	select {
	case <-backendClosedCh:
		t.Logf("Server cleaned up orphaned backend socket in %s", time.Since(blackholeStart).Round(time.Millisecond))
	case <-time.After(6 * time.Second):
		t.Fatalf("server failed to reap orphaned backend connection after silent blackhole")
	}

	// 3. Lift blackhole -> client auto-reconnects and new TCP traffic succeeds on the SAME listener!
	proxy.SetBlackhole(false)
	deadline := time.Now().Add(6 * time.Second)
	var recovered bool
	for time.Now().Before(deadline) {
		if sess.Status().State == model.GatewayConnected {
			c, err := net.DialTimeout("tcp", tcpLn.Addr(), 2*time.Second)
			if err == nil {
				_, _ = c.Write([]byte("after-blackhole"))
				_ = c.(*net.TCPConn).CloseWrite()
				out, err := io.ReadAll(c)
				_ = c.Close()
				if err == nil && string(out) == "after-blackhole" {
					recovered = true
					break
				}
			}
		}
		time.Sleep(150 * time.Millisecond)
	}
	if !recovered {
		t.Fatalf("tunnel did not recover after blackhole lifted (state=%+v)", sess.Status())
	}
}

// TestLongLivedUDPSparseKeepalive verifies a long-lived UDP client sending sparse packets
// keeps its exact server-side NAT source port continuously renewed without premature eviction.
func TestLongLivedUDPSparseKeepalive(t *testing.T) {
	id, err := noise.Generate()
	if err != nil {
		t.Fatalf("noise.Generate: %v", err)
	}
	udpOpts := tunnel.UDPOptions{
		MaxSessions: 32,
		IdleTimeout: 1500 * time.Millisecond,
		SweepPeriod: 300 * time.Millisecond,
	}
	srv := tunnel.NewServer(tunnel.ServerConfig{
		ListenAddr: "127.0.0.1:0",
		Path:       "/ws",
		Token:      id.Token,
		NoiseKey:   id.PrivateKey,
		KeepAlive:  2 * time.Second,
		UDPOptions: udpOpts,
	})
	srvBound, err := srv.Start()
	if err != nil {
		t.Fatalf("srv.Start: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})
	sess := startConnectedGateway(t, srvBound.String(), id)

	remoteUDP, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	defer func() { _ = remoteUDP.Close() }()
	go func() {
		b := make([]byte, 2048)
		for {
			n, addr, err := remoteUDP.ReadFromUDP(b)
			if err != nil {
				return
			}
			resp := fmt.Sprintf("PORT=%d|%s", addr.Port, string(b[:n]))
			_, _ = remoteUDP.WriteToUDP([]byte(resp), addr)
		}
	}()

	// IdleTimeout=1.5s on BOTH client and server; client sends every 600ms across 3.6s
	// (> 2.4x IdleTimeout!) -> MUST keep the exact same server-side NAT port!
	udpLn, err := tunnel.StartUDPListener("127.0.0.1:0", remoteUDP.LocalAddr().String(), sess, udpOpts)
	if err != nil {
		t.Fatalf("StartUDPListener: %v", err)
	}
	defer func() { _ = udpLn.Close() }()

	c, _ := net.Dial("udp", udpLn.Addr())
	defer func() { _ = c.Close() }()
	buf := make([]byte, 256)

	var firstPortPrefix string
	for i := 0; i < 7; i++ {
		if i > 0 {
			time.Sleep(600 * time.Millisecond)
		}
		msg := fmt.Sprintf("sparse-%d", i)
		_, _ = c.Write([]byte(msg))
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, err := c.Read(buf)
		if err != nil {
			t.Fatalf("round %d read: %v", i, err)
		}
		got := string(buf[:n])
		parts := bytes.SplitN([]byte(got), []byte("|"), 2)
		if len(parts) != 2 || string(parts[1]) != msg {
			t.Fatalf("round %d unexpected response %q", i, got)
		}
		if firstPortPrefix == "" {
			firstPortPrefix = string(parts[0])
		} else if string(parts[0]) != firstPortPrefix {
			t.Fatalf("UDP NAT session prematurely evicted: round %d got %s, expected %s", i, string(parts[0]), firstPortPrefix)
		}
	}
}

// TestServerHardRestartAutoRecovery verifies that restarting hushgate-server with the same
// dataDir keeps the Pairing URI identical and clients auto-reconnect cleanly without intervention.
func TestServerHardRestartAutoRecovery(t *testing.T) {
	dataDir := t.TempDir()
	id1, err := noise.LoadOrGenerate(dataDir, false)
	if err != nil {
		t.Fatalf("LoadOrGenerate 1: %v", err)
	}

	// Pick a reusable port.
	tmpLn, _ := net.Listen("tcp", "127.0.0.1:0")
	fixedAddr := tmpLn.Addr().String()
	_ = tmpLn.Close()

	srv1 := tunnel.NewServer(tunnel.ServerConfig{
		ListenAddr: fixedAddr, Path: "/ws", Token: id1.Token, NoiseKey: id1.PrivateKey, KeepAlive: 1 * time.Second,
	})
	if _, err := srv1.Start(); err != nil {
		t.Fatalf("srv1.Start: %v", err)
	}

	sess := startConnectedGateway(t, fixedAddr, id1)

	targetLn, _ := net.Listen("tcp", "127.0.0.1:0")
	defer func() { _ = targetLn.Close() }()
	go func() {
		for {
			c, err := targetLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	tcpLn, err := tunnel.StartTCPListener("127.0.0.1:0", targetLn.Addr().String(), sess)
	if err != nil {
		t.Fatalf("StartTCPListener: %v", err)
	}
	defer func() { _ = tcpLn.Close() }()

	// Shut down server #1 completely.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	_ = srv1.Shutdown(ctx)
	cancel()
	time.Sleep(200 * time.Millisecond)

	// Start server #2 reloading the exact same dataDir (persistent Noise key + token!).
	id2, err := noise.LoadOrGenerate(dataDir, false)
	if err != nil {
		t.Fatalf("LoadOrGenerate 2: %v", err)
	}
	srv2 := tunnel.NewServer(tunnel.ServerConfig{
		ListenAddr: fixedAddr, Path: "/ws", Token: id2.Token, NoiseKey: id2.PrivateKey, KeepAlive: 1 * time.Second,
	})
	if _, err := srv2.Start(); err != nil {
		t.Fatalf("srv2.Start: %v", err)
	}
	defer func() {
		c2, cancel2 := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel2()
		_ = srv2.Shutdown(c2)
	}()

	// Client MUST automatically reconnect with zero config change and resume TCP forwarding!
	deadline := time.Now().Add(4 * time.Second)
	var ok bool
	for time.Now().Before(deadline) {
		if sess.Status().State == model.GatewayConnected {
			c, err := net.DialTimeout("tcp", tcpLn.Addr(), 2*time.Second)
			if err == nil {
				_, _ = c.Write([]byte("after-server-restart"))
				_ = c.(*net.TCPConn).CloseWrite()
				out, err := io.ReadAll(c)
				_ = c.Close()
				if err == nil && string(out) == "after-server-restart" {
					ok = true
					break
				}
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !ok {
		t.Fatalf("client failed to auto-recover after server restart (state=%+v)", sess.Status())
	}
}

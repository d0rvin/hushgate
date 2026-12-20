package tunnel_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/d0rvin/hushgate/internal/model"
	"github.com/d0rvin/hushgate/internal/noise"
	"github.com/d0rvin/hushgate/internal/protocol"
	"github.com/d0rvin/hushgate/internal/tunnel"
)

// TestTCPDataIntegrityLargeStreamSHA256 verifies bit-exact integrity over a 32 MiB
// full-duplex TCP transfer (64 MiB total bytes) using irregular write chunk sizes.
func TestTCPDataIntegrityLargeStreamSHA256(t *testing.T) {
	_, id, srvAddr := startTestServer(t, "")
	sess := startConnectedGateway(t, srvAddr, id)

	const totalBytes = 32 * 1024 * 1024 // 32 MiB each way

	// Remote TCP target: computes SHA-256 of everything received, while simultaneously
	// streaming back deterministic bytes whose SHA-256 the client verifies.
	targetLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen target: %v", err)
	}
	defer func() { _ = targetLn.Close() }()

	srvRecvHashCh := make(chan string, 1)
	srvSendHashCh := make(chan string, 1)
	srvErrCh := make(chan error, 2)

	go func() {
		conn, err := targetLn.Accept()
		if err != nil {
			srvErrCh <- err
			return
		}
		defer func() { _ = conn.Close() }()

		var wg sync.WaitGroup
		wg.Add(2)

		// Server reader: hash all bytes from client until CloseWrite EOF.
		go func() {
			defer wg.Done()
			h := sha256.New()
			n, err := io.Copy(h, conn)
			if err != nil {
				srvErrCh <- fmt.Errorf("server read: %w", err)
				return
			}
			if n != totalBytes {
				srvErrCh <- fmt.Errorf("server read %d bytes, want %d", n, totalBytes)
				return
			}
			srvRecvHashCh <- hex.EncodeToString(h.Sum(nil))
		}()

		// Server writer: stream 32 MiB deterministic PRNG bytes to client, then CloseWrite.
		go func() {
			defer wg.Done()
			rng := rand.New(rand.NewPCG(42, 99))
			h := sha256.New()
			buf := make([]byte, 32768)
			remaining := totalBytes
			for remaining > 0 {
				chunk := min(remaining, len(buf))
				fillPseudoRandom(rng, buf[:chunk])
				h.Write(buf[:chunk])
				if _, err := conn.Write(buf[:chunk]); err != nil {
					srvErrCh <- fmt.Errorf("server write: %w", err)
					return
				}
				remaining -= chunk
			}
			if tc, ok := conn.(*net.TCPConn); ok {
				_ = tc.CloseWrite()
			}
			srvSendHashCh <- hex.EncodeToString(h.Sum(nil))
		}()

		wg.Wait()
	}()

	tcpLn, err := tunnel.StartTCPListener("127.0.0.1:0", targetLn.Addr().String(), sess)
	if err != nil {
		t.Fatalf("StartTCPListener: %v", err)
	}
	defer func() { _ = tcpLn.Close() }()

	conn, err := net.DialTimeout("tcp", tcpLn.Addr(), 3*time.Second)
	if err != nil {
		t.Fatalf("dial local: %v", err)
	}
	defer func() { _ = conn.Close() }()

	var clientSendHash, clientRecvHash string
	var wg sync.WaitGroup
	cliErrCh := make(chan error, 2)
	wg.Add(2)

	// Client writer: stream 32 MiB with irregular chunk sizes (1B, 17B, 4093B, 65537B).
	go func() {
		defer wg.Done()
		rng := rand.New(rand.NewPCG(7, 13))
		h := sha256.New()
		chunkSizes := []int{1, 17, 257, 4093, 16384, 65537}
		buf := make([]byte, 65537)
		remaining := totalBytes
		idx := 0
		for remaining > 0 {
			sz := min(remaining, chunkSizes[idx%len(chunkSizes)])
			idx++
			fillPseudoRandom(rng, buf[:sz])
			h.Write(buf[:sz])
			if _, err := conn.Write(buf[:sz]); err != nil {
				cliErrCh <- fmt.Errorf("client write: %w", err)
				return
			}
			remaining -= sz
		}
		if err := conn.(*net.TCPConn).CloseWrite(); err != nil {
			cliErrCh <- fmt.Errorf("client CloseWrite: %w", err)
			return
		}
		clientSendHash = hex.EncodeToString(h.Sum(nil))
	}()

	// Client reader: hash all bytes from server until EOF.
	go func() {
		defer wg.Done()
		h := sha256.New()
		n, err := io.Copy(h, conn)
		if err != nil {
			cliErrCh <- fmt.Errorf("client read: %w", err)
			return
		}
		if n != totalBytes {
			cliErrCh <- fmt.Errorf("client read %d bytes, want %d", n, totalBytes)
			return
		}
		clientRecvHash = hex.EncodeToString(h.Sum(nil))
	}()

	wg.Wait()
	close(cliErrCh)
	for err := range cliErrCh {
		t.Fatal(err)
	}
	var srvRecvHash, srvSendHash string
	recvCh, sendCh := srvRecvHashCh, srvSendHashCh
	for recvCh != nil || sendCh != nil {
		select {
		case err := <-srvErrCh:
			t.Fatal(err)
		case h := <-recvCh:
			srvRecvHash = h
			recvCh = nil
		case h := <-sendCh:
			srvSendHash = h
			sendCh = nil
		}
	}
	select {
	case err := <-srvErrCh:
		t.Fatal(err)
	default:
	}
	if clientSendHash != srvRecvHash {
		t.Fatalf("UPLOAD DATA CORRUPTION: client SHA256=%s != server SHA256=%s", clientSendHash, srvRecvHash)
	}
	if clientRecvHash != srvSendHash {
		t.Fatalf("DOWNLOAD DATA CORRUPTION: client SHA256=%s != server SHA256=%s", clientRecvHash, srvSendHash)
	}
	t.Logf("Verified 64 MiB full-duplex TCP bit-exact SHA-256 (up=%s, down=%s)", clientSendHash[:16], clientRecvHash[:16])
}

// TestTCPHighConcurrencyMultiplexStorm launches 64 simultaneous TCP streams over a
// single WSS+Yamux session with variable payloads and backpressure, verifying 100% SHA-256 accuracy.
func TestTCPHighConcurrencyMultiplexStorm(t *testing.T) {
	_, id, srvAddr := startTestServer(t, "")
	sess := startConnectedGateway(t, srvAddr, id)

	targetLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen target: %v", err)
	}
	defer func() { _ = targetLn.Close() }()

	// Echo server that buffers entire request until CloseWrite EOF, then echoes back.
	go func() {
		for {
			c, err := targetLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				data, err := io.ReadAll(conn)
				if err != nil {
					return
				}
				_, _ = conn.Write(data)
			}(c)
		}
	}()

	tcpLn, err := tunnel.StartTCPListener("127.0.0.1:0", targetLn.Addr().String(), sess)
	if err != nil {
		t.Fatalf("StartTCPListener: %v", err)
	}
	defer func() { _ = tcpLn.Close() }()

	const numStreams = 64
	var wg sync.WaitGroup
	errCh := make(chan error, numStreams)

	for i := 0; i < numStreams; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			rng := rand.New(rand.NewPCG(uint64(idx+1), 777))
			size := 1024 + (idx%16)*8192 // 1 KiB .. 121 KiB
			payload := make([]byte, size)
			fillPseudoRandom(rng, payload)
			wantSum := sha256.Sum256(payload)

			c, err := net.DialTimeout("tcp", tcpLn.Addr(), 5*time.Second)
			if err != nil {
				errCh <- fmt.Errorf("stream %d dial: %w", idx, err)
				return
			}
			defer func() { _ = c.Close() }()

			if _, err := c.Write(payload); err != nil {
				errCh <- fmt.Errorf("stream %d write: %w", idx, err)
				return
			}
			if err := c.(*net.TCPConn).CloseWrite(); err != nil {
				errCh <- fmt.Errorf("stream %d CloseWrite: %w", idx, err)
				return
			}

			// Simulate slow reader on every 8th stream to test per-stream flow control.
			if idx%8 == 0 {
				time.Sleep(30 * time.Millisecond)
			}

			got, err := io.ReadAll(c)
			if err != nil {
				errCh <- fmt.Errorf("stream %d read: %w", idx, err)
				return
			}
			gotSum := sha256.Sum256(got)
			if gotSum != wantSum {
				errCh <- fmt.Errorf("stream %d SHA-256 mismatch (got %dB want %dB)", idx, len(got), len(payload))
				return
			}
		}(i)
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
}

// TestTCPReverseHalfCloseAndRSTIsolation verifies:
// 1. Delayed response after client CloseWrite does not drop data.
// 2. Server-side CloseWrite still allows client to upload 64 KiB cleanly.
// 3. Abrupt TCP RST storms + zero-byte connections never affect healthy sibling streams.
func TestTCPReverseHalfCloseAndRSTIsolation(t *testing.T) {
	_, id, srvAddr := startTestServer(t, "")
	sess := startConnectedGateway(t, srvAddr, id)

	// Target 1: Server sends banner + CloseWrite immediately, then reads 64 KiB from client!
	revLn, _ := net.Listen("tcp", "127.0.0.1:0")
	defer func() { _ = revLn.Close() }()
	revGotCh := make(chan [32]byte, 1)
	go func() {
		c, err := revLn.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		_, _ = c.Write([]byte("BANNER-READY"))
		_ = c.(*net.TCPConn).CloseWrite()
		data, err := io.ReadAll(c)
		if err == nil {
			revGotCh <- sha256.Sum256(data)
		}
	}()

	revLocal, err := tunnel.StartTCPListener("127.0.0.1:0", revLn.Addr().String(), sess)
	if err != nil {
		t.Fatalf("StartTCPListener rev: %v", err)
	}
	defer func() { _ = revLocal.Close() }()

	rc, err := net.DialTimeout("tcp", revLocal.Addr(), 3*time.Second)
	if err != nil {
		t.Fatalf("dial rev: %v", err)
	}
	banner, err := io.ReadAll(rc)
	if err != nil || string(banner) != "BANNER-READY" {
		t.Fatalf("reverse half-close banner mismatch: got %q err=%v", string(banner), err)
	}
	upload := bytes.Repeat([]byte("reverse-half-close-data!"), 2700)
	wantUploadHash := sha256.Sum256(upload)
	if _, err := rc.Write(upload); err != nil {
		t.Fatalf("upload after server CloseWrite failed: %v", err)
	}
	_ = rc.Close()

	select {
	case gotHash := <-revGotCh:
		if gotHash != wantUploadHash {
			t.Fatalf("reverse half-close upload SHA-256 mismatch")
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for reverse half-close upload")
	}

	// Target 2: Delayed echo + RST storm isolation.
	echoLn, _ := net.Listen("tcp", "127.0.0.1:0")
	defer func() { _ = echoLn.Close() }()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				data, err := io.ReadAll(conn)
				if err != nil || len(data) == 0 {
					return
				}
				time.Sleep(80 * time.Millisecond)
				_, _ = conn.Write(data)
			}(c)
		}
	}()

	echoLocal, err := tunnel.StartTCPListener("127.0.0.1:0", echoLn.Addr().String(), sess)
	if err != nil {
		t.Fatalf("StartTCPListener echo: %v", err)
	}
	defer func() { _ = echoLocal.Close() }()

	// Fire 15 abrupt RST / zero-byte connections alongside a healthy 512 KiB delayed-echo stream.
	var wg sync.WaitGroup
	for i := 0; i < 15; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			c, err := net.DialTimeout("tcp", echoLocal.Addr(), 2*time.Second)
			if err != nil {
				return
			}
			if idx%2 == 0 {
				_, _ = c.Write([]byte("partial-before-rst"))
				_ = c.(*net.TCPConn).SetLinger(0) // Force immediate TCP RST
			}
			_ = c.Close()
		}(i)
	}

	healthyPayload := bytes.Repeat([]byte("HEALTHY-STREAM-DATA-"), 26000) // ~520 KiB
	hc, err := net.DialTimeout("tcp", echoLocal.Addr(), 3*time.Second)
	if err != nil {
		t.Fatalf("dial healthy: %v", err)
	}
	defer func() { _ = hc.Close() }()
	if _, err := hc.Write(healthyPayload); err != nil {
		t.Fatalf("write healthy: %v", err)
	}
	_ = hc.(*net.TCPConn).CloseWrite()
	gotHealthy, err := io.ReadAll(hc)
	if err != nil || !bytes.Equal(gotHealthy, healthyPayload) {
		t.Fatalf("healthy stream impacted by RST storm: got %dB want %dB err=%v", len(gotHealthy), len(healthyPayload), err)
	}
	wg.Wait()
}

// TestUDPStressBoundaryAndNoCrossTalk blasts 24 concurrent UDP clients across 1B..32KB
// datagram sizes (including jumbo UDP frames) and verifies zero corruption or cross-talk.
func TestUDPStressBoundaryAndNoCrossTalk(t *testing.T) {
	_, id, srvAddr := startTestServer(t, "")
	sess := startConnectedGateway(t, srvAddr, id)

	remoteUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("listen remote udp: %v", err)
	}
	defer func() { _ = remoteUDP.Close() }()
	_ = remoteUDP.SetReadBuffer(4 * 1024 * 1024)
	_ = remoteUDP.SetWriteBuffer(4 * 1024 * 1024)

	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, err := remoteUDP.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = remoteUDP.WriteToUDP(buf[:n], addr)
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

	const numClients = 24
	// Test extreme boundary sizes: 1B, 64B, 512B, 1400B, 8192B, 32768B!
	sizes := []int{1, 64, 512, 1400, 8192, 32768}

	var wg sync.WaitGroup
	errCh := make(chan error, numClients)

	for i := 0; i < numClients; i++ {
		wg.Add(1)
		go func(cid int) {
			defer wg.Done()
			rng := rand.New(rand.NewPCG(uint64(cid+100), 2026))
			c, err := net.Dial("udp", udpLn.Addr())
			if err != nil {
				errCh <- fmt.Errorf("client %d dial: %w", cid, err)
				return
			}
			defer func() { _ = c.Close() }()

			rxBuf := make([]byte, 65535)
			for round := 0; round < 3; round++ {
				for _, sz := range sizes {
					pkt := make([]byte, sz)
					fillPseudoRandom(rng, pkt)
					// Embed unique client signature in first byte(s) to catch any cross-talk.
					pkt[0] = byte(cid)

					if _, err := c.Write(pkt); err != nil {
						errCh <- fmt.Errorf("client %d write %dB: %w", cid, sz, err)
						return
					}
					_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
					n, err := c.Read(rxBuf)
					if err != nil {
						errCh <- fmt.Errorf("client %d read %dB (round %d): %w", cid, sz, round, err)
						return
					}
					if n != sz || !bytes.Equal(rxBuf[:n], pkt) {
						errCh <- fmt.Errorf("client %d datagram corruption/cross-talk: got %dB want %dB", cid, n, sz)
						return
					}
				}
			}
		}(i)
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
}

// TestUDPLRUEvictionAndIdleCleanup confirms bounded resource caps under session overflow
// and clean goroutine/session reclamation after idle expiry on BOTH client and server.
func TestUDPLRUEvictionAndIdleCleanup(t *testing.T) {
	id, err := noise.Generate()
	if err != nil {
		t.Fatalf("noise.Generate: %v", err)
	}
	udpOpts := tunnel.UDPOptions{
		MaxSessions: 8,
		IdleTimeout: 300 * time.Millisecond,
		SweepPeriod: 80 * time.Millisecond,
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
		buf := make([]byte, 2048)
		for {
			n, addr, err := remoteUDP.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = remoteUDP.WriteToUDP(buf[:n], addr)
		}
	}()

	tracker := tunnel.NewConnTracker(nil)
	udpLn, err := tunnel.StartUDPListenerTracked("127.0.0.1:0", remoteUDP.LocalAddr().String(), sess, udpOpts, tracker, tunnel.ConnMeta{
		RuleID: "r-lru",
	})
	if err != nil {
		t.Fatalf("StartUDPListenerTracked: %v", err)
	}
	defer func() { _ = udpLn.Close() }()

	// Baseline goroutines after tunnel + listener are up (before session overflow).
	time.Sleep(50 * time.Millisecond)
	baseGoroutines := runtime.NumGoroutine()

	// Blast 25 distinct UDP sockets (> MaxSessions=8) to exercise LRU eviction cleanly.
	buf := make([]byte, 256)
	for i := 0; i < 25; i++ {
		c, err := net.Dial("udp", udpLn.Addr())
		if err != nil {
			t.Fatalf("dial %d: %v", i, err)
		}
		msg := fmt.Sprintf("evict-test-%d", i)
		_, _ = c.Write([]byte(msg))
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, err := c.Read(buf)
		_ = c.Close()
		if err != nil || string(buf[:n]) != msg {
			t.Fatalf("client %d failed under LRU eviction: got %q err=%v", i, string(buf[:n]), err)
		}
		if active := len(tracker.Snapshot().Active); active > udpOpts.MaxSessions {
			t.Fatalf("client %d exceeded MaxSessions=%d: active=%d", i, udpOpts.MaxSessions, active)
		}
	}
	if closedCount := len(tracker.Snapshot().Closed); closedCount < 25-udpOpts.MaxSessions {
		t.Fatalf("expected at least %d LRU-evicted sessions in closed history, got %d", 25-udpOpts.MaxSessions, closedCount)
	}

	// Wait past IdleTimeout so both client and server sweepers evict all idle sessions cleanly.
	sweepDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(sweepDeadline) && len(tracker.Snapshot().Active) > 0 {
		time.Sleep(40 * time.Millisecond)
	}
	if active := len(tracker.Snapshot().Active); active != 0 {
		t.Fatalf("expected 0 active UDP sessions after idle sweep, got %d", active)
	}
	// Allow server-side readPeerLoop goroutines to finish winding down after idle sweep.
	time.Sleep(150 * time.Millisecond)
	if delta := runtime.NumGoroutine() - baseGoroutines; delta > 6 {
		t.Fatalf("expected server/client UDP goroutines reclaimed after idle sweep: base=%d after=%d delta=%d",
			baseGoroutines, runtime.NumGoroutine(), delta)
	}

	// Verify fresh traffic still works cleanly after full idle sweep.
	c, _ := net.Dial("udp", udpLn.Addr())
	defer func() { _ = c.Close() }()
	_, _ = c.Write([]byte("post-sweep-ok"))
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := c.Read(buf)
	if err != nil || string(buf[:n]) != "post-sweep-ok" {
		t.Fatalf("post-sweep UDP failed: got %q err=%v", string(buf[:n]), err)
	}
}

// TestDualProtocolSamePortEngine verifies that Engine supports ProtoBoth (TCP + UDP
// simultaneously bound on the exact same local port) with bit-exact integrity.
func TestDualProtocolSamePortEngine(t *testing.T) {
	_, id, srvAddr := startTestServer(t, "")

	// Pick a free local port that works for both TCP and UDP target + local listener.
	tcpTarget, _ := net.Listen("tcp", "127.0.0.1:0")
	defer func() { _ = tcpTarget.Close() }()
	targetPort := tcpTarget.Addr().(*net.TCPAddr).Port

	udpTarget, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: targetPort})
	if err != nil {
		t.Skipf("could not bind matching UDP port %d for dual-protocol target: %v", targetPort, err)
	}
	defer func() { _ = udpTarget.Close() }()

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
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := udpTarget.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = udpTarget.WriteToUDP(buf[:n], addr)
		}
	}()

	// Reserve a free local port for the dual-protocol rule.
	probeLn, _ := net.Listen("tcp", "127.0.0.1:0")
	localPort := probeLn.Addr().(*net.TCPAddr).Port
	_ = probeLn.Close()

	cfg := model.DefaultConfig()
	cfg.Gateways = []model.GatewayConfig{{
		ID: "gw-dual", Name: "Dual GW", TLS: false, Endpoint: srvAddr, Path: "/ws",
		PublicKey: id.PublicKey, Token: id.Token,
	}}
	cfg.Groups = []model.GroupConfig{{
		ID: "grp-dual", Name: "DNS Dual", GatewayID: "gw-dual", Enabled: true,
		Rules: []model.RuleConfig{{
			ID: "r-dual", Name: "DNS TCP+UDP", Proto: model.ProtoBoth,
			LocalHost: "127.0.0.1", LocalPort: localPort,
			RemoteAddr: fmt.Sprintf("127.0.0.1:%d", targetPort), Enabled: true,
		}},
	}}

	eng := tunnel.NewEngine(cfg, nil)
	eng.Start()
	defer eng.Stop()

	// Wait until Engine auto-activates the group and binds the dual-protocol rule.
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		snap := eng.Snapshot()
		if snap.Health == model.HealthActive && snap.Rules["r-dual"].Listening {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if snap := eng.Snapshot(); snap.Health != model.HealthActive {
		t.Fatalf("Engine did not auto-activate dual-protocol group, state=%+v", snap.Gateways)
	}

	localAddr := fmt.Sprintf("127.0.0.1:%d", localPort)

	// 1. Test TCP on localAddr
	tc, err := net.DialTimeout("tcp", localAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dual TCP dial: %v", err)
	}
	_, _ = tc.Write([]byte("dual-tcp-payload"))
	_ = tc.(*net.TCPConn).CloseWrite()
	tcpOut, _ := io.ReadAll(tc)
	_ = tc.Close()
	if string(tcpOut) != "dual-tcp-payload" {
		t.Fatalf("dual TCP mismatch: %q", string(tcpOut))
	}

	// 2. Test UDP on the EXACT SAME localAddr
	uc, err := net.Dial("udp", localAddr)
	if err != nil {
		t.Fatalf("dual UDP dial: %v", err)
	}
	defer func() { _ = uc.Close() }()
	_, _ = uc.Write([]byte("dual-udp-payload"))
	_ = uc.SetReadDeadline(time.Now().Add(2 * time.Second))
	ubuf := make([]byte, 64)
	n, err := uc.Read(ubuf)
	if err != nil || string(ubuf[:n]) != "dual-udp-payload" {
		t.Fatalf("dual UDP mismatch: got %q err=%v", string(ubuf[:n]), err)
	}

	// 3. Toggle AllowLAN live (dual-stack loopback -> dual-stack wildcard :port -> loopback) without dropping WSS!
	if got := eng.Snapshot().Rules["r-dual"].ListenAddr; got != fmt.Sprintf("127.0.0.1:%d", localPort) {
		t.Fatalf("expected default 127.0.0.1 bind, got %q", got)
	}
	if err := eng.SetAllowLAN(true); err != nil {
		t.Fatalf("SetAllowLAN(true): %v", err)
	}
	if got := eng.Snapshot().Rules["r-dual"].ListenAddr; got != fmt.Sprintf(":%d", localPort) {
		t.Fatalf("expected dual-stack :%d bind after AllowLAN=true, got %q", localPort, got)
	}
	tc2, err := net.DialTimeout("tcp", localAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("TCP dial after AllowLAN=true: %v", err)
	}
	_, _ = tc2.Write([]byte("lan-rebound-ok"))
	_ = tc2.(*net.TCPConn).CloseWrite()
	tcpOut2, _ := io.ReadAll(tc2)
	_ = tc2.Close()
	if string(tcpOut2) != "lan-rebound-ok" {
		t.Fatalf("TCP mismatch after AllowLAN=true: %q", string(tcpOut2))
	}
	if err := eng.SetAllowLAN(false); err != nil {
		t.Fatalf("SetAllowLAN(false): %v", err)
	}
	if got := eng.Snapshot().Rules["r-dual"].ListenAddr; got != fmt.Sprintf("127.0.0.1:%d", localPort) {
		t.Fatalf("expected 127.0.0.1 bind after AllowLAN=false, got %q", got)
	}
}

// TestChaosRepeatedReconnectsAndGoroutineLeaks forces 5 back-to-back reconnect storms
// and verifies zero goroutine leaks after clean teardown.
func TestChaosRepeatedReconnectsAndGoroutineLeaks(t *testing.T) {
	runtime.GC()
	time.Sleep(50 * time.Millisecond)
	baseGoroutines := runtime.NumGoroutine()

	_, id, srvAddr := startTestServer(t, "")
	sess := startConnectedGateway(t, srvAddr, id)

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

	tcpLn, err := tunnel.StartTCPListener("127.0.0.1:0", tcpTarget.Addr().String(), sess)
	if err != nil {
		t.Fatalf("StartTCPListener: %v", err)
	}

	for cycle := 1; cycle <= 5; cycle++ {
		sess.TriggerReconnect(fmt.Sprintf("chaos-cycle-%d", cycle))
		time.Sleep(80 * time.Millisecond)

		c, err := net.DialTimeout("tcp", tcpLn.Addr(), 3*time.Second)
		if err != nil {
			t.Fatalf("cycle %d dial: %v", cycle, err)
		}
		want := fmt.Sprintf("chaos-verified-cycle-%d", cycle)
		_, _ = c.Write([]byte(want))
		_ = c.(*net.TCPConn).CloseWrite()
		got, err := io.ReadAll(c)
		_ = c.Close()
		if err != nil || string(got) != want {
			t.Fatalf("cycle %d echo mismatch: got %q want %q err=%v", cycle, string(got), want, err)
		}
	}

	_ = tcpLn.Close()
	sess.Close()
	_ = tcpTarget.Close()

	// Allow runtime goroutines from closed sockets/HTTP transport to wind down.
	time.Sleep(250 * time.Millisecond)
	runtime.GC()
	afterGoroutines := runtime.NumGoroutine()
	leaked := afterGoroutines - baseGoroutines
	t.Logf("Goroutines: baseline=%d after=%d delta=%d", baseGoroutines, afterGoroutines, leaked)
	if leaked > 8 {
		t.Fatalf("potential goroutine leak detected: baseline=%d after=%d (delta=%d)", baseGoroutines, afterGoroutines, leaked)
	}
}

// --- Performance Benchmarks ---

func BenchmarkTCPThroughput(b *testing.B) {
	id, srvAddr := startTestServerBench(b)
	sess := startConnectedGatewayBench(b, srvAddr, id)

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
				_, _ = io.Copy(io.Discard, conn)
			}(c)
		}
	}()

	tcpLn, err := tunnel.StartTCPListener("127.0.0.1:0", targetLn.Addr().String(), sess)
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = tcpLn.Close() }()

	conn, err := net.Dial("tcp", tcpLn.Addr())
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = conn.Close() }()

	const chunkSize = 1024 * 1024 // 1 MiB
	buf := bytes.Repeat([]byte("A"), chunkSize)
	b.SetBytes(chunkSize)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := conn.Write(buf); err != nil {
			b.Fatal(err)
		}
	}
	b.StopTimer()
}

func BenchmarkTCPLatencyPingPong(b *testing.B) {
	id, srvAddr := startTestServerBench(b)
	sess := startConnectedGatewayBench(b, srvAddr, id)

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
				buf := make([]byte, 64)
				for {
					n, err := conn.Read(buf)
					if err != nil {
						return
					}
					if _, err := conn.Write(buf[:n]); err != nil {
						return
					}
				}
			}(c)
		}
	}()

	tcpLn, _ := tunnel.StartTCPListener("127.0.0.1:0", targetLn.Addr().String(), sess)
	defer func() { _ = tcpLn.Close() }()

	conn, err := net.Dial("tcp", tcpLn.Addr())
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = conn.Close() }()

	ping := bytes.Repeat([]byte("P"), 64)
	pong := make([]byte, 64)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := conn.Write(ping); err != nil {
			b.Fatal(err)
		}
		if _, err := io.ReadFull(conn, pong); err != nil {
			b.Fatal(err)
		}
	}
	b.StopTimer()
}

func BenchmarkUDPDatagramRTT(b *testing.B) {
	id, srvAddr := startTestServerBench(b)
	sess := startConnectedGatewayBench(b, srvAddr, id)

	remoteUDP, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	defer func() { _ = remoteUDP.Close() }()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := remoteUDP.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = remoteUDP.WriteToUDP(buf[:n], addr)
		}
	}()

	udpLn, err := tunnel.StartUDPListener("127.0.0.1:0", remoteUDP.LocalAddr().String(), sess, tunnel.UDPOptions{})
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = udpLn.Close() }()

	conn, err := net.Dial("udp", udpLn.Addr())
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = conn.Close() }()

	payload := bytes.Repeat([]byte("U"), 512)
	rx := make([]byte, 2048)

	// Warm up stream once before timing.
	_, _ = conn.Write(payload)
	_, _ = conn.Read(rx)

	b.SetBytes(int64(len(payload)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := conn.Write(payload); err != nil {
			b.Fatal(err)
		}
		if _, err := conn.Read(rx); err != nil {
			b.Fatal(err)
		}
	}
	b.StopTimer()
}

func BenchmarkProtocolUDPFraming(b *testing.B) {
	payload := bytes.Repeat([]byte("F"), 1400)
	scratch := make([]byte, 2048)
	dst := make([]byte, 2048)
	var pipe bytes.Buffer

	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		pipe.Reset()
		if err := protocol.WriteUDPFrame(&pipe, scratch, uint32(i+1), payload); err != nil {
			b.Fatal(err)
		}
		if _, _, err := protocol.ReadUDPFrame(&pipe, dst); err != nil {
			b.Fatal(err)
		}
	}
}

func fillPseudoRandom(rng *rand.Rand, b []byte) {
	for i := 0; i < len(b); i += 8 {
		v := rng.Uint64()
		for j := 0; j < 8 && i+j < len(b); j++ {
			b[i+j] = byte(v >> (8 * j))
		}
	}
}

func startTestServerBench(b *testing.B) (*noise.Identity, string) {
	b.Helper()
	id, err := noise.Generate()
	if err != nil {
		b.Fatal(err)
	}
	srv := tunnel.NewServer(tunnel.ServerConfig{
		ListenAddr: "127.0.0.1:0",
		Path:       "/ws",
		Token:      id.Token,
		NoiseKey:   id.PrivateKey,
		KeepAlive:  5 * time.Second,
	})
	addr, err := srv.Start()
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})
	return id, addr.String()
}

func startConnectedGatewayBench(b *testing.B, endpoint string, id *noise.Identity) *tunnel.GatewaySession {
	b.Helper()
	sess, err := tunnel.NewGatewaySession(model.GatewayConfig{
		ID: "gw-bench", Name: "Bench GW", TLS: false, Endpoint: endpoint, Path: "/ws",
		PublicKey: id.PublicKey, Token: id.Token,
	}, tunnel.SessionOptions{
		KeepAlive:      5 * time.Second,
		MinBackoff:     50 * time.Millisecond,
		ReconnectGrace: 3 * time.Second,
	})
	if err != nil {
		b.Fatal(err)
	}
	sess.Start()
	b.Cleanup(sess.Close)
	if _, err := sess.WaitSession(context.Background(), 3*time.Second); err != nil {
		b.Fatal(err)
	}
	return sess
}

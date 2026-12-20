package tunnel

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/d0rvin/hushgate/internal/model"
	"github.com/d0rvin/hushgate/internal/noise"
	"github.com/d0rvin/hushgate/internal/protocol"
)

// TestServerRejectsStalledBodyAndOriginWithoutExhaustingHandshakeSem verifies that:
//   - WebSocket upgrade requests carrying Content-Length != 0, Transfer-Encoding: chunked,
//     or a browser Origin header receive stealth 404 before acquiring handshakeSem.
//   - Non-WS requests with stalled bodies (e.g. POST with Content-Length > 0 and 0 body bytes)
//     return 404 promptly with Connection: close instead of hanging net/http's body drain.
//   - Legitimate native clients can still connect and Server.Shutdown finishes promptly.
func TestServerRejectsStalledBodyAndOriginWithoutExhaustingHandshakeSem(t *testing.T) {
	id, err := noise.Generate()
	if err != nil {
		t.Fatalf("noise.Generate: %v", err)
	}
	srv := NewServer(ServerConfig{
		ListenAddr:              "127.0.0.1:0",
		Path:                    "/ws-stealth",
		Token:                   id.Token,
		NoiseKey:                id.PrivateKey,
		HandshakeTimeout:        5 * time.Second,
		MaxConcurrentHandshakes: 2,
		KeepAlive:               2 * time.Second,
	})
	boundAddr, err := srv.Start()
	if err != nil {
		t.Fatalf("srv.Start: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := srv.Shutdown(ctx); err != nil {
			t.Errorf("srv.Shutdown: %v", err)
		}
	}()

	rawReqs := []struct {
		name string
		raw  string
	}{
		{
			name: "ws-upgrade-with-content-length",
			raw: "GET /ws-stealth HTTP/1.1\r\n" +
				"Host: localhost\r\n" +
				"Upgrade: websocket\r\n" +
				"Connection: Upgrade\r\n" +
				"Sec-WebSocket-Version: 13\r\n" +
				"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" +
				"Sec-WebSocket-Protocol: " + protocol.Subprotocol + "\r\n" +
				"Content-Length: 1\r\n\r\n",
		},
		{
			name: "ws-upgrade-with-chunked",
			raw: "GET /ws-stealth HTTP/1.1\r\n" +
				"Host: localhost\r\n" +
				"Upgrade: websocket\r\n" +
				"Connection: Upgrade\r\n" +
				"Sec-WebSocket-Version: 13\r\n" +
				"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" +
				"Sec-WebSocket-Protocol: " + protocol.Subprotocol + "\r\n" +
				"Transfer-Encoding: chunked\r\n\r\n",
		},
		{
			name: "ws-upgrade-with-origin",
			raw: "GET /ws-stealth HTTP/1.1\r\n" +
				"Host: localhost\r\n" +
				"Origin: https://evil.example\r\n" +
				"Upgrade: websocket\r\n" +
				"Connection: Upgrade\r\n" +
				"Sec-WebSocket-Version: 13\r\n" +
				"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" +
				"Sec-WebSocket-Protocol: " + protocol.Subprotocol + "\r\n\r\n",
		},
		{
			name: "post-with-stalled-body",
			raw: "POST / HTTP/1.1\r\n" +
				"Host: localhost\r\n" +
				"Content-Length: 64\r\n\r\n",
		},
	}

	// Send more stalled requests than MaxConcurrentHandshakes (2) and keep client sockets open.
	var heldConns []net.Conn
	defer func() {
		for _, c := range heldConns {
			_ = c.Close()
		}
	}()

	for _, tc := range rawReqs {
		for i := 0; i < 3; i++ {
			c, err := net.DialTimeout("tcp", boundAddr.String(), time.Second)
			if err != nil {
				t.Fatalf("%s[%d] dial: %v", tc.name, i, err)
			}
			heldConns = append(heldConns, c)
			_ = c.SetDeadline(time.Now().Add(1500 * time.Millisecond))
			if _, err := io.WriteString(c, tc.raw); err != nil {
				t.Fatalf("%s[%d] write: %v", tc.name, i, err)
			}
			resp, err := http.ReadResponse(bufio.NewReader(c), nil)
			if err != nil {
				t.Fatalf("%s[%d] read response (possible body-drain hang): %v", tc.name, i, err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusNotFound {
				t.Fatalf("%s[%d] status = %d, want 404", tc.name, i, resp.StatusCode)
			}
			if !strings.EqualFold(resp.Header.Get("Connection"), "close") && !resp.Close {
				t.Fatalf("%s[%d] expected Connection: close on 404 rejection", tc.name, i)
			}
		}
	}

	// Verify a legitimate native client still connects immediately (handshakeSem not exhausted).
	sess, err := NewGatewaySession(model.GatewayConfig{
		ID:        "gw-legit",
		Name:      "Legit GW",
		TLS:       false,
		Endpoint:  boundAddr.String(),
		Path:      "/ws-stealth",
		PublicKey: id.PublicKey,
		Token:     id.Token,
	}, SessionOptions{
		KeepAlive:        2 * time.Second,
		HandshakeTimeout: 3 * time.Second,
		MinBackoff:       50 * time.Millisecond,
		ReconnectGrace:   2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewGatewaySession: %v", err)
	}
	sess.Start()
	defer sess.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, err := sess.WaitSession(ctx, 3*time.Second); err != nil {
		t.Fatalf("legitimate client failed after stalled requests (handshakeSem leaked?): %v", err)
	}
}

// TestServerRejectNotFoundCompatWithResponseRecorder verifies rejectNotFound does not fail
// when ServeHTTP is invoked with httptest.ResponseRecorder (no underlying net.Conn deadline).
func TestServerRejectNotFoundCompatWithResponseRecorder(t *testing.T) {
	id, err := noise.Generate()
	if err != nil {
		t.Fatalf("noise.Generate: %v", err)
	}
	srv := NewServer(ServerConfig{
		Path:     "/ws",
		Token:    id.Token,
		NoiseKey: id.PrivateKey,
	})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/ws", strings.NewReader("body"))
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", rec.Code)
	}
	if rec.Header().Get("Connection") != "close" {
		t.Fatalf("Connection header = %q, want close", rec.Header().Get("Connection"))
	}
}

// TestServerShutdownClosesBackendIgnoringFIN verifies that handleTCPDial closes the backend
// socket when the session drops or Server.Shutdown runs, even when the backend ignores TCP FIN
// and keeps its write side open indefinitely, and that Server.Shutdown waits for cleanup.
func TestServerShutdownClosesBackendIgnoringFIN(t *testing.T) {
	id, err := noise.Generate()
	if err != nil {
		t.Fatalf("noise.Generate: %v", err)
	}
	srv := NewServer(ServerConfig{
		ListenAddr: "127.0.0.1:0",
		Path:       "/ws",
		Token:      id.Token,
		NoiseKey:   id.PrivateKey,
		KeepAlive:  2 * time.Second,
	})
	boundAddr, err := srv.Start()
	if err != nil {
		t.Fatalf("srv.Start: %v", err)
	}

	// Backend echoes "ping" -> "pong", then reads until EOF and intentionally keeps its
	// write side open (ignoring FIN) until holdOpen closes.
	holdOpen := make(chan struct{})
	backendDone := make(chan struct{})
	defer func() {
		close(holdOpen)
		<-backendDone
	}()

	backendLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen backend: %v", err)
	}
	defer func() { _ = backendLn.Close() }()

	go func() {
		defer close(backendDone)
		c, err := backendLn.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		buf := make([]byte, 4)
		if _, err := io.ReadFull(c, buf); err != nil {
			return
		}
		_, _ = c.Write([]byte("pong"))
		// Keep reading until EOF (FIN), then intentionally keep socket open without closing.
		_, _ = io.Copy(io.Discard, c)
		<-holdOpen
	}()

	sess, err := NewGatewaySession(model.GatewayConfig{
		ID:        "gw-fin",
		Name:      "FIN GW",
		TLS:       false,
		Endpoint:  boundAddr.String(),
		Path:      "/ws",
		PublicKey: id.PublicKey,
		Token:     id.Token,
	}, SessionOptions{
		KeepAlive:      2 * time.Second,
		MinBackoff:     50 * time.Millisecond,
		ReconnectGrace: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewGatewaySession: %v", err)
	}
	sess.Start()
	defer sess.Close()

	if _, err := sess.WaitSession(context.Background(), 3*time.Second); err != nil {
		t.Fatalf("WaitSession: %v", err)
	}

	stream, err := sess.OpenTCP(context.Background(), backendLn.Addr().String())
	if err != nil {
		t.Fatalf("OpenTCP: %v", err)
	}
	defer func() { _ = stream.Close() }()

	if _, err := stream.Write([]byte("ping")); err != nil {
		t.Fatalf("stream write: %v", err)
	}
	reply := make([]byte, 4)
	_ = stream.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(stream, reply); err != nil || string(reply) != "pong" {
		t.Fatalf("stream read: got %q err=%v", string(reply), err)
	}

	// Shut down the server while the backend is holding its TCP socket open and ignoring FIN.
	// If handleTCPDial only half-closed dst, Pipe would stay blocked in dst.Read and Shutdown
	// (which awaits activeWG) would time out!
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	start := time.Now()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		t.Fatalf("srv.Shutdown failed (handleTCPDial leaked backend socket?): %v", err)
	}
	if elapsed := time.Since(start); elapsed > 1500*time.Millisecond {
		t.Fatalf("srv.Shutdown took too long (%s)", elapsed)
	}
}

// TestParseCIDRAllowlistRejectsEmptySegments verifies ParseCIDRAllowlist never silently
// fails open on comma/whitespace-only or empty-segment input.
func TestParseCIDRAllowlistRejectsEmptySegments(t *testing.T) {
	for _, validEmpty := range []string{"", "   ", "\t\n"} {
		al, err := ParseCIDRAllowlist(validEmpty)
		if err != nil || !al.Empty() {
			t.Fatalf("ParseCIDRAllowlist(%q) = (%v, %v), want empty allowlist with nil err", validEmpty, al, err)
		}
	}

	invalid := []string{
		",",
		" , ",
		",,",
		"10.0.0.0/8,",
		",10.0.0.0/8",
		"10.0.0.0/8,,192.168.0.0/16",
		"10.0.0.0/8, ,192.168.0.0/16",
	}
	for _, raw := range invalid {
		if al, err := ParseCIDRAllowlist(raw); err == nil {
			t.Fatalf("ParseCIDRAllowlist(%q) unexpectedly succeeded (empty=%v); must reject empty segments", raw, al.Empty())
		}
	}

	al, err := ParseCIDRAllowlist("10.0.0.0/8, 192.168.1.0/24")
	if err != nil || al.Empty() {
		t.Fatalf("ParseCIDRAllowlist valid list failed: al=%v err=%v", al, err)
	}
	if !al.AllowAddr(netip.MustParseAddr("10.1.2.3")) {
		t.Fatalf("expected 10.1.2.3 allowed")
	}
	if al.AllowAddr(netip.MustParseAddr("127.0.0.1")) {
		t.Fatalf("expected 127.0.0.1 denied")
	}
}

type mockStalledUDPStream struct {
	mu              sync.Mutex
	readCh          chan []byte
	readBuf         []byte
	closed          bool
	writeTimeoutSet atomic.Bool
	writeCleared    atomic.Bool
	failOnWrite     bool
	writeDeadline   time.Time
}

func newMockStalledUDPStream(failOnWrite bool) *mockStalledUDPStream {
	return &mockStalledUDPStream{
		readCh:      make(chan []byte, 4),
		failOnWrite: failOnWrite,
	}
}

func (m *mockStalledUDPStream) feedFrame(peerID uint32, payload []byte) {
	var buf []byte
	total := protocol.UDPFrameHeaderSize + len(payload)
	buf = make([]byte, total)
	buf[0] = byte(peerID >> 24)
	buf[1] = byte(peerID >> 16)
	buf[2] = byte(peerID >> 8)
	buf[3] = byte(peerID)
	buf[4] = byte(len(payload) >> 8)
	buf[5] = byte(len(payload))
	copy(buf[6:], payload)
	m.readCh <- buf
}

func (m *mockStalledUDPStream) Read(p []byte) (int, error) {
	m.mu.Lock()
	if len(m.readBuf) > 0 {
		n := copy(p, m.readBuf)
		m.readBuf = m.readBuf[n:]
		m.mu.Unlock()
		return n, nil
	}
	closed := m.closed
	m.mu.Unlock()
	if closed {
		return 0, io.EOF
	}
	chunk, ok := <-m.readCh
	if !ok {
		return 0, io.EOF
	}
	m.mu.Lock()
	n := copy(p, chunk)
	if n < len(chunk) {
		m.readBuf = append(m.readBuf, chunk[n:]...)
	}
	m.mu.Unlock()
	return n, nil
}

func (m *mockStalledUDPStream) Write(p []byte) (int, error) {
	m.mu.Lock()
	wd := m.writeDeadline
	fail := m.failOnWrite
	m.mu.Unlock()
	if fail {
		if wd.IsZero() {
			return 0, errors.New("missing write deadline on UDP relay stream write")
		}
		return 0, os.ErrDeadlineExceeded
	}
	return len(p), nil
}

func (m *mockStalledUDPStream) SetDeadline(t time.Time) error {
	_ = m.SetWriteDeadline(t)
	_ = m.Close()
	return nil
}

func (m *mockStalledUDPStream) SetWriteDeadline(t time.Time) error {
	m.mu.Lock()
	m.writeDeadline = t
	m.mu.Unlock()
	if !t.IsZero() {
		m.writeTimeoutSet.Store(true)
	} else {
		m.writeCleared.Store(true)
	}
	return nil
}

func (m *mockStalledUDPStream) Close() error {
	m.mu.Lock()
	if !m.closed {
		m.closed = true
		close(m.readCh)
	}
	m.mu.Unlock()
	return nil
}

// TestServerUDPRelaySetsWriteDeadlineAndTearsDownStalledStream verifies that readPeerLoop
// applies a bounded write deadline under writeMu and tears down the UDP relay cleanly
// (without wedging writeMu or leaking readPeerLoop goroutines) when the stream write stalls.
func TestServerUDPRelaySetsWriteDeadlineAndTearsDownStalledStream(t *testing.T) {
	udpTarget, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	defer func() { _ = udpTarget.Close() }()

	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := udpTarget.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = udpTarget.WriteToUDP(buf[:n], addr)
		}
	}()

	// Case 1: Stalled write hits deadline and cleanly tears down handleUDPStream.
	stalled := newMockStalledUDPStream(true)
	stalled.feedFrame(1, []byte("hello-udp"))

	done := make(chan error, 1)
	go func() {
		done <- handleUDPStream(context.Background(), stalled, udpTarget.LocalAddr().(*net.UDPAddr), UDPOptions{
			MaxSessions: 4,
			IdleTimeout: 500 * time.Millisecond,
			SweepPeriod: 100 * time.Millisecond,
		})
	}()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("handleUDPStream returned unexpected error: %v", err)
		}
	case <-time.After(2 * time.Second):
		_ = stalled.Close()
		t.Fatalf("handleUDPStream hung on stalled stream write")
	}
	if !stalled.writeTimeoutSet.Load() {
		t.Fatalf("expected readPeerLoop to set a non-zero write deadline before WriteUDPFrame")
	}

	// Case 2: Healthy write sets and then clears the write deadline.
	healthy := newMockStalledUDPStream(false)
	healthy.feedFrame(2, []byte("ok-udp"))
	done2 := make(chan error, 1)
	go func() {
		done2 <- handleUDPStream(context.Background(), healthy, udpTarget.LocalAddr().(*net.UDPAddr), UDPOptions{
			MaxSessions: 4,
			IdleTimeout: 500 * time.Millisecond,
			SweepPeriod: 100 * time.Millisecond,
		})
	}()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !healthy.writeCleared.Load() {
		time.Sleep(15 * time.Millisecond)
	}
	_ = healthy.Close()
	<-done2
	if !healthy.writeTimeoutSet.Load() || !healthy.writeCleared.Load() {
		t.Fatalf("expected healthy UDP write to set (%v) and clear (%v) write deadline", healthy.writeTimeoutSet.Load(), healthy.writeCleared.Load())
	}
}

// TestDialTCPCandidatesCancelDoesNotLeakConn verifies dialTCPCandidates closes any
// late-succeeding connection when ctx is canceled and never hangs with unbuffered resCh.
func TestDialTCPCandidatesCancelDoesNotLeakConn(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = ln.Close() }()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	port := ln.Addr().(*net.TCPAddr).Port
	addrs := []netip.Addr{
		netip.MustParseAddr("127.0.0.1"),
		netip.MustParseAddr("::1"),
	}

	for i := 0; i < 20; i++ {
		ctx, cancel := context.WithCancel(context.Background())
		if i%2 == 0 {
			cancel()
		}
		c, err := dialTCPCandidates(ctx, time.Second, -1, addrs, port)
		cancel()
		if err == nil && c != nil {
			_ = c.Close()
		}
	}
}

// TestServerConfigHardeningAndShutdownBeforeStart checks hardened http.Server fields,
// ServeErr channel availability, and clean Shutdown even if Start was never called.
func TestServerConfigHardeningAndShutdownBeforeStart(t *testing.T) {
	id, err := noise.Generate()
	if err != nil {
		t.Fatalf("noise.Generate: %v", err)
	}
	srv := NewServer(ServerConfig{
		Path:         "/ws",
		Token:        id.Token,
		NoiseKey:     id.PrivateKey,
		MaxClockSkew: 10 * time.Minute,
	})
	if srv.httpServer.IdleTimeout != 30*time.Second {
		t.Fatalf("IdleTimeout = %s, want 30s", srv.httpServer.IdleTimeout)
	}
	if srv.httpServer.MaxHeaderBytes != 16<<10 {
		t.Fatalf("MaxHeaderBytes = %d, want %d", srv.httpServer.MaxHeaderBytes, 16<<10)
	}
	if srv.ServeErr() == nil {
		t.Fatalf("ServeErr() must return a non-nil channel")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown before Start returned error: %v", err)
	}
	// Verify post-shutdown requests are rejected cleanly without WaitGroup panic.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/ws", nil)
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	req.Header.Set("Sec-WebSocket-Protocol", protocol.Subprotocol)
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("post-shutdown request status = %d, want 404", rec.Code)
	}
}

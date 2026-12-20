package tunnel

import (
	"context"
	"crypto/ecdh"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/d0rvin/hushgate/internal/noise"
	"github.com/d0rvin/hushgate/internal/protocol"
	"github.com/hashicorp/yamux"
)

const (
	defaultMaxConcurrentHandshakes = 64
	preAuthWSReadLimit             = 4096 // Msg 1 is 1259B; cap pre-auth WS frames
)

// wsCloseNowConn wraps websocket.NetConn so Close() immediately terminates the
// underlying socket via CloseNow() instead of waiting up to 5 seconds for a
// peer WebSocket close handshake, while still stopping NetConn's timers/contexts.
type wsCloseNowConn struct {
	net.Conn
	ws *websocket.Conn
}

func (c *wsCloseNowConn) Close() error {
	err := c.ws.CloseNow()
	_ = c.Conn.Close()
	return err
}

// ServerConfig configures the HushGate v2 plain HTTP/WS + Noise relay server.
type ServerConfig struct {
	ListenAddr              string
	Path                    string // defaults to "/ws"
	Token                   string
	NoiseKey                *ecdh.PrivateKey
	Allowlist               *CIDRAllowlist
	DialTimeout             time.Duration // defaults to 15s
	KeepAlive               time.Duration // defaults to 5s
	HandshakeTimeout        time.Duration // defaults to 10s
	MaxClockSkew            time.Duration // defaults to noise.DefaultMaxClockSkew (5m)
	MaxConcurrentHandshakes int           // defaults to 64
	ReplayCache             *noise.ReplayCache
	MaxNoiseFrames          uint64 // 0 = default (1<<32)
	UDPOptions              UDPOptions
	Logger                  *log.Logger
}

// Server accepts plain HTTP WebSocket upgrades, authenticates and encrypts them with
// inner hybrid post-quantum Noise_NKpsk0_P384+MLKEM768_AESGCM_SHA512, multiplexes
// streams with Yamux, and dynamically dials TCP/UDP targets requested by clients.
type Server struct {
	cfg          ServerConfig
	httpServer   *http.Server
	baseCtx      context.Context
	baseCancel   context.CancelFunc
	handshakeSem chan struct{}
	sessSeq      atomic.Int64

	mu         sync.Mutex
	closed     bool
	activeWG   sync.WaitGroup
	serveErrCh chan error
}

func NewServer(cfg ServerConfig) *Server {
	if cfg.Path == "" {
		cfg.Path = "/ws"
	}
	if !strings.HasPrefix(cfg.Path, "/") {
		cfg.Path = "/" + cfg.Path
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = 15 * time.Second
	}
	if cfg.KeepAlive <= 0 {
		cfg.KeepAlive = 5 * time.Second
	}
	if cfg.HandshakeTimeout <= 0 {
		cfg.HandshakeTimeout = noise.DefaultHandshakeTimeout
	}
	if cfg.MaxClockSkew <= 0 {
		cfg.MaxClockSkew = noise.DefaultMaxClockSkew
	}
	if cfg.MaxConcurrentHandshakes <= 0 {
		cfg.MaxConcurrentHandshakes = defaultMaxConcurrentHandshakes
	}
	if cfg.ReplayCache == nil {
		replayTTL := max(noise.DefaultReplayTTL, 2*cfg.MaxClockSkew+5*time.Second)
		cfg.ReplayCache = noise.NewReplayCache(replayTTL, noise.DefaultReplayMaxEntries)
	}
	if cfg.Logger == nil {
		cfg.Logger = log.New(io.Discard, "", 0)
	}
	baseCtx, baseCancel := context.WithCancel(context.Background())
	s := &Server{
		cfg:          cfg,
		baseCtx:      baseCtx,
		baseCancel:   baseCancel,
		handshakeSem: make(chan struct{}, cfg.MaxConcurrentHandshakes),
		serveErrCh:   make(chan error, 1),
	}
	s.httpServer = &http.Server{
		Handler:           s,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16 << 10,
		BaseContext:       func(net.Listener) context.Context { return baseCtx },
	}
	// Mark closing and cancel hijacked handshakes/sessions right after http.Server closes
	// its listener so reconnecting clients cannot race into a shutting-down server.
	s.httpServer.RegisterOnShutdown(func() {
		s.mu.Lock()
		s.closed = true
		s.mu.Unlock()
		baseCancel()
	})
	return s
}

// Start binds the plain TCP listener and begins serving HTTP/WS in the background.
func (s *Server) Start() (net.Addr, error) {
	if s.cfg.NoiseKey == nil {
		return nil, errors.New("server requires NoiseKey")
	}
	if s.cfg.NoiseKey.Curve() != ecdh.P384() {
		return nil, errors.New("server NoiseKey must use P-384 curve")
	}
	if strings.TrimSpace(s.cfg.Token) == "" {
		return nil, errors.New("server requires non-empty Token")
	}
	rawLn, err := net.Listen("tcp", s.cfg.ListenAddr)
	if err != nil {
		return nil, fmt.Errorf("listen %s: %w", s.cfg.ListenAddr, err)
	}
	go func() {
		if err := s.httpServer.Serve(rawLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.cfg.Logger.Printf("server stopped with error: %v", err)
			select {
			case s.serveErrCh <- err:
			default:
			}
		}
	}()
	return rawLn.Addr(), nil
}

// ServeErr receives any unexpected fatal error returned by the underlying HTTP server loop.
func (s *Server) ServeErr() <-chan error {
	return s.serveErrCh
}

func (s *Server) tryTrackActive() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	s.activeWG.Add(1)
	return true
}

// Shutdown gracefully stops accepting new connections, cancels all active handshakes
// and hijacked WS/Noise/Yamux sessions, and waits for them to finish closing up to ctx.
func (s *Server) Shutdown(ctx context.Context) error {
	err := s.httpServer.Shutdown(ctx)
	s.baseCancel()
	if err != nil {
		_ = s.httpServer.Close()
	}

	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()

	done := make(chan struct{})
	go func() {
		s.activeWG.Wait()
		close(done)
	}()
	select {
	case <-done:
		return err
	case <-ctx.Done():
		if err == nil {
			return ctx.Err()
		}
		return err
	}
}

// rejectNotFound returns a stealthy 404 Not Found and closes the connection with bounded
// deadlines so stalled request bodies (e.g. POST with Content-Length > 0) cannot hang
// net/http's post-handler body drain. Only call on non-hijacked paths.
func rejectNotFound(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Connection", "close")
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now())
	_ = rc.SetWriteDeadline(time.Now().Add(5 * time.Second))
	http.NotFound(w, r)
}

// ServeHTTP handles incoming HTTP requests; non-WS, wrong-path, or wrong-subprotocol
// traffic gets a stealthy standard 404 Not Found without leaking 426 or 101+Close.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if s.cfg.NoiseKey == nil || s.cfg.NoiseKey.Curve() != ecdh.P384() || strings.TrimSpace(s.cfg.Token) == "" {
		rejectNotFound(w, r)
		return
	}
	if r.Method != http.MethodGet || r.URL.Path != s.cfg.Path {
		rejectNotFound(w, r)
		return
	}
	if !isValidWSUpgradeRequest(r) {
		rejectNotFound(w, r)
		return
	}

	// Enforce bounded concurrency for pre-authentication handshakes.
	select {
	case s.handshakeSem <- struct{}{}:
	default:
		s.cfg.Logger.Printf("pre-auth handshake limit (%d) reached, rejecting %s", s.cfg.MaxConcurrentHandshakes, peerLogAddr(r))
		rejectNotFound(w, r)
		return
	}
	semHeld := true
	releaseSem := func() {
		if semHeld {
			semHeld = false
			<-s.handshakeSem
		}
	}
	defer releaseSem()

	if !s.tryTrackActive() {
		rejectNotFound(w, r)
		return
	}
	defer s.activeWG.Done()

	wsConn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		Subprotocols: []string{protocol.Subprotocol},
	})
	if err != nil {
		s.cfg.Logger.Printf("ws accept failed from %s: %v", peerLogAddr(r), err)
		return
	}
	if wsConn.Subprotocol() != protocol.Subprotocol {
		_ = wsConn.CloseNow()
		return
	}

	// Derive sessCtx from s.baseCtx (not r.Context(), per http.Hijacker best practice)
	// so Server.Shutdown reliably cancels both active handshakes and Yamux sessions.
	sessCtx, cancel := context.WithCancel(s.baseCtx)
	defer cancel()

	stopCloseOnShutdown := context.AfterFunc(sessCtx, func() {
		_ = wsConn.CloseNow()
	})
	defer stopCloseOnShutdown()

	rawNetConn := &wsCloseNowConn{
		Conn: websocket.NetConn(sessCtx, wsConn, websocket.MessageBinary),
		ws:   wsConn,
	}
	wsConn.SetReadLimit(preAuthWSReadLimit)
	secureConn, err := noise.ServerHandshake(rawNetConn, s.cfg.NoiseKey, s.cfg.Token, noise.HandshakeOptions{
		Timeout:      s.cfg.HandshakeTimeout,
		MaxClockSkew: s.cfg.MaxClockSkew,
		ReplayCache:  s.cfg.ReplayCache,
		MaxFrames:    s.cfg.MaxNoiseFrames,
	})
	// Release pre-auth handshake concurrency slot immediately once Noise handshake finishes.
	releaseSem()
	if err != nil {
		s.logHandshakeFailure(r, err)
		_ = rawNetConn.Close()
		return
	}
	wsConn.SetReadLimit(-1)

	sessID := s.sessSeq.Add(1)
	s.cfg.Logger.Printf("session#%d connected from %s", sessID, peerLogAddr(r))

	ymCfg := yamux.DefaultConfig()
	ymCfg.EnableKeepAlive = true
	ymCfg.KeepAliveInterval = s.cfg.KeepAlive
	ymCfg.ConnectionWriteTimeout = yamuxWriteTimeout(s.cfg.KeepAlive)
	ymCfg.MaxStreamWindowSize = 2 * 1024 * 1024
	// Keep Yamux's 5-minute half-close timeout so abandoned or force-closed streams
	// are reaped instead of leaking receive buffers and stream map entries indefinitely.
	ymCfg.StreamCloseTimeout = 5 * time.Minute
	ymCfg.LogOutput = io.Discard

	session, err := yamux.Server(secureConn, ymCfg)
	if err != nil {
		_ = secureConn.Close()
		s.cfg.Logger.Printf("session#%d yamux init failed: %v", sessID, err)
		return
	}
	defer func() { _ = session.Close() }()

	for {
		stream, err := session.AcceptStream()
		if err != nil {
			s.cfg.Logger.Printf("session#%d closed (%v)", sessID, err)
			return
		}
		s.activeWG.Add(1)
		go func(st *yamux.Stream) {
			defer s.activeWG.Done()
			s.handleStream(sessCtx, st)
		}(stream)
	}
}

func isValidWSUpgradeRequest(r *http.Request) bool {
	if !r.ProtoAtLeast(1, 1) {
		return false
	}
	if r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
		return false
	}
	// Native HushGate clients never send an Origin header; return stealth 404 before
	// acquiring handshakeSem to block cross-origin browser probing/DoS.
	if r.Header.Get("Origin") != "" {
		return false
	}
	if !headerContainsToken(r.Header, "Upgrade", "websocket", true) {
		return false
	}
	if !headerContainsToken(r.Header, "Connection", "upgrade", true) {
		return false
	}
	if !headerContainsToken(r.Header, "Sec-WebSocket-Protocol", protocol.Subprotocol, false) {
		return false
	}
	if r.Header.Get("Sec-WebSocket-Version") != "13" {
		return false
	}
	secKeys := r.Header.Values("Sec-WebSocket-Key")
	if len(secKeys) != 1 {
		return false
	}
	decodedKey, err := base64.StdEncoding.DecodeString(strings.TrimSpace(secKeys[0]))
	if err != nil || len(decodedKey) != 16 {
		return false
	}
	return true
}

func headerContainsToken(h http.Header, key, want string, foldCase bool) bool {
	for _, line := range h.Values(key) {
		for _, part := range strings.Split(line, ",") {
			tok := strings.TrimSpace(part)
			if foldCase {
				if strings.EqualFold(tok, want) {
					return true
				}
			} else if tok == want {
				return true
			}
		}
	}
	return false
}

func peerLogAddr(r *http.Request) string {
	// X-Forwarded-For is recorded solely for operator diagnostics behind reverse proxies,
	// never for access control or security decisions.
	if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
		return fmt.Sprintf("%s (X-Forwarded-For: %s)", r.RemoteAddr, xff)
	}
	return r.RemoteAddr
}

func (s *Server) logHandshakeFailure(r *http.Request, err error) {
	reason := "handshake failed"
	switch {
	case errors.Is(err, noise.ErrClockSkew):
		reason = "clock skew"
	case errors.Is(err, noise.ErrReplay):
		reason = "replay detected"
	case errors.Is(err, noise.ErrHandshakeFailed):
		reason = "auth/protocol failed"
	}
	s.cfg.Logger.Printf("noise handshake rejected from %s [%s]: %v", peerLogAddr(r), reason, err)
}

func (s *Server) handleStream(ctx context.Context, stream *yamux.Stream) {
	defer func() { _ = stream.Close() }()

	_ = stream.SetReadDeadline(time.Now().Add(10 * time.Second))
	cmd, targetAddr, err := protocol.ReadRequest(stream)
	_ = stream.SetReadDeadline(time.Time{})
	if err != nil {
		return
	}

	switch cmd {
	case protocol.CmdTCPDial:
		s.handleTCPDial(ctx, stream, targetAddr)
	case protocol.CmdUDPStream:
		s.handleUDP(ctx, stream, targetAddr)
	case protocol.CmdProbeTCP:
		s.handleProbeTCP(ctx, stream, targetAddr)
	case protocol.CmdProbeUDP:
		s.handleProbeUDP(ctx, stream, targetAddr)
	default:
		_ = protocol.WriteResponse(stream, protocol.StatusBadRequest, []byte("unknown command"))
	}
}

func (s *Server) handleTCPDial(ctx context.Context, stream *yamux.Stream, target string) {
	dialCtx, cancel := context.WithTimeout(ctx, s.cfg.DialTimeout)
	defer cancel()

	addrs, port, denied, err := s.cfg.Allowlist.ResolveAllAndCheck(dialCtx, "tcp", target)
	if err != nil {
		status := protocol.StatusDialFailed
		if denied {
			status = protocol.StatusDeniedACL
		}
		_ = protocol.WriteResponse(stream, status, []byte(err.Error()))
		return
	}

	// Pre-dial target BEFORE acknowledging StatusOK so refused connections fail fast on client.
	// Dual-stack hostnames automatically fall back across all ACL-permitted IPv4/IPv6 addresses.
	dst, err := dialTCPCandidates(dialCtx, s.cfg.DialTimeout, 30*time.Second, addrs, port)
	if err != nil {
		_ = protocol.WriteResponse(stream, protocol.StatusDialFailed, []byte(err.Error()))
		return
	}
	defer func() { _ = dst.Close() }()

	if err := protocol.WriteResponse(stream, protocol.StatusOK, nil); err != nil {
		return
	}
	// Immediately close backend and stream if the session drops or Server.Shutdown runs,
	// since yamux.Session.Close() causes stream.Read to return io.EOF (which Pipe treats as
	// half-close) and otherwise leaves dst.Read blocked if the backend doesn't close on FIN.
	stopCloseOnCancel := context.AfterFunc(ctx, func() {
		_ = dst.Close()
		_ = stream.Close()
	})
	defer stopCloseOnCancel()

	Pipe(stream, dst)
}

func (s *Server) handleUDP(ctx context.Context, stream *yamux.Stream, target string) {
	resolveCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	_, udpAddr, denied, err := s.cfg.Allowlist.ResolveAndCheck(resolveCtx, "udp", target)
	if err != nil {
		status := protocol.StatusDialFailed
		if denied {
			status = protocol.StatusDeniedACL
		}
		_ = protocol.WriteResponse(stream, status, []byte(err.Error()))
		return
	}
	if err := protocol.WriteResponse(stream, protocol.StatusOK, nil); err != nil {
		return
	}
	_ = handleUDPStream(ctx, stream, udpAddr, s.cfg.UDPOptions)
}

func (s *Server) handleProbeTCP(ctx context.Context, stream *yamux.Stream, target string) {
	probeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	addrs, port, denied, err := s.cfg.Allowlist.ResolveAllAndCheck(probeCtx, "tcp", target)
	if err != nil {
		status := protocol.StatusDialFailed
		if denied {
			status = protocol.StatusDeniedACL
		}
		_ = protocol.WriteResponse(stream, status, []byte(err.Error()))
		return
	}
	c, err := dialTCPCandidates(probeCtx, 2*time.Second, -1, addrs, port)
	if err != nil {
		_ = protocol.WriteResponse(stream, protocol.StatusDialFailed, []byte(err.Error()))
		return
	}
	_ = c.Close()

	_ = protocol.WriteResponse(stream, protocol.StatusOK, nil)
}

func (s *Server) handleProbeUDP(ctx context.Context, stream *yamux.Stream, target string) {
	probeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	_, _, denied, err := s.cfg.Allowlist.ResolveAndCheck(probeCtx, "udp", target)
	if err != nil {
		status := protocol.StatusDialFailed
		if denied {
			status = protocol.StatusDeniedACL
		}
		_ = protocol.WriteResponse(stream, status, []byte(err.Error()))
		return
	}
	_ = protocol.WriteResponse(stream, protocol.StatusOK, nil)
}

// dialTCPCandidates dials one or more ACL-permitted IPv4/IPv6 candidates with RFC 8305
// Happy-Eyeballs interleaving and 250ms staggered fallback so dual-stack hostnames never
// get stuck when a service only listens on one address family.
func dialTCPCandidates(ctx context.Context, timeout, keepAlive time.Duration, addrs []netip.Addr, port int) (net.Conn, error) {
	portStr := strconv.Itoa(port)
	d := net.Dialer{Timeout: timeout, KeepAlive: keepAlive}
	if len(addrs) == 1 {
		return d.DialContext(ctx, "tcp", net.JoinHostPort(addrs[0].String(), portStr))
	}

	ordered := interleaveDualStack(addrs)
	raceCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	type dialRes struct {
		conn net.Conn
		err  error
	}
	resCh := make(chan dialRes)
	var won atomic.Bool

	startDial := func(ip netip.Addr) {
		go func() {
			c, err := d.DialContext(raceCtx, "tcp", net.JoinHostPort(ip.String(), portStr))
			if err == nil {
				// Guarantee only one winning connection is handed off; all late/concurrent
				// successes close immediately with zero FD leak.
				if !won.CompareAndSwap(false, true) {
					_ = c.Close()
					return
				}
			}
			select {
			case resCh <- dialRes{conn: c, err: err}:
			case <-raceCtx.Done():
				if c != nil {
					_ = c.Close()
				}
			}
		}()
	}

	const fallbackDelay = 250 * time.Millisecond
	started := 0
	completed := 0
	var firstErr error

	startDial(ordered[started])
	started++

	timer := time.NewTimer(fallbackDelay)
	defer timer.Stop()

	for completed < len(ordered) {
		var tick <-chan time.Time
		if started < len(ordered) {
			tick = timer.C
		}
		select {
		case res := <-resCh:
			completed++
			if res.err == nil {
				cancel()
				return res.conn, nil
			}
			if firstErr == nil {
				firstErr = res.err
			}
			// Immediate error (e.g. ECONNREFUSED): launch next candidate without waiting.
			if started < len(ordered) {
				startDial(ordered[started])
				started++
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				timer.Reset(fallbackDelay)
			}
		case <-tick:
			if started < len(ordered) {
				startDial(ordered[started])
				started++
				if started < len(ordered) {
					timer.Reset(fallbackDelay)
				}
			}
		case <-ctx.Done():
			won.Store(true)
			cancel()
			if firstErr != nil {
				return nil, firstErr
			}
			return nil, ctx.Err()
		}
	}
	return nil, firstErr
}

func yamuxWriteTimeout(keepAlive time.Duration) time.Duration {
	if keepAlive >= 5*time.Second {
		return 6 * time.Second
	}
	return 3 * time.Second
}

// interleaveDualStack alternates IPv4 and IPv6 candidates while preserving the primary family first.
func interleaveDualStack(addrs []netip.Addr) []netip.Addr {
	var primary, secondary []netip.Addr
	firstIs6 := addrs[0].Is6()
	for _, ip := range addrs {
		if ip.Is6() == firstIs6 {
			primary = append(primary, ip)
		} else {
			secondary = append(secondary, ip)
		}
	}
	if len(secondary) == 0 {
		return addrs
	}
	out := make([]netip.Addr, 0, len(addrs))
	for i := 0; i < len(primary) || i < len(secondary); i++ {
		if i < len(primary) {
			out = append(out, primary[i])
		}
		if i < len(secondary) {
			out = append(out, secondary[i])
		}
	}
	return out
}

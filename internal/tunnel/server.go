package tunnel

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/d0rvin/hushgate/internal/cert"
	"github.com/d0rvin/hushgate/internal/protocol"
	"github.com/hashicorp/yamux"
)

// ServerConfig configures the zero-config HushGate WSS relay server.
type ServerConfig struct {
	ListenAddr  string
	Path        string // defaults to "/ws"
	Token       string
	TLSCert     tls.Certificate
	Allowlist   *CIDRAllowlist
	DialTimeout time.Duration // defaults to 15s
	KeepAlive   time.Duration // defaults to 5s
	UDPOptions  UDPOptions
	Logger      *log.Logger
}

// Server accepts authenticated WSS connections, multiplexes them with Yamux, and
// dynamically dials TCP/UDP targets requested by clients.
type Server struct {
	cfg        ServerConfig
	httpServer *http.Server
	listener   net.Listener
	baseCtx    context.Context
	baseCancel context.CancelFunc
	sessSeq    atomic.Int64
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
	if cfg.Logger == nil {
		cfg.Logger = log.New(io.Discard, "", 0)
	}
	baseCtx, baseCancel := context.WithCancel(context.Background())
	s := &Server{
		cfg:        cfg,
		baseCtx:    baseCtx,
		baseCancel: baseCancel,
	}
	s.httpServer = &http.Server{
		Handler:           s,
		TLSConfig:         cert.ServerTLSConfig(cfg.TLSCert),
		ReadHeaderTimeout: 10 * time.Second,
		BaseContext:       func(net.Listener) context.Context { return baseCtx },
	}
	return s
}

// Start binds the TLS listener and begins serving in the background.
func (s *Server) Start() (net.Addr, error) {
	rawLn, err := net.Listen("tcp", s.cfg.ListenAddr)
	if err != nil {
		return nil, fmt.Errorf("listen %s: %w", s.cfg.ListenAddr, err)
	}
	tlsLn := tls.NewListener(rawLn, s.httpServer.TLSConfig)
	s.listener = tlsLn
	go func() {
		if err := s.httpServer.Serve(tlsLn); err != nil && err != http.ErrServerClosed {
			s.cfg.Logger.Printf("server stopped with error: %v", err)
		}
	}()
	return tlsLn.Addr(), nil
}

// Shutdown gracefully stops accepting new connections and cancels all active hijacked
// WSS/Yamux sessions so backend sockets are closed cleanly.
func (s *Server) Shutdown(ctx context.Context) error {
	s.baseCancel()
	return s.httpServer.Shutdown(ctx)
}

// ServeHTTP handles incoming HTTPS requests; non-WSS or unauthorized traffic gets a
// stealthy standard 404 Not Found without advertising HushGate.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != s.cfg.Path {
		http.NotFound(w, r)
		return
	}
	if !s.authorize(r) {
		http.NotFound(w, r)
		return
	}

	wsConn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		Subprotocols:       []string{protocol.Subprotocol},
		InsecureSkipVerify: true, // non-browser native clients send no Origin
	})
	if err != nil {
		s.cfg.Logger.Printf("ws accept failed from %s: %v", r.RemoteAddr, err)
		return
	}
	if wsConn.Subprotocol() != protocol.Subprotocol {
		_ = wsConn.Close(websocket.StatusProtocolError, "invalid subprotocol")
		return
	}

	sessID := s.sessSeq.Add(1)
	s.cfg.Logger.Printf("session#%d connected from %s", sessID, r.RemoteAddr)

	sessCtx, cancel := context.WithCancel(r.Context())
	defer cancel()

	netConn := websocket.NetConn(sessCtx, wsConn, websocket.MessageBinary)
	ymCfg := yamux.DefaultConfig()
	ymCfg.EnableKeepAlive = true
	ymCfg.KeepAliveInterval = s.cfg.KeepAlive
	ymCfg.ConnectionWriteTimeout = yamuxWriteTimeout(s.cfg.KeepAlive)
	ymCfg.MaxStreamWindowSize = 2 * 1024 * 1024
	ymCfg.LogOutput = io.Discard

	session, err := yamux.Server(netConn, ymCfg)
	if err != nil {
		_ = netConn.Close()
		s.cfg.Logger.Printf("session#%d yamux init failed: %v", sessID, err)
		return
	}
	defer session.Close()

	for {
		stream, err := session.AcceptStream()
		if err != nil {
			s.cfg.Logger.Printf("session#%d closed (%v)", sessID, err)
			return
		}
		go s.handleStream(sessCtx, stream)
	}
}

func (s *Server) authorize(r *http.Request) bool {
	if s.cfg.Token == "" {
		return true
	}
	const prefix = "Bearer "
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, prefix) {
		return false
	}
	provided := auth[len(prefix):]
	return subtle.ConstantTimeCompare([]byte(provided), []byte(s.cfg.Token)) == 1
}

func (s *Server) handleStream(ctx context.Context, stream *yamux.Stream) {
	defer stream.Close()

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
	defer dst.Close()

	if err := protocol.WriteResponse(stream, protocol.StatusOK, nil); err != nil {
		return
	}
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

	start := time.Now()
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

	rttMs := clampUint16(time.Since(start).Milliseconds())
	_ = protocol.WriteResponse(stream, protocol.StatusOK, protocol.EncodeRTT(rttMs))
}

func (s *Server) handleProbeUDP(ctx context.Context, stream *yamux.Stream, target string) {
	probeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	start := time.Now()
	_, _, denied, err := s.cfg.Allowlist.ResolveAndCheck(probeCtx, "udp", target)
	if err != nil {
		status := protocol.StatusDialFailed
		if denied {
			status = protocol.StatusDeniedACL
		}
		_ = protocol.WriteResponse(stream, status, []byte(err.Error()))
		return
	}
	rttMs := clampUint16(time.Since(start).Milliseconds())
	_ = protocol.WriteResponse(stream, protocol.StatusOK, protocol.EncodeRTT(rttMs))
}

func clampUint16(v int64) uint16 {
	if v < 1 {
		return 1
	}
	if v > 65535 {
		return 65535
	}
	return uint16(v)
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
	resCh := make(chan dialRes, len(ordered))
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

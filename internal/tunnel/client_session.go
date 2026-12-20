package tunnel

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/d0rvin/hushgate/internal/model"
	"github.com/d0rvin/hushgate/internal/noise"
	"github.com/d0rvin/hushgate/internal/protocol"
	"github.com/hashicorp/yamux"
)

// SessionOptions controls GatewaySession keepalive, backoff, dial/handshake timeouts, TLS roots, and grace timings.
type SessionOptions struct {
	KeepAlive        time.Duration  // defaults to 5s
	HandshakeTimeout time.Duration  // defaults to 8s
	MinBackoff       time.Duration  // defaults to 1s
	MaxBackoff       time.Duration  // defaults to 15s
	ReconnectGrace   time.Duration  // defaults to 4s
	DialTimeout      time.Duration  // defaults to 15s
	TLSRootCAs       *x509.CertPool // nil = OS system CA roots; non-nil = custom roots (tests)
	MaxNoiseFrames   uint64         // 0 = default (1<<32)
	OnStateChange    func(model.GatewayStatus)
	OnLog            func(level, msg string)
}

func (o SessionOptions) withDefaults() SessionOptions {
	if o.KeepAlive <= 0 {
		o.KeepAlive = 5 * time.Second
	}
	if o.HandshakeTimeout <= 0 {
		o.HandshakeTimeout = 8 * time.Second
	}
	if o.MinBackoff <= 0 {
		o.MinBackoff = 1 * time.Second
	}
	if o.MaxBackoff <= 0 {
		o.MaxBackoff = 15 * time.Second
	}
	if o.ReconnectGrace <= 0 {
		o.ReconnectGrace = 4 * time.Second
	}
	if o.DialTimeout <= 0 {
		o.DialTimeout = 15 * time.Second
	}
	return o
}

type reconnectReq struct {
	target *yamux.Session // non-nil: only tear down if current session matches target
	reason string
}

// GatewaySession maintains one resilient WS/WSS + Noise + Yamux multiplexed session to a single gateway.
type GatewaySession struct {
	cfg  model.GatewayConfig
	opts SessionOptions

	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}

	mu         sync.RWMutex
	session    *yamux.Session
	cancelConn context.CancelFunc
	readyCh    chan struct{} // closed while session != nil
	status     model.GatewayStatus
	everUp     bool

	// TriggerReconnect / ProbeOrReconnect / display name update helpers.
	displayNameVal string
	reconnectCh    chan reconnectReq
	wakeBackoffCh  chan string
	started        atomic.Bool
	probing        atomic.Bool
}

func NewGatewaySession(cfg model.GatewayConfig, opts SessionOptions) (*GatewaySession, error) {
	if _, _, err := noise.ParsePublicKey(cfg.PublicKey); err != nil {
		return nil, fmt.Errorf("gateway %q public key: %w", cfg.Name, err)
	}
	if strings.TrimSpace(cfg.Token) == "" {
		return nil, fmt.Errorf("gateway %q: missing token", cfg.Name)
	}
	opts = opts.withDefaults()
	ctx, cancel := context.WithCancel(context.Background())
	return &GatewaySession{
		cfg:            cfg,
		opts:           opts,
		ctx:            ctx,
		cancel:         cancel,
		done:           make(chan struct{}),
		readyCh:        make(chan struct{}),
		displayNameVal: cfg.Name,
		status: model.GatewayStatus{
			ID:    cfg.ID,
			State: model.GatewayStandby,
		},
		reconnectCh:   make(chan reconnectReq, 4),
		wakeBackoffCh: make(chan string, 4),
	}, nil
}

// SetDisplayName updates the human-readable gateway label used in logs without interrupting WSS.
func (g *GatewaySession) SetDisplayName(name string) {
	g.mu.Lock()
	g.displayNameVal = name
	g.mu.Unlock()
}

// UpdateTimingOptions hot-updates mutable client-side timing parameters safely.
// Callers should trigger reconnect separately when KeepAlive changes.
func (g *GatewaySession) UpdateTimingOptions(opts SessionOptions) {
	g.mu.Lock()
	if opts.KeepAlive > 0 {
		g.opts.KeepAlive = opts.KeepAlive
	}
	if opts.HandshakeTimeout > 0 {
		g.opts.HandshakeTimeout = opts.HandshakeTimeout
	}
	if opts.MaxBackoff > 0 {
		g.opts.MaxBackoff = opts.MaxBackoff
	}
	if opts.ReconnectGrace > 0 {
		g.opts.ReconnectGrace = opts.ReconnectGrace
	}
	if opts.DialTimeout > 0 {
		g.opts.DialTimeout = opts.DialTimeout
	}
	g.mu.Unlock()
}

func (g *GatewaySession) timingOpts() SessionOptions {
	g.mu.RLock()
	o := g.opts
	g.mu.RUnlock()
	return o
}

func (g *GatewaySession) displayName() string {
	g.mu.RLock()
	n := g.displayNameVal
	g.mu.RUnlock()
	return n
}

// Start launches the background connect/reconnect loop.
func (g *GatewaySession) Start() {
	if !g.started.CompareAndSwap(false, true) {
		return
	}
	// Mark connecting under g.mu without invoking OnStateChange synchronously,
	// avoiding any re-entrant lock cycle when callers hold their own mutex.
	g.mu.Lock()
	g.status.State = model.GatewayConnecting
	g.mu.Unlock()
	go g.runLoop()
}

// Close stops the gateway session and tears down any active WSS/Yamux connection.
func (g *GatewaySession) Close() {
	g.cancel()
	g.closeActiveConn()
	if g.started.Load() {
		<-g.done
	}
}

// TriggerReconnect immediately tears down any stale connection, resets backoff to 0,
// and triggers an immediate reconnect attempt (used for explicit manual reconnect).
func (g *GatewaySession) TriggerReconnect(reason string) {
	if g.ctx.Err() != nil {
		return
	}
	g.mu.RLock()
	sess := g.session
	cancelConn := g.cancelConn
	g.mu.RUnlock()

	if sess != nil {
		select {
		case g.reconnectCh <- reconnectReq{target: sess, reason: reason}:
		default:
		}
		if cancelConn != nil {
			cancelConn()
		}
		_ = sess.Close()
		return
	}
	select {
	case g.wakeBackoffCh <- reason:
	default:
	}
}

// ProbeOrReconnect checks whether the active session is still responsive after an OS
// sleep/wake or network-online event. If the session answers a fast Yamux Ping within
// probeTimeout, it is kept intact without disrupting active forwarded streams. If no
// session is active (e.g. sleeping in reconnect backoff) or the ping fails/times out,
// the stale connection is torn down and an immediate reconnect is triggered.
// Returns true if a reconnect/wake-up was triggered.
func (g *GatewaySession) ProbeOrReconnect(reason string, probeTimeout time.Duration) bool {
	if g.ctx.Err() != nil {
		return false
	}
	if probeTimeout <= 0 {
		probeTimeout = 2 * time.Second
	}

	g.mu.RLock()
	sess := g.session
	cancelConn := g.cancelConn
	g.mu.RUnlock()

	if sess == nil || sess.IsClosed() {
		select {
		case g.wakeBackoffCh <- reason:
		default:
		}
		return true
	}

	// Coalesce concurrent probes on the same live session.
	if !g.probing.CompareAndSwap(false, true) {
		return false
	}
	defer g.probing.Store(false)

	errCh := make(chan error, 1)
	go func() {
		_, err := sess.Ping()
		errCh <- err
	}()

	timer := time.NewTimer(probeTimeout)
	defer timer.Stop()

	select {
	case err := <-errCh:
		if err == nil {
			// Healthy and responsive: keep the existing tunnel and all active streams alive.
			return false
		}
	case <-timer.C:
		// Ping timed out: likely a half-open / blackholed socket after sleep or route switch.
	case <-sess.CloseChan():
		// Session died while probing.
	case <-g.ctx.Done():
		return false
	}

	// Only tear down if sess is still the active session so we never clobber a newer one.
	g.mu.RLock()
	stillCurrent := g.session == sess
	g.mu.RUnlock()
	if !stillCurrent {
		return false
	}

	// Tag the reconnect request with sess BEFORE closing so runLoop never confuses it
	// for a freshly connected successor session.
	select {
	case g.reconnectCh <- reconnectReq{target: sess, reason: reason}:
	default:
	}
	// Cancel the underlying WebSocket context first so dead sockets don't block on a
	// 5-second WebSocket close handshake inside sess.Close().
	if cancelConn != nil {
		cancelConn()
	}
	_ = sess.Close()
	return true
}

// Status returns a snapshot of the current gateway runtime status.
func (g *GatewaySession) Status() model.GatewayStatus {
	g.mu.RLock()
	st := g.status
	if g.session != nil {
		st.ActiveStreams = g.session.NumStreams()
	}
	g.mu.RUnlock()
	return st
}

// WaitSession returns an active Yamux session, waiting up to grace during transient reconnects.
func (g *GatewaySession) WaitSession(ctx context.Context, grace time.Duration) (*yamux.Session, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if g.ctx.Err() != nil {
		return nil, errors.New("gateway closed")
	}
	if grace <= 0 {
		grace = g.timingOpts().ReconnectGrace
	}
	var timer *time.Timer
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()

	for {
		g.mu.RLock()
		sess := g.session
		ch := g.readyCh
		st := g.status.State
		g.mu.RUnlock()

		if sess != nil && !sess.IsClosed() {
			return sess, nil
		}
		if st == model.GatewayStandby && !g.started.Load() {
			return nil, errors.New("gateway not started")
		}
		if timer == nil {
			timer = time.NewTimer(grace)
		}

		// When a dead session is still attached pending detachSession(), readyCh is
		// already closed; wait briefly instead of busy-spinning on the closed channel.
		if sess != nil {
			retry := time.NewTimer(10 * time.Millisecond)
			select {
			case <-ctx.Done():
				retry.Stop()
				return nil, ctx.Err()
			case <-g.ctx.Done():
				retry.Stop()
				return nil, errors.New("gateway closed")
			case <-timer.C:
				retry.Stop()
				return nil, errors.New("gateway reconnect timeout")
			case <-retry.C:
				continue
			}
		}

		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-g.ctx.Done():
			return nil, errors.New("gateway closed")
		case <-timer.C:
			return nil, errors.New("gateway reconnect timeout")
		case <-ch:
			// Loop to re-check session.
		}
	}
}

// OpenTCP opens a Yamux stream and asks the server to dial target over TCP.
func (g *GatewaySession) OpenTCP(ctx context.Context, target string) (*yamux.Stream, error) {
	return g.openCommandStream(ctx, protocol.CmdTCPDial, target)
}

// OpenUDP opens a Yamux stream bound to a remote UDP target.
func (g *GatewaySession) OpenUDP(ctx context.Context, target string) (*yamux.Stream, error) {
	return g.openCommandStream(ctx, protocol.CmdUDPStream, target)
}

func (g *GatewaySession) openCommandStream(ctx context.Context, cmd byte, target string) (*yamux.Stream, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	opts := g.timingOpts()
	sess, err := g.WaitSession(ctx, opts.ReconnectGrace)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	stream, err := sess.OpenStream()
	if err != nil {
		return nil, err
	}

	// Set the timeout deadline BEFORE registering context.AfterFunc so an immediate
	// cancellation callback can never be overwritten by the longer dial deadline.
	_ = stream.SetDeadline(time.Now().Add(opts.DialTimeout))
	stopCancel := context.AfterFunc(ctx, func() {
		_ = stream.SetDeadline(time.Now())
	})
	defer stopCancel()

	if err := ctx.Err(); err != nil {
		_ = stream.Close()
		return nil, err
	}
	if err := protocol.WriteRequest(stream, cmd, target); err != nil {
		_ = stream.Close()
		return nil, err
	}
	status, extra, err := protocol.ReadResponse(stream)
	stopCancel()
	if ctx.Err() != nil {
		_ = stream.Close()
		return nil, ctx.Err()
	}
	_ = stream.SetDeadline(time.Time{})
	if err != nil {
		_ = stream.Close()
		return nil, err
	}
	if status != protocol.StatusOK {
		_ = stream.Close()
		msg := string(extra)
		if msg == "" {
			msg = fmt.Sprintf("server rejected stream (status 0x%02x)", status)
		}
		return nil, errors.New(msg)
	}
	return stream, nil
}

// ProbeTarget runs an end-to-end probe on the server (TCP connect or UDP resolve/ACL check).
func (g *GatewaySession) ProbeTarget(ctx context.Context, proto model.Protocol, target string) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	sess, err := g.WaitSession(ctx, 2*time.Second)
	if err != nil {
		return 0, err
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	stream, err := sess.OpenStream()
	if err != nil {
		return 0, err
	}
	defer func() { _ = stream.Close() }()

	cmd := protocol.CmdProbeTCP
	if proto == model.ProtoUDP {
		cmd = protocol.CmdProbeUDP
	}

	start := time.Now()
	_ = stream.SetDeadline(time.Now().Add(4 * time.Second))
	stopCancel := context.AfterFunc(ctx, func() {
		_ = stream.SetDeadline(time.Now())
	})
	defer stopCancel()

	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if err := protocol.WriteRequest(stream, cmd, target); err != nil {
		return 0, err
	}
	status, extra, err := protocol.ReadResponse(stream)
	if ctx.Err() != nil {
		return 0, ctx.Err()
	}
	if err != nil {
		return 0, err
	}
	if status != protocol.StatusOK {
		msg := string(extra)
		if msg == "" {
			msg = fmt.Sprintf("probe failed (status 0x%02x)", status)
		}
		return 0, errors.New(msg)
	}
	totalMs := int(time.Since(start).Milliseconds())
	if totalMs < 1 {
		totalMs = 1
	}
	return totalMs, nil
}

func (g *GatewaySession) runLoop() {
	defer close(g.done)
	defer g.setState(model.GatewayStandby, 0, "")

	backoff := g.opts.MinBackoff

	for {
		if g.ctx.Err() != nil {
			return
		}

		// Drain any coalesced wake-ups and stale reconnect requests before dialing.
		drainWakeBackoff(g.wakeBackoffCh)
		drainReconnectReqs(g.reconnectCh)

		g.mu.RLock()
		wasUp := g.everUp
		g.mu.RUnlock()
		if wasUp {
			g.setState(model.GatewayReconnecting, 0, "")
		} else {
			g.setState(model.GatewayConnecting, 0, "")
		}

		sess, cancelConn, rttMs, err := g.dialOnce()
		if err != nil {
			if g.ctx.Err() != nil {
				return
			}
			g.setState(model.GatewayUnreachable, 0, err.Error())
			g.log("info", fmt.Sprintf("Gateway %q unreachable (%v), standby retry in %s", g.displayName(), err, backoff))

			wait := jitterDuration(backoff)
			maxBackoff := g.timingOpts().MaxBackoff
			backoff *= 2
			if backoff > maxBackoff {
				backoff = maxBackoff
			}

			timer := time.NewTimer(wait)
			select {
			case <-g.ctx.Done():
				timer.Stop()
				return
			case reason := <-g.wakeBackoffCh:
				timer.Stop()
				backoff = g.opts.MinBackoff
				g.log("info", fmt.Sprintf("Gateway %q immediate probe triggered (%s)", g.displayName(), reason))
			case <-timer.C:
			}
			continue
		}

		// Connected!
		backoff = g.opts.MinBackoff
		g.attachSession(sess, cancelConn)
		g.setState(model.GatewayConnected, rttMs, "")
		g.log("ok", fmt.Sprintf("Connected to %q (%dms)", g.displayName(), rttMs))

		// Block until session dies, context cancels, or a reconnect targeting this exact session arrives.
	connectedWait:
		for {
			select {
			case <-g.ctx.Done():
				g.detachSession()
				return
			case req := <-g.reconnectCh:
				if req.target != nil && req.target != sess {
					continue
				}
				g.log("warn", fmt.Sprintf("Reconnecting to %q (%s)", g.displayName(), req.reason))
				g.detachSession()
				break connectedWait
			case <-sess.CloseChan():
				if reason := drainMatchingReconnect(g.reconnectCh, sess); reason != "" {
					g.log("warn", fmt.Sprintf("Reconnecting to %q (%s)", g.displayName(), reason))
				} else {
					g.log("warn", fmt.Sprintf("Connection to %q interrupted, reconnecting...", g.displayName()))
				}
				g.detachSession()
				break connectedWait
			}
		}
	}
}

func (g *GatewaySession) dialOnce() (*yamux.Session, context.CancelFunc, int, error) {
	opts := g.timingOpts()
	handshakeDeadline := time.Now().Add(opts.HandshakeTimeout)
	dialCtx, cancelDial := context.WithDeadline(g.ctx, handshakeDeadline)
	defer cancelDial()

	tr := &http.Transport{
		ForceAttemptHTTP2:  false, // WebSocket Upgrade requires HTTP/1.1
		DisableCompression: true,
		ReadBufferSize:     64 * 1024,
		WriteBufferSize:    64 * 1024,
	}
	if g.cfg.TLS {
		tr.TLSClientConfig = &tls.Config{
			MinVersion:         tls.VersionTLS12,
			RootCAs:            opts.TLSRootCAs,
			InsecureSkipVerify: g.cfg.TLSInsecure,
		}
		tr.TLSHandshakeTimeout = opts.HandshakeTimeout
		tr.Proxy = http.ProxyFromEnvironment
	} else {
		tr.TLSClientConfig = nil
		tr.Proxy = nil // Never route direct LAN ws:// through HTTP_PROXY
	}
	defer tr.CloseIdleConnections()

	httpClient := &http.Client{Transport: tr}

	start := time.Now()
	wsConn, resp, err := websocket.Dial(dialCtx, g.cfg.WSURL(), &websocket.DialOptions{
		HTTPClient:   httpClient,
		Subprotocols: []string{protocol.Subprotocol},
	})
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	if err != nil {
		return nil, nil, 0, err
	}
	if wsConn.Subprotocol() != protocol.Subprotocol {
		_ = wsConn.CloseNow()
		return nil, nil, 0, fmt.Errorf("noise handshake: server did not negotiate subprotocol %s", protocol.Subprotocol)
	}

	connCtx, cancelConn := context.WithCancel(g.ctx)
	rawNetConn := &wsCloseNowConn{
		Conn: websocket.NetConn(connCtx, wsConn, websocket.MessageBinary),
		ws:   wsConn,
	}
	wsConn.SetReadLimit(preAuthWSReadLimit)

	remaining := time.Until(handshakeDeadline)
	if remaining <= 0 {
		cancelConn()
		_ = rawNetConn.Close()
		return nil, nil, 0, fmt.Errorf("noise handshake: %w", context.DeadlineExceeded)
	}

	stopHandshakeCancel := context.AfterFunc(dialCtx, func() {
		_ = wsConn.CloseNow()
	})
	secureConn, err := noise.ClientHandshake(rawNetConn, g.cfg.PublicKey, g.cfg.Token, noise.HandshakeOptions{
		Timeout:   remaining,
		MaxFrames: g.opts.MaxNoiseFrames,
	})
	if !stopHandshakeCancel() || err != nil {
		if err == nil {
			err = dialCtx.Err()
		}
		cancelConn()
		if secureConn != nil {
			_ = secureConn.Close()
		} else {
			_ = rawNetConn.Close()
		}
		return nil, nil, 0, fmt.Errorf("noise handshake: %w", err)
	}
	wsConn.SetReadLimit(-1)

	// Ensure fast teardown on connCtx cancellation (Close or blackhole recovery)
	// without blocking on a 5-second WebSocket close handshake.
	stopSessionClose := context.AfterFunc(connCtx, func() {
		_ = wsConn.CloseNow()
	})
	cleanupConn := func() {
		stopSessionClose()
		cancelConn()
		_ = wsConn.CloseNow()
	}

	ymCfg := yamux.DefaultConfig()
	ymCfg.EnableKeepAlive = true
	ymCfg.KeepAliveInterval = opts.KeepAlive
	ymCfg.ConnectionWriteTimeout = yamuxWriteTimeout(opts.KeepAlive)
	ymCfg.MaxStreamWindowSize = 2 * 1024 * 1024
	// Keep a finite half-close timeout (matching yamux's 5m default) so aborted or
	// force-closed streams are RST-reaped rather than permanently leaking stream
	// windows, map entries, and peer goroutines/FDs (yamux v0.1.2 lacks Stream.Reset).
	ymCfg.StreamCloseTimeout = 5 * time.Minute
	ymCfg.LogOutput = io.Discard

	sess, err := yamux.Client(secureConn, ymCfg)
	if err != nil {
		cleanupConn()
		_ = secureConn.Close()
		return nil, nil, 0, err
	}

	// Verify yamux ping round-trip right away to measure accurate RTT,
	// bounded by dialCtx so a half-open peer cannot hang dialOnce.
	stopPingCancel := context.AfterFunc(dialCtx, func() {
		_ = sess.Close()
		_ = wsConn.CloseNow()
	})
	rtt, err := sess.Ping()
	if !stopPingCancel() || err != nil {
		if err == nil {
			err = dialCtx.Err()
		}
		_ = sess.Close()
		cleanupConn()
		return nil, nil, 0, fmt.Errorf("initial yamux ping: %w", err)
	}
	rttMs := int(rtt.Milliseconds())
	if rttMs < 1 {
		rttMs = int(time.Since(start).Milliseconds())
		if rttMs < 1 {
			rttMs = 1
		}
	}
	return sess, cleanupConn, rttMs, nil
}

func (g *GatewaySession) attachSession(sess *yamux.Session, cancelConn context.CancelFunc) {
	g.mu.Lock()
	g.session = sess
	g.cancelConn = cancelConn
	g.everUp = true
	select {
	case <-g.readyCh:
	default:
		close(g.readyCh)
	}
	g.mu.Unlock()
}

func (g *GatewaySession) detachSession() {
	g.mu.Lock()
	sess := g.session
	cancelConn := g.cancelConn
	g.session = nil
	g.cancelConn = nil
	select {
	case <-g.readyCh:
		g.readyCh = make(chan struct{})
	default:
	}
	g.mu.Unlock()

	if sess != nil {
		_ = sess.Close()
	}
	if cancelConn != nil {
		cancelConn()
	}
}

func (g *GatewaySession) closeActiveConn() {
	g.mu.RLock()
	sess := g.session
	cancelConn := g.cancelConn
	g.mu.RUnlock()
	if sess != nil {
		_ = sess.Close()
	}
	if cancelConn != nil {
		cancelConn()
	}
}

func (g *GatewaySession) setState(state model.GatewayState, rttMs int, lastErr string) {
	g.mu.Lock()
	st := model.GatewayStatus{
		ID:        g.cfg.ID,
		State:     state,
		RTTMs:     rttMs,
		LastError: lastErr,
	}
	if g.session != nil {
		st.ActiveStreams = g.session.NumStreams()
	}
	g.status = st
	g.mu.Unlock()

	if g.opts.OnStateChange != nil {
		g.opts.OnStateChange(st)
	}
}

func (g *GatewaySession) log(level, msg string) {
	if g.opts.OnLog != nil {
		g.opts.OnLog(level, msg)
	}
}

func drainWakeBackoff(ch chan string) {
	for {
		select {
		case <-ch:
		default:
			return
		}
	}
}

func drainReconnectReqs(ch chan reconnectReq) {
	for {
		select {
		case <-ch:
		default:
			return
		}
	}
}

func drainMatchingReconnect(ch chan reconnectReq, target *yamux.Session) string {
	for {
		select {
		case req := <-ch:
			if req.target == nil || req.target == target {
				return req.reason
			}
		default:
			return ""
		}
	}
}

func jitterDuration(d time.Duration) time.Duration {
	if d <= 0 {
		return 0
	}
	// +/- 15% jitter to prevent thundering herds.
	delta := float64(d) * 0.15
	offset := (rand.Float64()*2 - 1) * delta
	return time.Duration(float64(d) + offset)
}

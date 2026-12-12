package tunnel

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/d0rvin/hushgate/internal/cert"
	"github.com/d0rvin/hushgate/internal/model"
	"github.com/hashicorp/yamux"

	"github.com/d0rvin/hushgate/internal/protocol"
)

// SessionOptions controls GatewaySession keepalive, backoff, and grace timings.
type SessionOptions struct {
	KeepAlive        time.Duration // defaults to 5s
	HandshakeTimeout time.Duration // defaults to 8s
	MinBackoff       time.Duration // defaults to 1s
	MaxBackoff       time.Duration // defaults to 15s
	ReconnectGrace   time.Duration // defaults to 4s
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
	return o
}

// GatewaySession maintains one resilient WSS + Yamux multiplexed session to a single gateway.
type GatewaySession struct {
	cfg       model.GatewayConfig
	opts      SessionOptions
	tlsConfig *tls.Config

	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}

	mu         sync.RWMutex
	session    *yamux.Session
	cancelConn context.CancelFunc
	readyCh    chan struct{} // closed while session != nil
	status     model.GatewayStatus
	everUp     bool

	// TriggerReconnect / display name update helpers.
	displayNameVal string
	triggerCh      chan string
	started        atomic.Bool
	probing        atomic.Bool
}

func NewGatewaySession(cfg model.GatewayConfig, opts SessionOptions) (*GatewaySession, error) {
	tlsCfg, err := cert.ClientTLSConfig(cfg.Fingerprint)
	if err != nil {
		return nil, fmt.Errorf("gateway %q tls config: %w", cfg.Name, err)
	}
	opts = opts.withDefaults()
	ctx, cancel := context.WithCancel(context.Background())
	return &GatewaySession{
		cfg:            cfg,
		opts:           opts,
		tlsConfig:      tlsCfg,
		ctx:            ctx,
		cancel:         cancel,
		done:           make(chan struct{}),
		readyCh:        make(chan struct{}),
		displayNameVal: cfg.Name,
		status: model.GatewayStatus{
			ID:        cfg.ID,
			State:     model.GatewayStandby,
			UpdatedAt: time.Now(),
		},
		triggerCh: make(chan string, 4),
	}, nil
}

// SetDisplayName updates the human-readable gateway label used in logs without interrupting WSS.
func (g *GatewaySession) SetDisplayName(name string) {
	g.mu.Lock()
	g.displayNameVal = name
	g.mu.Unlock()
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
	g.status.UpdatedAt = time.Now()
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
	g.closeActiveConn()
	select {
	case g.triggerCh <- reason:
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
	if probeTimeout <= 0 {
		probeTimeout = 2 * time.Second
	}

	g.mu.RLock()
	sess := g.session
	cancelConn := g.cancelConn
	g.mu.RUnlock()

	if sess == nil || sess.IsClosed() {
		select {
		case g.triggerCh <- reason:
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

	// Cancel the underlying WebSocket context first so dead sockets don't block on a
	// 5-second WebSocket close handshake inside sess.Close().
	if cancelConn != nil {
		cancelConn()
	}
	_ = sess.Close()
	select {
	case g.triggerCh <- reason:
	default:
	}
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
	if grace <= 0 {
		grace = g.opts.ReconnectGrace
	}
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

		timer := time.NewTimer(grace)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-g.ctx.Done():
			timer.Stop()
			return nil, errors.New("gateway closed")
		case <-timer.C:
			return nil, errors.New("gateway reconnect timeout")
		case <-ch:
			timer.Stop()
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
	sess, err := g.WaitSession(ctx, g.opts.ReconnectGrace)
	if err != nil {
		return nil, err
	}
	stream, err := sess.OpenStream()
	if err != nil {
		return nil, err
	}

	stopCancel := context.AfterFunc(ctx, func() {
		_ = stream.SetDeadline(time.Now())
	})
	defer stopCancel()

	_ = stream.SetDeadline(time.Now().Add(15 * time.Second))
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
	sess, err := g.WaitSession(ctx, 2*time.Second)
	if err != nil {
		return 0, err
	}
	stream, err := sess.OpenStream()
	if err != nil {
		return 0, err
	}
	defer stream.Close()

	cmd := protocol.CmdProbeTCP
	if proto == model.ProtoUDP {
		cmd = protocol.CmdProbeUDP
	}

	start := time.Now()
	stopCancel := context.AfterFunc(ctx, func() {
		_ = stream.SetDeadline(time.Now())
	})
	defer stopCancel()

	_ = stream.SetDeadline(time.Now().Add(4 * time.Second))
	if err := protocol.WriteRequest(stream, cmd, target); err != nil {
		return 0, err
	}
	status, extra, err := protocol.ReadResponse(stream)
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

		// Drain any coalesced triggers before dialing.
		drainTriggers(g.triggerCh)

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
			backoff *= 2
			if backoff > g.opts.MaxBackoff {
				backoff = g.opts.MaxBackoff
			}

			timer := time.NewTimer(wait)
			select {
			case <-g.ctx.Done():
				timer.Stop()
				return
			case reason := <-g.triggerCh:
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

		// Block until session dies, context cancels, or an external wake/network trigger arrives.
		select {
		case <-g.ctx.Done():
			g.detachSession()
			return
		case reason := <-g.triggerCh:
			g.log("warn", fmt.Sprintf("Reconnecting to %q (%s)", g.displayName(), reason))
			g.detachSession()
		case <-sess.CloseChan():
			g.log("warn", fmt.Sprintf("Connection to %q interrupted, reconnecting...", g.displayName()))
			g.detachSession()
		}
	}
}

func (g *GatewaySession) dialOnce() (*yamux.Session, context.CancelFunc, int, error) {
	dialCtx, cancelDial := context.WithTimeout(g.ctx, g.opts.HandshakeTimeout)
	defer cancelDial()

	httpClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig:     g.tlsConfig.Clone(),
			ForceAttemptHTTP2:   false, // WebSocket Upgrade requires HTTP/1.1
			DisableCompression:  true,
			ReadBufferSize:      64 * 1024,
			WriteBufferSize:     64 * 1024,
			TLSHandshakeTimeout: g.opts.HandshakeTimeout,
		},
	}

	headers := http.Header{}
	if g.cfg.Token != "" {
		headers.Set("Authorization", "Bearer "+g.cfg.Token)
	}

	start := time.Now()
	wsConn, _, err := websocket.Dial(dialCtx, g.cfg.WSSURL(), &websocket.DialOptions{
		HTTPClient:   httpClient,
		HTTPHeader:   headers,
		Subprotocols: []string{protocol.Subprotocol},
	})
	if err != nil {
		return nil, nil, 0, err
	}

	connCtx, cancelConn := context.WithCancel(g.ctx)
	netConn := websocket.NetConn(connCtx, wsConn, websocket.MessageBinary)

	ymCfg := yamux.DefaultConfig()
	ymCfg.EnableKeepAlive = true
	ymCfg.KeepAliveInterval = g.opts.KeepAlive
	ymCfg.ConnectionWriteTimeout = yamuxWriteTimeout(g.opts.KeepAlive)
	ymCfg.MaxStreamWindowSize = 2 * 1024 * 1024
	ymCfg.LogOutput = io.Discard

	sess, err := yamux.Client(netConn, ymCfg)
	if err != nil {
		cancelConn()
		_ = netConn.Close()
		return nil, nil, 0, err
	}

	// Verify yamux ping round-trip right away to measure accurate RTT.
	rtt, err := sess.Ping()
	if err != nil {
		_ = sess.Close()
		cancelConn()
		return nil, nil, 0, fmt.Errorf("initial yamux ping: %w", err)
	}
	rttMs := int(rtt.Milliseconds())
	if rttMs < 1 {
		rttMs = int(time.Since(start).Milliseconds())
		if rttMs < 1 {
			rttMs = 1
		}
	}
	return sess, cancelConn, rttMs, nil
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
		UpdatedAt: time.Now(),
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

func drainTriggers(ch chan string) {
	for {
		select {
		case <-ch:
		default:
			return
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

package tunnel

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/d0rvin/hushgate/internal/model"
	"github.com/d0rvin/hushgate/internal/protocol"
)

// ConfigPersister decouples Engine from concrete encrypted storage implementations.
type ConfigPersister interface {
	Save(cfg model.AppConfig) error
}

type ruleRuntime struct {
	rule           model.RuleConfig
	groupName      string
	gwID           string
	gwName         string
	allowLAN       bool
	listenAddr     string
	udpIdleTimeout time.Duration
	tcpLns         []*TCPListener
	udpLns         []*UDPListener
	errText        string
}

func (rr *ruleRuntime) updateMeta(meta ConnMeta) {
	for _, ln := range rr.tcpLns {
		if ln != nil {
			ln.SetMeta(meta)
		}
	}
	for _, ln := range rr.udpLns {
		if ln != nil {
			ln.SetMeta(meta)
		}
	}
}

func (rr *ruleRuntime) close() {
	for _, ln := range rr.tcpLns {
		if ln != nil {
			_ = ln.Close()
		}
	}
	rr.tcpLns = nil
	for _, ln := range rr.udpLns {
		if ln != nil {
			_ = ln.Close()
		}
	}
	rr.udpLns = nil
}

// Engine is the headless tunnel orchestration core. It has ZERO dependency on any UI
// package; UIs subscribe to state changes, read immutable Snapshots, and invoke commands.
type Engine struct {
	mu        sync.Mutex
	saveMu    sync.Mutex // serializes disk/keyring persistence outside e.mu
	cfg       model.AppConfig
	persister ConfigPersister
	pausedAll bool

	sessions    map[string]*GatewaySession
	gwStatus    map[string]model.GatewayStatus
	listeners   map[string]*ruleRuntime // ruleID -> active local listeners
	ruleProbes  map[string]model.RuleStatus
	conns       *ConnTracker
	logs        []model.LogEntry
	subscribers  map[int]func()
	nextSubID    int
	probeResetCh chan struct{}

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

func NewEngine(initial model.AppConfig, persister ConfigPersister) *Engine {
	cfg := initial.Clone()
	cfg.Settings = cfg.Settings.Normalize()
	ctx, cancel := context.WithCancel(context.Background())
	e := &Engine{
		cfg:          cfg,
		persister:    persister,
		sessions:     make(map[string]*GatewaySession),
		gwStatus:     make(map[string]model.GatewayStatus),
		listeners:    make(map[string]*ruleRuntime),
		ruleProbes:   make(map[string]model.RuleStatus),
		conns:        NewConnTracker(nil),
		subscribers:  make(map[int]func()),
		probeResetCh: make(chan struct{}, 1),
		ctx:          ctx,
		cancel:       cancel,
	}
	return e
}

// ConnSnapshot returns active/closed forwarded connections and live traffic telemetry.
func (e *Engine) ConnSnapshot() model.ConnSnapshot {
	return e.conns.Snapshot()
}

// SampleTraffic recomputes per-connection and aggregate transfer speeds (bytes/sec).
func (e *Engine) SampleTraffic() {
	e.conns.Sample()
}

// CloseConn forcibly terminates one active TCP/UDP connection by ID.
func (e *Engine) CloseConn(id uint64) {
	e.conns.CloseConn(id)
}

// CloseAllConns forcibly terminates all currently active forwarded connections.
func (e *Engine) CloseAllConns() {
	e.conns.CloseAll()
}

// ClearClosedConns clears the closed connection debug history.
func (e *Engine) ClearClosedConns() {
	e.conns.ClearClosed()
}

// Start launches background reconciliation, the pure-Go sleep/network watchdog, and periodic probing.
func (e *Engine) Start() {
	e.mu.Lock()
	e.reconcileLocked()
	e.mu.Unlock()
	e.notify()

	// Cross-platform sleep/wake clock-jump watchdog.
	wd := &Watchdog{
		SamplePeriod:  2 * time.Second,
		JumpThreshold: 5 * time.Second,
		OnTrigger: func(reason string) {
			e.NotifyNetworkOrWake(reason)
		},
	}
	e.wg.Add(2)
	go func() {
		defer e.wg.Done()
		wd.Run(e.ctx)
	}()
	go func() {
		defer e.wg.Done()
		e.probeLoop()
	}()
}

// Stop gracefully shuts down all listeners, WSS sessions, and background loops.
func (e *Engine) Stop() {
	e.cancel()
	e.mu.Lock()
	for id, rr := range e.listeners {
		rr.close()
		delete(e.listeners, id)
	}
	sessions := make([]*GatewaySession, 0, len(e.sessions))
	for id, s := range e.sessions {
		sessions = append(sessions, s)
		delete(e.sessions, id)
	}
	e.mu.Unlock()

	for _, s := range sessions {
		s.Close()
	}
	e.wg.Wait()
}

// NotifyNetworkOrWake probes all active gateways after an OS wake or network-online
// notification: healthy sessions that answer a fast Ping are kept intact, while stale
// or disconnected sessions immediately tear down / wake from backoff to reconnect.
// Runs probes asynchronously so OS UI-thread callbacks never block.
func (e *Engine) NotifyNetworkOrWake(reason string) {
	if e.ctx.Err() != nil {
		return
	}
	e.mu.Lock()
	sessions := make([]*GatewaySession, 0, len(e.sessions))
	for _, s := range e.sessions {
		sessions = append(sessions, s)
	}
	e.mu.Unlock()

	if len(sessions) == 0 {
		return
	}

	var logOnce sync.Once
	for _, s := range sessions {
		go func(sess *GatewaySession) {
			if sess.ProbeOrReconnect(reason, 2*time.Second) {
				logOnce.Do(func() {
					e.mu.Lock()
					e.appendLogLocked("warn", fmt.Sprintf("Network/wake change (%s), reconnecting...", reason))
					e.mu.Unlock()
					e.notify()
				})
			}
		}(s)
	}
}

// Subscribe registers a callback invoked whenever Engine state changes.
func (e *Engine) Subscribe(fn func()) func() {
	e.mu.Lock()
	id := e.nextSubID
	e.nextSubID++
	e.subscribers[id] = fn
	e.mu.Unlock()
	return func() {
		e.mu.Lock()
		delete(e.subscribers, id)
		e.mu.Unlock()
	}
}

func (e *Engine) notify() {
	e.mu.Lock()
	subs := make([]func(), 0, len(e.subscribers))
	for _, fn := range e.subscribers {
		subs = append(subs, fn)
	}
	e.mu.Unlock()
	for _, fn := range subs {
		fn()
	}
}

// Snapshot returns a completely thread-safe, immutable view of the engine for UI rendering.
func (e *Engine) Snapshot() model.Snapshot {
	e.mu.Lock()
	defer e.mu.Unlock()

	snap := model.Snapshot{
		PausedAll: e.pausedAll,
		Config:    e.cfg.Clone(),
		Gateways:  make(map[string]model.GatewayStatus, len(e.cfg.Gateways)),
		Rules:     make(map[string]model.RuleStatus),
		Logs:      make([]model.LogEntry, len(e.logs)),
	}
	copy(snap.Logs, e.logs)

	anyReconnecting := false
	for _, gw := range e.cfg.Gateways {
		st, ok := e.gwStatus[gw.ID]
		if !ok {
			st = model.GatewayStatus{ID: gw.ID, State: model.GatewayStandby}
		}
		if s, exists := e.sessions[gw.ID]; exists {
			live := s.Status()
			st.ActiveStreams = live.ActiveStreams
		}
		snap.Gateways[gw.ID] = st
		if st.State == model.GatewayConnected {
			snap.ReachableGatewayCount++
		}
		if st.State == model.GatewayReconnecting || st.State == model.GatewayConnecting {
			anyReconnecting = true
		}
	}

	for _, grp := range e.cfg.Groups {
		for _, r := range grp.Rules {
			rs := model.RuleStatus{
				RuleID:     r.ID,
				ListenAddr: r.ListenAddrFor(e.cfg.Settings.AllowLAN),
			}
			if pr, ok := e.ruleProbes[r.ID]; ok {
				rs = pr
				rs.ListenAddr = r.ListenAddrFor(e.cfg.Settings.AllowLAN)
			}
			if rr, ok := e.listeners[r.ID]; ok {
				rs.Listening = len(rr.tcpLns) > 0 || len(rr.udpLns) > 0
				rs.ListenAddr = rr.listenAddr
				if rr.errText != "" {
					rs.LastError = rr.errText
				}
				if rs.Listening {
					snap.ActivePortCount++
				}
			}
			snap.Rules[r.ID] = rs
		}
	}

	switch {
	case anyReconnecting:
		snap.Health = model.HealthReconnecting
	case snap.ActivePortCount > 0:
		snap.Health = model.HealthActive
	default:
		snap.Health = model.HealthStandby
	}
	return snap
}

// --- Configuration Commands ---

func (e *Engine) AddGatewayFromPairing(name, address, pairingCode string, useTLS, tlsInsecure bool) (model.GatewayConfig, error) {
	endpoint, pathOverride, err := protocol.ParseGatewayAddress(address)
	if err != nil {
		return model.GatewayConfig{}, err
	}
	info, err := protocol.ParsePairingCode(pairingCode)
	if err != nil {
		return model.GatewayConfig{}, err
	}
	wsPath := protocol.ResolvePairingPath(info.Path, pathOverride)
	if name == "" {
		name = endpoint
	}
	if !useTLS {
		tlsInsecure = false
	}
	gw := model.GatewayConfig{
		ID:          newID("gw"),
		Name:        name,
		TLS:         useTLS,
		TLSInsecure: tlsInsecure,
		Endpoint:    endpoint,
		Path:        wsPath,
		PublicKey:   info.PublicKey,
		Token:       info.Token,
	}
	e.mu.Lock()
	e.cfg.Gateways = append(e.cfg.Gateways, gw)
	e.appendLogLocked("ok", fmt.Sprintf("Added gateway %q (%s)", gw.Name, gw.Endpoint))
	e.reconcileLocked()
	cfgCopy := e.cfg.Clone()
	e.mu.Unlock()
	err = e.persistConfig(cfgCopy)
	e.notify()
	return gw, err
}

func (e *Engine) UpdateGatewayFromPairing(id, name, address, pairingCode string, useTLS, tlsInsecure bool) (model.GatewayConfig, error) {
	endpoint, pathOverride, err := protocol.ParseGatewayAddress(address)
	if err != nil {
		return model.GatewayConfig{}, err
	}
	info, err := protocol.ParsePairingCode(pairingCode)
	if err != nil {
		return model.GatewayConfig{}, err
	}
	wsPath := protocol.ResolvePairingPath(info.Path, pathOverride)
	if name == "" {
		name = endpoint
	}
	if !useTLS {
		tlsInsecure = false
	}
	e.mu.Lock()
	var oldGW, updated model.GatewayConfig
	found := false
	for i := range e.cfg.Gateways {
		if e.cfg.Gateways[i].ID == id {
			oldGW = e.cfg.Gateways[i]
			e.cfg.Gateways[i].Name = name
			e.cfg.Gateways[i].TLS = useTLS
			e.cfg.Gateways[i].TLSInsecure = tlsInsecure
			e.cfg.Gateways[i].Endpoint = endpoint
			e.cfg.Gateways[i].Path = wsPath
			e.cfg.Gateways[i].PublicKey = info.PublicKey
			e.cfg.Gateways[i].Token = info.Token
			updated = e.cfg.Gateways[i]
			found = true
			e.appendLogLocked("info", fmt.Sprintf("Updated gateway %q (%s)", updated.Name, updated.Endpoint))
			break
		}
	}
	if !found {
		e.mu.Unlock()
		return model.GatewayConfig{}, fmt.Errorf("gateway %q not found", id)
	}
	if !sameGatewayTransport(oldGW, updated) {
		delete(e.gwStatus, id)
	}
	e.reconcileLocked()
	cfgCopy := e.cfg.Clone()
	e.mu.Unlock()
	err = e.persistConfig(cfgCopy)
	e.notify()
	return updated, err
}

func (e *Engine) DeleteGateway(gatewayID string) error {
	e.mu.Lock()
	filtered := make([]model.GatewayConfig, 0, len(e.cfg.Gateways))
	for _, g := range e.cfg.Gateways {
		if g.ID != gatewayID {
			filtered = append(filtered, g)
		}
	}
	e.cfg.Gateways = filtered
	delete(e.gwStatus, gatewayID)
	e.appendLogLocked("info", fmt.Sprintf("Removed gateway %s", gatewayID))
	e.reconcileLocked()
	cfgCopy := e.cfg.Clone()
	e.mu.Unlock()
	err := e.persistConfig(cfgCopy)
	e.notify()
	return err
}

func (e *Engine) ReconnectGateway(gatewayID string) bool {
	e.mu.Lock()
	sess := e.sessions[gatewayID]
	e.mu.Unlock()
	if sess != nil {
		sess.TriggerReconnect("manual reconnect")
		return true
	}
	return false
}

func (e *Engine) UpsertGroup(id, name, gatewayID string) (model.GroupConfig, error) {
	if name == "" {
		return model.GroupConfig{}, errors.New("group name cannot be empty")
	}
	e.mu.Lock()
	var out model.GroupConfig
	updated := false
	for i := range e.cfg.Groups {
		if e.cfg.Groups[i].ID == id && id != "" {
			e.cfg.Groups[i].Name = name
			e.cfg.Groups[i].GatewayID = gatewayID
			out = e.cfg.Groups[i]
			updated = true
			break
		}
	}
	if !updated {
		out = model.GroupConfig{
			ID:        newID("grp"),
			Name:      name,
			GatewayID: gatewayID,
			Enabled:   true,
			Rules:     []model.RuleConfig{},
		}
		e.cfg.Groups = append([]model.GroupConfig{out}, e.cfg.Groups...)
		e.appendLogLocked("ok", fmt.Sprintf("Created group %q", out.Name))
	} else {
		e.appendLogLocked("info", fmt.Sprintf("Updated group %q", out.Name))
	}
	e.reconcileLocked()
	cfgCopy := e.cfg.Clone()
	e.mu.Unlock()
	err := e.persistConfig(cfgCopy)
	e.notify()
	return out, err
}

func (e *Engine) DeleteGroup(groupID string) error {
	e.mu.Lock()
	filtered := make([]model.GroupConfig, 0, len(e.cfg.Groups))
	for _, g := range e.cfg.Groups {
		if g.ID == groupID {
			for _, r := range g.Rules {
				delete(e.ruleProbes, r.ID)
			}
			continue
		}
		filtered = append(filtered, g)
	}
	e.cfg.Groups = filtered
	e.appendLogLocked("info", fmt.Sprintf("Deleted group %s", groupID))
	e.reconcileLocked()
	cfgCopy := e.cfg.Clone()
	e.mu.Unlock()
	err := e.persistConfig(cfgCopy)
	e.notify()
	return err
}

// SetGroupEnabled explicitly sets a group's enabled state; enabling a group while
// globally paused cleanly resumes operation instead of inadvertently toggling it off.
func (e *Engine) SetGroupEnabled(groupID string, enabled bool) error {
	e.mu.Lock()
	for i := range e.cfg.Groups {
		if e.cfg.Groups[i].ID == groupID {
			e.cfg.Groups[i].Enabled = enabled
			if enabled && e.pausedAll {
				e.pausedAll = false
			}
			stateWord := "disabled"
			if enabled {
				stateWord = "enabled"
			}
			e.appendLogLocked("info", fmt.Sprintf("Group %q %s", e.cfg.Groups[i].Name, stateWord))
			break
		}
	}
	e.reconcileLocked()
	cfgCopy := e.cfg.Clone()
	e.mu.Unlock()
	err := e.persistConfig(cfgCopy)
	e.notify()
	return err
}

func (e *Engine) AddRule(groupID string, rule model.RuleConfig) (model.RuleConfig, error) {
	if err := model.ValidateRule(rule); err != nil {
		return model.RuleConfig{}, err
	}
	if rule.ID == "" {
		rule.ID = newID("rule")
	}
	if rule.LocalHost == "" {
		rule.LocalHost = "127.0.0.1"
	}
	rule.Proto = rule.NormalizedProto()
	rule.Enabled = true

	e.mu.Lock()
	if err := e.checkPortConflictLocked(rule); err != nil {
		e.mu.Unlock()
		return model.RuleConfig{}, err
	}
	found := false
	for i := range e.cfg.Groups {
		if e.cfg.Groups[i].ID == groupID {
			e.cfg.Groups[i].Rules = append(e.cfg.Groups[i].Rules, rule)
			found = true
			e.appendLogLocked("ok", fmt.Sprintf("Added %s %s -> %s", rule.Proto, rule.ListenAddr(), rule.RemoteAddr))
			break
		}
	}
	if !found {
		e.mu.Unlock()
		return model.RuleConfig{}, fmt.Errorf("group %q not found", groupID)
	}
	e.reconcileLocked()
	cfgCopy := e.cfg.Clone()
	e.mu.Unlock()
	err := e.persistConfig(cfgCopy)
	e.notify()
	go e.ProbeGroup(groupID)
	return rule, err
}

func (e *Engine) UpdateRule(groupID string, rule model.RuleConfig) (model.RuleConfig, error) {
	if err := model.ValidateRule(rule); err != nil {
		return model.RuleConfig{}, err
	}
	if rule.LocalHost == "" {
		rule.LocalHost = "127.0.0.1"
	}
	rule.Proto = rule.NormalizedProto()

	e.mu.Lock()
	if err := e.checkPortConflictLocked(rule); err != nil {
		e.mu.Unlock()
		return model.RuleConfig{}, err
	}
	found := false
	for i := range e.cfg.Groups {
		if e.cfg.Groups[i].ID != groupID {
			continue
		}
		for j := range e.cfg.Groups[i].Rules {
			if e.cfg.Groups[i].Rules[j].ID == rule.ID {
				rule.Enabled = e.cfg.Groups[i].Rules[j].Enabled
				e.cfg.Groups[i].Rules[j] = rule
				found = true
				e.appendLogLocked("info", fmt.Sprintf("Updated %s %s -> %s", rule.Proto, rule.ListenAddr(), rule.RemoteAddr))
				break
			}
		}
	}
	if !found {
		e.mu.Unlock()
		return model.RuleConfig{}, fmt.Errorf("rule %q not found", rule.ID)
	}
	delete(e.ruleProbes, rule.ID)
	e.reconcileLocked()
	cfgCopy := e.cfg.Clone()
	e.mu.Unlock()
	err := e.persistConfig(cfgCopy)
	e.notify()
	go e.ProbeGroup(groupID)
	return rule, err
}

func (e *Engine) checkPortConflictLocked(candidate model.RuleConfig) error {
	candProto := candidate.NormalizedProto()
	for _, g := range e.cfg.Groups {
		for _, existing := range g.Rules {
			if existing.ID == candidate.ID {
				continue
			}
			if existing.LocalPort != candidate.LocalPort {
				continue
			}
			exProto := existing.NormalizedProto()
			if (candProto.HasTCP() && exProto.HasTCP()) || (candProto.HasUDP() && exProto.HasUDP()) {
				return fmt.Errorf("local port %d (%s) already used by %q in group %q", candidate.LocalPort, candProto, existing.Name, g.Name)
			}
		}
	}
	return nil
}

func (e *Engine) ToggleRule(groupID, ruleID string) error {
	e.mu.Lock()
	for i := range e.cfg.Groups {
		if e.cfg.Groups[i].ID != groupID {
			continue
		}
		for j := range e.cfg.Groups[i].Rules {
			if e.cfg.Groups[i].Rules[j].ID == ruleID {
				e.cfg.Groups[i].Rules[j].Enabled = !e.cfg.Groups[i].Rules[j].Enabled
				break
			}
		}
	}
	e.reconcileLocked()
	cfgCopy := e.cfg.Clone()
	e.mu.Unlock()
	err := e.persistConfig(cfgCopy)
	e.notify()
	return err
}

func (e *Engine) DeleteRule(groupID, ruleID string) error {
	e.mu.Lock()
	for i := range e.cfg.Groups {
		if e.cfg.Groups[i].ID != groupID {
			continue
		}
		rules := make([]model.RuleConfig, 0, len(e.cfg.Groups[i].Rules))
		for _, r := range e.cfg.Groups[i].Rules {
			if r.ID != ruleID {
				rules = append(rules, r)
			}
		}
		e.cfg.Groups[i].Rules = rules
	}
	delete(e.ruleProbes, ruleID)
	e.reconcileLocked()
	cfgCopy := e.cfg.Clone()
	e.mu.Unlock()
	err := e.persistConfig(cfgCopy)
	e.notify()
	return err
}

func (e *Engine) SetPausedAll(paused bool) {
	e.mu.Lock()
	e.pausedAll = paused
	if paused {
		e.appendLogLocked("info", "Paused all tunnels")
	} else {
		e.appendLogLocked("info", "Resumed automatic tunnel activation")
	}
	e.reconcileLocked()
	e.mu.Unlock()
	e.notify()
}

func (e *Engine) SetLanguage(lang string) error {
	if lang != "en" {
		lang = "zh"
	}
	e.mu.Lock()
	e.cfg.Settings.Language = lang
	cfgCopy := e.cfg.Clone()
	e.mu.Unlock()
	err := e.persistConfig(cfgCopy)
	e.notify()
	return err
}

func (e *Engine) SetAllowLAN(allow bool) error {
	e.mu.Lock()
	if e.cfg.Settings.AllowLAN == allow {
		e.mu.Unlock()
		return nil
	}
	e.cfg.Settings.AllowLAN = allow
	if allow {
		e.appendLogLocked("info", "Allow LAN enabled (dual-stack IPv4/IPv6)")
	} else {
		e.appendLogLocked("info", "Allow LAN disabled (localhost 127.0.0.1 / ::1)")
	}
	e.reconcileLocked()
	cfgCopy := e.cfg.Clone()
	e.mu.Unlock()
	err := e.persistConfig(cfgCopy)
	e.notify()
	return err
}

// UpdateAdvancedSettings validates, persists, and hot-applies client-side connection tuning parameters.
func (e *Engine) UpdateAdvancedSettings(next model.Settings) error {
	if err := next.ValidateAdvanced(); err != nil {
		return err
	}
	e.mu.Lock()
	old := e.cfg.Settings
	next.Language = old.Language
	next.AllowLAN = old.AllowLAN
	if old == next {
		e.mu.Unlock()
		return nil
	}

	keepAliveChanged := old.KeepAliveSec != next.KeepAliveSec
	probeChanged := old.ProbeIntervalSec != next.ProbeIntervalSec
	udpIdleChanged := old.UDPIdleTimeoutSec != next.UDPIdleTimeoutSec

	e.cfg.Settings = next
	opts := sessionTimingFromSettings(next)
	var reconnectSessions []*GatewaySession
	for _, sess := range e.sessions {
		sess.UpdateTimingOptions(opts)
		if keepAliveChanged {
			reconnectSessions = append(reconnectSessions, sess)
		}
	}
	e.appendLogLocked("info", fmt.Sprintf(
		"Updated advanced settings (handshake=%ds, keepalive=%ds, max-backoff=%ds, grace=%ds, dial=%ds, probe=%ds, udp-idle=%ds)",
		next.HandshakeTimeoutSec, next.KeepAliveSec, next.MaxBackoffSec, next.ReconnectGraceSec,
		next.DialTimeoutSec, next.ProbeIntervalSec, next.UDPIdleTimeoutSec,
	))
	if udpIdleChanged {
		e.reconcileLocked()
	}
	cfgCopy := e.cfg.Clone()
	e.mu.Unlock()

	for _, sess := range reconnectSessions {
		sess.TriggerReconnect("keepalive setting updated")
	}
	if probeChanged {
		select {
		case e.probeResetCh <- struct{}{}:
		default:
		}
	}
	err := e.persistConfig(cfgCopy)
	e.notify()
	return err
}

func sessionTimingFromSettings(s model.Settings) SessionOptions {
	s = s.Normalize()
	return SessionOptions{
		KeepAlive:        time.Duration(s.KeepAliveSec) * time.Second,
		HandshakeTimeout: time.Duration(s.HandshakeTimeoutSec) * time.Second,
		MaxBackoff:       time.Duration(s.MaxBackoffSec) * time.Second,
		ReconnectGrace:   time.Duration(s.ReconnectGraceSec) * time.Second,
		DialTimeout:      time.Duration(s.DialTimeoutSec) * time.Second,
	}
}

func (e *Engine) ClearLogs() {
	e.mu.Lock()
	e.logs = nil
	e.mu.Unlock()
	e.notify()
}

// ProbeGroup triggers immediate end-to-end target probing for all rules in groupID.
func (e *Engine) ProbeGroup(groupID string) {
	e.mu.Lock()
	var rules []model.RuleConfig
	var gwID string
	var found bool
	for _, g := range e.cfg.Groups {
		if g.ID == groupID {
			// Clone rules slice under e.mu to prevent data races with concurrent rule mutations.
			rules = append([]model.RuleConfig(nil), g.Rules...)
			gwID = g.GatewayID
			found = true
			break
		}
	}
	sess := e.sessions[gwID]
	allowLAN := e.cfg.Settings.AllowLAN
	e.mu.Unlock()
	if !found || sess == nil {
		return
	}
	if sess.Status().State != model.GatewayConnected {
		return
	}

	var wg sync.WaitGroup
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		rule := r
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(e.ctx, 3*time.Second)
			defer cancel()
			probeProto := model.ProtoTCP
			if rule.NormalizedProto() == model.ProtoUDP {
				probeProto = model.ProtoUDP
			}
			rtt, err := sess.ProbeTarget(ctx, probeProto, rule.RemoteAddr)
			rs := model.RuleStatus{
				RuleID:     rule.ID,
				ListenAddr: rule.ListenAddrFor(allowLAN),
				Probed:     true,
				Reachable:  err == nil,
				RTTMs:      rtt,
			}
			if err != nil {
				rs.LastError = err.Error()
			}
			e.mu.Lock()
			if e.ruleExistsLocked(rule.ID) {
				e.ruleProbes[rule.ID] = rs
			}
			e.mu.Unlock()
		}()
	}
	wg.Wait()
	e.notify()
}

func (e *Engine) ruleExistsLocked(ruleID string) bool {
	for _, g := range e.cfg.Groups {
		for _, r := range g.Rules {
			if r.ID == ruleID {
				return true
			}
		}
	}
	return false
}

func (e *Engine) probeLoop() {
	for {
		e.mu.Lock()
		sec := e.cfg.Settings.ProbeIntervalSec
		e.mu.Unlock()

		if sec <= 0 {
			select {
			case <-e.ctx.Done():
				return
			case <-e.probeResetCh:
				continue
			}
		}

		ticker := time.NewTicker(time.Duration(sec) * time.Second)
		reset := false
		for !reset {
			select {
			case <-e.ctx.Done():
				ticker.Stop()
				return
			case <-e.probeResetCh:
				ticker.Stop()
				reset = true
			case <-ticker.C:
				e.mu.Lock()
				groupIDs := make([]string, 0, len(e.cfg.Groups))
				for _, g := range e.cfg.Groups {
					if g.Enabled && !e.pausedAll {
						groupIDs = append(groupIDs, g.ID)
					}
				}
				e.mu.Unlock()
				for _, gid := range groupIDs {
					e.ProbeGroup(gid)
				}
			}
		}
	}
}

func (e *Engine) persistConfig(cfg model.AppConfig) error {
	if e.persister == nil {
		return nil
	}
	e.saveMu.Lock()
	defer e.saveMu.Unlock()
	return e.persister.Save(cfg)
}

func sameGatewayTransport(a, b model.GatewayConfig) bool {
	return a.TLS == b.TLS &&
		a.TLSInsecure == b.TLSInsecure &&
		a.Endpoint == b.Endpoint &&
		a.Path == b.Path &&
		a.PublicKey == b.PublicKey &&
		a.Token == b.Token
}

// reconcileLocked aligns running GatewaySessions and local TCP/UDP listeners with cfg & gateway reachability.
func (e *Engine) reconcileLocked() {
	// 1. Determine which gateways are needed by at least one enabled group.
	neededGWs := map[string]model.GatewayConfig{}
	gwByID := map[string]model.GatewayConfig{}
	for _, gw := range e.cfg.Gateways {
		gwByID[gw.ID] = gw
	}
	if !e.pausedAll {
		for _, grp := range e.cfg.Groups {
			if !grp.Enabled {
				continue
			}
			if gw, ok := gwByID[grp.GatewayID]; ok {
				neededGWs[gw.ID] = gw
			}
		}
	}

	// 2. Stop sessions for gateways no longer needed or whose transport credentials changed.
	// Renaming a gateway updates its display label in place without interrupting WSS!
	for id, sess := range e.sessions {
		cfg, needed := neededGWs[id]
		if !needed || !sameGatewayTransport(sess.cfg, cfg) {
			go sess.Close()
			delete(e.sessions, id)
			e.gwStatus[id] = model.GatewayStatus{ID: id, State: model.GatewayStandby}
		} else if sess.displayName() != cfg.Name {
			sess.SetDisplayName(cfg.Name)
		}
	}

	// 3. Start sessions for newly needed gateways.
	timing := sessionTimingFromSettings(e.cfg.Settings)
	for id, gwCfg := range neededGWs {
		if _, exists := e.sessions[id]; exists {
			continue
		}
		gwID := id
		var sess *GatewaySession
		var err error
		opts := timing
		opts.OnStateChange = func(st model.GatewayStatus) {
			go e.onGatewayStateChange(gwID, sess, st)
		}
		opts.OnLog = func(level, msg string) {
			go func() {
				e.mu.Lock()
				e.appendLogLocked(level, msg)
				e.mu.Unlock()
				e.notify()
			}()
		}
		sess, err = NewGatewaySession(gwCfg, opts)
		if err != nil {
			prevErr := e.gwStatus[id].LastError
			e.gwStatus[id] = model.GatewayStatus{ID: id, State: model.GatewayUnreachable, LastError: err.Error()}
			if prevErr != err.Error() {
				e.appendLogLocked("error", err.Error())
			}
			continue
		}
		e.sessions[id] = sess
		sess.Start()
	}

	// 4. Reconcile local TCP/UDP listeners: active whenever group+rule enabled AND gateway is Connected (or transiently Reconnecting).
	desiredRules := map[string]struct {
		rule      model.RuleConfig
		groupName string
		gwID      string
		gwName    string
		sess      *GatewaySession
	}{}
	if !e.pausedAll {
		for _, grp := range e.cfg.Groups {
			if !grp.Enabled {
				continue
			}
			sess, hasSess := e.sessions[grp.GatewayID]
			if !hasSess {
				continue
			}
			gwSt := e.gwStatus[grp.GatewayID].State
			if gwSt != model.GatewayConnected && gwSt != model.GatewayReconnecting {
				continue
			}
			gwName := gwByID[grp.GatewayID].Name
			for _, r := range grp.Rules {
				if !r.Enabled {
					continue
				}
				desiredRules[r.ID] = struct {
					rule      model.RuleConfig
					groupName string
					gwID      string
					gwName    string
					sess      *GatewaySession
				}{rule: r, groupName: grp.Name, gwID: grp.GatewayID, gwName: gwName, sess: sess}
			}
		}
	}

	// Close listeners that are no longer desired or whose rule/bind config changed.
	// When a rule is disabled/deleted/paused (!ok), also terminate its active connections.
	// When only display names (group/gateway) changed, update listener metadata in place.
	allowLAN := e.cfg.Settings.AllowLAN
	udpIdleTimeout := time.Duration(e.cfg.Settings.Normalize().UDPIdleTimeoutSec) * time.Second
	for id, rr := range e.listeners {
		want, ok := desiredRules[id]
		if !ok {
			rr.close()
			delete(e.listeners, id)
			go e.conns.CloseByRule(id)
			continue
		}
		if rr.rule != want.rule || rr.gwID != want.gwID || rr.allowLAN != allowLAN || rr.listenAddr != want.rule.ListenAddrFor(allowLAN) {
			rr.close()
			delete(e.listeners, id)
			continue
		}
		if rr.groupName != want.groupName || rr.gwName != want.gwName {
			rr.groupName = want.groupName
			rr.gwName = want.gwName
			rr.updateMeta(ConnMeta{
				RuleID:      want.rule.ID,
				GroupName:   want.groupName,
				RuleName:    want.rule.Name,
				GatewayName: want.gwName,
				LocalPort:   want.rule.LocalPort,
				RemoteAddr:  want.rule.RemoteAddr,
			})
		}
		// Hot-rebind only UDP listeners when UDPIdleTimeoutSec changes so live TCP streams stay untouched.
		if rr.udpIdleTimeout != udpIdleTimeout {
			rr.udpIdleTimeout = udpIdleTimeout
			if want.rule.NormalizedProto().HasUDP() {
				for _, ln := range rr.udpLns {
					if ln != nil {
						_ = ln.Close()
					}
				}
				rr.udpLns = nil
				meta := ConnMeta{
					RuleID:      want.rule.ID,
					GroupName:   want.groupName,
					RuleName:    want.rule.Name,
					GatewayName: want.gwName,
					LocalPort:   want.rule.LocalPort,
					RemoteAddr:  want.rule.RemoteAddr,
				}
				lns, err := startDualUDPListeners(want.rule.BindAddrs(allowLAN), want.rule.RemoteAddr, want.sess, UDPOptions{IdleTimeout: udpIdleTimeout}, e.conns, meta)
				if err != nil {
					rr.errText = err.Error()
					e.appendLogLocked("error", fmt.Sprintf("UDP %s failed: %v", rr.listenAddr, err))
				} else {
					rr.udpLns = lns
					if len(rr.tcpLns) > 0 || !want.rule.NormalizedProto().HasTCP() {
						rr.errText = ""
					}
				}
			}
		}
	}

	// Start newly desired listeners (dual-stack IPv4 + IPv6 for both localhost and LAN modes).
	for id, want := range desiredRules {
		if _, exists := e.listeners[id]; exists {
			continue
		}
		bindAddrs := want.rule.BindAddrs(allowLAN)
		displayAddr := want.rule.ListenAddrFor(allowLAN)
		meta := ConnMeta{
			RuleID:      want.rule.ID,
			GroupName:   want.groupName,
			RuleName:    want.rule.Name,
			GatewayName: want.gwName,
			LocalPort:   want.rule.LocalPort,
			RemoteAddr:  want.rule.RemoteAddr,
		}
		rr := &ruleRuntime{
			rule:           want.rule,
			groupName:      want.groupName,
			gwID:           want.gwID,
			gwName:         want.gwName,
			allowLAN:       allowLAN,
			listenAddr:     displayAddr,
			udpIdleTimeout: udpIdleTimeout,
		}
		proto := want.rule.NormalizedProto()
		if proto.HasTCP() {
			lns, err := startDualTCPListeners(bindAddrs, want.rule.RemoteAddr, want.sess, e.conns, meta)
			if err != nil {
				rr.errText = err.Error()
				e.appendLogLocked("error", fmt.Sprintf("TCP %s failed: %v", displayAddr, err))
			} else {
				rr.tcpLns = lns
			}
		}
		if proto.HasUDP() {
			lns, err := startDualUDPListeners(bindAddrs, want.rule.RemoteAddr, want.sess, UDPOptions{IdleTimeout: udpIdleTimeout}, e.conns, meta)
			if err != nil {
				rr.errText = err.Error()
				e.appendLogLocked("error", fmt.Sprintf("UDP %s failed: %v", displayAddr, err))
			} else {
				rr.udpLns = lns
			}
		}
		e.listeners[id] = rr
	}
}

func (e *Engine) onGatewayStateChange(gwID string, sess *GatewaySession, st model.GatewayStatus) {
	e.mu.Lock()
	// Ignore delayed state transitions emitted by a replaced/stopped GatewaySession.
	if e.sessions[gwID] != sess {
		e.mu.Unlock()
		return
	}
	prev := e.gwStatus[gwID].State
	e.gwStatus[gwID] = st
	e.reconcileLocked()
	var groupsToProbe []string
	if st.State == model.GatewayConnected && prev != model.GatewayConnected {
		for _, g := range e.cfg.Groups {
			if g.GatewayID == gwID && g.Enabled && !e.pausedAll {
				groupsToProbe = append(groupsToProbe, g.ID)
			}
		}
	}
	e.mu.Unlock()
	e.notify()

	for _, gid := range groupsToProbe {
		go e.ProbeGroup(gid)
	}
}

func (e *Engine) appendLogLocked(level, msg string) {
	entry := model.LogEntry{Time: time.Now(), Level: level, Message: msg}
	e.logs = append([]model.LogEntry{entry}, e.logs...)
	if len(e.logs) > 100 {
		e.logs = e.logs[:100]
	}
}

func newID(prefix string) string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return prefix + "-" + hex.EncodeToString(b[:])
}

func startDualTCPListeners(addrs []string, remoteAddr string, session *GatewaySession, tracker *ConnTracker, meta ConnMeta) ([]*TCPListener, error) {
	if len(addrs) == 0 {
		return nil, errors.New("no tcp bind addresses")
	}
	if len(addrs) == 1 {
		ln, err := StartTCPListenerTracked(addrs[0], remoteAddr, session, tracker, meta)
		if err != nil && strings.HasPrefix(addrs[0], ":") && !isHardBindError(err) {
			if fb, fbErr := StartTCPListenerTracked("0.0.0.0"+addrs[0], remoteAddr, session, tracker, meta); fbErr == nil {
				return []*TCPListener{fb}, nil
			}
		}
		if err != nil {
			return nil, err
		}
		return []*TCPListener{ln}, nil
	}

	var started []*TCPListener
	primaryLn, primaryErr := StartTCPListenerTracked(addrs[0], remoteAddr, session, tracker, meta)
	if primaryErr != nil {
		if isHardBindError(primaryErr) {
			return nil, primaryErr
		}
	} else {
		started = append(started, primaryLn)
	}

	var lastErr error
	for _, addr := range addrs[1:] {
		ln, err := StartTCPListenerTracked(addr, remoteAddr, session, tracker, meta)
		if err != nil {
			lastErr = err
			continue
		}
		started = append(started, ln)
	}
	if len(started) == 0 {
		if primaryErr != nil {
			return nil, primaryErr
		}
		return nil, lastErr
	}
	return started, nil
}

func startDualUDPListeners(addrs []string, remoteAddr string, session *GatewaySession, opts UDPOptions, tracker *ConnTracker, meta ConnMeta) ([]*UDPListener, error) {
	if len(addrs) == 0 {
		return nil, errors.New("no udp bind addresses")
	}
	if len(addrs) == 1 {
		ln, err := StartUDPListenerTracked(addrs[0], remoteAddr, session, opts, tracker, meta)
		if err != nil && strings.HasPrefix(addrs[0], ":") && !isHardBindError(err) {
			if fb, fbErr := StartUDPListenerTracked("0.0.0.0"+addrs[0], remoteAddr, session, opts, tracker, meta); fbErr == nil {
				return []*UDPListener{fb}, nil
			}
		}
		if err != nil {
			return nil, err
		}
		return []*UDPListener{ln}, nil
	}

	var started []*UDPListener
	primaryLn, primaryErr := StartUDPListenerTracked(addrs[0], remoteAddr, session, opts, tracker, meta)
	if primaryErr != nil {
		if isHardBindError(primaryErr) {
			return nil, primaryErr
		}
	} else {
		started = append(started, primaryLn)
	}

	var lastErr error
	for _, addr := range addrs[1:] {
		ln, err := StartUDPListenerTracked(addr, remoteAddr, session, opts, tracker, meta)
		if err != nil {
			lastErr = err
			continue
		}
		started = append(started, ln)
	}
	if len(started) == 0 {
		if primaryErr != nil {
			return nil, primaryErr
		}
		return nil, lastErr
	}
	return started, nil
}

func isHardBindError(err error) bool {
	if err == nil {
		return false
	}
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "address already in use") ||
		strings.Contains(s, "only one usage of each socket") ||
		strings.Contains(s, "permission denied") ||
		strings.Contains(s, "access is denied") ||
		strings.Contains(s, "access permissions") ||
		strings.Contains(s, "forbidden")
}

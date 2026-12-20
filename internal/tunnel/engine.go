package tunnel

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"syscall"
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
	saveMu    sync.Mutex // serializes config mutations & disk/keyring persistence (lock order: saveMu -> mu)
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
	_, err = e.mutateAndPersist(
		func(next *model.AppConfig) (bool, error) {
			next.Gateways = append(next.Gateways, gw)
			return true, nil
		},
		func() {
			e.appendLogLocked("ok", fmt.Sprintf("Added gateway %q (%s)", gw.Name, gw.Endpoint))
			e.reconcileLocked()
		},
	)
	if err != nil {
		return model.GatewayConfig{}, err
	}
	e.notify()
	return gw, nil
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
	var oldGW, updated model.GatewayConfig
	_, err = e.mutateAndPersist(
		func(next *model.AppConfig) (bool, error) {
			for i := range next.Gateways {
				if next.Gateways[i].ID == id {
					oldGW = next.Gateways[i]
					next.Gateways[i].Name = name
					next.Gateways[i].TLS = useTLS
					next.Gateways[i].TLSInsecure = tlsInsecure
					next.Gateways[i].Endpoint = endpoint
					next.Gateways[i].Path = wsPath
					next.Gateways[i].PublicKey = info.PublicKey
					next.Gateways[i].Token = info.Token
					updated = next.Gateways[i]
					return true, nil
				}
			}
			return false, fmt.Errorf("gateway %q not found", id)
		},
		func() {
			e.appendLogLocked("info", fmt.Sprintf("Updated gateway %q (%s)", updated.Name, updated.Endpoint))
			if !sameGatewayTransport(oldGW, updated) {
				delete(e.gwStatus, id)
			}
			e.reconcileLocked()
		},
	)
	if err != nil {
		return model.GatewayConfig{}, err
	}
	e.notify()
	return updated, nil
}

func (e *Engine) DeleteGateway(gatewayID string) error {
	_, err := e.mutateAndPersist(
		func(next *model.AppConfig) (bool, error) {
			filtered := make([]model.GatewayConfig, 0, len(next.Gateways))
			for _, g := range next.Gateways {
				if g.ID != gatewayID {
					filtered = append(filtered, g)
				}
			}
			next.Gateways = filtered
			return true, nil
		},
		func() {
			delete(e.gwStatus, gatewayID)
			e.appendLogLocked("info", fmt.Sprintf("Removed gateway %s", gatewayID))
			e.reconcileLocked()
		},
	)
	if err != nil {
		return err
	}
	e.notify()
	return nil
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
	var out model.GroupConfig
	var updated bool
	_, err := e.mutateAndPersist(
		func(next *model.AppConfig) (bool, error) {
			out = model.GroupConfig{}
			updated = false
			for i := range next.Groups {
				if next.Groups[i].ID == id && id != "" {
					next.Groups[i].Name = name
					next.Groups[i].GatewayID = gatewayID
					out = next.Groups[i]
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
				next.Groups = append([]model.GroupConfig{out}, next.Groups...)
			}
			return true, nil
		},
		func() {
			if !updated {
				e.appendLogLocked("ok", fmt.Sprintf("Created group %q", out.Name))
			} else {
				e.appendLogLocked("info", fmt.Sprintf("Updated group %q", out.Name))
			}
			e.reconcileLocked()
		},
	)
	if err != nil {
		return model.GroupConfig{}, err
	}
	e.notify()
	return out, nil
}

func (e *Engine) DeleteGroup(groupID string) error {
	var removedRuleIDs []string
	_, err := e.mutateAndPersist(
		func(next *model.AppConfig) (bool, error) {
			removedRuleIDs = nil
			filtered := make([]model.GroupConfig, 0, len(next.Groups))
			for _, g := range next.Groups {
				if g.ID == groupID {
					for _, r := range g.Rules {
						removedRuleIDs = append(removedRuleIDs, r.ID)
					}
					continue
				}
				filtered = append(filtered, g)
			}
			next.Groups = filtered
			return true, nil
		},
		func() {
			for _, rid := range removedRuleIDs {
				delete(e.ruleProbes, rid)
			}
			e.appendLogLocked("info", fmt.Sprintf("Deleted group %s", groupID))
			e.reconcileLocked()
		},
	)
	if err != nil {
		return err
	}
	e.notify()
	return nil
}

// SetGroupEnabled explicitly sets a group's enabled state; enabling a group while
// globally paused cleanly resumes operation instead of inadvertently toggling it off.
func (e *Engine) SetGroupEnabled(groupID string, enabled bool) error {
	var found bool
	var groupName string
	_, err := e.mutateAndPersist(
		func(next *model.AppConfig) (bool, error) {
			found = false
			groupName = ""
			for i := range next.Groups {
				if next.Groups[i].ID == groupID {
					next.Groups[i].Enabled = enabled
					groupName = next.Groups[i].Name
					found = true
					break
				}
			}
			return true, nil
		},
		func() {
			if found {
				if enabled && e.pausedAll {
					e.pausedAll = false
				}
				stateWord := "disabled"
				if enabled {
					stateWord = "enabled"
				}
				e.appendLogLocked("info", fmt.Sprintf("Group %q %s", groupName, stateWord))
			}
			e.reconcileLocked()
		},
	)
	if err != nil {
		return err
	}
	e.notify()
	return nil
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

	_, err := e.mutateAndPersist(
		func(next *model.AppConfig) (bool, error) {
			if err := checkPortConflict(next, rule); err != nil {
				return false, err
			}
			for i := range next.Groups {
				if next.Groups[i].ID == groupID {
					next.Groups[i].Rules = append(next.Groups[i].Rules, rule)
					return true, nil
				}
			}
			return false, fmt.Errorf("group %q not found", groupID)
		},
		func() {
			e.appendLogLocked("ok", fmt.Sprintf("Added %s %s -> %s", rule.Proto, rule.ListenAddr(), rule.RemoteAddr))
			e.reconcileLocked()
		},
	)
	if err != nil {
		return model.RuleConfig{}, err
	}
	e.notify()
	go e.ProbeGroup(groupID)
	return rule, nil
}

func (e *Engine) UpdateRule(groupID string, rule model.RuleConfig) (model.RuleConfig, error) {
	if err := model.ValidateRule(rule); err != nil {
		return model.RuleConfig{}, err
	}
	if rule.LocalHost == "" {
		rule.LocalHost = "127.0.0.1"
	}
	rule.Proto = rule.NormalizedProto()

	var updatedRule model.RuleConfig
	_, err := e.mutateAndPersist(
		func(next *model.AppConfig) (bool, error) {
			if err := checkPortConflict(next, rule); err != nil {
				return false, err
			}
			for i := range next.Groups {
				if next.Groups[i].ID != groupID {
					continue
				}
				for j := range next.Groups[i].Rules {
					if next.Groups[i].Rules[j].ID == rule.ID {
						cand := rule
						cand.Enabled = next.Groups[i].Rules[j].Enabled
						next.Groups[i].Rules[j] = cand
						updatedRule = cand
						return true, nil
					}
				}
			}
			return false, fmt.Errorf("rule %q not found", rule.ID)
		},
		func() {
			e.appendLogLocked("info", fmt.Sprintf("Updated %s %s -> %s", updatedRule.Proto, updatedRule.ListenAddr(), updatedRule.RemoteAddr))
			delete(e.ruleProbes, updatedRule.ID)
			e.reconcileLocked()
		},
	)
	if err != nil {
		return model.RuleConfig{}, err
	}
	e.notify()
	go e.ProbeGroup(groupID)
	return updatedRule, nil
}

func checkPortConflict(cfg *model.AppConfig, candidate model.RuleConfig) error {
	candProto := candidate.NormalizedProto()
	for _, g := range cfg.Groups {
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
	_, err := e.mutateAndPersist(
		func(next *model.AppConfig) (bool, error) {
			for i := range next.Groups {
				if next.Groups[i].ID != groupID {
					continue
				}
				for j := range next.Groups[i].Rules {
					if next.Groups[i].Rules[j].ID == ruleID {
						next.Groups[i].Rules[j].Enabled = !next.Groups[i].Rules[j].Enabled
						break
					}
				}
			}
			return true, nil
		},
		func() {
			e.reconcileLocked()
		},
	)
	if err != nil {
		return err
	}
	e.notify()
	return nil
}

func (e *Engine) DeleteRule(groupID, ruleID string) error {
	_, err := e.mutateAndPersist(
		func(next *model.AppConfig) (bool, error) {
			for i := range next.Groups {
				if next.Groups[i].ID != groupID {
					continue
				}
				rules := make([]model.RuleConfig, 0, len(next.Groups[i].Rules))
				for _, r := range next.Groups[i].Rules {
					if r.ID != ruleID {
						rules = append(rules, r)
					}
				}
				next.Groups[i].Rules = rules
			}
			return true, nil
		},
		func() {
			delete(e.ruleProbes, ruleID)
			e.reconcileLocked()
		},
	)
	if err != nil {
		return err
	}
	e.notify()
	return nil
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
	_, err := e.mutateAndPersist(
		func(next *model.AppConfig) (bool, error) {
			next.Settings.Language = lang
			return true, nil
		},
		nil,
	)
	if err != nil {
		return err
	}
	e.notify()
	return nil
}

func (e *Engine) SetAllowLAN(allow bool) error {
	changed, err := e.mutateAndPersist(
		func(next *model.AppConfig) (bool, error) {
			if next.Settings.AllowLAN == allow {
				return false, nil
			}
			next.Settings.AllowLAN = allow
			return true, nil
		},
		func() {
			if allow {
				e.appendLogLocked("info", "Allow LAN enabled (dual-stack IPv4/IPv6)")
			} else {
				e.appendLogLocked("info", "Allow LAN disabled (localhost 127.0.0.1 / ::1)")
			}
			e.reconcileLocked()
		},
	)
	if err != nil || !changed {
		return err
	}
	e.notify()
	return nil
}

// UpdateAdvancedSettings validates, persists, and hot-applies client-side connection tuning parameters.
func (e *Engine) UpdateAdvancedSettings(next model.Settings) error {
	if err := next.ValidateAdvanced(); err != nil {
		return err
	}
	var (
		applied           model.Settings
		keepAliveChanged  bool
		probeChanged      bool
		udpIdleChanged    bool
		reconnectSessions []*GatewaySession
	)
	changed, err := e.mutateAndPersist(
		func(nextCfg *model.AppConfig) (bool, error) {
			old := nextCfg.Settings
			cand := next
			cand.Language = old.Language
			cand.AllowLAN = old.AllowLAN
			if old == cand {
				return false, nil
			}
			applied = cand
			keepAliveChanged = old.KeepAliveSec != cand.KeepAliveSec
			probeChanged = old.ProbeIntervalSec != cand.ProbeIntervalSec
			udpIdleChanged = old.UDPIdleTimeoutSec != cand.UDPIdleTimeoutSec
			nextCfg.Settings = cand
			return true, nil
		},
		func() {
			opts := sessionTimingFromSettings(applied)
			reconnectSessions = nil
			for _, sess := range e.sessions {
				sess.UpdateTimingOptions(opts)
				if keepAliveChanged {
					reconnectSessions = append(reconnectSessions, sess)
				}
			}
			e.appendLogLocked("info", fmt.Sprintf(
				"Updated advanced settings (handshake=%ds, keepalive=%ds, max-backoff=%ds, grace=%ds, dial=%ds, probe=%ds, udp-idle=%ds)",
				applied.HandshakeTimeoutSec, applied.KeepAliveSec, applied.MaxBackoffSec, applied.ReconnectGraceSec,
				applied.DialTimeoutSec, applied.ProbeIntervalSec, applied.UDPIdleTimeoutSec,
			))
			if udpIdleChanged {
				e.reconcileLocked()
			}
		},
	)
	if err != nil || !changed {
		return err
	}

	for _, sess := range reconnectSessions {
		sess.TriggerReconnect("keepalive setting updated")
	}
	if probeChanged {
		select {
		case e.probeResetCh <- struct{}{}:
		default:
		}
	}
	e.notify()
	return nil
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

// mutateAndPersist serializes config mutations under e.saveMu (strict lock order
// e.saveMu -> e.mu), prepares nextCfg on a clone under e.mu, persists nextCfg to disk
// outside e.mu, and only commits e.cfg = nextCfg + commit() if Save succeeds.
func (e *Engine) mutateAndPersist(
	prepare func(next *model.AppConfig) (changed bool, err error),
	commit func(),
) (bool, error) {
	e.saveMu.Lock()

	e.mu.Lock()
	nextCfg := e.cfg.Clone()
	changed, err := prepare(&nextCfg)
	e.mu.Unlock()
	if err != nil || !changed {
		e.saveMu.Unlock()
		return false, err
	}

	if e.persister != nil {
		if err := e.persister.Save(nextCfg); err != nil {
			e.saveMu.Unlock()
			return false, err
		}
	}

	e.mu.Lock()
	e.cfg = nextCfg
	if commit != nil {
		commit()
	}
	e.mu.Unlock()

	e.saveMu.Unlock()
	return true, nil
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
	if e.ctx.Err() != nil {
		return
	}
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
			if _, exists := gwByID[id]; exists {
				e.gwStatus[id] = model.GatewayStatus{ID: id, State: model.GatewayStandby}
			} else {
				delete(e.gwStatus, id)
			}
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
		opts.OnStateChange = func(_ model.GatewayStatus) {
			go e.onGatewayStateChange(gwID, sess)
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

func (e *Engine) onGatewayStateChange(gwID string, sess *GatewaySession) {
	e.mu.Lock()
	// Ignore delayed state transitions emitted by a replaced/stopped GatewaySession.
	if e.sessions[gwID] != sess {
		e.mu.Unlock()
		return
	}
	// Read the authoritative latest state under e.mu (matching Snapshot's e.mu -> sess.mu
	// lock order) so unordered async callbacks cannot clobber GatewayConnected with a stale state.
	st := sess.Status()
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
	var errno syscall.Errno
	if errors.As(err, &errno) {
		if runtime.GOOS == "windows" {
			const (
				wsaeAddrInUse syscall.Errno = 10048 // WSAEADDRINUSE
				wsaeAcces     syscall.Errno = 10013 // WSAEACCES
			)
			if errno == wsaeAddrInUse || errno == wsaeAcces {
				return true
			}
		} else {
			if errno == syscall.EADDRINUSE || errno == syscall.EACCES || errno == syscall.EPERM {
				return true
			}
		}
	}
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "address already in use") ||
		strings.Contains(s, "only one usage of each socket") ||
		strings.Contains(s, "permission denied") ||
		strings.Contains(s, "access is denied") ||
		strings.Contains(s, "access permissions") ||
		strings.Contains(s, "forbidden")
}

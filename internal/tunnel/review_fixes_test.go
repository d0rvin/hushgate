package tunnel_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/d0rvin/hushgate/internal/model"
	"github.com/d0rvin/hushgate/internal/noise"
	"github.com/d0rvin/hushgate/internal/protocol"
	"github.com/d0rvin/hushgate/internal/tunnel"
)

func assertConnClosedNotTimeout(t *testing.T, c net.Conn, msg string) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	one := make([]byte, 1)
	_, err := c.Read(one)
	if err == nil {
		t.Fatalf("%s: read unexpectedly succeeded", msg)
	}
	var ne net.Error
	if errors.Is(err, os.ErrDeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()) {
		t.Fatalf("%s: connection was NOT closed (hit read timeout: %v)", msg, err)
	}
}

// TestSetGroupEnabledWhilePausedAll verifies that explicitly enabling a group while
// globally paused unpauses the engine and keeps the group enabled (fixing the double-toggle bug).
func TestSetGroupEnabledWhilePausedAll(t *testing.T) {
	_, id, srvAddr := startTestServer(t, "")
	targetLn, _ := net.Listen("tcp4", "127.0.0.1:0")
	defer func() { _ = targetLn.Close() }()
	go echoTCPAcceptLoop(targetLn)

	localPort := reserveFreeDualStackPort(t)
	cfg := model.DefaultConfig()
	cfg.Gateways = []model.GatewayConfig{{
		ID: "gw-p", Name: "Pause GW", TLS: false, Endpoint: srvAddr, Path: "/ws",
		PublicKey: id.PublicKey, Token: id.Token,
	}}
	cfg.Groups = []model.GroupConfig{{
		ID: "grp-p", Name: "Group P", GatewayID: "gw-p", Enabled: true,
		Rules: []model.RuleConfig{{
			ID: "r-p", Name: "Echo", Proto: model.ProtoTCP,
			LocalHost: "127.0.0.1", LocalPort: localPort, RemoteAddr: targetLn.Addr().String(), Enabled: true,
		}},
	}}

	eng := tunnel.NewEngine(cfg, nil)
	eng.Start()
	defer eng.Stop()
	waitEngineRulesListening(t, eng, "r-p")

	// Pause all, then explicitly re-enable grp-p (simulating clicking the OFF switch in UI).
	eng.SetPausedAll(true)
	if !eng.Snapshot().PausedAll {
		t.Fatalf("expected PausedAll=true")
	}
	if err := eng.SetGroupEnabled("grp-p", true); err != nil {
		t.Fatalf("SetGroupEnabled: %v", err)
	}
	snap := eng.Snapshot()
	if snap.PausedAll || !snap.Config.Groups[0].Enabled {
		t.Fatalf("expected PausedAll=false and group Enabled=true, got paused=%v enabled=%v", snap.PausedAll, snap.Config.Groups[0].Enabled)
	}
	waitEngineRulesListening(t, eng, "r-p")
	verifyTCPEcho(t, "tcp4", fmt.Sprintf("127.0.0.1:%d", localPort), "resumed-ok")
}

// TestGatewayRenameKeepsLiveConnectionsAlive verifies that renaming a gateway updates
// metadata in place without tearing down the WSS tunnel or dropping active TCP connections,
// and that disabling a rule DOES cleanly terminate active TCP connections on that rule.
func TestGatewayRenameKeepsLiveConnectionsAlive(t *testing.T) {
	_, id, srvAddr := startTestServer(t, "")
	targetLn, _ := net.Listen("tcp4", "127.0.0.1:0")
	defer func() { _ = targetLn.Close() }()
	go echoTCPAcceptLoop(targetLn)

	localPort := reserveFreeDualStackPort(t)
	cfg := model.DefaultConfig()
	cfg.Gateways = []model.GatewayConfig{{
		ID: "gw-rn", Name: "Old GW", TLS: false, Endpoint: srvAddr, Path: "/ws",
		PublicKey: id.PublicKey, Token: id.Token,
	}}
	cfg.Groups = []model.GroupConfig{{
		ID: "grp-rn", Name: "Old Grp", GatewayID: "gw-rn", Enabled: true,
		Rules: []model.RuleConfig{{
			ID: "r-rn", Name: "Echo", Proto: model.ProtoTCP,
			LocalHost: "127.0.0.1", LocalPort: localPort, RemoteAddr: targetLn.Addr().String(), Enabled: true,
		}},
	}}

	eng := tunnel.NewEngine(cfg, nil)
	eng.Start()
	defer eng.Stop()
	waitEngineRulesListening(t, eng, "r-rn")

	// Open a live persistent TCP connection.
	c, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", localPort), 2*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer func() { _ = c.Close() }()

	writeRead := func(msg string) {
		t.Helper()
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := c.Write([]byte(msg)); err != nil {
			t.Fatalf("write %q: %v", msg, err)
		}
		buf := make([]byte, len(msg))
		if _, err := io.ReadFull(c, buf); err != nil || string(buf) != msg {
			t.Fatalf("read %q: got %q err=%v", msg, string(buf), err)
		}
	}
	writeRead("before-rename")

	// Rename BOTH gateway and group (same transport credentials).
	code := protocol.FormatPairingCode(protocol.PairingInfo{
		Path: "/ws", PublicKey: id.PublicKey, Token: id.Token,
	})
	if _, err := eng.UpdateGatewayFromPairing("gw-rn", "New GW", srvAddr, code, false, false); err != nil {
		t.Fatalf("UpdateGatewayFromPairing: %v", err)
	}
	if _, err := eng.UpsertGroup("grp-rn", "New Grp", "gw-rn"); err != nil {
		t.Fatalf("UpsertGroup: %v", err)
	}

	// Existing live TCP connection MUST still work seamlessly without drop!
	writeRead("after-rename-still-alive")

	// New connection MUST display updated GroupName and GatewayName in ConnSnapshot!
	c2, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", localPort), 2*time.Second)
	if err != nil {
		t.Fatalf("dial c2: %v", err)
	}
	defer func() { _ = c2.Close() }()
	_, _ = c2.Write([]byte("hi"))
	rx := make([]byte, 2)
	_, _ = io.ReadFull(c2, rx)
	time.Sleep(30 * time.Millisecond)

	foundUpdatedMeta := false
	for _, ci := range eng.ConnSnapshot().Active {
		if ci.GroupName == "New Grp" && ci.GatewayName == "New GW" {
			foundUpdatedMeta = true
			break
		}
	}
	if !foundUpdatedMeta {
		t.Fatalf("expected updated Group/Gateway names on new connection, got %+v", eng.ConnSnapshot().Active)
	}

	// Now disable the rule: active TCP connections on that rule MUST be forcibly closed!
	if err := eng.ToggleRule("grp-rn", "r-rn"); err != nil {
		t.Fatalf("ToggleRule: %v", err)
	}
	assertConnClosedNotTimeout(t, c, "expected active TCP connection to be closed when rule was disabled")
}

// TestServerShutdownClosesActiveHijackedSession verifies that Server.Shutdown actively
// cancels hijacked WSS/Yamux sessions rather than leaving them open.
func TestServerShutdownClosesActiveHijackedSession(t *testing.T) {
	srv, id, srvAddr := startTestServer(t, "")
	sess := startConnectedGateway(t, srvAddr, id)

	targetLn, _ := net.Listen("tcp4", "127.0.0.1:0")
	defer func() { _ = targetLn.Close() }()
	go echoTCPAcceptLoop(targetLn)

	tcpLn, err := tunnel.StartTCPListener("127.0.0.1:0", targetLn.Addr().String(), sess)
	if err != nil {
		t.Fatalf("StartTCPListener: %v", err)
	}
	defer func() { _ = tcpLn.Close() }()

	c, err := net.DialTimeout("tcp4", tcpLn.Addr(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer func() { _ = c.Close() }()
	_, _ = c.Write([]byte("ok"))
	rx := make([]byte, 2)
	_, _ = io.ReadFull(c, rx)

	// Graceful shutdown MUST drop the hijacked WSS session promptly.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		t.Fatalf("srv.Shutdown: %v", err)
	}

	assertConnClosedNotTimeout(t, c, "expected hijacked TCP tunnel to close promptly upon Server.Shutdown")
}

// TestStaleSessionCallbackDoesNotKillNewSession verifies that rapidly swapping a gateway
// to a new server cannot allow the old closing session's Standby event to tear down the new one.
func TestStaleSessionCallbackDoesNotKillNewSession(t *testing.T) {
	_, id1, srvAddr1 := startTestServer(t, "")
	_, id2, srvAddr2 := startTestServer(t, "")
	targetLn, _ := net.Listen("tcp4", "127.0.0.1:0")
	defer func() { _ = targetLn.Close() }()
	go echoTCPAcceptLoop(targetLn)

	localPort := reserveFreeDualStackPort(t)
	cfg := model.DefaultConfig()
	cfg.Gateways = []model.GatewayConfig{{
		ID: "gw-swap", Name: "Swap GW", TLS: false, Endpoint: srvAddr1, Path: "/ws",
		PublicKey: id1.PublicKey, Token: id1.Token,
	}}
	cfg.Groups = []model.GroupConfig{{
		ID: "grp-swap", Name: "Swap Grp", GatewayID: "gw-swap", Enabled: true,
		Rules: []model.RuleConfig{{
			ID: "r-swap", Name: "Echo", Proto: model.ProtoTCP,
			LocalHost: "127.0.0.1", LocalPort: localPort, RemoteAddr: targetLn.Addr().String(), Enabled: true,
		}},
	}}

	eng := tunnel.NewEngine(cfg, nil)
	eng.Start()
	defer eng.Stop()
	waitEngineRulesListening(t, eng, "r-swap")

	// Rapidly swap gateway to srv2 multiple times to stress stale session callbacks.
	code1 := protocol.FormatPairingCode(protocol.PairingInfo{Path: "/ws", PublicKey: id1.PublicKey, Token: id1.Token})
	code2 := protocol.FormatPairingCode(protocol.PairingInfo{Path: "/ws", PublicKey: id2.PublicKey, Token: id2.Token})
	for i := 0; i < 4; i++ {
		if _, err := eng.UpdateGatewayFromPairing("gw-swap", "Swap GW", srvAddr2, code2, false, false); err != nil {
			t.Fatalf("swap to 2: %v", err)
		}
		if _, err := eng.UpdateGatewayFromPairing("gw-swap", "Swap GW", srvAddr1, code1, false, false); err != nil {
			t.Fatalf("swap to 1: %v", err)
		}
	}
	if _, err := eng.UpdateGatewayFromPairing("gw-swap", "Swap GW", srvAddr2, code2, false, false); err != nil {
		t.Fatalf("final swap to 2: %v", err)
	}

	waitEngineRulesListening(t, eng, "r-swap")
	time.Sleep(120 * time.Millisecond) // allow any delayed old session defer callbacks to fire
	if snap := eng.Snapshot(); !snap.Rules["r-swap"].Listening {
		t.Fatalf("stale session callback killed active listener after gateway swap: %+v", snap.Gateways)
	}
	verifyTCPEcho(t, "tcp4", fmt.Sprintf("127.0.0.1:%d", localPort), "post-swap-ok")
}

// TestOpenTCPRespectsContextCancelDuringSlowDial verifies that canceling ctx unblocks
// OpenTCP immediately instead of waiting for the 15-second control-frame deadline.
func TestOpenTCPRespectsContextCancelDuringSlowDial(t *testing.T) {
	_, id, srvAddr := startTestServer(t, "")
	proxy := startBlackholeProxy(t, srvAddr)
	sess := startConnectedGateway(t, proxy.Addr(), id)

	// Enable blackhole AFTER WSS is established so OpenTCP writes its control frame
	// and blocks in ReadResponse without any server reply.
	proxy.SetBlackhole(true)

	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Millisecond)
	defer cancel()

	start := time.Now()
	stream, err := sess.OpenTCP(ctx, "127.0.0.1:9999")
	elapsed := time.Since(start)
	if stream != nil {
		_ = stream.Close()
	}
	if err == nil {
		t.Fatalf("expected OpenTCP to fail when ctx is canceled during stalled ReadResponse")
	}
	if elapsed > 1500*time.Millisecond {
		t.Fatalf("OpenTCP ignored ctx cancel and blocked for %s", elapsed)
	}
}

// TestUDPRememberPeerForceCloseNoSelfDeadlock verifies that a concurrent ForceClose
// racing between ConnTracker.Track and ConnHandle.SetCloser inside UDPListener.rememberPeer
// does not self-deadlock on l.peerMu and properly evicts the newly tracked peer.
func TestUDPRememberPeerForceCloseNoSelfDeadlock(t *testing.T) {
	_, id, srvAddr := startTestServer(t, "")
	sess := startConnectedGateway(t, srvAddr, id)

	remoteUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("listen remote udp: %v", err)
	}
	defer func() { _ = remoteUDP.Close() }()

	// Deterministically trigger ForceClose synchronously during tracker.Track(),
	// right before UDPListener.rememberPeer registers handle.SetCloser().
	var tracker *tunnel.ConnTracker
	var triggered atomic.Bool
	tracker = tunnel.NewConnTracker(func() {
		if triggered.CompareAndSwap(false, true) {
			tracker.CloseAll()
		}
	})

	udpLn, err := tunnel.StartUDPListenerTracked("127.0.0.1:0", remoteUDP.LocalAddr().String(), sess, tunnel.UDPOptions{}, tracker, tunnel.ConnMeta{
		RuleID: "r-udp-deadlock",
	})
	if err != nil {
		t.Fatalf("StartUDPListenerTracked: %v", err)
	}

	uc, err := net.Dial("udp", udpLn.Addr())
	if err != nil {
		_ = udpLn.Close()
		t.Fatalf("dial udp: %v", err)
	}
	defer func() { _ = uc.Close() }()
	if _, err := uc.Write([]byte("trigger-force-close")); err != nil {
		_ = udpLn.Close()
		t.Fatalf("write udp: %v", err)
	}

	// Wait until onChange fired and evicted the handle.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		snap := tracker.Snapshot()
		if triggered.Load() && len(snap.Active) == 0 && len(snap.Closed) >= 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if snap := tracker.Snapshot(); !triggered.Load() || len(snap.Active) != 0 || len(snap.Closed) < 1 {
		t.Fatalf("expected peer evicted without deadlock: triggered=%v active=%d closed=%d",
			triggered.Load(), len(snap.Active), len(snap.Closed))
	}

	// UDPListener.Close() MUST return promptly (would hang forever if inboundLoop self-deadlocked).
	closedCh := make(chan error, 1)
	go func() { closedCh <- udpLn.Close() }()
	select {
	case err := <-closedCh:
		if err != nil {
			t.Fatalf("udpLn.Close: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("UDPListener.Close() deadlocked after concurrent ForceClose in rememberPeer")
	}
}

// TestOpenTCPAndProbeTargetAlreadyCanceledContext verifies that an already-canceled ctx
// returns immediately without having its cancellation deadline overwritten by DialTimeout.
func TestOpenTCPAndProbeTargetAlreadyCanceledContext(t *testing.T) {
	_, id, srvAddr := startTestServer(t, "")
	proxy := startBlackholeProxy(t, srvAddr)
	sess := startConnectedGateway(t, proxy.Addr(), id)
	proxy.SetBlackhole(true)

	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()

	start := time.Now()
	if stream, err := sess.OpenTCP(canceledCtx, "127.0.0.1:9999"); !errors.Is(err, context.Canceled) {
		if stream != nil {
			_ = stream.Close()
		}
		t.Fatalf("OpenTCP(canceledCtx): expected context.Canceled, got err=%v", err)
	}
	if _, err := sess.ProbeTarget(canceledCtx, model.ProtoTCP, "127.0.0.1:9999"); !errors.Is(err, context.Canceled) {
		t.Fatalf("ProbeTarget(canceledCtx): expected context.Canceled, got err=%v", err)
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("already-canceled OpenTCP/ProbeTarget blocked too long: %s", elapsed)
	}
}

type mockPersister struct {
	mu      sync.Mutex
	failErr error
	delay   time.Duration
	saved   []model.AppConfig
}

func (m *mockPersister) Save(cfg model.AppConfig) error {
	m.mu.Lock()
	err := m.failErr
	delay := m.delay
	m.mu.Unlock()
	if delay > 0 {
		time.Sleep(delay)
	}
	if err != nil {
		return err
	}
	m.mu.Lock()
	m.saved = append(m.saved, cfg.Clone())
	m.mu.Unlock()
	return nil
}

func (m *mockPersister) setFail(err error) {
	m.mu.Lock()
	m.failErr = err
	m.mu.Unlock()
}

func (m *mockPersister) lastSaved() (model.AppConfig, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.saved) == 0 {
		return model.AppConfig{}, false
	}
	return m.saved[len(m.saved)-1].Clone(), true
}

// TestEnginePersistFailureDoesNotMutateInMemoryState verifies that when ConfigPersister.Save
// fails, no Engine mutator commits in-memory config changes, PausedAll changes, or notifications.
func TestEnginePersistFailureDoesNotMutateInMemoryState(t *testing.T) {
	id, err := noise.Generate()
	if err != nil {
		t.Fatalf("noise.Generate: %v", err)
	}
	code := protocol.FormatPairingCode(protocol.PairingInfo{
		Path: "/ws", PublicKey: id.PublicKey, Token: id.Token,
	})

	cfg := model.DefaultConfig()
	cfg.Gateways = []model.GatewayConfig{{
		ID: "gw-1", Name: "GW1", Endpoint: "127.0.0.1:8443", Path: "/ws",
		PublicKey: id.PublicKey, Token: id.Token,
	}}
	cfg.Groups = []model.GroupConfig{{
		ID: "grp-1", Name: "Grp1", GatewayID: "gw-1", Enabled: true,
		Rules: []model.RuleConfig{{
			ID: "r-1", Name: "Rule1", Proto: model.ProtoTCP,
			LocalHost: "127.0.0.1", LocalPort: 18080, RemoteAddr: "127.0.0.1:80", Enabled: true,
		}},
	}}

	persister := &mockPersister{}
	eng := tunnel.NewEngine(cfg, persister)
	eng.SetPausedAll(true) // keep idle so no real network dials occur

	var notifyCount atomic.Int32
	unsub := eng.Subscribe(func() { notifyCount.Add(1) })
	defer unsub()

	beforeCfg := eng.Snapshot().Config
	saveErr := errors.New("disk full")
	persister.setFail(saveErr)

	checkUnchanged := func(op string, err error) {
		t.Helper()
		if !errors.Is(err, saveErr) {
			t.Fatalf("%s: expected saveErr, got %v", op, err)
		}
		if got := eng.Snapshot().Config; !reflect.DeepEqual(got, beforeCfg) {
			t.Fatalf("%s: in-memory config mutated despite Save failure:\ngot:  %+v\nwant: %+v", op, got, beforeCfg)
		}
	}

	_, err = eng.AddGatewayFromPairing("GW2", "127.0.0.1:9443", code, false, false)
	checkUnchanged("AddGatewayFromPairing", err)

	_, err = eng.UpdateGatewayFromPairing("gw-1", "GW1-renamed", "127.0.0.1:9444", code, true, true)
	checkUnchanged("UpdateGatewayFromPairing", err)

	checkUnchanged("DeleteGateway", eng.DeleteGateway("gw-1"))

	_, err = eng.UpsertGroup("", "NewGrp", "gw-1")
	checkUnchanged("UpsertGroup(create)", err)

	_, err = eng.UpsertGroup("grp-1", "RenamedGrp", "gw-1")
	checkUnchanged("UpsertGroup(update)", err)

	checkUnchanged("DeleteGroup", eng.DeleteGroup("grp-1"))

	checkUnchanged("SetGroupEnabled", eng.SetGroupEnabled("grp-1", true))
	if !eng.Snapshot().PausedAll {
		t.Fatalf("SetGroupEnabled cleared PausedAll despite Save failure")
	}

	_, err = eng.AddRule("grp-1", model.RuleConfig{
		Name: "Rule2", Proto: model.ProtoTCP, LocalPort: 18081, RemoteAddr: "127.0.0.1:81",
	})
	checkUnchanged("AddRule", err)

	_, err = eng.UpdateRule("grp-1", model.RuleConfig{
		ID: "r-1", Name: "Rule1-edit", Proto: model.ProtoUDP, LocalPort: 18082, RemoteAddr: "127.0.0.1:82",
	})
	checkUnchanged("UpdateRule", err)

	checkUnchanged("ToggleRule", eng.ToggleRule("grp-1", "r-1"))
	checkUnchanged("DeleteRule", eng.DeleteRule("grp-1", "r-1"))
	checkUnchanged("SetLanguage", eng.SetLanguage("en"))
	checkUnchanged("SetAllowLAN", eng.SetAllowLAN(true))

	nextSettings := model.DefaultSettings()
	nextSettings.KeepAliveSec = 12
	checkUnchanged("UpdateAdvancedSettings", eng.UpdateAdvancedSettings(nextSettings))

	if got := notifyCount.Load(); got != 0 {
		t.Fatalf("expected 0 subscriber notifications on failed saves, got %d", got)
	}
}

// TestEngineConcurrentMutationsPersistFinalOrder verifies that concurrent Engine config
// mutations serialize build+Save+commit so a slower earlier Save can never clobber a newer one.
func TestEngineConcurrentMutationsPersistFinalOrder(t *testing.T) {
	id, err := noise.Generate()
	if err != nil {
		t.Fatalf("noise.Generate: %v", err)
	}
	cfg := model.DefaultConfig()
	cfg.Gateways = []model.GatewayConfig{{
		ID: "gw-c", Name: "GW", Endpoint: "127.0.0.1:8443", Path: "/ws",
		PublicKey: id.PublicKey, Token: id.Token,
	}}
	cfg.Groups = []model.GroupConfig{{
		ID: "grp-c", Name: "Grp", GatewayID: "gw-c", Enabled: false,
	}}

	persister := &mockPersister{delay: 2 * time.Millisecond}
	eng := tunnel.NewEngine(cfg, persister)
	eng.SetPausedAll(true)

	const workers = 12
	var wg sync.WaitGroup
	errCh := make(chan error, workers*2)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			if _, err := eng.AddRule("grp-c", model.RuleConfig{
				Name:       fmt.Sprintf("rule-%d", idx),
				Proto:      model.ProtoTCP,
				LocalPort:  22000 + idx,
				RemoteAddr: fmt.Sprintf("127.0.0.1:%d", 32000+idx),
			}); err != nil {
				errCh <- err
				return
			}
			if idx%2 == 0 {
				if err := eng.SetLanguage("en"); err != nil {
					errCh <- err
				}
			} else {
				if err := eng.SetAllowLAN(idx%4 == 1); err != nil {
					errCh <- err
				}
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent mutation failed: %v", err)
	}

	last, ok := persister.lastSaved()
	if !ok {
		t.Fatalf("expected at least one saved config")
	}
	finalCfg := eng.Snapshot().Config
	if !reflect.DeepEqual(last, finalCfg) {
		t.Fatalf("last persisted config diverged from final in-memory config:\npersisted: %+v\nin-memory: %+v", last, finalCfg)
	}
	if len(finalCfg.Groups[0].Rules) != workers {
		t.Fatalf("expected %d rules persisted, got %d", workers, len(finalCfg.Groups[0].Rules))
	}
}

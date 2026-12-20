package ui

import (
	"image/png"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/d0rvin/hushgate/internal/i18n"
	"github.com/d0rvin/hushgate/internal/model"
	"github.com/d0rvin/hushgate/internal/noise"
	"github.com/d0rvin/hushgate/internal/protocol"
	"github.com/d0rvin/hushgate/internal/tunnel"
	mdui "github.com/egoist/mygo/ui"
)

func TestMainWindowRenderCleanly(t *testing.T) {
	id1, err := noise.Generate()
	if err != nil {
		t.Fatalf("noise.Generate() failed: %v", err)
	}
	id2, err := noise.Generate()
	if err != nil {
		t.Fatalf("noise.Generate() failed: %v", err)
	}

	cfg := model.DefaultConfig()
	cfg.Gateways = []model.GatewayConfig{
		{ID: "gw-1", Name: "办公跳板机", Endpoint: "jump.corp.internal:8443", Path: "/ws", TLS: false, PublicKey: id1.PublicKey, Token: id1.Token},
		{ID: "gw-2", Name: "反代入口", Endpoint: "tunnel.example.com", Path: "/ws-9f3a", TLS: true, TLSInsecure: true, PublicKey: id2.PublicKey, Token: id2.Token},
	}
	cfg.Groups = []model.GroupConfig{
		{
			ID: "grp-1", Name: "数仓开发", GatewayID: "gw-1", Enabled: true,
			Rules: []model.RuleConfig{
				{ID: "r1", Name: "Doris FE (MySQL)", Proto: model.ProtoTCP, LocalPort: 19030, RemoteAddr: "doris-fe-prod.corp.internal:9030", Enabled: true},
				{ID: "r2", Name: "Internal DNS", Proto: model.ProtoBoth, LocalPort: 15353, RemoteAddr: "10.20.0.2:53", Enabled: true},
				{ID: "r3", Name: "Redis Cache", Proto: model.ProtoTCP, LocalPort: 16379, RemoteAddr: "10.20.1.22:6379", Enabled: false},
			},
		},
		{
			ID: "grp-2", Name: "支付联调", GatewayID: "gw-1", Enabled: false,
			Rules: []model.RuleConfig{
				{ID: "r4", Name: "Kafka Broker", Proto: model.ProtoTCP, LocalPort: 19092, RemoteAddr: "10.20.8.40:9092", Enabled: true},
			},
		},
	}

	eng := tunnel.NewEngine(cfg, nil)
	app := NewApp(eng)

	// Simulate live connected gateway & rule probes so snapshot visuals reflect real runtime.
	app.snap = eng.Snapshot()
	app.snap.Health = model.HealthActive
	app.snap.ActivePortCount = 2
	app.snap.ReachableGatewayCount = 1
	app.snap.Gateways["gw-1"] = model.GatewayStatus{ID: "gw-1", State: model.GatewayConnected, RTTMs: 14}
	app.snap.Rules["r1"] = model.RuleStatus{RuleID: "r1", ListenAddr: "127.0.0.1:19030", Listening: true, Probed: true, Reachable: true, RTTMs: 14}
	app.snap.Rules["r2"] = model.RuleStatus{RuleID: "r2", ListenAddr: "127.0.0.1:15353", Listening: true, Probed: true, Reachable: false, LastError: "connection refused"}
	now := time.Now()
	app.connSnap = model.ConnSnapshot{
		TotalDownload: 2450 * 1024 * 1024,
		TotalUpload:   298 * 1024 * 1024,
		DownloadSpeed: 79600,
		UploadSpeed:   20700,
		Active: []model.ConnInfo{
			{
				ID: 104, Proto: model.ProtoTCP, GroupName: "集群转发", RuleName: "secpod-hb-bjdd", GatewayName: "10.224.1.16@开发机",
				LocalPort: 16444, SourceAddr: "127.0.0.1:57857", Process: "Podman Desktop", RemoteAddr: "10.224.30.3:6443",
				DownloadBytes: 2450, UploadBytes: 1520, DownloadSpeed: 0, UploadSpeed: 0, StartedAt: now.Add(-111 * time.Second),
			},
			{
				ID: 103, Proto: model.ProtoTCP, GroupName: "数仓开发", RuleName: "Doris FE", GatewayName: "办公跳板机",
				LocalPort: 19030, SourceAddr: "127.0.0.1:54312", Process: "datagrip64.exe", RemoteAddr: "doris-fe-prod.corp.internal:9030",
				DownloadBytes: 6180, UploadBytes: 1250, DownloadSpeed: 64200, UploadSpeed: 18400, StartedAt: now.Add(-42 * time.Second),
			},
			{
				ID: 102, Proto: model.ProtoUDP, GroupName: "数仓开发", RuleName: "Internal DNS", GatewayName: "办公跳板机",
				LocalPort: 15353, SourceAddr: "[::1]:60124", Process: "powershell.exe", RemoteAddr: "10.20.0.2:53",
				DownloadBytes: 14200, UploadBytes: 1340, DownloadSpeed: 15400, UploadSpeed: 2300, StartedAt: now.Add(-125 * time.Second),
			},
			{
				ID: 101, Proto: model.ProtoTCP, GroupName: "支付联调", RuleName: "Redis Cache", GatewayName: "办公跳板机",
				LocalPort: 16379, SourceAddr: "192.168.1.42:51092", RemoteAddr: "10.20.1.22:6379",
				DownloadBytes: 47000, UploadBytes: 1490, DownloadSpeed: 0, UploadSpeed: 0, StartedAt: now.Add(-8 * time.Minute),
			},
		},
		Closed: []model.ConnInfo{
			{
				ID: 99, Proto: model.ProtoTCP, GroupName: "数仓开发", RuleName: "测试端口", GatewayName: "办公跳板机",
				LocalPort: 12, SourceAddr: "127.0.0.1:9510", Process: "curl.exe", RemoteAddr: "1.1.1.1:111",
				DownloadBytes: 0, UploadBytes: 0, StartedAt: now.Add(-15 * time.Second), ClosedAt: now.Add(-13 * time.Second),
				Error: "dial tcp 1.1.1.1:111: connectex: connection refused",
			},
			{
				ID: 98, Proto: model.ProtoTCP, GroupName: "数仓开发", RuleName: "Doris FE", GatewayName: "办公跳板机",
				LocalPort: 19030, SourceAddr: "127.0.0.1:51002", Process: "datagrip64.exe", RemoteAddr: "doris-fe-prod.corp.internal:9030",
				DownloadBytes: 22400, UploadBytes: 22500, StartedAt: now.Add(-2 * time.Minute), ClosedAt: now.Add(-90 * time.Second),
			},
		},
	}

	// Test every tab in both Chinese and English across min, default, and expanded window sizes.
	sizes := [][2]int{
		{mainWindowMinWidth, mainWindowMinHeight},
		{mainWindowWidth, mainWindowHeight},
		{1280, 800},
	}
	for _, lang := range []string{"zh", "en"} {
		app.snap.Config.Settings.Language = lang
		for _, tab := range []string{"groups", "gateways", "connections", "logs", "settings"} {
			app.activeTab = tab
			app.expandedGroups["grp-1"] = true
			for _, sz := range sizes {
				tester := mdui.NewTester(app.viewMainWindow, sz[0], sz[1])
				tester.Frame()
			}
		}
	}

	// Optional visual screenshot dump for pixel-level QA inspection.
	if outDir := os.Getenv("HUSHGATE_SNAPSHOT_DIR"); outDir != "" {
		_ = os.MkdirAll(outDir, 0o755)
		app.snap.Config.Settings.Language = "zh"
		app.expandedGroups["grp-1"] = true
		app.expandedGroups["grp-2"] = false
		for _, tab := range []string{"groups", "gateways", "connections", "settings"} {
			app.activeTab = tab
			app.connTabIdx = 0
			img := mdui.Render(app.viewMainWindow, mainWindowWidth, mainWindowHeight, 1.5)
			f, err := os.Create(filepath.Join(outDir, tab+".png"))
			if err == nil {
				_ = png.Encode(f, img)
				_ = f.Close()
			}
		}
		// Also dump Closed connections view (showing debug error badge + timestamps).
		app.activeTab = "connections"
		app.connTabIdx = 1
		closedImg := mdui.Render(app.viewMainWindow, mainWindowWidth, mainWindowHeight, 1.5)
		if f, err := os.Create(filepath.Join(outDir, "connections_closed.png")); err == nil {
			_ = png.Encode(f, closedImg)
			_ = f.Close()
		}
		app.connTabIdx = 0

		// Also render Rule Modal with live inline field validation errors!
		app.activeTab = "groups"
		app.openRuleModal("grp-1", nil)
		app.ruleFormName = "Doris Test"
		app.ruleFormLocalPort = "19030" // conflicts with Doris FE!
		app.ruleFormRemoteHost = "127.0.0.1123123"
		app.ruleFormRemotePort = "99999"
		app.ruleFormSubmitted = true
		modalImg := mdui.Render(app.viewMainWindow, mainWindowWidth, mainWindowHeight, 1.5)
		if f, err := os.Create(filepath.Join(outDir, "rule_modal_validation.png")); err == nil {
			_ = png.Encode(f, modalImg)
			_ = f.Close()
		}
		app.ruleModalOpen = false

		// Also render Settings with Advanced Settings expanded.
		app.activeTab = "settings"
		app.advSettingsOpen = true
		app.syncAdvancedSettingsForm(app.snap.Config.Settings)
		advImg := mdui.Render(app.viewMainWindow, mainWindowWidth, mainWindowHeight+240, 1.5)
		if f, err := os.Create(filepath.Join(outDir, "settings_advanced_open.png")); err == nil {
			_ = png.Encode(f, advImg)
			_ = f.Close()
		}
		app.advSettingsOpen = false
	}

	// Unit-test frontend validators directly.
	if h, p, ok := tryAutoSplitHostPort("10.20.1.15:9030"); !ok || h != "10.20.1.15" || p != "9030" {
		t.Fatalf("auto-split failed: got %q %q %v", h, p, ok)
	}
	if app.validateRemoteHost("127.0.0.1123123") == "" {
		t.Fatalf("expected malformed IP 127.0.0.1123123 to fail validation")
	}
	if app.validateRemoteHost("doris-fe.corp.internal") != "" {
		t.Fatalf("expected valid hostname to pass")
	}
	if _, errMsg := app.validateLocalPort(app.snap, "19030", model.ProtoTCP, ""); errMsg == "" {
		t.Fatalf("expected duplicate local port 19030 conflict to be caught in frontend")
	}

	// Verify permission/reserved-port bind errors vs port-in-use errors are clearly distinguished.
	app.snap.Config.Settings.Language = "zh"
	winDenied := `listen tcp "127.0.0.1:50010": bind: An attempt was made to access a socket in a way forbidden by its access permissions.`
	unixDenied := `listen tcp "127.0.0.1:80": bind: permission denied`
	winBusy := `listen tcp "127.0.0.1:8080": bind: Only one usage of each socket address is normally permitted.`
	unixBusy := `listen tcp "127.0.0.1:8080": bind: address already in use`
	if !isBindPermissionError(winDenied) || !isBindPermissionError(unixDenied) {
		t.Fatalf("expected Windows/Unix permission errors to classify as permission errors")
	}
	if isBindPermissionError(winBusy) || isBindPermissionError(unixBusy) {
		t.Fatalf("expected Windows/Unix port-in-use errors NOT to classify as permission errors")
	}
	if got := app.friendlyNetError(winDenied); got != app.tr("err.port_bind_denied") {
		t.Fatalf("expected port_bind_denied for winDenied, got %q", got)
	}
	if got := app.friendlyNetError(unixBusy); got != app.tr("err.port_bind_busy") {
		t.Fatalf("expected port_bind_busy for unixBusy, got %q", got)
	}

	emptyEng := tunnel.NewEngine(model.DefaultConfig(), nil)
	emptyApp := NewApp(emptyEng)
	mdui.NewTester(emptyApp.viewMainWindow, mainWindowWidth, mainWindowHeight).Frame()

	if outDir := os.Getenv("HUSHGATE_SNAPSHOT_DIR"); outDir != "" {
		onbImg := mdui.Render(emptyApp.viewMainWindow, mainWindowWidth, mainWindowHeight, 1.5)
		if f, err := os.Create(filepath.Join(outDir, "onboarding.png")); err == nil {
			_ = png.Encode(f, onbImg)
			_ = f.Close()
		}
		emptyApp.openGatewayModal(nil)
		gwModalImg := mdui.Render(emptyApp.viewMainWindow, mainWindowWidth, mainWindowHeight, 1.5)
		if f, err := os.Create(filepath.Join(outDir, "add_gateway_modal.png")); err == nil {
			_ = png.Encode(f, gwModalImg)
			_ = f.Close()
		}
		// Render fullest possible Add Gateway state: Server Command + Copied state + Name + Addr + Code + TLS ON + Skip Verify ON + Dial Preview + Visible Toast!
		emptyApp.gwFormName = "内网反代"
		emptyApp.gwFormAddr = "tunnel.example.com:8443"
		emptyApp.gwFormCode = protocol.FormatPairingCode(protocol.PairingInfo{Path: "/ws", PublicKey: id1.PublicKey, Token: id1.Token})
		emptyApp.gwFormTLS = true
		emptyApp.gwFormTLSInsecure = true
		emptyApp.gwCmdCopiedUntil = time.Now().Add(2 * time.Second)
		emptyApp.toastMsg = emptyApp.tr("groups.copied") + " " + emptyApp.tr("modal.server_cmd")
		emptyApp.toastUntil = time.Now().Add(2 * time.Second)
		gwFullImg := mdui.Render(emptyApp.viewMainWindow, mainWindowWidth, mainWindowHeight, 1.5)
		if f, err := os.Create(filepath.Join(outDir, "add_gateway_modal_full.png")); err == nil {
			_ = png.Encode(f, gwFullImg)
			_ = f.Close()
		}
		emptyApp.gwModalOpen = false
		emptyApp.toastMsg = ""
	}

	// Verify status & macOS template PNG icons render non-empty.
	icons := NewStatusIcons()
	if len(icons.Active) == 0 || len(icons.Reconnecting) == 0 || len(icons.Standby) == 0 {
		t.Fatalf("expected non-empty PNG status icons")
	}
	if len(icons.TemplateActive) == 0 || len(icons.TemplateReconnecting) == 0 || len(icons.TemplateStandby) == 0 {
		t.Fatalf("expected non-empty PNG template tray icons")
	}

	// Verify single-open accordion expansion: expanding one group collapses all others.
	clear(app.expandedGroups)
	app.toggleGroupExpanded("grp-1")
	if !app.expandedGroups["grp-1"] || app.expandedGroups["grp-2"] {
		t.Fatalf("expected only grp-1 expanded, got %+v", app.expandedGroups)
	}
	app.toggleGroupExpanded("grp-2")
	if app.expandedGroups["grp-1"] || !app.expandedGroups["grp-2"] {
		t.Fatalf("expected expanding grp-2 to collapse grp-1, got %+v", app.expandedGroups)
	}
	app.toggleGroupExpanded("grp-2")
	if app.expandedGroups["grp-1"] || app.expandedGroups["grp-2"] {
		t.Fatalf("expected toggling grp-2 again to collapse all, got %+v", app.expandedGroups)
	}

	// Verify directional tab transitions & animated accordion/modal frame stepping.
	animTester := mdui.NewTester(app.viewMainWindow, mainWindowWidth, mainWindowHeight)
	app.setActiveTab("groups")
	animTester.Frame()
	app.setActiveTab("connections")
	if _, dir := app.getActiveTabAndDir(); dir != 1 {
		t.Fatalf("expected downward tab direction +1, got %v", dir)
	}
	animTester.Frame()
	app.connTabIdx = 1
	app.connTabDir = 1
	animTester.Frame()
	app.setActiveTab("gateways")
	if _, dir := app.getActiveTabAndDir(); dir != -1 {
		t.Fatalf("expected upward tab direction -1, got %v", dir)
	}
	animTester.Frame()
	app.setActiveTab("groups")
	app.toggleGroupExpanded("grp-1")
	animTester.Frame()
	app.toggleGroupExpanded("grp-2")
	animTester.Frame()

	// Render Gateway modal with valid pairing code (TLS edit mode).
	app.activeTab = "gateways"
	gw2 := cfg.Gateways[1]
	app.openGatewayModal(&gw2)
	if !app.gwFormTLS || app.gwFormTLSDirty || app.gwFormAddr != "tunnel.example.com" || !strings.HasPrefix(app.gwFormCode, protocol.PairingCodePrefix) {
		t.Fatalf("unexpected edit gateway modal state: tls=%v dirty=%v addr=%q code=%q", app.gwFormTLS, app.gwFormTLSDirty, app.gwFormAddr, app.gwFormCode)
	}
	if outDir := os.Getenv("HUSHGATE_SNAPSHOT_DIR"); outDir != "" {
		editGWImg := mdui.Render(app.viewMainWindow, mainWindowWidth, mainWindowHeight, 1.5)
		if f, err := os.Create(filepath.Join(outDir, "edit_gateway_modal.png")); err == nil {
			_ = png.Encode(f, editGWImg)
			_ = f.Close()
		}
	}
	animTester.Frame()
	app.gwModalOpen = false
}

func TestValidateGatewayInputV2(t *testing.T) {
	id1, err := noise.Generate()
	if err != nil {
		t.Fatalf("noise.Generate() failed: %v", err)
	}
	id2, err := noise.Generate()
	if err != nil {
		t.Fatalf("noise.Generate() failed: %v", err)
	}

	cfg := model.DefaultConfig()
	cfg.Gateways = []model.GatewayConfig{
		{ID: "gw-tls", Name: "Proxy GW", Endpoint: "tunnel.example.com", Path: "/ws", TLS: true, PublicKey: id1.PublicKey, Token: id1.Token},
		{ID: "gw-direct", Name: "Direct GW", Endpoint: "10.0.0.10:80", Path: "/ws", TLS: false, PublicKey: id1.PublicKey, Token: id1.Token},
	}
	eng := tunnel.NewEngine(cfg, nil)
	app := NewApp(eng)
	app.snap = eng.Snapshot()
	app.snap.Config.Settings.Language = "en"

	validCode := protocol.FormatPairingCode(protocol.PairingInfo{
		Path:      "/ws",
		PublicKey: id2.PublicKey,
		Token:     id2.Token,
	})

	// Empty address & empty pairing code
	if _, _, _, aErr, cErr := app.validateGatewayInput(app.snap, "   ", "   ", false, ""); aErr != app.tr("val.addr_req") || cErr != app.tr("val.uri_req") {
		t.Fatalf("expected val.addr_req + val.uri_req, got addrErr=%q codeErr=%q", aErr, cErr)
	}

	// Invalid server address (scheme included)
	if _, _, _, aErr, cErr := app.validateGatewayInput(app.snap, "https://tunnel.example.com", validCode, true, ""); aErr != app.tr("val.addr_invalid") || cErr != "" {
		t.Fatalf("expected val.addr_invalid, got addrErr=%q codeErr=%q", aErr, cErr)
	}

	// Wrong pairing code prefix
	if _, _, _, aErr, cErr := app.validateGatewayInput(app.snap, "jump.corp.internal:8443", "https://tunnel.example.com/ws", true, ""); aErr != "" || cErr != app.tr("val.uri_prefix") {
		t.Fatalf("expected val.uri_prefix, got addrErr=%q codeErr=%q", aErr, cErr)
	}

	// Valid address + pairing code
	ep, wsPath, info, aErr, cErr := app.validateGatewayInput(app.snap, "jump.corp.internal:8443", validCode, false, "")
	if aErr != "" || cErr != "" || ep != "jump.corp.internal:8443" || wsPath != "/ws" || info.PublicKey != id2.PublicKey {
		t.Fatalf("expected valid v2 input to succeed, got ep=%q path=%q info=%+v aErr=%q cErr=%q", ep, wsPath, info, aErr, cErr)
	}

	// Reverse-proxy path override in Server Address takes precedence over pairing code path
	ep, wsPath, _, aErr, cErr = app.validateGatewayInput(app.snap, "edge.example.com/proxy-ws", validCode, true, "")
	if aErr != "" || cErr != "" || ep != "edge.example.com" || wsPath != "/proxy-ws" {
		t.Fatalf("expected path override /proxy-ws, got ep=%q path=%q aErr=%q cErr=%q", ep, wsPath, aErr, cErr)
	}

	// TLS canonical duplicate: TUNNEL.EXAMPLE.COM:443 with TLS=true collides with tunnel.example.com (TLS=true)
	if _, _, _, aErr, cErr := app.validateGatewayInput(app.snap, "TUNNEL.EXAMPLE.COM:443", validCode, true, ""); aErr != app.tr("val.gw_dup") || cErr != "" {
		t.Fatalf("expected val.gw_dup for equivalent TLS gateway, got addrErr=%q codeErr=%q", aErr, cErr)
	}
	// Same endpoint+port with TLS=false is distinct and allowed
	if _, _, _, aErr, cErr := app.validateGatewayInput(app.snap, "TUNNEL.EXAMPLE.COM:443", validCode, false, ""); aErr != "" || cErr != "" {
		t.Fatalf("expected distinct TLS=false gateway to be allowed, got addrErr=%q codeErr=%q", aErr, cErr)
	}
	// Editing the same gateway ID is allowed
	if _, _, _, aErr, cErr := app.validateGatewayInput(app.snap, "TUNNEL.EXAMPLE.COM:443", validCode, true, "gw-tls"); aErr != "" || cErr != "" {
		t.Fatalf("expected editing same gateway to be allowed, got addrErr=%q codeErr=%q", aErr, cErr)
	}

	// Direct canonical duplicate: 10.0.0.10 (default port 80) with TLS=false collides with 10.0.0.10:80 (TLS=false)
	if _, _, _, aErr, cErr := app.validateGatewayInput(app.snap, "10.0.0.10", validCode, false, ""); aErr != app.tr("val.gw_dup") || cErr != "" {
		t.Fatalf("expected val.gw_dup for equivalent direct gateway, got addrErr=%q codeErr=%q", aErr, cErr)
	}
	if _, _, _, aErr, cErr := app.validateGatewayInput(app.snap, "10.0.0.10", validCode, true, ""); aErr != "" || cErr != "" {
		t.Fatalf("expected distinct TLS=true gateway on 10.0.0.10 to be allowed, got addrErr=%q codeErr=%q", aErr, cErr)
	}

	// Auto-TLS on explicit :443 when user hasn't manually toggled TLS
	app.openGatewayModal(nil)
	app.gwFormAddr = "TUNNEL.EXAMPLE.COM:443"
	app.onGatewayAddrChanged()
	if !app.gwFormTLS {
		t.Fatalf("expected explicit :443 address to auto-enable gwFormTLS when not dirty")
	}
	// Respect manual toggle off
	app.gwFormTLS = false
	app.gwFormTLSDirty = true
	app.onGatewayAddrChanged()
	if app.gwFormTLS {
		t.Fatalf("expected manual TLS override (gwFormTLSDirty) not to be overwritten by :443 address")
	}
}

func TestFriendlyNetErrorV2AndI18nParity(t *testing.T) {
	eng := tunnel.NewEngine(model.DefaultConfig(), nil)
	app := NewApp(eng)
	app.snap = eng.Snapshot()

	for _, lang := range []string{"zh", "en"} {
		app.snap.Config.Settings.Language = lang

		cases := []struct {
			raw     string
			wantKey string
		}{
			{"tls: failed to verify certificate: x509: certificate signed by unknown authority", "err.tls_verify"},
			{"tls: first record does not look like a TLS handshake", "err.tls_verify"},
			{"x509: certificate is valid for a.example.com, not b.example.com", "err.tls_verify"},
			{"noise handshake failed: unexpected EOF", "err.handshake_failed"},
			{"noise: clock skew exceeded", "err.handshake_failed"},
			{"failed to WebSocket dial: expected handshake response status code 101 but got 404", "err.handshake_failed"},
			{"unexpected status 401", "err.handshake_failed"},
			{"unexpected status 403", "err.handshake_failed"},
			{"target denied by allow-cidr", "err.acl_denied"},
			{"dial tcp 127.0.0.1:8443: connect: connection refused", "err.conn_refused"},
			{"noise handshake: i/o timeout", "err.conn_timeout"},
			{"dial tcp: lookup nope.invalid: no such host", "err.host_not_found"},
			{"some other network drop", "err.net_unreachable"},
		}
		for _, tc := range cases {
			got := app.friendlyNetError(tc.raw)
			want := app.tr(tc.wantKey)
			if got != want {
				t.Fatalf("[%s] friendlyNetError(%q) = %q, want %q (%s)", lang, tc.raw, got, want, tc.wantKey)
			}
		}
	}

	// Verify zh/en i18n parity for all new & updated v2 keys.
	v2Keys := []string{
		"modal.gw_addr",
		"val.addr_req",
		"val.addr_invalid",
		"val.uri_prefix",
		"val.uri_incomplete",
		"modal.gw_tls",
		"modal.gw_tls_hint",
		"modal.gw_tls_insecure",
		"modal.gw_tls_insecure_hint",
		"modal.gw_parsed_ok",
		"err.tls_verify",
		"err.handshake_failed",
		"gateways.tag_tls",
		"gateways.tag_insecure",
		"gateways.tag_direct",
		"settings.version",
		"settings.version_desc",
		"settings.commit",
		"settings.commit_desc",
		"settings.adv_title",
		"settings.adv_desc",
		"settings.adv_handshake",
		"settings.adv_handshake_desc",
		"settings.adv_keepalive",
		"settings.adv_keepalive_desc",
		"settings.adv_max_backoff",
		"settings.adv_max_backoff_desc",
		"settings.adv_grace",
		"settings.adv_grace_desc",
		"settings.adv_dial",
		"settings.adv_dial_desc",
		"settings.adv_probe",
		"settings.adv_probe_desc",
		"settings.adv_udp_idle",
		"settings.adv_udp_idle_desc",
		"settings.adv_reset",
		"settings.adv_saved",
		"settings.adv_reset_ok",
		"val.sec_range",
		"val.sec_range_zero",
	}
	for _, k := range v2Keys {
		zh := i18n.T("zh", k)
		en := i18n.T("en", k)
		if zh == "" || zh == k {
			t.Fatalf("missing zh i18n entry for key %q", k)
		}
		if en == "" || en == k {
			t.Fatalf("missing en i18n entry for key %q", k)
		}
		if k != "gateways.tag_tls" && k != "settings.commit" && zh == en {
			t.Fatalf("expected localized en translation distinct from zh for key %q (both %q)", k, en)
		}
	}
	for _, lang := range []string{"zh", "en"} {
		for _, k := range []string{
			"settings.version_desc",
			"settings.commit_desc",
			"settings.adv_handshake_desc",
			"settings.adv_keepalive_desc",
			"settings.adv_max_backoff_desc",
			"settings.adv_grace_desc",
			"settings.adv_dial_desc",
			"settings.adv_probe_desc",
			"settings.adv_udp_idle_desc",
		} {
			v := i18n.T(lang, k)
			if strings.ContainsAny(v, "()（）") {
				t.Fatalf("[%s] %s should not contain parenthetical text: %q", lang, k, v)
			}
		}
	}

	// Verify Advanced Settings form validation bounds (including ProbeIntervalSec=0).
	app.snap.Config.Settings.Language = "en"
	app.syncAdvancedSettingsForm(model.DefaultSettings())
	app.advProbeIntervalSec = "0"
	if s, errs, ok := app.validateAdvancedSettingsForm(app.snap.Config.Settings); !ok || s.ProbeIntervalSec != 0 {
		t.Fatalf("expected ProbeIntervalSec=0 to pass, got ok=%v s=%+v errs=%v", ok, s, errs)
	}
	app.advHandshakeSec = "1"
	app.advProbeIntervalSec = "5"
	app.advUDPIdleSec = "abc"
	if _, errs, ok := app.validateAdvancedSettingsForm(app.snap.Config.Settings); ok || errs[0] == "" || errs[5] == "" || errs[6] == "" {
		t.Fatalf("expected invalid advanced settings fields to report errors, got ok=%v errs=%v", ok, errs)
	}
}

func TestSettingsDividerThicknessConsistentAcrossLanguagesAndScales(t *testing.T) {
	eng := tunnel.NewEngine(model.DefaultConfig(), nil)
	app := NewApp(eng)
	app.snap = eng.Snapshot()
	app.activeTab = "settings"
	app.advSettingsOpen = true
	app.syncAdvancedSettingsForm(app.snap.Config.Settings)

	border := mdui.LightTheme().Border
	for _, scale := range []float32{1.0, 1.25, 1.5, 2.0} {
		wantPx := max(int(math.Round(float64(scale))), 1)
		for _, lang := range []string{"zh", "en"} {
			app.snap.Config.Settings.Language = lang
			img := mdui.Render(app.viewMainWindow, mainWindowWidth, mainWindowHeight+360, scale)

			if outDir := os.Getenv("HUSHGATE_SNAPSHOT_DIR"); outDir != "" && scale == 1.5 && lang == "en" {
				_ = os.MkdirAll(outDir, 0o755)
				if f, err := os.Create(filepath.Join(outDir, "settings_advanced_open_en.png")); err == nil {
					_ = png.Encode(f, img)
					_ = f.Close()
				}
			}

			// Sample a text-free column inside the right-hand Settings cards.
			x := int(math.Round(float64(640 * scale)))
			var heights []int
			inLine := false
			startY := 0
			for y := int(60 * scale); y < img.Bounds().Dy()-int(20*scale); y++ {
				p := img.RGBAAt(x, y)
				isBorder := p.R == border.R && p.G == border.G && p.B == border.B
				if isBorder && !inLine {
					inLine = true
					startY = y
				} else if !isBorder && inLine {
					inLine = false
					heights = append(heights, y-startY)
				}
			}
			// 2 dividers in main settings card + 8 in expanded advanced card + 1 in version card = 11.
			if len(heights) != 11 {
				t.Fatalf("scale=%.2f lang=%s: expected 11 card dividers, found %d (%v)", scale, lang, len(heights), heights)
			}
			for i, h := range heights {
				if h != wantPx {
					t.Fatalf("scale=%.2f lang=%s: divider[%d] height = %dpx, want %dpx (all=%v)", scale, lang, i, h, wantPx, heights)
				}
			}
		}
	}
}

func TestAdvancedSettingsExpandCollapseAnimation(t *testing.T) {
	eng := tunnel.NewEngine(model.DefaultConfig(), nil)
	app := NewApp(eng)
	app.snap = eng.Snapshot()
	app.snap.Config.Settings.Language = "zh"
	app.activeTab = "settings"
	app.advSettingsOpen = false

	tt := mdui.NewTester(app.viewMainWindow, mainWindowWidth, mainWindowHeight+360)
	tt.Frame()

	if tt.HasText(app.tr("settings.adv_handshake")) {
		t.Fatalf("expected advanced settings fields hidden while collapsed")
	}
	closedVerRect, ok := tt.Find(app.tr("settings.version"))
	if !ok {
		t.Fatalf("expected version label visible while collapsed")
	}

	if err := tt.Click(app.tr("settings.adv_title")); err != nil {
		t.Fatalf("click advanced settings header: %v", err)
	}
	if !app.advSettingsOpen {
		t.Fatalf("expected advSettingsOpen=true after clicking header")
	}

	// Mid-expand: panel is partially open and pushes the Version card smoothly downward.
	tt.Advance(60 * time.Millisecond)
	if !tt.HasText(app.tr("settings.adv_handshake")) {
		t.Fatalf("expected advanced settings content rendered during expand animation")
	}
	midOpenVerRect, ok := tt.Find(app.tr("settings.version"))
	if !ok {
		t.Fatalf("expected version label visible mid-expand")
	}

	// Fully expanded after animation completes.
	tt.Advance(250 * time.Millisecond)
	fullOpenVerRect, ok := tt.Find(app.tr("settings.version"))
	if !ok {
		t.Fatalf("expected version label visible after expand")
	}
	if !(closedVerRect.Y < midOpenVerRect.Y && midOpenVerRect.Y < fullOpenVerRect.Y) {
		t.Fatalf("expected smooth animated expansion (closedY=%.1f < midY=%.1f < openY=%.1f)",
			closedVerRect.Y, midOpenVerRect.Y, fullOpenVerRect.Y)
	}

	// Collapse animation keeps content mounted while shrinking smoothly back up.
	if err := tt.Click(app.tr("settings.adv_title")); err != nil {
		t.Fatalf("click advanced settings header to collapse: %v", err)
	}
	if app.advSettingsOpen {
		t.Fatalf("expected advSettingsOpen=false after clicking header again")
	}
	tt.Advance(60 * time.Millisecond)
	if !tt.HasText(app.tr("settings.adv_handshake")) {
		t.Fatalf("expected advanced settings content kept mounted during collapse animation")
	}
	midCloseVerRect, ok := tt.Find(app.tr("settings.version"))
	if !ok {
		t.Fatalf("expected version label visible mid-collapse")
	}
	if !(closedVerRect.Y < midCloseVerRect.Y && midCloseVerRect.Y < fullOpenVerRect.Y) {
		t.Fatalf("expected smooth animated collapse (closedY=%.1f < midCloseY=%.1f < openY=%.1f)",
			closedVerRect.Y, midCloseVerRect.Y, fullOpenVerRect.Y)
	}

	// Fully collapsed after animation finishes.
	tt.Advance(250 * time.Millisecond)
	if tt.HasText(app.tr("settings.adv_handshake")) {
		t.Fatalf("expected advanced settings fields unmounted after collapse finishes")
	}
	finalVerRect, ok := tt.Find(app.tr("settings.version"))
	if !ok || math.Abs(float64(finalVerRect.Y-closedVerRect.Y)) > 0.5 {
		t.Fatalf("expected version card to return to closed Y=%.1f, got Y=%.1f (ok=%v)",
			closedVerRect.Y, finalVerRect.Y, ok)
	}
}

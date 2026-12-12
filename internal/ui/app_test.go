package ui

import (
	"image/png"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/d0rvin/hushgate/internal/model"
	"github.com/d0rvin/hushgate/internal/tunnel"
	mdui "github.com/egoist/mygo/ui"
)

func TestMainWindowAndPopoverRenderCleanly(t *testing.T) {
	cfg := model.DefaultConfig()
	cfg.Gateways = []model.GatewayConfig{
		{ID: "gw-1", Name: "办公跳板机", Endpoint: "jump.corp.internal:8443", Path: "/ws", Fingerprint: "sha256:0000000000000000000000000000000000000000000000000000000000000000", Token: "tok"},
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
				Closed: true, Error: "dial tcp 1.1.1.1:111: connectex: connection refused",
			},
			{
				ID: 98, Proto: model.ProtoTCP, GroupName: "数仓开发", RuleName: "Doris FE", GatewayName: "办公跳板机",
				LocalPort: 19030, SourceAddr: "127.0.0.1:51002", Process: "datagrip64.exe", RemoteAddr: "doris-fe-prod.corp.internal:9030",
				DownloadBytes: 22400, UploadBytes: 22500, StartedAt: now.Add(-2 * time.Minute), ClosedAt: now.Add(-90 * time.Second),
				Closed: true,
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
		app.popoverExpandedGroup = ""
		popCollapsedImg := mdui.Render(app.viewTrayPopover, popoverWidth, popoverHeight, 1.5)
		if f, err := os.Create(filepath.Join(outDir, "popover_collapsed.png")); err == nil {
			_ = png.Encode(f, popCollapsedImg)
			_ = f.Close()
		}
		app.popoverExpandedGroup = "grp-1"
		popExpandedImg := mdui.Render(app.viewTrayPopover, popoverWidth, popoverHeight, 1.5)
		if f, err := os.Create(filepath.Join(outDir, "popover_expanded.png")); err == nil {
			_ = png.Encode(f, popExpandedImg)
			_ = f.Close()
		}
		app.popoverExpandedGroup = ""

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

	// Test Tray Popover view (default collapsed, expanded, and empty onboarding).
	if app.popoverExpandedGroup != "" {
		t.Fatalf("expected tray popover groups collapsed by default, got %q", app.popoverExpandedGroup)
	}
	popTester := mdui.NewTester(app.viewTrayPopover, popoverWidth, popoverHeight)
	popTester.Frame()
	app.togglePopoverGroupExpanded("grp-1")
	if app.popoverExpandedGroup != "grp-1" {
		t.Fatalf("expected tray popover grp-1 expanded, got %q", app.popoverExpandedGroup)
	}
	popTester.Frame()
	app.togglePopoverGroupExpanded("grp-2")
	if app.popoverExpandedGroup != "grp-2" {
		t.Fatalf("expected tray popover expanding grp-2 to collapse grp-1, got %q", app.popoverExpandedGroup)
	}
	popTester.Frame()
	app.togglePopoverGroupExpanded("grp-2")
	if app.popoverExpandedGroup != "" {
		t.Fatalf("expected toggling tray popover grp-2 again to collapse all, got %q", app.popoverExpandedGroup)
	}

	emptyEng := tunnel.NewEngine(model.DefaultConfig(), nil)
	emptyApp := NewApp(emptyEng)
	mdui.NewTester(emptyApp.viewMainWindow, mainWindowWidth, mainWindowHeight).Frame()
	mdui.NewTester(emptyApp.viewTrayPopover, popoverWidth, popoverHeight).Frame()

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
		emptyApp.gwModalOpen = false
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
}

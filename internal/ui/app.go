package ui

import (
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/d0rvin/hushgate/internal/i18n"
	"github.com/d0rvin/hushgate/internal/model"
	"github.com/d0rvin/hushgate/internal/tunnel"
	"github.com/d0rvin/hushgate/internal/version"
	"github.com/egoist/mygo"
	mdui "github.com/egoist/mygo/ui"
)

const (
	mainWindowWidth     = 880
	mainWindowHeight    = 580
	mainWindowMinWidth  = 760
	mainWindowMinHeight = 500
)

// palette derives soft, layered elevation surfaces inspired by modern macOS / Clash Verge
// aesthetics across both light and dark themes (soft cool canvas + elevated crisp cards).
type palette struct {
	sidebarBg  mdui.Color
	canvasBg   mdui.Color
	cardBg     mdui.Color
	cardBorder mdui.Color
	cardShadow mdui.Color
	pillBg     mdui.Color
	pillBorder mdui.Color
	treeLine   mdui.Color
}

func makePalette(th *mdui.Theme) palette {
	if th.Dark {
		return palette{
			sidebarBg:  mdui.Hex("#181B20"),
			canvasBg:   mdui.Hex("#111317"),
			cardBg:     mdui.Hex("#1C2026"),
			cardBorder: mdui.RGBA(255, 255, 255, 0.08),
			cardShadow: mdui.RGBA(0, 0, 0, 0.28),
			pillBg:     mdui.RGBA(255, 255, 255, 0.06),
			pillBorder: mdui.RGBA(255, 255, 255, 0.12),
			treeLine:   mdui.RGBA(255, 255, 255, 0.14),
		}
	}
	return palette{
		sidebarBg:  mdui.Hex("#FFFFFF"),
		canvasBg:   mdui.Hex("#F3F5F8"),
		cardBg:     mdui.Hex("#FFFFFF"),
		cardBorder: mdui.RGBA(15, 23, 42, 0.07),
		cardShadow: mdui.RGBA(15, 23, 42, 0.06),
		pillBg:     mdui.Hex("#F4F6F9"),
		pillBorder: mdui.RGBA(15, 23, 42, 0.10),
		treeLine:   mdui.RGBA(15, 23, 42, 0.13),
	}
}

// App owns the MyGo native UI state, resizable main window, and status-colored tray icon
// with native context menu. All networking stays strictly inside tunnel.Engine.
type App struct {
	engine *tunnel.Engine
	icons  StatusIcons

	mu             sync.RWMutex
	refreshMu      sync.Mutex
	refreshPending atomic.Bool
	snap           model.Snapshot
	connSnap       model.ConnSnapshot
	lastHealth     model.HealthState

	mainWin  *mygo.Window
	tray     *mygo.Tray
	trayMenu *mygo.Menu

	// Pure UI state (mutated on the UI thread).
	activeTab      string  // "groups" | "gateways" | "connections" | "logs" | "settings"
	tabDir         float32 // +1 moving down sidebar, -1 moving up
	searchQuery    string
	expandedGroups map[string]bool
	connTabIdx     int     // 0=active, 1=closed
	connTabDir     float32 // +1 active->closed, -1 closed->active
	connFilter     string

	// Toast banner shown in the main window.
	toastMsg       string
	toastUntil     time.Time
	startupWarning string

	// Lightweight 2-step inline delete confirmation (3s window, no heavy alert popup).
	confirmDeleteKey   string
	confirmDeleteUntil time.Time

	// Group modal state.
	groupModalOpen     bool
	groupEditID        string
	groupFormName      string
	groupFormGWID      string
	groupFormNameDirty bool
	groupFormSubmitted bool
	groupFormErr       string

	// Rule modal state (create & edit).
	ruleModalOpen          bool
	ruleModalGroupID       string
	ruleEditID             string
	ruleFormName           string
	ruleFormProtoIdx       int // 0=TCP, 1=UDP, 2=TCP+UDP
	ruleFormLocalPort      string
	ruleFormRemoteHost     string
	ruleFormPrevRemoteHost string
	ruleFormRemotePort     string
	ruleLocalPortDirty  bool
	ruleRemoteHostDirty bool
	ruleRemotePortDirty bool
	ruleFormSubmitted   bool
	ruleFormErr         string

	// Gateway modal state (create & edit).
	gwModalOpen       bool
	gwEditID          string
	gwFormName        string
	gwFormAddr        string
	gwFormCode        string
	gwFormTLS         bool
	gwFormTLSInsecure bool
	gwFormNameDirty   bool
	gwFormAddrDirty   bool
	gwFormCodeDirty   bool
	gwFormTLSDirty    bool
	gwFormSubmitted   bool
	gwFormErr         string
	gwCmdCopiedUntil  time.Time

	// Server deploy command modal.
	serverCmdOpen bool

	// Advanced settings collapsible card state.
	advSettingsOpen      bool
	advSettingsLoaded    bool
	advHandshakeSec      string
	advKeepAliveSec      string
	advMaxBackoffSec     string
	advReconnectGraceSec string
	advDialTimeoutSec    string
	advProbeIntervalSec  string
	advUDPIdleSec        string
	advFormDirty         [7]bool
	advFormSubmitted     bool
	advFormErr           string

	// OS launch at login cached toggle & anti-throttling release handle.
	openAtLogin        bool
	releaseKeepRunning func()
	stopTrafficCh      chan struct{}
	stopTrafficOnce    sync.Once
	engineStarted      atomic.Bool
	stopEngineOnce     sync.Once
	quitting           atomic.Bool
}

func NewApp(engine *tunnel.Engine) *App {
	snap := engine.Snapshot()
	return &App{
		engine:         engine,
		icons:          NewStatusIcons(),
		snap:           snap,
		connSnap:       engine.ConnSnapshot(),
		lastHealth:     snap.Health,
		activeTab:      "groups",
		tabDir:         1,
		expandedGroups: make(map[string]bool), // All collapsed by default (Clash style)
		connTabDir:     1,
		stopTrafficCh:  make(chan struct{}),
	}
}

// SetStartupWarning schedules a user-visible warning banner once the main window starts
// (for example, when persisted configuration failed to load and fell back to defaults).
func (a *App) SetStartupWarning(msg string) {
	a.startupWarning = msg
}

// Run initializes MyGo windows, tray icon, OS wake/network bridges, and runs the UI event loop.
func (a *App) Run() error {
	mygo.App.SetName("HushGate")
	mygo.App.SetVersion(version.GetCleanVersion())

	if !mygo.App.RequestSingleInstanceLock() {
		return nil
	}
	mygo.App.OnSecondInstance(func(_ []string, _ string) {
		a.showMainWindow()
	})
	mygo.App.OnWindowAllClosed(func() {
		// Keep running silently in the system tray when windows are hidden.
	})
	mygo.App.OnBeforeQuit(func(_ *mygo.QuitEvent) {
		a.quitting.Store(true)
	})

	mygo.App.WhenReady(func() {
		a.openAtLogin = mygo.App.OpenAtLogin()
		a.releaseKeepRunning = mygo.Power.KeepRunning("HushGate background tunnel")
		a.setupTrayAndWindows()
		a.bridgeOSEvents()

		a.engine.Subscribe(func() {
			a.refreshFromEngine()
		})
		if a.engineStarted.CompareAndSwap(false, true) {
			a.engine.Start()
		}
		a.refreshFromEngine()
		if a.startupWarning != "" {
			msg := a.startupWarning
			a.startupWarning = ""
			a.showToastFor(msg, 5*time.Second)
		}
		go a.trafficRefreshLoop()
	})

	err := mygo.App.Run()
	a.stopTrafficOnce.Do(func() {
		close(a.stopTrafficCh)
	})
	if a.engineStarted.Load() {
		a.stopEngineOnce.Do(func() {
			a.engine.Stop()
		})
	}
	return err
}

func (a *App) setupTrayAndWindows() {
	// 1. Resizable Main Window (remembers user size/position); stays hidden in tray when launched automatically at OS login!
	a.mainWin = mygo.NewWindow(mygo.WindowOptions{
		Title:     "HushGate",
		Width:     mainWindowWidth,
		Height:    mainWindowHeight,
		MinWidth:  mainWindowMinWidth,
		MinHeight: mainWindowMinHeight,
		StateKey:  "main",
		Hidden:    mygo.App.WasOpenedAtLogin(),
		Content:   mdui.View(a.viewMainWindow),
	})
	_ = mygo.App.Dock.SetIcon(a.icons.WindowActive)
	_ = a.mainWin.SetIcon(a.icons.WindowActive)
	a.mainWin.OnClose(func(e *mygo.CloseEvent) {
		if a.quitting.Load() {
			return
		}
		e.PreventDefault()
		a.mainWin.Hide()
	})

	// 2. System Tray with status-colored Logo + right-click native menu.
	trayMenu := mygo.NewMenu([]*mygo.MenuItem{
		{
			ID:    "open",
			Label: a.tr("tray.open_main"),
			Click: func(_ *mygo.MenuItem, _ *mygo.Window) {
				a.showMainWindow()
			},
		},
		{
			ID:    "pause",
			Label: a.tr("status.pause_all"),
			Click: func(_ *mygo.MenuItem, _ *mygo.Window) {
				s := a.snapshot()
				a.engine.SetPausedAll(!s.PausedAll)
			},
		},
		mygo.Separator(),
		{
			ID:    "quit",
			Label: a.tr("tray.quit"),
			Click: func(_ *mygo.MenuItem, _ *mygo.Window) {
				a.quitApp()
			},
		},
	})

	a.trayMenu = trayMenu
	a.syncTrayMenuLabels(trayMenu)

	trayOpts := mygo.TrayOptions{
		ID:             "hushgate-tray",
		Icon:           a.icons.TrayFor(a.lastHealth),
		IconIsTemplate: a.icons.TrayIsTemplate(),
		ToolTip:        "HushGate",
	}
	if runtime.GOOS == "linux" {
		// Linux AppIndicator never emits OnRightClick and PopUpMenu is a no-op;
		// keep the context menu persistently attached and refresh it on state changes.
		trayOpts.Menu = trayMenu
	}
	tray, err := mygo.NewTray(trayOpts)
	if err == nil {
		a.tray = tray
		if runtime.GOOS != "linux" {
			tray.OnRightClick(func() {
				a.syncTrayMenuLabels(trayMenu)
				tray.SetMenu(trayMenu)
				tray.PopUpMenu()
				tray.SetMenu(nil)
			})
		}

		tray.OnClick(func() {
			a.showMainWindow()
		})
	}
}

func (a *App) bridgeOSEvents() {
	mygo.Power.OnResume(func() {
		a.engine.NotifyNetworkOrWake("OS power resume")
	})
	mygo.Network.OnChanged(func(st mygo.NetworkStatus) {
		if st.Online {
			a.engine.NotifyNetworkOrWake("OS network online")
		}
	})
}

func (a *App) syncTrayMenuLabels(menu *mygo.Menu) {
	if menu == nil {
		return
	}
	s := a.snapshot()
	if it := menu.ItemByID("open"); it != nil {
		it.SetLabel(a.tr("tray.open_main"))
	}
	if it := menu.ItemByID("pause"); it != nil {
		if s.PausedAll {
			it.SetLabel(a.tr("status.resume_all"))
		} else {
			it.SetLabel(a.tr("status.pause_all"))
		}
	}
	if it := menu.ItemByID("quit"); it != nil {
		it.SetLabel(a.tr("tray.quit"))
	}
}

func (a *App) refreshFromEngine() {
	if a.mainWin != nil {
		if !a.refreshPending.CompareAndSwap(false, true) {
			return
		}
		a.mainWin.Update(func() {
			// Clear the coalescing flag BEFORE reading Snapshot so any concurrent engine
			// notification arriving during applyEngineRefresh schedules a follow-up turn.
			a.refreshPending.Store(false)
			a.applyEngineRefresh()
		})
		return
	}
	a.applyEngineRefresh()
}

func (a *App) applyEngineRefresh() {
	a.refreshMu.Lock()
	defer a.refreshMu.Unlock()

	snap := a.engine.Snapshot()
	cs := a.engine.ConnSnapshot()
	a.mu.Lock()
	prevHealth := a.lastHealth
	prevLang := a.snap.Config.Settings.Language
	prevPaused := a.snap.PausedAll
	a.snap = snap
	a.connSnap = cs
	a.lastHealth = snap.Health
	a.mu.Unlock()

	if a.tray != nil {
		if snap.Health != prevHealth {
			_ = a.tray.SetIcon(a.icons.TrayFor(snap.Health), a.icons.TrayIsTemplate())
		}
		a.tray.SetToolTip(a.trayTooltip(snap))
		if runtime.GOOS == "linux" && a.trayMenu != nil &&
			(snap.Config.Settings.Language != prevLang || snap.PausedAll != prevPaused) {
			a.syncTrayMenuLabels(a.trayMenu)
			a.tray.SetMenu(a.trayMenu)
		}
	}
}

func (a *App) refreshConnections() {
	cs := a.engine.ConnSnapshot()
	a.mu.Lock()
	a.connSnap = cs
	a.mu.Unlock()
	if a.mainWin != nil {
		a.mainWin.Update(func() {})
	}
}

func (a *App) trafficRefreshLoop() {
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	var prevUp, prevDown, prevUpSpd, prevDownSpd int64
	var prevAct, prevClosed int

	for {
		select {
		case <-a.stopTrafficCh:
			return
		case <-ticker.C:
			a.engine.SampleTraffic()
			cs := a.engine.ConnSnapshot()
			a.mu.Lock()
			a.connSnap = cs
			a.mu.Unlock()

			changed := cs.TotalUpload != prevUp || cs.TotalDownload != prevDown ||
				cs.UploadSpeed != prevUpSpd || cs.DownloadSpeed != prevDownSpd ||
				len(cs.Active) != prevAct || len(cs.Closed) != prevClosed
			prevUp, prevDown = cs.TotalUpload, cs.TotalDownload
			prevUpSpd, prevDownSpd = cs.UploadSpeed, cs.DownloadSpeed
			prevAct, prevClosed = len(cs.Active), len(cs.Closed)

			if a.mainWin != nil && a.mainWin.IsVisible() && (changed || (a.getActiveTab() == "connections" && len(cs.Active) > 0)) {
				a.mainWin.Update(func() {})
			}
		}
	}
}

var tabOrder = map[string]int{
	"groups":      0,
	"gateways":    1,
	"connections": 2,
	"logs":        3,
	"settings":    4,
}

type (
	navPillMatch struct{}
	connSegMatch struct{}
)

var (
	navPillSpring = mdui.Animation{Spring: mdui.SpringOptions{Duration: 220 * time.Millisecond, Bounce: 0.04}}
)

func (a *App) getActiveTab() string {
	a.mu.RLock()
	tab := a.activeTab
	a.mu.RUnlock()
	return tab
}

func (a *App) getActiveTabAndDir() (string, float32) {
	a.mu.RLock()
	tab, dir := a.activeTab, a.tabDir
	a.mu.RUnlock()
	if dir == 0 {
		dir = 1
	}
	return tab, dir
}

func (a *App) setActiveTab(tab string) {
	a.mu.Lock()
	if tab != a.activeTab {
		if tabOrder[tab] < tabOrder[a.activeTab] {
			a.tabDir = -1
		} else {
			a.tabDir = 1
		}
		a.activeTab = tab
	}
	a.mu.Unlock()
}

func (a *App) connSnapshot() model.ConnSnapshot {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.connSnap
}

func (a *App) repaintAll() {
	if a.mainWin != nil {
		a.mainWin.Update(func() {})
	}
}

func (a *App) trayTooltip(s model.Snapshot) string {
	lang := "zh"
	if s.Config.Settings.Language == "en" {
		lang = "en"
	}
	switch s.Health {
	case model.HealthActive:
		return fmt.Sprintf("HushGate · %d %s", s.ActivePortCount, i18n.T(lang, "tray.tip_active"))
	case model.HealthReconnecting:
		return "HushGate · " + i18n.T(lang, "status.reconnecting")
	default:
		return "HushGate · " + i18n.T(lang, "status.standby")
	}
}

func (a *App) snapshot() model.Snapshot {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.snap
}

func (a *App) lang() string {
	s := a.snapshot()
	if s.Config.Settings.Language == "en" {
		return "en"
	}
	return "zh"
}

func (a *App) tr(key string) string {
	return i18n.T(a.lang(), key)
}

func (a *App) showToast(msg string) {
	a.showToastFor(msg, 2*time.Second)
}

func (a *App) showToastFor(msg string, d time.Duration) {
	a.toastMsg = msg
	a.toastUntil = time.Now().Add(d)
	go func() {
		time.Sleep(d + 100*time.Millisecond)
		a.repaintAll()
	}()
}

func (a *App) isDeleteArmed(key string) bool {
	return a.confirmDeleteKey == key && time.Now().Before(a.confirmDeleteUntil)
}

func (a *App) armOrConfirmDelete(key string) bool {
	if a.isDeleteArmed(key) {
		a.confirmDeleteKey = ""
		return true
	}
	a.confirmDeleteKey = key
	a.confirmDeleteUntil = time.Now().Add(3 * time.Second)
	go func() {
		time.Sleep(3100 * time.Millisecond)
		a.repaintAll()
	}()
	return false
}

func (a *App) copyToClipboard(text, label string) {
	mygo.Clipboard.WriteText(text)
	a.showToast(a.tr("groups.copied") + " " + label)
}

func (a *App) showMainWindow() {
	if a.mainWin != nil {
		a.mainWin.Show()
		a.mainWin.Focus()
	}
}

func (a *App) quitApp() {
	a.quitting.Store(true)
	a.stopTrafficOnce.Do(func() {
		close(a.stopTrafficCh)
	})
	if a.releaseKeepRunning != nil {
		a.releaseKeepRunning()
		a.releaseKeepRunning = nil
	}
	go func() {
		if a.engineStarted.Load() {
			a.stopEngineOnce.Do(func() {
				a.engine.Stop()
			})
		}
		mygo.App.Quit()
	}()
}

func (a *App) viewMainWindow(c *mdui.Context) {
	th := c.Theme()
	pal := makePalette(th)
	snap := a.snapshot()

	mdui.Row(c).Fill().Background(pal.canvasBg).Children(func() {
		// Left Pure Navigation Sidebar (Crisp white in light mode, distinct from cool gray canvas)
		mdui.Column(c).Width(189).FillHeight().Background(pal.sidebarBg).BorderWidth(0, 1, 0, 0).BorderColor(pal.cardBorder).Padding(16, 14).Justify(mdui.SpaceBetween).Children(func() {
			mdui.Column(c).Gap(16).FillWidth().Children(func() {
				// Brand Row with Vector Portal Gate Logo (always emerald green brand icon)
				mdui.Row(c).Gap(10).AlignItems(mdui.Center).Padding(2, 4).Children(func() {
					mdui.Image(c, a.icons.ActiveSVG).Size(32, 32)
					mdui.Column(c).Gap(1).Children(func() {
						mdui.Text(c, "HushGate").FontSize(14).Bold().TextColor(th.Text)
						mdui.Text(c, a.tr("app.subtitle")).FontSize(11).TextColor(th.TextMuted)
					})
				})

				// Pure 5-Item Menu
				cs := a.connSnapshot()
				mdui.Column(c).Gap(4).FillWidth().Children(func() {
					a.renderNavItem(c, "groups", a.icons.NavGroups, a.tr("nav.groups"), 0)
					a.renderNavItem(c, "gateways", a.icons.NavGateways, a.tr("nav.gateways"), 0)
					a.renderNavItem(c, "connections", a.icons.NavConnections, a.tr("nav.connections"), len(cs.Active))
					a.renderNavItem(c, "logs", a.icons.NavLogs, a.tr("nav.logs"), 0)
					a.renderNavItem(c, "settings", a.icons.NavSettings, a.tr("nav.settings"), 0)
				})
			})

			// Bottom Live Telemetry Card (soft pill container + live speed like Clash Verge)
			cs := a.connSnapshot()
			mdui.Column(c).Gap(10).FillWidth().Children(func() {
				mdui.Column(c).FillWidth().Padding(10, 12).Radius(10).Background(pal.pillBg).Gap(7).Children(func() {
					mdui.Column(c).FillWidth().Gap(5).Children(func() {
						mdui.Row(c).FillWidth().Justify(mdui.SpaceBetween).AlignItems(mdui.Center).Children(func() {
							mdui.Text(c, a.tr("status.active_ports")).FontSize(12).TextColor(th.TextMuted)
							portText := fmt.Sprintf("%d", snap.ActivePortCount)
							portColor := th.TextMuted
							if snap.Health == model.HealthReconnecting {
								portText = a.tr("status.reconnecting")
								portColor = th.Warning
							} else if snap.ActivePortCount > 0 {
								portColor = th.Success
							}
							mdui.Text(c, portText).FontSize(12).Bold().TextColor(portColor)
						})
						mdui.Row(c).FillWidth().Justify(mdui.SpaceBetween).AlignItems(mdui.Center).Children(func() {
							mdui.Text(c, a.tr("status.gateways")).FontSize(12).TextColor(th.TextMuted)
							mdui.Text(c, fmt.Sprintf("%d / %d", snap.ReachableGatewayCount, len(snap.Config.Gateways))).FontSize(12).TextColor(th.Text)
						})
					})
					upCol := th.TextMuted
					if cs.UploadSpeed > 0 {
						upCol = th.Success
					}
					dnCol := th.TextMuted
					if cs.DownloadSpeed > 0 {
						dnCol = th.Accent
					}
					mdui.Column(c).FillWidth().Gap(5).PaddingTop(7).BorderWidth(1, 0, 0, 0).BorderColor(pal.cardBorder).Children(func() {
						mdui.Row(c).FillWidth().Justify(mdui.SpaceBetween).AlignItems(mdui.Center).Children(func() {
							mdui.Text(c, "↑").FontSize(11.5).Bold().TextColor(upCol)
							mdui.Text(c, formatSpeed(cs.UploadSpeed)).FontSize(11.5).TextColor(upCol).NoWrap()
						})
						mdui.Row(c).FillWidth().Justify(mdui.SpaceBetween).AlignItems(mdui.Center).Children(func() {
							mdui.Text(c, "↓").FontSize(11.5).Bold().TextColor(dnCol)
							mdui.Text(c, formatSpeed(cs.DownloadSpeed)).FontSize(11.5).TextColor(dnCol).NoWrap()
						})
					})
				})

				pauseLabel := a.tr("status.pause_all")
				if snap.PausedAll {
					pauseLabel = a.tr("status.resume_all")
				}
				if mdui.Button(c, pauseLabel).FillWidth().Clicked() {
					a.engine.SetPausedAll(!snap.PausedAll)
				}
			})
		})

		// Right Scrollable Cool-Gray Canvas with smooth directional page transition
		tab, dir := a.getActiveTabAndDir()
		stage := mdui.Box(c).Grow(1).FillHeight().MinWidth(0).Background(pal.canvasBg).Clip().
			ChildExit(mdui.Motion{Y: -10 * dir, Opacity: 0})
		stage.Children(func() {
			mdui.Column(c).Key("tab-page-"+tab).Absolute().Left(0).Top(0).Right(0).Bottom(0).
				Transition(mdui.ElementTransition{
					Duration:     180 * time.Millisecond,
					Ease:         mdui.EaseOut,
					ExitDuration: 110 * time.Millisecond,
					ExitEase:     mdui.EaseOut,
					Enter:        &mdui.Motion{Y: 12 * dir, Opacity: 0},
					Exit:         &mdui.Motion{Y: -10 * dir, Opacity: 0},
				}).Children(func() {
				mdui.Scroll(c).Key("tab-scroll-"+tab).Grow(1).FillWidth().Children(func() {
					mdui.Column(c).FillWidth().Padding(20, 22).Gap(14).Children(func() {
						switch tab {
						case "groups":
							a.renderGroupsView(c, snap, pal)
						case "gateways":
							a.renderGatewaysView(c, snap, pal)
						case "connections":
							a.renderConnectionsView(c, pal)
						case "logs":
							a.renderLogsView(c, snap, pal)
						case "settings":
							a.renderSettingsView(c, snap, pal)
						}
					})
				})
			})
		})
	})

	// Modals
	a.renderGroupModal(c, snap)
	a.renderRuleModal(c, snap)
	a.renderGatewayModal(c, snap, pal)
	a.renderServerCmdModal(c, pal)

	// Floating Copy/Status Toast
	if a.toastMsg != "" && time.Now().Before(a.toastUntil) {
		toastBg := th.Inverse
		if toastBg.A == 0 {
			toastBg = th.Text
		}
		toastFg := th.InverseText
		if toastFg.A == 0 {
			toastFg = th.Background
		}
		mdui.Overlay(c, func() {
			mdui.Row(c).Key("main-toast").Absolute().Right(20).Bottom(18).Padding(8, 14).Radius(10).
				Gap(7).AlignItems(mdui.Center).Background(toastBg).Shadow(0, 4, 14, 0, mdui.RGBA(0, 0, 0, 0.22)).
				PassThrough().
				Transition(mdui.ElementTransition{
					Duration:     160 * time.Millisecond,
					Ease:         mdui.EaseOut,
					ExitDuration: 120 * time.Millisecond,
					Enter:        &mdui.Motion{Y: 8, Opacity: 0},
					Exit:         &mdui.Motion{Y: 6, Opacity: 0},
				}).Children(func() {
				mdui.Box(c).Size(7, 7).Radius(4).Shrink(0).Background(th.Success)
				mdui.Text(c, a.toastMsg).FontSize(12).Bold().TextColor(toastFg).NoWrap()
			})
		})
	}
}

func (a *App) renderNavItem(c *mdui.Context, id string, icon *mdui.SVG, label string, badge int) {
	th := c.Theme()
	selected := a.getActiveTab() == id

	fg := th.TextMuted
	if selected {
		fg = th.Accent
	}

	el := mdui.Box(c).Key("nav-"+id).FillWidth().Radius(10).Cursor(mdui.CursorPointer)
	if !selected && el.Hovered() {
		el.Background(th.Text.Alpha(0.04))
		fg = th.Text
	}
	el.Transition(mdui.ElementTransition{Colors: true, Duration: 130 * time.Millisecond})
	el.Children(func() {
		if selected {
			mdui.Box(c).Key("nav-pill-"+id).Absolute().Left(0).Top(0).Right(0).Bottom(0).Radius(10).
				Background(th.Accent.Alpha(0.12)).PassThrough().ZIndex(0).
				Transition(mdui.ElementTransition{Match: navPillMatch{}, Animation: &navPillSpring})
		}
		mdui.Row(c).FillWidth().Padding(10, 14).Gap(10).Justify(mdui.SpaceBetween).AlignItems(mdui.Center).ZIndex(1).Children(func() {
			mdui.Row(c).Gap(13).AlignItems(mdui.Center).Children(func() {
				if icon != nil {
					mdui.Icon(c, icon).FontSize(16).TextColor(fg)
				}
				txt := mdui.Text(c, label).FontSize(13.5).TextColor(fg)
				if selected {
					txt.Bold()
				}
			})
			if badge > 0 {
				countPill(c, badge)
			}
		})
	})
	if el.Clicked() {
		a.setActiveTab(id)
		if id == "connections" {
			a.refreshConnections()
		}
	}
}

// animatedModal wraps DialogBase with subtle backdrop fade and card scale/slide-in motion.
func animatedModal(c *mdui.Context, key string, open *bool, fn func()) {
	th := c.Theme()
	w, h := c.Size()
	mdui.DialogBase(c, open, func(back, panel mdui.Element) {
		back.Key("modal-back-" + key).Background(mdui.RGBA(0, 0, 0, 0.4)).Transition(mdui.ElementTransition{
			Duration:     150 * time.Millisecond,
			Ease:         mdui.EaseOut,
			ExitDuration: 110 * time.Millisecond,
			Enter:        &mdui.Motion{Opacity: 0},
			Exit:         &mdui.Motion{Opacity: 0},
		})
		panel.Key("modal-panel-"+key).Padding(18).Gap(th.Space(3)).Radius(th.Space(2.5)).
			Background(th.Background).MaxWidth(w-th.Space(8)).MaxHeight(h-th.Space(8)).
			Shadow(0, 10, 30, 0, mdui.RGBA(0, 0, 0, 0.3)).Transition(mdui.ElementTransition{
			Duration: 170 * time.Millisecond,
			Ease:     mdui.EaseOut,
			Enter:    &mdui.Motion{Scale: 0.96, Y: 8, Opacity: 0},
		})
		fn()
	})
}

// chevronBtn renders a smooth 0° <-> 90° rotating disclosure chevron button.
func chevronBtn(c *mdui.Context, key string, size float32, icon *mdui.SVG, open bool, tip string) bool {
	th := c.Theme()
	fg := th.TextMuted
	el := mdui.Box(c).Key(key).Size(size, size).Radius(7).Center().Cursor(mdui.CursorPointer)
	if tip != "" {
		el.Tooltip(tip)
	}
	if el.Hovered() {
		el.Background(th.Text.Alpha(0.07))
		fg = th.Text
	}
	el.Transition(mdui.ElementTransition{Colors: true, Duration: 130 * time.Millisecond})
	targetDeg := float32(0)
	if open {
		targetDeg = 90
	}
	deg := el.AnimateWith("chev-rot", targetDeg, 180*time.Millisecond, mdui.EaseOut)
	iconSize := size * 0.54
	el.Children(func() {
		mdui.Icon(c, icon).FontSize(iconSize).TextColor(fg).Rotate(deg)
	})
	return el.Clicked()
}

// iconBtn renders a clean borderless icon button with subtle hover tint and tooltip.
func iconBtn(c *mdui.Context, key string, size float32, icon *mdui.SVG, tip string) bool {
	th := c.Theme()
	fg := th.TextMuted
	el := mdui.Box(c).Key(key).Size(size, size).Radius(7).Center().Cursor(mdui.CursorPointer)
	if tip != "" {
		el.Tooltip(tip)
	}
	if el.Hovered() {
		el.Background(th.Text.Alpha(0.07))
		fg = th.Text
	}
	el.Transition(mdui.ElementTransition{Colors: true, Duration: 130 * time.Millisecond})
	iconSize := size * 0.54
	el.Children(func() {
		mdui.Icon(c, icon).FontSize(iconSize).TextColor(fg)
	})
	return el.Clicked()
}

// softPill renders a delicate Clash-style micro tag pill (e.g. TCP, count badge).
func softPill(c *mdui.Context, text string, bg, fg, border mdui.Color) {
	el := mdui.Box(c).Shrink(0).Padding(2, 7).Radius(6).Background(bg)
	if border.A > 0 {
		el.Border(1, border)
	}
	el.Children(func() {
		mdui.Text(c, text).FontSize(11).TextColor(fg).NoWrap()
	})
}

// countPill renders the soft accent-tinted rounded count badge (Clash Verge style).
func countPill(c *mdui.Context, count int) {
	th := c.Theme()
	mdui.Box(c).Shrink(0).Padding(2, 8).Radius(10).Background(th.Accent.Alpha(0.12)).Children(func() {
		mdui.Text(c, fmt.Sprintf("%d", count)).FontSize(11).Bold().TextColor(th.Accent).NoWrap()
	})
}

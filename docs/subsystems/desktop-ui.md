# Desktop UI

## Responsibilities & boundaries
- **Owns**:
  - Native cross-platform desktop client lifecycle (`cmd/ui/main.go`, `App`), single-instance locking, resizable `mygo` main window, system tray icon and native context menu, launch-at-login toggle, anti-sleep `Power.KeepRunning` assertion, and OS power-resume / network-online event bridges.
  - All five UI tabs (`groups`, `gateways`, `connections`, `logs`, `settings`), modals (Group, Rule, Gateway, Server Command), real-time frontend form validation, friendly localized error mapping, inline 2-step delete confirmation, vector/raster icon assets, and bilingual (`zh` / `en`) localization.
- **Out of scope / delegated**:
  - All network sockets, WebSocket/Noise/Yamux sessions, listeners, and config persistence (owned by [client-tunnel.md](client-tunnel.md) and [config-storage.md](config-storage.md)).
  - Pairing code cryptographic validation and canonical gateway key derivation (delegated to [crypto-protocol.md](crypto-protocol.md)).
  - `.dmg` / `.deb` / `.syso` packaging pipelines (owned by [build-packaging.md](build-packaging.md), which reuses `BuildBrand*` helpers from `internal/ui/icons.go`).

## Source of truth
- `cmd/ui/main.go` (`main`) — Loads encrypted config via `store.New("")`, detects language on fresh install or load failure, backs up corrupt configs with a startup warning banner, wires `tunnel.NewEngine` into `ui.NewApp`, and invokes `App.Run()`.
- `internal/ui/app.go` (`App`, `NewApp`, `App.SetStartupWarning`, `App.Run`, `App.setupTrayAndWindows`, `App.bridgeOSEvents`, `App.refreshFromEngine`, `App.applyEngineRefresh`, `App.trafficRefreshLoop`, `App.quitApp`, `App.viewMainWindow`) — `mygo.App` lifecycle, single-instance lock, coalesced engine refresh, 1s traffic polling, sidebar layout, and modal/toast overlays.
- `internal/ui/groups_view.go` (`App.renderGroupsView`, `App.renderGroupSection`, `App.renderChildPortCard`, `App.renderGroupModal`, `App.renderRuleModal`, `groupMatchesQuery`, `gatewayOptionLabel`, `gatewayIDOrDefault`) — Accordion group list, 2-column floating port cards, click-to-copy local address, and Group/Rule modals.
- `internal/ui/gateways_view.go` (`App.renderGatewaysView`, `App.renderGatewayModal`, `App.renderServerCmdModal`, `App.openGatewayModal`, `App.onGatewayAddrChanged`) — Gateway list, TLS/Insecure tags, Add/Edit Gateway modal with port-443 TLS auto-enable and inline server launch command copy.
- `internal/ui/connections_view.go` (`App.renderConnectionsView`, `App.renderConnRow`, `isLANSource`, `connMatchesQuery`, `formatBytes`, `formatSpeed`, `formatShortDuration`) — Active/Closed connection monitor, live per-connection upload/download rates, process/LAN origin badges, filter input, and force-close actions.
- `internal/ui/logs_settings_view.go` (`App.renderLogsView`, `App.renderSettingsView`, `App.renderAdvancedSettingsCard`, `App.syncAdvancedSettingsForm`) — Activity log viewer, language/Allow-LAN/autostart controls, collapsible 7-field advanced settings card, and build version/commit copy pills.
- `internal/ui/validate.go` (`App.validateGroupName`, `App.validateLocalPort`, `App.validateRemoteHost`, `App.validateGatewayInput`, `App.validateAdvancedSettingsForm`, `tryAutoSplitHostPort`, `App.maybeAutoSplitRemoteHost`, `App.friendlyNetError`, `isBindPermissionError`, `isLocalBindError`) — Frontend validation, paste-only `host:port` auto-split, and raw-to-localized error translation.
- `internal/ui/icons.go` (`PortalGateSVG`, `PortalGateTemplateSVG`, `StatusIcons`, `NewStatusIcons`, `StatusIcons.TrayIsTemplate`, `StatusIcons.TrayFor`, `BuildBrandPNG`, `BuildBrandICO`, `BuildBrandICNS`) — Vector Portal Gate brand SVGs, macOS monochrome template tray icons, colored Windows/Linux tray PNGs, and `.ico`/`.icns` encoders.
- `internal/i18n/i18n.go` (`DetectLanguage`, `T`) — `LC_ALL`/`LANG` locale detection (defaults to `"zh"`) and `zh`/`en` string dictionaries with fallback to `zhDict` then key.

## Main runtime paths
- **Startup sequence**: `cmd/ui/main.go` -> `store.New("")` & `Load()` -> `tunnel.NewEngine` -> `ui.NewApp` -> `App.Run()`:
  1. `mygo.App.RequestSingleInstanceLock()` runs **before** `Engine.Start()` so a second launch only triggers `OnSecondInstance` (`showMainWindow`) without opening duplicate sockets or WebSocket sessions.
  2. `WhenReady`: reads `OpenAtLogin`, acquires `Power.KeepRunning`, creates main window (`Hidden: mygo.App.WasOpenedAtLogin()`), creates tray, bridges `Power.OnResume` and `Network.OnChanged` (`Online == true`) to `Engine.NotifyNetworkOrWake`, subscribes to `Engine`, starts `Engine`, shows any `startupWarning` toast, and starts `trafficRefreshLoop`.
- **State refresh & UI reactivity**:
  - `Engine` state changes invoke `App.refreshFromEngine()` -> coalesced via `refreshPending` `atomic.Bool` into `mainWin.Update(...)` -> clears `refreshPending` **before** calling `applyEngineRefresh()` (serialized under `refreshMu`) -> swaps `snap`/`connSnap` under `a.mu` and updates tray icon/tooltip (and Linux menu).
  - `trafficRefreshLoop()` ticks every 1s -> calls `engine.SampleTraffic()` + `engine.ConnSnapshot()` -> triggers `mainWin.Update` only when the main window is visible and counters changed (or active connections are being viewed).
- **Shutdown**: Closing the window hides it to the tray (`e.PreventDefault()`, `mainWin.Hide()`) unless `quitting` is set; tray **Quit** (`quitApp`) sets `quitting`, closes `stopTrafficCh`, releases `Power.KeepRunning`, stops `Engine` on a background goroutine, and calls `mygo.App.Quit()`. `App.Run` also guards `stopTrafficOnce` / `stopEngineOnce` after `mygo.App.Run()` returns.

## Upstream & downstream
- **Callers / consumers**:
  - End users launching the `hushgate` desktop app.
  - [build-packaging.md](build-packaging.md) (`scripts/gen_icons.go`) calls `ui.PortalGateSVG`, `ui.BuildBrandPNG`, `ui.BuildBrandICO`, and `ui.BuildBrandICNS`.
- **Dependencies**:
  - [client-tunnel.md](client-tunnel.md) (`internal/tunnel/engine.go` (`Engine`)).
  - [config-storage.md](config-storage.md) (`internal/model`, `internal/store` in `cmd/ui/main.go`).
  - [crypto-protocol.md](crypto-protocol.md) (`internal/protocol` for gateway address/pairing validation and canonical deduplication).
  - [build-packaging.md](build-packaging.md) (`internal/version` for `mygo.App.SetVersion` and Settings version card).
  - External library: `github.com/egoist/mygo` and `github.com/egoist/mygo/ui`.

## State transitions & constraints
- **Platform tray differences**:
  - macOS uses monochrome alpha-only template tray PNGs (`TrayIsTemplate() == true`, `PortalGateTemplateSVG`); Windows and Linux use status-colored 64×64 PNGs (emerald active, amber reconnecting, slate standby).
  - On Linux (`runtime.GOOS == "linux"`), AppIndicator does not emit `OnRightClick` and `PopUpMenu()` is a no-op; `trayMenu` MUST be passed in `TrayOptions.Menu` and re-applied via `tray.SetMenu(trayMenu)` whenever `Language` or `PausedAll` changes. On Windows/macOS, the menu is attached on right-click (`PopUpMenu`) and detached afterward so left-click opens the main window.
- **Validation & UX invariants**:
  - Raw Go/OS network errors MUST be translated through `friendlyNetError` (and save errors through `err.save_failed`); internal Go error strings must not leak into user-facing modals or cards.
  - `zhDict` and `enDict` in `internal/i18n/i18n.go` must maintain key parity (verified by `TestFriendlyNetErrorV2AndI18nParity`).
  - `maybeAutoSplitRemoteHost` splits pasted `"host:port"` / `"[::1]:port"` only when `insertedRuneCount(prev, cur) > 1` and the split host validates, so character-by-character typing of bare IPv6 addresses (`2001:4860::8888`) is never hijacked.
  - Entering a gateway address ending in port `443` auto-enables `gwFormTLS` unless the user already manually toggled TLS (`gwFormTLSDirty`). Disabling TLS resets `gwFormTLSInsecure = false`.
  - Group modal gateway selector displays `Name (WSURL)` (`gatewayOptionLabel`) to disambiguate gateways sharing endpoints.
  - Groups expand in accordion mode (`expandOnlyGroup` keeps at most one group expanded unless a search query forces matches open).
  - Inline delete actions use a 3-second 2-step arm/confirm window (`armOrConfirmDelete`) instead of blocking alert dialogs.
  - `BuildBrandICNS` intentionally omits `icp4`/`icp5` chunks (macOS IconServices misreads PNG payloads in those slots as raw ARGB) and supplies `ic11..ic10` PNG chunks instead.

## Verification
- **Automated**: `go test -shuffle=on -count=1 ./internal/ui`
- **Desktop binary build**: `go build ./cmd/ui` (with `CGO_ENABLED=0`)
- **Manual**: Verify system tray left/right click behavior and theme light/dark contrast on target OS (Windows, macOS menu bar template tinting, Linux GTK3/AppIndicator).

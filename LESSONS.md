# Lessons

Durable repository-specific rules distilled from past mistakes and user corrections. Read before changing code.

Keep this file lean (~30 entries / ~150 lines max). Merge duplicate rules; delete entries once enforced by linting, types, or tests, or promote permanent subsystem invariants into `docs/subsystems/<subsystem>.md`.

## 2026-12-20 — Preserve zero-CGO cross-compilation
- **Scope**: `global`
- **What went wrong**: Native desktop UI, OS process lookup, and binary packaging can easily pull in CGO dependencies that break single-host cross-compilation across Windows, macOS, and Linux (`amd64` / `arm64`).
- **Rule**: Keep `CGO_ENABLED=0` everywhere; use `purego`, Win32 `syscall.NewLazyDLL`, `/proc`, and pure-Go binary writers instead of CGO bindings.

## 2026-12-20 — Keep Engine lock order and persist-before-commit
- **Scope**: `subsystem:client-tunnel`
- **What went wrong**: Holding `Engine.mu` across disk saves or invoking `GatewaySession` state callbacks synchronously caused lock-order deadlocks and out-of-order status clobbering; mutating in-memory config before persistence left memory and disk diverged on save failure.
- **Rule**: Route all persisted config changes through `Engine.mutateAndPersist` using strict lock order `Engine.saveMu -> Engine.mu -> GatewaySession.mu`, never emit `OnStateChange` synchronously under `Engine.mu`, and re-read `GatewaySession.Status()` inside `Engine.onGatewayStateChange`.

## 2026-12-20 — Never overwrite unreadable configs or corrupt master keys
- **Scope**: `subsystem:config-storage`
- **What went wrong**: Generating a fresh `.master.key` during a failed load or overwriting `config.hg` / `config.hg.bak` destroyed recoverable encrypted user configuration.
- **Rule**: Keep `Store.Load` strictly read-only for `.master.key`; on load/decrypt failure back up raw bytes to `config.hg.bak` (or a unique timestamped sibling if `.bak` already holds different bytes), and refuse to overwrite an unreadable `config.hg` or corrupt `.master.key` in `Store.Save`.

## 2026-12-20 — Force-close backend sockets on Yamux session cancel
- **Scope**: `subsystem:relay-server`
- **What went wrong**: Closing `yamux.Session` makes `yamux.Stream.Read` return `io.EOF`, which `Pipe` interprets as a clean TCP half-close, leaving backends that ignore `FIN` blocked indefinitely during disconnects or server shutdown.
- **Rule**: Derive hijacked session contexts from `Server.baseCtx` (not `r.Context()`), cancel `baseCtx` in `http.Server.RegisterOnShutdown`, and attach `context.AfterFunc` to close both the stream and backend `net.Conn` on cancellation.

## 2026-12-20 — Coalesce UI refreshes and respect Linux AppIndicator tray limits
- **Scope**: `subsystem:desktop-ui`
- **What went wrong**: Uncoalesced engine callbacks raced with UI renders, and relying on `OnRightClick` / `PopUpMenu` broke tray menus on Linux AppIndicator where those hooks are no-ops.
- **Rule**: Clear `App.refreshPending` before reading `Engine.Snapshot()` inside `mainWin.Update`, and on Linux attach `TrayOptions.Menu` persistently and re-call `tray.SetMenu` whenever language or pause state changes.

## 2026-12-20 — Respect platform packaging quirks and clean guards
- **Scope**: `subsystem:build-packaging`
- **What went wrong**: Legacy `icp4`/`icp5` PNG chunks inside `.icns` were misread as raw ARGB by macOS IconServices, off-macOS `.zip` archives dropped executable bits on `Contents/MacOS/*`, and `cmd/server` does not want GUI `.syso` resources.
- **Rule**: Emit only `ic11..ic10` PNG chunks in `BuildBrandICNS`, force explicit POSIX modes (`0755`/`0644`) in `zipAppBundle`, generate Windows `.syso` only for `cmd/ui`, and keep `cleanDirs` rejecting empty, relative parent, root, cwd, or ancestor paths.

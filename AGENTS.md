# Agent Instructions

## Overview
- HushGate is a pure-Go (`CGO_ENABLED=0`, Go 1.27.4) TCP/UDP port-forwarding tunnel transported over HTTP/WebSocket, encrypted end-to-end with hybrid post-quantum Noise (`Noise_NKpsk0_P384+MLKEM768_AESGCM_SHA512`), and multiplexed over Yamux. It ships a headless relay server (`hushgate-server`) and a native cross-platform `mygo` desktop client (`hushgate`).

## Repository layout
- `cmd/server/` — Headless relay server CLI entrypoint (`hushgate-server`).
- `cmd/ui/` — Native desktop client entrypoint (`hushgate`) and generated Windows PE `.syso` resources.
- `internal/noise/` — Hybrid post-quantum Noise handshake, replay cache, server identity persistence, and framed AEAD `net.Conn`.
- `internal/protocol/` — Single-token pairing codes (`hg_...`), gateway address/path validation, and TCP/UDP stream wire framing.
- `internal/tunnel/` — Relay server, CIDR allowlist, bidirectional `Pipe`, client `Engine`, `GatewaySession`, dual-stack TCP/UDP listeners, sleep/wake `Watchdog`, `ConnTracker`, and zero-CGO local process attribution.
- `internal/model/` — Persisted `AppConfig` schema, validation/normalization, and immutable runtime snapshots.
- `internal/store/` — AES-256-GCM encrypted local config persistence with atomic writes and corruption backups.
- `internal/ui/` — Native `mygo` desktop window, system tray, views, input validation, and vector/raster icons.
- `internal/i18n/` — Bilingual (`zh` / `en`) localization dictionary and locale detection.
- `internal/version/` — Build-time `-ldflags` version and Git commit metadata.
- `scripts/` — Pure-Go icon/PE `.syso` generator (`gen_icons.go`) and cross-platform packaging runner (`package.go`).
- `assets/` — Generated brand icons (`hushgate.{svg,png,ico,icns}`); gitignored.
- `dist/` — Build and release outputs (`.exe`, `.dmg`/`.zip`, `.deb`, server binaries, `.sha256sum`); gitignored.

## Common commands
- Build host UI and server: `make build` (or with `CGO_ENABLED=0`: `go build -trimpath -o hushgate-server ./cmd/server` and `go build -trimpath -o hushgate ./cmd/ui`)
- Generate icons and Windows `.syso`: `make icons`
- Lint / vet: `make vet` (or `go vet ./...`)
- Test: `make test` (runs `go vet ./...` and `go test -shuffle=on -count=1 ./...` with build ldflags); targeted package run: `go test -count=1 ./internal/<pkg>`
- 1 TiB TLS forwarding stress test: `make test-1tb`
- Cross-build / release: `make build-cross` / `make release`
- Clean generated outputs: `make clean`

## Subsystem design and review
Before changing a documented subsystem, check the [subsystem index](docs/subsystems/README.md), read the owning `<subsystem>.md`, and verify the linked source files. Update the owning reference in the same PR whenever contracts or runtime behavior change.

## Lessons
Before changing code, read [LESSONS.md](LESSONS.md) for active repository pitfalls and rules.

## Hard boundaries
- Do not hand-edit generated files in `assets/`, `dist/`, or `cmd/ui/*.syso`; regenerate them with `make icons` or `make build`.
- Do not commit local runtime state or secrets (`.hushgate/`, `.hushgate-server/`, `noise.key`, `.master.key`, `config.hg`, `config.hg.bak.*`).
- Preserve `CGO_ENABLED=0` across all packages and target platforms; do not introduce CGO dependencies.
- Keep `internal/tunnel` decoupled from `internal/ui`: all networking lives in `internal/tunnel`, and UI layers interact with `Engine` only through snapshots, subscriptions, and command methods.

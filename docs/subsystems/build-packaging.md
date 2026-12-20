# Build & Packaging

## Responsibilities & boundaries
- **Owns**:
  - Pure-Go (`CGO_ENABLED=0`) host and cross-platform builds across Windows, macOS, and Linux (`amd64`, `arm64`, plus macOS `universal` fat Mach-O assembly).
  - Brand icon generation (`assets/hushgate.{svg,png,ico,icns}`), pure-Go Windows PE/COFF `.syso` resource generation (`cmd/ui/rsrc_windows_{amd64,arm64}.syso`), macOS `.app` bundle + headless `.DS_Store` + `.dmg` (or off-macOS `.zip` fallback), pure-Go Debian `.deb` packaging, per-artifact `.sha256sum` generation, clean guards, and build-time version/commit injection (`internal/version`).
- **Out of scope / delegated**:
  - Vector SVG artwork definitions and `.ico`/`.icns`/PNG rasterization algorithms (defined in [desktop-ui.md](desktop-ui.md) `internal/ui/icons.go` and invoked by `scripts/gen_icons.go`).
  - Application business logic and unit tests (owned by the respective runtime subsystems).

## Source of truth
- `Makefile` — Top-level developer/release entrypoints (`build`, `build-ui`, `build-server`, `icons`, `install`, `build-cross`, `build-cross-ui`, `build-cross-server`, `build-windows`, `build-darwin`, `build-linux`, `checksum`, `release`, `test`, `vet`, `test-unit`, `test-1tb`, `clean`, `tidy`, `info`, `help`), default `PLATFORMS`, `CGO_ENABLED ?= 0`, and `-ldflags` version injection.
- `scripts/gen_icons.go` (`main`, `findRepoRoot`, `buildWindowsSYSO`, `parseICO`, `buildManifest`, `buildVersionInfo`, `parseWinVersion`) — `//go:build ignore` script generating `assets/hushgate.{svg,png,ico,icns}` and pure-Go Windows COFF `.rsrc` objects (`RT_ICON`, `RT_GROUP_ICON`, `RT_VERSION`, `RT_MANIFEST` with PerMonitorV2 DPI + UTF-8 code page) for `cmd/ui` only.
- `scripts/package.go` (`main`, `parsePlatforms`, `goBuild`, `goBuildUniversal`, `writeUniversalMachO`, `buildBinaries`, `buildDarwinUI`, `writeMacOSAppBundle`, `codesignBundle`, `buildDMG`, `createWritableDMG`, `convertDMG`, `zipAppBundle`, `writeDSStore`, `encodeDSStore`, `encodeBinaryPlist`, `buildLinuxUI`, `renderLinuxDesktopEntry`, `generateChecksums`, `cleanArtifacts`, `cleanDirs`, `runTest1TB`) — `//go:build ignore` cross-platform build, packaging, checksum, clean, and 1 TiB test runner.
- `internal/version/version.go` (`BuildInfo`, `GetVersion`, `GetCleanVersion`, `GetGitCommit`, `GetShortCommit`, `Get`, `String`) — Link-time `-X` variables (`version`, `gitCommit`) with `runtime/debug.ReadBuildInfo` (`vcs.revision`) fallback.

## Main runtime paths
- **Icon & PE resource generation (`make icons`)**: `go run ./scripts/gen_icons.go -version <ver> -commit <sha>` -> calls `ui.PortalGateSVG`, `ui.BuildBrandPNG(512)`, `ui.BuildBrandICO`, `ui.BuildBrandICNS` -> writes `assets/hushgate.{svg,png,ico,icns}` -> compiles COFF `.rsrc` sections into `cmd/ui/rsrc_windows_amd64.syso` and `cmd/ui/rsrc_windows_arm64.syso`.
- **UI packaging (`scripts/package.go -mode=build-ui|build-cross-ui`)**:
  - **Windows**: `goBuild` with `-trimpath` and `UI_WINDOWS_LDFLAGS` (`-w -s ... -H=windowsgui`) -> links `cmd/ui/rsrc_windows_<arch>.syso` automatically -> `dist/hushgate-windows-<arch>.exe`.
  - **macOS (`buildDarwinUI`)**: builds binary (or `darwin/universal` via pure-Go `writeUniversalMachO` 16 KiB aligned fat Mach-O) -> `writeMacOSAppBundle` (`Info.plist`, `PkgInfo`, `AppIcon.icns`, `en.lproj`/`zh-Hans.lproj`). On macOS (`runtime.GOOS == "darwin"`): `codesignBundle` (`-` ad-hoc or Developer ID with hardened runtime + timestamp) -> `buildDMG` (`ditto --noclone`, `/Applications` symlink, pure-Go `.DS_Store`, `.VolumeIcon.icns` + `com.apple.FinderInfo` xattr, `HFS+` with `APFS` fallback, `diskutil image create from --format ULMO` with `hdiutil convert` fallback) -> `dist/hushgate-darwin-<arch>.dmg`. Off macOS: falls back to pure-Go `zipAppBundle` -> `dist/hushgate-darwin-<arch>.zip` with stderr warning.
  - **Linux (`buildLinuxUI`)**: compiles binary -> packages pure-Go Debian 2.0 `ar` archive (`debian-binary`, `control.tar.gz` with `control` + `md5sums`, `data.tar.gz` with `/usr/bin/<name>`, `.desktop` entry with `StartupWMClass`, and 512/256/scalable hicolor icons) -> `dist/hushgate-linux-<arch>.deb`.
- **Server build (`-mode=build-server|build-cross-server`)**: `goBuild` with standard `LDFLAGS` (`-w -s ...`, no `-H=windowsgui`, no `.syso`) -> `dist/hushgate-server-<os>-<arch>[.exe]`.
- **Release (`make release`)**: `make clean` -> `make build-cross` -> `make checksum` (generates `<artifact>.sha256sum` for every non-hidden/non-temp artifact in `dist/`).

## Upstream & downstream
- **Callers / consumers**:
  - Developers and CI invoking `make` targets or `go run ./scripts/*.go`.
  - [relay-server.md](relay-server.md) (`cmd/server/main.go`) and [desktop-ui.md](desktop-ui.md) (`internal/ui/app.go`, `internal/ui/logs_settings_view.go`) consume `internal/version`.
- **Dependencies**:
  - [desktop-ui.md](desktop-ui.md) (`internal/ui` brand icon builders imported by `scripts/gen_icons.go`).
  - Host OS tools used only on macOS for `.dmg` creation/signing: `codesign`, `ditto`, `hdiutil`, `diskutil`, `/usr/bin/xattr`. All other formats (`.syso`, `.deb`, `.zip`, `.DS_Store`, fat Mach-O, `.sha256sum`) are 100% pure Go.

## State transitions & constraints
- **Generated files & gitignore**: `assets/`, `dist/`, and `*.syso` are gitignored generated artifacts. `cmd/ui/main.go` also declares `//go:generate go run ../../scripts/gen_icons.go`. Windows `.syso` files are intentionally generated **only** for `cmd/ui`, never `cmd/server`.
- **Version resolution**:
  - `Makefile` evaluates `GIT_COMMIT` and `GIT_TAG` once at startup (before `icons` runs). `BINARY_VERSION` uses explicit `VERSION` override or `GIT_TAG`; `LDFLAGS` overrides `version` in `internal/version/version.go` only when `BINARY_VERSION` is non-empty (else it defaults to `"v1.0.0"`), and always injects `gitCommit`.
  - `GetCleanVersion` strips leading `v` and any `-prerelease`/`+build` suffixes for OS bundle/PE numeric metadata; `formatDebVersion` converts `-` to Debian `~` pre-release syntax.
- **Cross-platform packaging invariants**:
  - `Makefile` is written to work natively under both Windows `cmd.exe` and Unix `sh` by delegating filesystem/packaging work to Go scripts (`scripts/package.go`, `scripts/gen_icons.go`).
  - `zipAppBundle` explicitly sets POSIX modes (`0755` for directories and `Contents/MacOS/*`, `0644` for other files) so off-macOS archives preserve macOS executable bits when built on Windows.
  - `buildDMG` retries `hdiutil` up to 5 times with exponential backoff on `"Resource busy"`, prefers `diskutil image create from` when available (macOS 27+ deprecates `hdiutil convert`), and always detaches mounted volumes via `defer`.
  - Linux `.deb` declares `Depends: libgtk-3-0 | libgtk-3-0t64` and `Recommends: libayatana-appindicator3-1 | libappindicator3-1`.
  - `cleanDirs` refuses to delete empty paths, `.`, `..`, parent-traversing paths, filesystem roots, the current working directory, or any ancestor of `cwd`.
  - `generateChecksums` skips dotfiles, existing `.sha256sum`/`.sha256`, `SHA256SUMS`, and temporary files (`~`, `.tmp`, `.bak`).

## Verification
- **Automated**: `go test -shuffle=on -count=1 ./internal/version`
- **Packaging script compile check**: `go run ./scripts/gen_icons.go -version v1.0.0` and `go run ./scripts/package.go -mode=build-server`
- **Full project vet & tests**: `make test` (or `go vet ./...` and `go test -shuffle=on -count=1 ./...`)
- **Manual** (on target OS): Inspect generated Windows `.exe` icon/properties, mount macOS `.dmg` to verify Finder icon layout and codesign, or verify Linux `.deb` contents with `dpkg-deb -I` / `dpkg-deb -c`.

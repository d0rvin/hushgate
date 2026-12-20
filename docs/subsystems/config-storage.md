# Config & Storage

## Responsibilities & boundaries
- **Owns**:
  - Canonical persisted configuration schema (`AppConfig`, `GatewayConfig`, `GroupConfig`, `RuleConfig`, `Settings`), validation/normalization, deep cloning, and immutable runtime telemetry types (`Snapshot`, `GatewayStatus`, `RuleStatus`, `ConnInfo`, `ConnSnapshot`, `LogEntry`).
  - Encrypted local persistence (`Store`) using AES-256-GCM with a local 256-bit master key (`.master.key`), atomic temp-file writes, and non-destructive corruption backup recovery.
- **Out of scope / delegated**:
  - In-memory config mutation orchestration and concurrency with active tunnels (owned by [client-tunnel.md](client-tunnel.md) via `Engine.mutateAndPersist` and `ConfigPersister`).
  - Server-side `noise.key` and `token` storage (owned by [crypto-protocol.md](crypto-protocol.md)).
  - User-facing form error localization and startup warning presentation (owned by [desktop-ui.md](desktop-ui.md)).

## Source of truth
- `internal/model/model.go` (`Protocol`, `GatewayConfig`, `GatewayConfig.WSURL`, `RuleConfig`, `RuleConfig.ListenAddr`, `RuleConfig.ListenAddrFor`, `RuleConfig.BindAddrs`, `RuleConfig.NormalizedProto`, `GroupConfig`, `Settings`, `DefaultSettings`, `Settings.Normalize`, `Settings.ValidateAdvanced`, `AppConfig`, `DefaultConfig`, `AppConfig.Clone`, `HealthState`, `GatewayState`, `GatewayStatus`, `RuleStatus`, `LogEntry`, `ConnInfo`, `ConnSnapshot`, `Snapshot`, `ValidateRule`) — Data structures, defaults, clamping/validation rules, and bind-address resolution.
- `internal/store/store.go` (`Store`, `DefaultDir`, `New`, `Store.Path`, `Store.KeyPath`, `Store.Load`, `Store.BackupExisting`, `Store.Save`, `writeFileAtomic`, `encrypt`, `decrypt`) — Encrypted `config.hg` reader/writer, `.master.key` management, and corruption backup logic.

## Main runtime paths
- **Startup load**: `cmd/ui/main.go` -> `store.New("")` (resolves `DefaultDir()` via `os.UserConfigDir()` + `"/HushGate"`, falling back to `~/.hushgate` / `.hushgate`) -> `Store.Load()`:
  - Missing `config.hg` -> returns `model.DefaultConfig()`, `nil`.
  - Existing `config.hg` -> `loadMasterKeyLocked()` (read-only) -> `decrypt(key, raw)` -> `json.Unmarshal` into `model.DefaultConfig()` -> `cfg.Settings.Normalize()` -> ensures non-nil `Gateways`/`Groups` slices.
  - Any key, decryption, or JSON failure sets `loadFailed = true`, preserves raw bytes via `backupCorruptLocked`, and returns an error so `cmd/ui/main.go` can call `BackupExisting()`, fall back to defaults, and show a startup warning banner.
- **Save**: `Engine.mutateAndPersist` -> `Store.Save(cfg)`:
  - If `loadFailed == true`, verifies any existing unreadable `config.hg` is backed up before overwriting (failing if unreadable).
  - `loadOrCreateMasterKeyLocked()` loads `.master.key` or creates a fresh 32-byte key **only** when `.master.key` is absent (backing up any existing `config.hg` first).
  - Marshals JSON -> `encrypt` (`"HGV1"` + 12B random nonce + AES-256-GCM ciphertext with `"HGV1"` AAD) -> `writeFileAtomic(s.Path(), ciphertext, 0o600)`.

## Upstream & downstream
- **Callers / consumers**:
  - [desktop-ui.md](desktop-ui.md) (`cmd/ui/main.go`, `internal/ui/`) constructs `Store`, reads `Snapshot`/`ConnSnapshot`, and validates settings/rules.
  - [client-tunnel.md](client-tunnel.md) (`internal/tunnel/`) consumes `internal/model` types and persists via `ConfigPersister` (`Store.Save`).
- **Dependencies**: Go standard library only (`crypto/aes`, `crypto/cipher`, `crypto/rand`, `encoding/base64`, `encoding/json`, `net`, `os`). Zero internal dependencies for `internal/model`; `internal/store` depends only on `internal/model`.

## State transitions & constraints
- **Encrypted file format & key policy**:
  - `config.hg` layout: 4-byte ASCII magic `"HGV1"` (authenticated as GCM AAD) + 12-byte random nonce + AES-256-GCM ciphertext + 16-byte tag.
  - `.master.key` stores a 32-byte random AES-256 key encoded with `base64.RawStdEncoding` (`0600`) inside the per-OS config dir (`~/Library/Application Support/HushGate`, `%AppData%/HushGate`, `$XDG_CONFIG_HOME/HushGate`). OS keychains are intentionally avoided so ad-hoc signed/self-built upgrades do not lose config access or trigger keychain prompts.
  - **Durability invariants**:
    - `Store.Load` MUST NEVER generate or overwrite `.master.key`.
    - `Store.Save` MUST NEVER overwrite a corrupt or unreadable `.master.key` (returns `errMasterKeyInvalid` / read error).
    - `backupCorruptLocked` writes `config.hg.bak` when absent; if `config.hg.bak` already exists with different bytes, it writes a unique UTC timestamped sibling `config.hg.bak.<YYYYMMDD-HHMMSS.nnnnnnnnn>` so earlier backups are never overwritten.
    - `writeFileAtomic` uses `os.CreateTemp`, `Chmod(0600)`, `Sync()`, `Close()`, and up to 5 rename retries (25ms apart) to tolerate transient Windows antivirus/indexer locks.
- **Schema & tuning bounds (`internal/model/model.go`)**:
  - `Settings` valid ranges (defaults in parentheses):
    - `HandshakeTimeoutSec`: `3..60` (`8`)
    - `KeepAliveSec`: `3..60` (`5`)
    - `MaxBackoffSec`: `5..120` (`15`)
    - `ReconnectGraceSec`: `1..30` (`4`)
    - `DialTimeoutSec`: `3..60` (`15`)
    - `ProbeIntervalSec`: `0` (disabled) or `10..300` (`30`)
    - `UDPIdleTimeoutSec`: `10..600` (`30`)
  - `Settings.Normalize()` clamps out-of-range fields and fills zeroed fields with defaults while preserving explicit `ProbeIntervalSec == 0`. `Settings.ValidateAdvanced()` rejects any out-of-range value without clamping.
  - `RuleConfig.BindAddrs(allowLAN)`: returns `[":<port>"]` when `allowLAN == true`; returns `["127.0.0.1:<port>", "[::1]:<port>"]` when `allowLAN == false` and `LocalHost` is empty, `127.0.0.1`, `localhost`, `0.0.0.0`, or `::`; otherwise returns `[LocalHost:port]`.
  - `AppConfig.Clone()` deep-copies `Gateways`, `Groups`, and every `Group.Rules` slice so UI snapshots never race with engine mutations.

## Verification
- **Automated**: `go test -shuffle=on -count=1 ./internal/store ./internal/model ./internal/ui` (`TestModelValidateRuleAndBindPermissionError` in `internal/ui` also covers `model.ValidateRule`).

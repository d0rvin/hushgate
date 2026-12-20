# Client Tunnel

## Responsibilities & boundaries
- **Owns**:
  - Headless client tunnel orchestration (`Engine`), config-mutation serialization, state subscription/snapshot publication, and gateway/listener reconciliation.
  - Persistent per-gateway WS/WSS + Noise + Yamux session management (`GatewaySession`) with exponential backoff, jitter, fast wake/network probing (`ProbeOrReconnect`), and stream opening/target latency probing.
  - Local dual-stack IPv4/IPv6 TCP and UDP listeners (`TCPListener`, `UDPListener`), pure-Go sleep/wake clock-jump detection (`Watchdog`), and live/closed connection telemetry (`ConnTracker`) with zero-CGO local process attribution (`proc_*.go`).
- **Out of scope / delegated**:
  - UI rendering, system tray, and OS native power/network event subscriptions (owned by [desktop-ui.md](desktop-ui.md), which calls into `Engine`).
  - Persisted config encryption and disk layout (owned by [config-storage.md](config-storage.md), injected via `ConfigPersister`).
  - Noise/protocol codecs and server-side relay logic (owned by [crypto-protocol.md](crypto-protocol.md) and [relay-server.md](relay-server.md)).

## Source of truth
- `internal/tunnel/engine.go` (`ConfigPersister`, `Engine`, `NewEngine`, `Engine.Start`, `Engine.Stop`, `Engine.Snapshot`, `Engine.Subscribe`, `Engine.NotifyNetworkOrWake`, `Engine.AddGatewayFromPairing`, `Engine.UpdateGatewayFromPairing`, `Engine.DeleteGateway`, `Engine.ReconnectGateway`, `Engine.UpsertGroup`, `Engine.DeleteGroup`, `Engine.SetGroupEnabled`, `Engine.AddRule`, `Engine.UpdateRule`, `Engine.ToggleRule`, `Engine.DeleteRule`, `Engine.SetPausedAll`, `Engine.SetLanguage`, `Engine.SetAllowLAN`, `Engine.UpdateAdvancedSettings`, `Engine.ProbeGroup`, `Engine.mutateAndPersist`, `Engine.reconcileLocked`, `Engine.onGatewayStateChange`, `isHardBindError`) — Central headless orchestrator, reconciliation loop, periodic target prober, and dual-stack bind fallback.
- `internal/tunnel/client_session.go` (`SessionOptions`, `GatewaySession`, `NewGatewaySession`, `GatewaySession.Start`, `GatewaySession.Close`, `GatewaySession.SetDisplayName`, `GatewaySession.UpdateTimingOptions`, `GatewaySession.TriggerReconnect`, `GatewaySession.ProbeOrReconnect`, `GatewaySession.Status`, `GatewaySession.WaitSession`, `GatewaySession.OpenTCP`, `GatewaySession.OpenUDP`, `GatewaySession.ProbeTarget`) — Resilient WS/WSS + Noise initiator + Yamux client session state machine.
- `internal/tunnel/listener_tcp.go` (`TCPListener`, `StartTCPListener`, `StartTCPListenerTracked`, `TCPListener.SetMeta`, `TCPListener.Close`) — Local TCP accept loop with error backoff, per-connection `OpenTCP`, tracking, and `PipeTracked`.
- `internal/tunnel/listener_udp.go` (`UDPListener`, `StartUDPListener`, `StartUDPListenerTracked`, `UDPListener.SetMeta`, `UDPListener.Close`) — Local UDP socket with `uint32` `PeerID` NAT map, lazy persistent Yamux UDP stream, anti-reflection peer verification, and idle/LRU eviction.
- `internal/tunnel/watchdog.go` (`Watchdog`, `Watchdog.Run`) — Pure-Go dual wall-clock + monotonic jump detector (`SamplePeriod = 2s`, `JumpThreshold = 5s`).
- `internal/tunnel/conntrack.go` (`ConnMeta`, `ConnHandle`, `ConnTracker`, `NewConnTracker`, `ConnTracker.Track`, `ConnTracker.Sample`, `ConnTracker.Snapshot`, `ConnTracker.CloseByRule`, `ConnTracker.CloseConn`, `ConnTracker.CloseAll`, `ConnTracker.ClearClosed`) — Atomic hot-path traffic counters, per-connection speed sampling, active/closed snapshots, and forced teardown.
- `internal/tunnel/proc_windows.go`, `internal/tunnel/proc_darwin.go`, `internal/tunnel/proc_linux.go`, `internal/tunnel/proc_other.go` (`lookupLocalProcess`, `procLookupAsync`) — Platform-specific zero-CGO loopback socket-to-process attribution.

## Main runtime paths
- **Startup & reconciliation**: `Engine.Start` -> `reconcileLocked()` -> spawns `Watchdog.Run` and `probeLoop` goroutines. `reconcileLocked` determines gateways referenced by enabled groups (when `!pausedAll`), stops unneeded or transport-changed sessions, starts new `GatewaySession`s, and binds/closes local TCP/UDP listeners for enabled rules whose gateway is `GatewayConnected` or `GatewayReconnecting`.
- **Gateway dial & self-healing**: `GatewaySession.runLoop` -> `dialOnce` (HTTP/1.1 `websocket.Dial`, `preAuthWSReadLimit`, `noise.ClientHandshake`, lift limit, `yamux.Client`, initial `sess.Ping()` RTT verification) -> `attachSession` -> blocks on `g.ctx.Done()`, `reconnectCh`, or `sess.CloseChan()`. On failure, sets `GatewayUnreachable` and backs off exponentially (`MinBackoff` 1s up to `MaxBackoff` with ±15% jitter) unless woken immediately by `wakeBackoffCh`.
- **Wake / network recovery**: OS event (`desktop-ui`) or `Watchdog` -> `Engine.NotifyNetworkOrWake` -> concurrent `GatewaySession.ProbeOrReconnect(reason, 2s)` per active session: healthy sessions answering `sess.Ping()` stay untouched; dead/timed-out sessions tag `reconnectReq{target: sess}`, cancel WS context, and close Yamux for immediate reconnect; sessions sleeping in backoff wake immediately.
- **TCP forwarding**: `TCPListener.acceptLoop` -> `handleConn` -> tracks `ConnHandle` + loopback `lookupLocalProcess` -> `GatewaySession.OpenTCP` (waits up to `ReconnectGrace` during transient reconnects, dials within `DialTimeout`) -> `PipeTracked(local, stream, handle.AddUpload, handle.AddDownload)` -> `handle.Finish`.
- **UDP forwarding**: `UDPListener.inboundLoop` (4 MiB OS buffers) -> `rememberPeer(src)` assigns non-zero `PeerID` -> `getOrOpenStream` lazily opens one `CmdUDPStream` -> `WriteUDPFrame` serialized via `writeMu`. `outboundReadLoop` decodes frames and writes back only to locally observed, non-expired peers (`lookupPeer` anti-reflection); on stream drop, `clearStream` lets the next datagram transparently open a new stream while keeping the local UDP socket bound.
- **Config mutation**: `Engine.mutateAndPersist` acquires `saveMu`, clones `cfg` under `mu`, calls `persister.Save(nextCfg)` outside `mu`, then commits `e.cfg = nextCfg` + `commit()` (including `reconcileLocked`) under `mu` only if persistence succeeds, followed by `notify()`.

## Upstream & downstream
- **Callers / consumers**:
  - [desktop-ui.md](desktop-ui.md) (`cmd/ui/main.go`, `internal/ui/`) consumes `Snapshot()`, `ConnSnapshot()`, `Subscribe()`, and invokes all configuration, probe, reconnect, pause, and connection-close commands.
- **Dependencies**:
  - [crypto-protocol.md](crypto-protocol.md) (`internal/noise`, `internal/protocol`).
  - [config-storage.md](config-storage.md) (`internal/model` types & validation; `ConfigPersister` satisfied by `internal/store/store.go` (`Store`)).
  - [relay-server.md](relay-server.md) (`internal/tunnel/pipe.go` `Pipe`/`PipeTracked`, `internal/tunnel/server.go` `wsCloseNowConn`/`yamuxWriteTimeout`/`preAuthWSReadLimit`, `internal/tunnel/server_udp.go` `UDPOptions`/`getUDPBuf`).
  - External libraries: `github.com/coder/websocket`, `github.com/hashicorp/yamux`, `github.com/ebitengine/purego` (macOS process lookup).

## State transitions & constraints
- **Lock hierarchy & concurrency invariants**:
  - Strict lock order: `Engine.saveMu -> Engine.mu -> GatewaySession.mu`. Never hold `Engine.mu` across `persister.Save` or subscriber callbacks (`notify`).
  - `GatewaySession.Start()` sets `GatewayConnecting` without invoking `OnStateChange` synchronously to prevent lock-order cycles when invoked from `reconcileLocked`.
  - `Engine.onGatewayStateChange` verifies `e.sessions[gwID] == sess` and re-reads `sess.Status()` under `e.mu` so delayed callbacks from replaced or out-of-order goroutines never overwrite live state.
  - `UDPListener.rememberPeer` registers `handle.SetCloser` *outside* `l.peerMu` because `ConnHandle.SetCloser` invokes the closer asynchronously if `ForceClose` already fired concurrently.
- **Gateway & Health state machine**:
  - `GatewaySession`: `GatewayStandby` -> `GatewayConnecting` (first connect) or `GatewayReconnecting` (when `everUp == true`) -> `GatewayConnected` (triggers `ProbeGroup` on transition into connected) or `GatewayUnreachable` (retry backoff) -> `GatewayStandby` on `Close()`.
  - `Snapshot.Health`: `HealthReconnecting` if any gateway is `Connecting`/`Reconnecting`, else `HealthActive` if `ActivePortCount > 0`, else `HealthStandby`.
  - `SetGroupEnabled(id, true)` clears `pausedAll` so enabling a group while globally paused resumes cleanly.
- **Hot-update & minimal-disruption rules**:
  - Renaming a gateway or group updates `SetDisplayName` / `SetMeta` in place without dropping live WS/TCP/UDP connections (`sameGatewayTransport`).
  - `UpdateAdvancedSettings` updates timing options live; only `KeepAliveSec` changes trigger `TriggerReconnect`, only `ProbeIntervalSec` changes wake `probeResetCh`, and only `UDPIdleTimeoutSec` changes rebind UDP listeners (leaving TCP listeners untouched).
  - Local listeners stay bound across transient `GatewayReconnecting`; disabling/deleting/pausing a rule closes its listeners and calls `conns.CloseByRule(id)`.
- **Transport & dual-stack bind rules**:
  - `g.cfg.TLS == true` enforces TLS 1.2+ and `http.ProxyFromEnvironment`; `g.cfg.TLS == false` sets `Transport.Proxy = nil` so direct LAN `ws://` traffic never routes through `HTTP_PROXY`. `ForceAttemptHTTP2` is always `false`.
  - `AllowLAN` binds `":<port>"` with fallback to `"0.0.0.0:<port>"` on non-hard errors; loopback binds `["127.0.0.1:<port>", "[::1]:<port>"]` and aborts immediately on hard bind errors (`EADDRINUSE`/`EACCES`/`EPERM` or Windows `WSAEADDRINUSE`/`WSAEACCES`) on the primary address.
  - `checkPortConflict` rejects overlapping local ports across all groups whenever TCP or UDP protocol bits intersect.
- **Zero-CGO process attribution & connection tracking**:
  - Only loopback sources (`IsLoopback()`) are queried; non-self PIDs are preferred over `selfPID`.
  - Windows (`iphlpapi.dll` + `kernel32.dll`, `procLookupAsync = false`) and macOS (`purego` `libSystem.B.dylib` `sysctlbyname` `pcblist_n` + `proc_pidpath`/`proc_name`, `procLookupAsync = false`) run synchronously; Linux (`/proc/net/{tcp,tcp6,udp,udp6}` + `/proc/<pid>/fd` + `comm`, `procLookupAsync = true`) runs asynchronously with concurrency capped at 2 (`linuxProcScanSem`) and scans `tcp6`/`udp6` even for IPv4 loopback clients on dual-stack sockets. All platforms cache PID->name for 5s.
  - `ConnHandle.SetProcess` updates both active handles and matching entries already moved to `ConnTracker.closed` (bounded to 200 entries). `ConnTracker.Sample()` skips intervals `< 0.2s`.
  - `Watchdog` intentionally avoids polling `net.Interfaces()` so ephemeral virtual interfaces (`awdl0`, `utun*`) never trigger false reconnects.

## Verification
- **Automated**: `go test -shuffle=on -count=1 ./internal/tunnel`
- **1 TiB TLS stress test**: `make test-1tb` (sets `HUSHGATE_TEST_1TB=1` and runs `TestV2Forward1TB`)
- **Benchmarks**: `go test -bench=. -run=^$ ./internal/tunnel`

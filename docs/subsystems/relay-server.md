# Relay Server

## Responsibilities & boundaries
- **Owns**:
  - Headless `hushgate-server` CLI flag validation, identity bootstrap/rotation, pairing code banner output, and graceful signal shutdown.
  - Stealth plain HTTP/WebSocket upgrade server (`Server`), pre-authentication concurrency bounding, Noise responder integration, Yamux server multiplexing, target CIDR allowlist with DNS-rebinding prevention (`CIDRAllowlist`), dual-stack Happy-Eyeballs TCP dialing, per-peer UDP NAT egress relay (`serverUDPRelay`), and half-close-preserving bidirectional stream copying (`Pipe` / `PipeTracked`).
- **Out of scope / delegated**:
  - Noise cryptography, replay cache implementation, and wire frame codecs (owned by [crypto-protocol.md](crypto-protocol.md)).
  - Outer TLS termination (intentionally delegated to reverse proxies/CDNs such as Nginx or Caddy in front of `hushgate-server`).
  - Client session lifecycle, local listeners, and UI (owned by [client-tunnel.md](client-tunnel.md) and [desktop-ui.md](desktop-ui.md)).

## Source of truth
- `cmd/server/main.go` (`main`, `validateServerFlags`, `defaultDataDir`) — CLI flag parsing/bounds validation (`--listen`, `--path`, `--data-dir`, `--allow-cidr`, `--rotate`, `--keepalive`, `--dial-timeout`, `--handshake-timeout`, `--max-handshakes`, `--udp-idle-timeout`, `--udp-max-sessions`, `--clock-skew`, `--shutdown-timeout`, `--version`), pairing code output, and `SIGINT`/`SIGTERM` or `ServeErr()` shutdown orchestration.
- `internal/tunnel/server.go` (`ServerConfig`, `Server`, `NewServer`, `Server.Start`, `Server.ServeErr`, `Server.Shutdown`, `Server.ServeHTTP`, `wsCloseNowConn`, `rejectNotFound`, `isValidWSUpgradeRequest`, `dialTCPCandidates`, `interleaveDualStack`, `yamuxWriteTimeout`) — Stealth WS upgrade handler, Noise + Yamux session host, TCP dial/probe handlers, and RFC 8305 dual-stack candidate racer.
- `internal/tunnel/server_udp.go` (`UDPOptions`, `DefaultUDPMaxSessions`, `DefaultUDPIdleTimeout`, `DefaultUDPSweepPeriod`, `DefaultUDPDatagramSize`, `handleUDPStream`, `serverUDPRelay`) — Per-`PeerID` isolated egress `*net.UDPConn` table with LRU and idle eviction.
- `internal/tunnel/acl.go` (`CIDRAllowlist`, `ParseCIDRAllowlist`, `CIDRAllowlist.Empty`, `CIDRAllowlist.AllowAddr`, `CIDRAllowlist.ResolveAllAndCheck`, `CIDRAllowlist.ResolveAndCheck`) — CIDR parsing, IPv4-in-IPv6 unmapping + zone-safe prefix matching, and single-resolution DNS-rebinding defense.
- `internal/tunnel/pipe.go` (`Pipe`, `PipeTracked`, `halfCloseWrite`) — Bidirectional copy with pooled 32 KiB tracked buffers and TCP/Yamux write half-close propagation (shared with [client-tunnel.md](client-tunnel.md)).

## Main runtime paths
- **Startup**: `cmd/server/main.go` (`main`) -> `validateServerFlags` -> `ParseCIDRAllowlist` -> `noise.LoadOrGenerate` -> `protocol.ValidateWSPath` & `protocol.FormatPairingCode` -> `NewServer` -> `Server.Start` (validates P-384 key + token, listens TCP, serves `http.Server`).
- **Stealth WebSocket + Noise + Yamux accept**: `Server.ServeHTTP` -> rejects non-`GET`, wrong path, or invalid upgrade (`isValidWSUpgradeRequest`) via `rejectNotFound` -> acquires `handshakeSem` (non-blocking; rejects with stealth 404 when full) -> registers on `activeWG` (`tryTrackActive`) -> `websocket.Accept` (subprotocol `"hushgate.v2"`) -> wraps in `wsCloseNowConn` with `preAuthWSReadLimit` (4096 bytes) -> `noise.ServerHandshake` -> releases `handshakeSem` -> lifts WS read limit (`-1`) -> `yamux.Server` -> accepts streams concurrently via `handleStream`.
- **Stream dispatch (`handleStream`)**: reads control request (`10s` deadline) and dispatches:
  - `CmdTCPDial`: `Allowlist.ResolveAllAndCheck` -> pre-dials target via `dialTCPCandidates` (interleaved IPv4/IPv6, 250ms staggered fallback) **before** sending `StatusOK` -> binds session-cancel `context.AfterFunc` -> `Pipe(stream, dst)`.
  - `CmdUDPStream`: `Allowlist.ResolveAndCheck` (5s timeout) -> sends `StatusOK` -> `handleUDPStream` routes `[PeerID][Payload]` frames to per-peer `*net.UDPConn`s and returns responses serialized under `writeMu`.
  - `CmdProbeTCP` / `CmdProbeUDP`: 2s timeout ACL + connect/resolve check -> responds `StatusOK`, `StatusDeniedACL`, or `StatusDialFailed`.
- **Shutdown**: `Server.Shutdown(ctx)` -> `http.Server.Shutdown` (runs `RegisterOnShutdown` which sets `closed = true` and cancels `baseCtx`, closing hijacked WS sockets via `CloseNow()` and backend TCP sockets via `context.AfterFunc`) -> waits for `activeWG` up to `ctx`.

## Upstream & downstream
- **Callers / consumers**: Remote desktop clients ([client-tunnel.md](client-tunnel.md)) connecting directly (`ws://`) or via HTTPS reverse proxy/CDN (`wss://`).
- **Dependencies**:
  - [crypto-protocol.md](crypto-protocol.md) (`internal/noise`, `internal/protocol`).
  - [build-packaging.md](build-packaging.md) (`internal/version` for CLI banner and `--version`).
  - External libraries: `github.com/coder/websocket`, `github.com/hashicorp/yamux`.

## State transitions & constraints
- **Stealth & DoS invariants**:
  - Non-matching paths, non-`GET` methods, HTTP/1.0, non-zero `ContentLength`/`TransferEncoding`, requests containing an `Origin` header, invalid `Sec-WebSocket-*` headers, or exhausted `handshakeSem` MUST receive a stealth `404 Not Found` via `rejectNotFound` (which sets `Connection: close` and an immediate read deadline to prevent stalled body-drain hangs) without leaking `426` or `101+Close`.
  - `Origin` rejection happens *before* acquiring `handshakeSem` so cross-origin browsers cannot exhaust pre-auth slots.
  - `wsCloseNowConn.Close()` calls `ws.CloseNow()` to avoid `coder/websocket`'s 5-second close-handshake stall on bad peers or shutdown.
- **Session cancellation & half-close**:
  - Hijacked `sessCtx` MUST derive from `Server.baseCtx` (not `r.Context()`).
  - `Pipe` propagates clean `io.EOF` as `CloseWrite()` (or `yamux.Stream.Close()` write-FIN) and only tears down both ends on non-EOF error or after both directions finish. Because `yamux.Session.Close()` delivers `io.EOF` to `stream.Read`, `handleTCPDial` attaches `context.AfterFunc(ctx, ...)` to close both `dst` and `stream` when the session ends.
  - Yamux uses `MaxStreamWindowSize = 2 MiB`, `StreamCloseTimeout = 5m` (reaps half-closed leaked streams), and `ConnectionWriteTimeout` = `6s` when `KeepAlive >= 5s` else `3s`.
- **DNS-rebinding & dual-stack safety**:
  - `CIDRAllowlist` returns concrete `netip.Addr`s from a single DNS lookup so dialing never re-resolves a hostname. `AllowAddr` calls `addr.Unmap().WithZone("")` for prefix checks while preserving the original zone on returned addresses. Empty allowlist permits all targets; empty comma segments in `--allow-cidr` are rejected.
  - `dialTCPCandidates` uses an `atomic.Bool` winner guard so concurrent late dial successes close immediately with zero FD leaks.
- **Server UDP NAT bounds**:
  - Defaults: `DefaultUDPMaxSessions = 256` per stream, `DefaultUDPIdleTimeout = 30s`, `DefaultUDPSweepPeriod = 5s`, 1 MiB socket read/write buffers.
  - `lastActive` refreshes on both inbound and outbound traffic; hitting `MaxSessions` evicts the oldest `lastActive` peer.
  - Single peer `DialUDP` failures do not tear down other peers on the stream, but a stalled/failed write back to the Yamux stream closes the stream so the client cleanly reopens it.
- **Replay cache sizing**: When `ServerConfig.ReplayCache` is nil, `NewServer` initializes TTL to `max(noise.DefaultReplayTTL, 2*cfg.MaxClockSkew+5*time.Second)` so widened `--clock-skew` never outlives replay tracking.

## Verification
- **Automated**: `go test -shuffle=on -count=1 -run "TestServer|TestParseCIDRAllowlist|TestDialTCPCandidates|TestV2HTTPStealth|TestNoiseAuthAndCIDRAllowlistSecurity|TestInvalidMsg1" ./internal/tunnel`
- **Full suite**: `go test -shuffle=on -count=1 ./internal/tunnel`
- **CLI build check**: `go build ./cmd/server`

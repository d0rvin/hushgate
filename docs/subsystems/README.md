# Subsystem Design References

These documents describe verified current responsibilities, runtime paths, state invariants, and boundaries. Match changed paths against the index below, read the owning reference, and verify linked source files before planning or editing.

| Subsystem | Scope | Key Paths | Reference |
| --- | --- | --- | --- |
| Crypto & Protocol | Hybrid PQ Noise handshake, replay protection, server identity persistence, pairing codes, and TCP/UDP stream wire framing | `internal/noise/`, `internal/protocol/` | [crypto-protocol.md](crypto-protocol.md) |
| Relay Server | Headless relay CLI, stealth HTTP/WS endpoint, pre-auth limits, CIDR allowlist with DNS-rebinding defense, and TCP/UDP egress relay | `cmd/server/`, `internal/tunnel/server.go`, `internal/tunnel/server_udp.go`, `internal/tunnel/acl.go`, `internal/tunnel/pipe.go` | [relay-server.md](relay-server.md) |
| Client Tunnel | Headless client `Engine`, resilient WS/WSS + Noise + Yamux sessions, dual-stack TCP/UDP listeners, watchdog, and zero-CGO process tracking | `internal/tunnel/engine.go`, `internal/tunnel/client_session.go`, `internal/tunnel/listener_tcp.go`, `internal/tunnel/listener_udp.go`, `internal/tunnel/watchdog.go`, `internal/tunnel/conntrack.go`, `internal/tunnel/proc_*.go` | [client-tunnel.md](client-tunnel.md) |
| Config & Storage | Persisted `AppConfig` schema, validation/normalization, immutable snapshots, and AES-256-GCM encrypted local store | `internal/model/`, `internal/store/` | [config-storage.md](config-storage.md) |
| Desktop UI | Native `mygo` window, system tray, OS event bridges, views, form validation, icons, and bilingual i18n | `cmd/ui/`, `internal/ui/`, `internal/i18n/` | [desktop-ui.md](desktop-ui.md) |
| Build & Packaging | Cross-compilation, macOS `.dmg`/`.zip`, Linux `.deb`, Windows PE `.syso`, icon generation, checksums, and build version metadata | `Makefile`, `scripts/`, `internal/version/` | [build-packaging.md](build-packaging.md) |

## Maintenance rules
- Update the owning reference in the same PR when a change alters a documented responsibility, interface, schema, config key, state transition, runtime path, upstream/downstream contract, compatibility rule, or failure behavior.
- Skip prose edits for internal refactors that preserve all documented contracts and referenced symbols.
- Keep each fact in one canonical document and link to it from other docs.
- Reference repo-relative forward-slash paths and stable symbol names (for example, `internal/noise/noise.go` (`ServerHandshake`)). Avoid line numbers and pasted implementation dumps.

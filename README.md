# HushGate

[English](README.md) | [简体中文](README_ZH.md)

[![Go Version](https://img.shields.io/badge/Go-1.27.4-00ADD8?logo=go)](go.mod)
[![Pure Go](https://img.shields.io/badge/CGO__ENABLED-0-00ADD8)](Makefile)
[![Platforms](https://img.shields.io/badge/Platforms-Windows%20%7C%20macOS%20%7C%20Linux-555555)](Makefile)

HushGate is a fast TCP/UDP port-forwarding tunnel transported over HTTP/WebSocket, secured end-to-end with a hybrid post-quantum Noise protocol (`Noise_NKpsk0_P384+MLKEM768_AESGCM_SHA512`), and multiplexed over [Yamux](https://github.com/hashicorp/yamux). Written in pure Go (`CGO_ENABLED=0`), it ships as a lightweight headless relay server (`hushgate-server`) and a native cross-platform desktop client (`hushgate`) with system tray integration. HushGate is built for reaching private TCP and UDP services across firewalls, jump hosts, reverse proxies, and CDNs without managing SSH keys or plain-text config files.

## Table of Contents

- [Features](#features)
- [Install](#install)
- [Quick Start](#quick-start)
- [Server Usage](#server-usage)
- [Desktop Client](#desktop-client)
- [Architecture & Security](#architecture--security)
- [Development & Packaging](#development--packaging)

## Features

- **Pure Go, zero CGO** — both `hushgate-server` and the native desktop client (`hushgate`) cross-compile with `CGO_ENABLED=0` for Windows, macOS, and Linux (`amd64` and `arm64`)
- **Hybrid post-quantum encryption** — 1-RTT `Noise_NKpsk0_P384+MLKEM768_AESGCM_SHA512` handshake combining NIST P-384 ECDH, FIPS 203 ML-KEM-768, and a 256-bit pre-shared token, with AES-256-GCM transport encryption
- **Single-token pairing (`hg_...`)** — start the server once, copy the generated pairing code, and pair any desktop client; credentials persist across restarts and decouple server address/TLS so the same code works directly or behind a reverse proxy
- **TCP, UDP, and TCP+UDP forwarding** — multiplexes arbitrary port rules over one persistent WebSocket + Yamux session per gateway, with full TCP half-close propagation and isolated per-peer UDP NAT sessions
- **Stealth HTTP/WebSocket transport** — non-matching paths, plain HTTP requests, browser `Origin` headers, or invalid upgrades receive a standard `404 Not Found`
- **Target CIDR allowlist with DNS-rebinding defense** — optional `--allow-cidr` resolves targets once, checks IPv4/IPv6 prefixes, and dials the validated IPs directly (with Happy-Eyeballs IPv4/IPv6 fallback for TCP)
- **Self-healing reconnects** — Yamux keepalives, exponential backoff with jitter, OS power/network event hooks, and a pure-Go sleep/wake clock-jump watchdog keep healthy tunnels intact and recover dead sockets fast
- **Native desktop UI & tray** — grouped mappings, live latency probing, dual-stack localhost (`127.0.0.1` + `[::1]`) or `Allow LAN` binding, real-time connection monitor with zero-CGO local process attribution, bilingual UI (English / 简体中文), and AES-256-GCM encrypted local config

## Install

### Binaries

Download prebuilt artifacts from [GitHub Releases](https://github.com/d0rvin/hushgate/releases):

- **Relay server**: `hushgate-server-<os>-<arch>` (`.exe` on Windows) for `linux`, `darwin`, and `windows` (`amd64`, `arm64`)
- **Desktop client**:
  - **Windows**: `hushgate-windows-<arch>.exe` (standalone GUI executable)
  - **macOS** (12.0+): `hushgate-darwin-<arch>.dmg` (drag `HushGate.app` to `Applications`)
  - **Linux**: `hushgate-linux-<arch>.deb` (installs `/usr/bin/hushgate`, desktop launcher, and icons; requires GTK 3 `libgtk-3-0` / `libgtk-3-0t64`, with `libayatana-appindicator3-1` or `libappindicator3-1` recommended for the system tray)

Verify downloads with the matching `.sha256sum` file:

```sh
sha256sum -c hushgate-server-linux-amd64.sha256sum
```

### Build from Source

HushGate requires **Go 1.27.4** or newer (see [`go.mod`](go.mod)).

Using `make` (builds both host UI and server into `./dist/`):

```sh
git clone https://github.com/d0rvin/hushgate.git
cd hushgate
make build
```

Install the relay server to `/usr/local/bin` on Unix (override with `INSTALL_PATH`):

```sh
make install
```

Or build directly with `go build` without `make`:

```sh
# Relay server (Linux / macOS)
CGO_ENABLED=0 go build -trimpath -ldflags "-w -s" -o hushgate-server ./cmd/server

# Desktop client (Linux / macOS)
CGO_ENABLED=0 go build -trimpath -ldflags "-w -s" -o hushgate ./cmd/ui
```

On Windows PowerShell:

```powershell
$env:CGO_ENABLED = "0"
go build -trimpath -ldflags "-w -s" -o hushgate-server.exe ./cmd/server

# Optional: generate Windows icon & version .syso resources before building UI
go run ./scripts/gen_icons.go
go build -trimpath -ldflags "-w -s -H=windowsgui" -o hushgate.exe ./cmd/ui
```

## Quick Start

### 1. Start the relay server

Run `hushgate-server` on your jump host or bastion:

```sh
hushgate-server --listen :8443
```

On first launch it generates a persistent P-384 Noise static key and 256-bit token under `~/.hushgate-server`, then prints a single-token pairing code:

```plain
============================================================
HushGate Relay Server v1.0.0 (3d6e41f) [linux/amd64]
Listening   : http://[::]:8443/ws (plain HTTP/WS + Noise_NKpsk0)
Data Dir    : /home/user/.hushgate-server
Public Key  : <66-char base64url P-384 public key>
Allow CIDR  : (unrestricted)
Timeouts    : dial=15s handshake=10s keepalive=5s udp-idle=30s
------------------------------------------------------------
Pairing Code:
hg_<base64url...>
============================================================
```

Double-click the `hg_...` line to copy it in one click. The pairing code stays unchanged across server restarts unless you run with `--rotate`.

### 2. Add the gateway in the desktop client

1. Launch `hushgate`, open **Gateways**, and click **+ Add Gateway**.
2. Enter the **Server Address** (`host[:port][/path]`, e.g. `192.0.2.10:8443` for direct `ws://` or `tunnel.example.com` behind an HTTPS reverse proxy). Do not include `ws://` or `wss://`.
3. Paste the `hg_...` **Pairing Code** and save.

### 3. Create a group and port mappings

1. Open **Mappings**, click **+ New Group**, and bind it to your gateway.
2. Click **+** on the group card to add forwarding rules (e.g. local port `15432` -> remote `10.0.1.20:5432`, protocol `TCP`, `UDP`, or `TCP+UDP`).
3. Connect your local tools to `127.0.0.1:15432` (or `[::1]:15432`). Click any rule card to copy its local listen address.

### Running Behind a Reverse Proxy or CDN (WSS)

`hushgate-server` intentionally serves plain HTTP/WebSocket while encrypting all traffic end-to-end inside the Noise layer. For public exposure over HTTPS/WSS (port 443), bind it to loopback with a custom path and place Nginx, Caddy, or a WebSocket-capable CDN in front:

```sh
hushgate-server --listen 127.0.0.1:8443 --path /ws-9f3a2c8e --allow-cidr 10.0.0.0/8
```

Example Nginx location block:

```nginx
location = /ws-9f3a2c8e {
    proxy_pass http://127.0.0.1:8443;
    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_buffering off;
    proxy_read_timeout 300s;
}
```

Example Caddyfile:

```caddyfile
tunnel.example.com {
    reverse_proxy /ws-9f3a2c8e 127.0.0.1:8443
}
```

In the desktop client's **Add Gateway** dialog:

- Set **Server Address** to `tunnel.example.com` (or `tunnel.example.com:443`, which auto-enables TLS; append `/custom-path` if the reverse proxy rewrites the public WebSocket path).
- Toggle **Enable TLS** on (dials `wss://`, enforces TLS 1.2+, and honors `HTTP_PROXY`/`HTTPS_PROXY` environment variables).
- If the reverse proxy uses a self-signed or private CA certificate, enable **Skip Certificate Verification**. Even with outer TLS verification skipped or terminated at a CDN, the inner Noise layer still authenticates the server's pinned P-384 public key and encrypts all tunneled traffic end-to-end.

## Server Usage

```plain
$ hushgate-server --help
Usage of hushgate-server:
  -allow-cidr string
    	Optional comma-separated CIDR allowlist for target addresses (e.g. 10.0.0.0/8,172.16.0.0/12)
  -clock-skew duration
    	Max allowed Noise handshake clock skew (30s-30m) (default 5m0s)
  -data-dir string
    	Directory to persist Noise static key (noise.key) and 256-bit token (default "~/.hushgate-server")
  -dial-timeout duration
    	Outbound target TCP dial timeout (1s-120s) (default 15s)
  -handshake-timeout duration
    	WS + Noise handshake timeout (3s-60s) (default 10s)
  -keepalive duration
    	Yamux keepalive interval (1s-60s) (default 5s)
  -listen string
    	Plain HTTP/WebSocket listen address (e.g. :8443 or 127.0.0.1:8443 behind reverse proxy) (default ":8443")
  -max-handshakes int
    	Max concurrent pre-auth handshakes (1-4096) (default 64)
  -path string
    	WebSocket endpoint path (consider a random path like /ws-9f3a2c8e) (default "/ws")
  -rotate
    	Regenerate Noise static key and token (invalidates existing Pairing Codes)
  -shutdown-timeout duration
    	Graceful shutdown timeout on SIGINT/SIGTERM (1s-60s) (default 5s)
  -udp-idle-timeout duration
    	Per-peer UDP session idle timeout (5s-600s) (default 30s)
  -udp-max-sessions int
    	Max concurrent UDP peer sessions per stream (16-65535) (default 256)
  -version
    	Print version information and exit
```

Go's `flag` package accepts both single-dash (`-listen`) and double-dash (`--listen`) syntax.

### Flags Reference

| Flag | Default | Valid Range / Notes |
| --- | --- | --- |
| `--listen` | `:8443` | Plain HTTP/WebSocket TCP listen address |
| `--path` | `/ws` | Leading `/` is auto-prepended if omitted (empty falls back to `/ws`); max 512 bytes; no whitespace, control chars, `?`, `#`, or `\` |
| `--data-dir` | `~/.hushgate-server` | Falls back to `.hushgate-server` if home dir is unavailable |
| `--allow-cidr` | `""` (unrestricted) | Comma-separated IPv4/IPv6 CIDRs, e.g. `10.0.0.0/8,fd00::/8` |
| `--rotate` | `false` | Regenerates `noise.key` and `token` atomically on startup |
| `--keepalive` | `5s` | `1s`–`60s` |
| `--dial-timeout` | `15s` | `1s`–`120s` |
| `--handshake-timeout` | `10s` | `3s`–`60s` |
| `--max-handshakes` | `64` | `1`–`4096` concurrent pre-auth handshakes |
| `--udp-idle-timeout` | `30s` | `5s`–`600s` |
| `--udp-max-sessions` | `256` | `16`–`65535` concurrent UDP peer sessions per Yamux stream |
| `--clock-skew` | `5m` | `30s`–`30m` |
| `--shutdown-timeout` | `5s` | `1s`–`60s` graceful drain on `SIGINT`/`SIGTERM` |
| `--version` | `false` | Prints `hushgate-server <version> (commit <sha>, <go>, <os>/<arch>)` |

### Target ACL (`--allow-cidr`)

By default the server can dial any destination reachable from the host. Pass `--allow-cidr` to restrict outbound TCP and UDP targets to specific IPv4 or IPv6 subnets:

```sh
hushgate-server --allow-cidr 10.0.0.0/8,172.16.0.0/12,192.168.0.0/16
```

- Hostname targets are resolved once on the server, all resolved IPs are checked against the allowlist (unmapping IPv4-in-IPv6 addresses and stripping IPv6 zones for prefix checks), and outbound dialing connects directly to the permitted IP addresses.
- For TCP targets returning multiple permitted IPv4/IPv6 addresses, the server uses Happy-Eyeballs interleaving (250ms staggered fallback). Targets are pre-dialed before returning `StatusOK` so connection refusals fail fast on the client.
- Denied requests return `StatusDeniedACL` without opening an outbound socket.

### Key & Token Storage and Rotation

On startup, `hushgate-server` creates `--data-dir` with mode `0700` and atomically writes (temp file + `0600` + `fsync` + rename):

- `noise.key` — 48-byte raw P-384 private scalar (`base64url`, unpadded)
- `token` — 256-bit pre-shared bearer/PSK token prefixed with `hgt_` (`base64url`, unpadded)

To revoke all existing clients and issue a fresh keypair and token, restart with `--rotate`:

```sh
hushgate-server --rotate
```

### Stealth 404 Behavior

To avoid advertising a tunnel endpoint to scanners or browser probes, `hushgate-server` returns a plain HTTP `404 Not Found` (`Connection: close`) before upgrading any request that:

- Uses a method other than `GET` or a path other than `--path`
- Carries a non-zero `Content-Length`, any `Transfer-Encoding`, or a browser `Origin` header
- Lacks a valid HTTP/1.1 WebSocket upgrade (`Upgrade: websocket`, `Connection: upgrade`, `Sec-WebSocket-Version: 13`, valid 16-byte `Sec-WebSocket-Key`)
- Omits the exact `Sec-WebSocket-Protocol: hushgate.v2` subprotocol
- Arrives when all `--max-handshakes` pre-auth slots are busy

## Desktop Client

`hushgate` runs as a single-instance native desktop app (a second launch focuses the existing window). Closing the main window minimizes it to the system tray; the tray icon reflects live tunnel health (green active, amber reconnecting, gray standby on Windows/Linux; adaptive monochrome template icons on macOS) and provides quick **Open Main Window**, **Pause All / Resume All**, and **Quit** actions.

### Gateways

- Configure one or more remote relay servers using a **Server Address** (`host[:port][/path]`) and a `hg_...` **Pairing Code**, with a built-in **Server Command** copy helper.
- Supports **Direct** (`ws://`, bypasses `HTTP_PROXY`) and **TLS** (`wss://`, honors environment proxies, optional **Skip Certificate Verification**).
- Sessions connect on demand only while referenced by at least one enabled group. Renaming a gateway updates its label without dropping the active tunnel.

### Mappings (Groups & Rules)

- Bundle related services into **Groups** linked to a gateway, each with an enable/disable switch, search filter, and one-click latency check (**Check**).
- Each rule forwards a local port (`1–65535`) to a remote `host:port` over **TCP**, **UDP**, or **TCP+UDP**, with cross-group local port conflict detection and automatic `host:port` paste splitting.
- Binds dual-stack loopback (`127.0.0.1:<port>` + `[::1]:<port>`) by default; enabling **Allow LAN** live-rebinds listeners to dual-stack wildcard `:<port>` (`0.0.0.0` + `[::]`).

### Live Connections & Process Attribution

- Inspect **Active** and **Closed** (last 200) forwarded TCP/UDP sessions with cumulative and real-time upload/download speeds, duration, routing chain (`Rule → Gateway`), filter search, and per-connection or bulk disconnect (**Close All**).
- Automatically resolves the owning local process name for loopback connections with zero CGO:
  - **Windows**: `GetExtendedTcpTable` / `GetExtendedUdpTable` + `QueryFullProcessImageNameW`
  - **macOS**: `sysctl` (`net.inet.{tcp,udp}.pcblist_n`) via `purego`
  - **Linux**: `/proc/net/{tcp,tcp6,udp,udp6}` + bounded `/proc/<pid>/fd` scan
- Non-loopback clients (when **Allow LAN** is enabled) are labeled `LAN`.

### Logs & Advanced Settings

- **Logs** records up to 100 in-memory timestamped gateway, reconnect, and listener events.
- **Settings** provides instant bilingual switching (**简体中文** / **English**, auto-detected from `LC_ALL`/`LANG` on first launch), **Allow LAN**, **Launch at Login** (starts hidden in tray on login), build version/commit info, and 7 hot-applied **Advanced Settings**:

| Setting | Default | Valid Range | Behavior |
| --- | --- | --- | --- |
| Handshake Timeout | `8s` | `3–60s` | WS/TLS dial + Noise handshake deadline |
| Keepalive Interval | `5s` | `3–60s` | Yamux keepalive period (triggers smooth reconnect on change) |
| Max Reconnect Backoff | `15s` | `5–120s` | Cap for jittered exponential reconnect backoff (starts at `1s`) |
| Reconnect Grace | `4s` | `1–30s` | Wait window for incoming local connections during transient reconnects |
| Stream Dial Timeout | `15s` | `3–60s` | Timeout for opening a forwarded stream through the tunnel |
| Auto-Probe Interval | `30s` | `0` or `10–300s` | Periodic end-to-end target latency probe (`0` disables) |
| UDP Idle Timeout | `30s` | `10–600s` | Local UDP peer inactivity timeout (hot-rebinds UDP only, leaving live TCP intact) |

### Encrypted Local Storage

All gateways, groups, rules, and settings are encrypted with **AES-256-GCM** (magic header `HGV1` bound as AAD, random 12-byte nonce) into `config.hg` (`0600`) using a randomly generated 256-bit key stored in `.master.key` (`0600`):

- **macOS**: `~/Library/Application Support/HushGate/`
- **Windows**: `%AppData%\HushGate\`
- **Linux**: `$XDG_CONFIG_HOME/HushGate/` (defaults to `~/.config/HushGate/`)

Writes use atomic temp-file + `fsync` + rename replacement. If an existing `config.hg` ever fails to load or decrypt, HushGate preserves it as `config.hg.bak` (or a timestamped `config.hg.bak.<ts>`) before falling back to defaults.

## Architecture & Security

```plain
Local TCP/UDP Socket
  └── Yamux Stream (2 MiB window, 5m close timeout)
        └── Noise_NKpsk0_P384+MLKEM768_AESGCM_SHA512 (32 KiB max plaintext frames)
              └── WebSocket (binary, subprotocol "hushgate.v2")
                    └── Plain HTTP (ws://) or Outer TLS via Reverse Proxy / CDN (wss://)
```

### Hybrid Post-Quantum Noise (`Noise_NKpsk0_P384+MLKEM768_AESGCM_SHA512`)

- **Pattern & primitives**: Noise Protocol Framework Rev.34 `NKpsk0` extended with HFS (`ML-KEM-768` from Go's standard `crypto/mlkem`), NIST `P-384` ECDH, `AES-256-GCM`, and `SHA-512` (prologue `"hushgate.v2"`).
- **1-RTT handshake**:
  1. Client (`-> psk, e, es, [UnixSec || ek_c]`): derives a 32-byte PSK from the server token via `HKDF-SHA-512(info="hushgate.v2/psk")`, performs `P-384` `es` against the server's pinned static public key, and encrypts its 8-byte UTC Unix timestamp + 1184-byte ML-KEM-768 encapsulation key in a fixed 1257-byte Msg 1 body (`1259` bytes framed).
  2. Server (`<- e, ee, ekem, []`): verifies the exact Msg 1 length and AEAD-authenticates/decrypts Msg 1 **before** running ML-KEM encapsulation or mutating the replay cache; verifies clock skew and replay freshness; encapsulates ML-KEM-768 and returns its ephemeral P-384 key + 1088-byte PQ ciphertext + 16-byte tag in a fixed 1153-byte Msg 2 body.
- **Transport**: unidirectional `AES-256-GCM` keys split from the handshake state (which is immediately zeroized), 96-bit Noise counter nonces, 32 KiB max plaintext frames, and a conservative `2^32` frame ceiling per session to force rekeying.

### Pairing Code (`hg_...`)

```plain
hg_ + base64url([0x01][49B compressed P-384 pubkey][2B BE tokenLen][token][2B BE pathLen][path])
```

- Uses unpadded `base64url` (`[A-Za-z0-9_-]`) for one-click terminal selection; wrapped whitespace/newlines are ignored when pasting.
- Omits the path (`pathLen = 0`) when `--path` is the default `/ws`.
- Carries credentials only — server address and outer TLS are configured independently on the client so the pairing code works unchanged across NAT, port-forwarding, reverse proxies, and CDNs.

### Yamux Multiplexing & UDP Framing

- Each gateway maintains one Yamux session (`MaxStreamWindowSize = 2 MiB`, `StreamCloseTimeout = 5m`, bidirectional keepalive).
- Every stream starts with a compact binary header `[1B Version=0x01][1B Cmd][2B BE TargetLen][Target]`:
  - `0x01` (`CmdTCPDial`), `0x02` (`CmdUDPStream`), `0x03` (`CmdProbeTCP`), `0x04` (`CmdProbeUDP`)
  - Server replies with `[1B Status][2B BE ExtraLen][Extra]` (`OK`, `DialFailed`, `DeniedACL`, `BadRequest`).
- TCP streams propagate write-side half-closes (`CloseWrite`) cleanly.
- UDP rules multiplex datagrams over a persistent Yamux stream using `[4B BE PeerID][2B BE PayloadLen][Payload]` frames (up to `65527` bytes, covering max IPv4 and IPv6 UDP payloads):
  - Client assigns a `uint32` `PeerID` per local source `AddrPort` and only delivers return packets to locally observed, non-expired peers (**anti-reflection**).
  - Server opens an independent egress UDP socket per `PeerID` for full NAT session isolation, enforcing `--udp-max-sessions` with LRU eviction and periodic idle sweeps.

### Replay, DoS & DNS-Rebinding Protections

- **Pre-auth bounds**: WebSocket reads are capped at `4096` bytes before Noise authentication completes; concurrent handshakes are bounded by `--max-handshakes` (default `64`).
- **Clock skew & replay cache**: Msg 1's encrypted UTC timestamp must fall within `±--clock-skew` (default `±5m`); seen client ephemeral public keys are rejected for `max(2*DefaultMaxClockSkew+5s, 2*MaxClockSkew+5s)` (`10m5s` by default) in a bounded 10,000-entry TTL cache.
- **DNS-rebinding defense**: `--allow-cidr` resolves target hostnames once and dials the validated IP addresses directly, preventing a second DNS lookup from resolving to a disallowed subnet.
- **Sleep/wake & route recovery**: On OS resume, network change, or a dual-clock (wall + monotonic) jump detected by the pure-Go watchdog, the client probes active gateways with a fast 2-second Yamux ping — keeping healthy connections alive and immediately tearing down blackholed sockets via WebSocket `CloseNow()`.

## Development & Packaging

### Makefile Targets

| Target | Description |
| --- | --- |
| `make build` | Build host desktop UI (`.dmg` on macOS, `.deb` on Linux, `.exe` on Windows) and relay server into `./dist` |
| `make build-ui` / `make build-server` | Build only the host desktop UI or relay server |
| `make icons` | Generate brand icons in `./assets` and Windows PE `.syso` resources in `./cmd/ui` |
| `make install` | Build and install `hushgate-server` to `INSTALL_PATH` (Unix, default `/usr/local/bin`) |
| `make build-cross` | Cross-build UI and server for all `PLATFORMS` (`darwin/amd64`, `darwin/arm64`, `linux/amd64`, `linux/arm64`, `windows/amd64`, `windows/arm64`) |
| `make build-windows` / `build-darwin` / `build-linux` | Cross-build artifacts for a single OS family |
| `make checksum` | Generate per-artifact `.sha256sum` files in `./dist` |
| `make release` | Run `clean`, `build-cross`, and `checksum` |
| `make test` | Run `go vet` and all unit/integration tests (`-shuffle=on -count=1`) |
| `make test-1tb` | Run the full 1 TiB TLS 1.3 forwarding stress test (`TestV2Forward1TB`, `HUSHGATE_TEST_1TB=1`) |
| `make clean` | Remove `./dist`, generated `./assets`, and `cmd/ui/*.syso` |
| `make tidy` / `make info` / `make help` | Run `go mod tidy`, inspect build metadata, or list targets |

### Packaging Notes

- **Version embedding**: Pass `VERSION=v1.2.3` (or build on a tagged commit) to inject version and Git commit SHA via `-ldflags`.
- **macOS `.dmg` & universal binaries**: Building `darwin/*` on macOS assembles `HushGate.app`, signs it (`APPLE_SIGN_IDENTITY=-` ad-hoc by default), and creates a compressed ULMO `.dmg` with a pure-Go `.DS_Store` Finder layout. Cross-building `darwin/*` from Linux or Windows automatically falls back to `hushgate-darwin-<arch>.zip`. `scripts/package.go` also supports `-os darwin -arch universal` to produce a pure-Go fat Mach-O binary (`arm64` + `amd64`) without `lipo`.
- **Linux `.deb`**: Built in pure Go on any host OS (no `dpkg-deb` required), bundling `/usr/bin/hushgate`, `/usr/share/applications/hushgate.desktop`, and hicolor icons (`256x256`, `512x512`, and scalable SVG). Override maintainer metadata via `DEB_MAINTAINER`.
- **Windows `.exe`**: `make icons` generates pure-Go COFF `.syso` files (`cmd/ui/rsrc_windows_{amd64,arm64}.syso`) embedding the app icon, manifest, and version metadata into the `-H=windowsgui` executable.

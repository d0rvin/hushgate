# Crypto & Protocol

## Responsibilities & boundaries
- **Owns**:
  - End-to-end 1-RTT hybrid post-quantum Noise handshake (`Noise_NKpsk0_P384+MLKEM768_AESGCM_SHA512`), transport AEAD framing (`net.Conn`), bounded replay protection, and persistent server identity storage (`noise.key`, `token`).
  - Single-token pairing code format (`hg_...`), gateway address and WebSocket path validation/canonicalization, and binary wire framing for Yamux stream control requests/responses and multiplexed UDP datagrams.
- **Out of scope / delegated**:
  - HTTP/WebSocket upgrade transport, outer TLS configuration, Yamux session management, and ACL/target dialing (owned by [relay-server.md](relay-server.md) and [client-tunnel.md](client-tunnel.md)).
  - Local client config encryption and persistence (owned by [config-storage.md](config-storage.md)).

## Source of truth
- `internal/noise/noise.go` (`ProtocolName`, `Prologue`, `Identity`, `Generate`, `LoadOrGenerate`, `EncodePublicKey`, `ParsePublicKey`, `ReplayCache`, `NewReplayCache`, `HandshakeOptions`, `ClientHandshake`, `ServerHandshake`, `ErrHandshakeFailed`, `ErrClockSkew`, `ErrReplay`, `ErrFrameLimitExceeded`) — Hybrid P-384 + ML-KEM-768 Noise_NKpsk0 handshake, AES-256-GCM framed transport (`noiseConn`), replay cache, and atomic credential persistence.
- `internal/protocol/protocol.go` (`Subprotocol`, `Version`, `PairingCodePrefix`, `PairingInfo`, `FormatPairingCode`, `ParsePairingCode`, `ParseGatewayAddress`, `ResolvePairingPath`, `ValidateWSPath`, `EndpointPort`, `CanonicalKey`, `WriteRequest`, `ReadRequest`, `WriteResponse`, `ReadResponse`, `WriteUDPFrame`, `ReadUDPFrame`) — Pairing code serialization, gateway address normalization/deduplication, and Yamux stream/UDP framing constants (`CmdTCPDial`, `CmdUDPStream`, `CmdProbeTCP`, `CmdProbeUDP`, `StatusOK`, `StatusDialFailed`, `StatusDeniedACL`, `StatusBadRequest`).

## Main runtime paths
- **Server identity bootstrap**: `LoadOrGenerate(dataDir, rotate)` -> loads `noise.key` (48-byte raw P-384 scalar, unpadded base64url) and `token` (`hgt_` + 32 random bytes base64url) if both exist and `rotate == false`, else generates and atomically persists both (`0600`, Windows rename retries) -> `FormatPairingCode` encodes `[0x01][49B P-384 compressed pk][2B tkLen][tk][2B pathLen][path]` with `hg_` prefix (omitting `path` when `"/ws"`).
- **1-RTT Noise handshake**:
  - Initiator (`ClientHandshake`): initializes `symmetricState` with `ProtocolName` and `Prologue` (`"hushgate.v2"`), mixes server static `s` and HKDF-SHA512 derived PSK (`info="hushgate.v2/psk"`), sends fixed-size Msg 1 (`[2B len=1257][49B e_c_pub][1208B AEAD(8B UTC Unix sec || 1184B ML-KEM-768 ek_c)]`), reads fixed-size Msg 2 (`[2B len=1153][49B e_s_pub][1088B ML-KEM-768 ct][16B empty AEAD tag]`), decapsulates `ss_pq`, splits transport keys (`c2sKey`, `s2cKey`), clears handshake deadline, and returns encrypted `noiseConn`.
  - Responder (`ServerHandshake`): strictly checks Msg 1 frame length (`1257`) -> validates canonical SEC 1 compressed P-384 `e_c_pub` -> mixes PSK, `e_c`, `es` -> authenticates/decrypts Msg 1 **before** clock skew check, `ReplayCache.CheckAndAdd`, and ML-KEM encapsulation -> sends Msg 2 -> splits keys (`s2cKey` send, `c2sKey` recv) -> returns `noiseConn`.
- **Transport framing**: `noiseConn.Write` splits plaintext into chunks up to `MaxPlaintextSize` (32 KiB), seals each with 96-bit Noise AESGCM nonce (`4 zero bytes || 8B big-endian counter`), and prefixes `[2B cipherLen]`. `noiseConn.Read` decrypts in-place when caller buffer fits, otherwise stages overflow in a pooled `[32786]byte` buffer cleared on release.
- **Stream & UDP wire framing**:
  - Stream open: `WriteRequest`/`ReadRequest` (`[1B Version=0x01][1B Cmd][2B TargetAddrLen BE][TargetAddr]`) -> `WriteResponse`/`ReadResponse` (`[1B Status][2B ExtraLen BE][Extra]`).
  - UDP datagrams: `WriteUDPFrame`/`ReadUDPFrame` (`[4B PeerID BE][2B PayloadLen BE][Payload]`, up to `MaxUDPDatagramSize` = 65527).

## Upstream & downstream
- **Callers / consumers**:
  - [relay-server.md](relay-server.md) (`cmd/server/main.go`, `internal/tunnel/server.go`, `internal/tunnel/server_udp.go`).
  - [client-tunnel.md](client-tunnel.md) (`internal/tunnel/engine.go`, `internal/tunnel/client_session.go`, `internal/tunnel/listener_udp.go`).
  - [desktop-ui.md](desktop-ui.md) (`internal/ui/gateways_view.go`, `internal/ui/validate.go`) for pairing code and gateway address parsing/deduplication.
- **Dependencies**: Go standard library cryptography (`crypto/ecdh` P-384, `crypto/mlkem` ML-KEM-768, `crypto/aes`, `crypto/cipher`, `crypto/hkdf`, `crypto/sha512`). No internal dependencies outside `internal/protocol` -> `internal/noise`.

## State transitions & constraints
- **Noise Rev.34 wire invariants**:
  - Per Noise Rev.34 §9.2 PSK rule, every `e` token (`e_c` and `e_s`) MUST execute both `mixHash(e)` and `mixKey(e)`.
  - Per Noise Rev.34 §5.2 (`HASHLEN = 64`), 64-byte HKDF outputs for `temp_k` and `split` are truncated to their first 32 bytes for AES-256-GCM.
  - Compressed P-384 points are strictly validated (`0x02`/`0x03`, curve point bounds, and constant-time round-trip canonical check).
- **Responder DoS & replay ordering**: `ServerHandshake` MUST authenticate Msg 1 AEAD before mutating `ReplayCache` or invoking `mlkem.NewEncapsulationKey768` / `Encapsulate`. Timestamps strip monotonic readings (`UTC().Round(0)`) so NTP steps do not desync skew checks (`DefaultMaxClockSkew` = 5m) and replay retention (`DefaultReplayTTL` = `2*DefaultMaxClockSkew + 5s`).
- **Permanent connection poisoning**: Any read/write error, invalid frame size (`< 16` or `> MaxCiphertextSize`), AEAD failure, or frame counter hitting `MaxFrames` (`DefaultMaxFrames` = `1 << 32`) poisons `noiseConn` permanently, closes the underlying `net.Conn`, and returns the first error (`ErrFrameLimitExceeded` forces Yamux teardown and session rekeying).
- **Address & framing rules**:
  - `ParsePairingCode` strips ASCII whitespace/newlines for terminal copy-paste safety; `ValidateWSPath` requires leading `/`, max 512 bytes, and rejects whitespace, control chars, `?`, `#`, and backslashes.
  - `ParseGatewayAddress` normalizes `%5B`/`%5D` for IPv6 brackets and rejects URL schemes (`://`), userinfo (`@`), queries/fragments (`?#`), unbracketed IPv6, and all-numeric final labels.
  - `CanonicalKey` normalizes deduplication keys as `scheme|host|port|path` (RFC 5952 IPv6, lowercase hostname without trailing dot, default ports `80`/`443`, default path `"/ws"`).
  - Truncated bodies in `ReadRequest`, `ReadResponse`, `ReadUDPFrame`, and `noiseConn.Read` normalize mid-frame `io.EOF` to `io.ErrUnexpectedEOF`.
  - Callers of `WriteUDPFrame` must serialize concurrent writes to the same stream externally.

## Verification
- **Automated**: `go test -shuffle=on -count=1 ./internal/noise ./internal/protocol`
- **Benchmarks**: `go test -bench=. -run=^$ ./internal/noise`

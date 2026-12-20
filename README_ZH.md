# HushGate

[English](README.md) | [简体中文](README_ZH.md)

[![Go Version](https://img.shields.io/badge/Go-1.27.4-00ADD8?logo=go)](go.mod)
[![Pure Go](https://img.shields.io/badge/CGO__ENABLED-0-00ADD8)](Makefile)
[![Platforms](https://img.shields.io/badge/Platforms-Windows%20%7C%20macOS%20%7C%20Linux-555555)](Makefile)

HushGate 是一款基于 HTTP/WebSocket 传输的轻量级 TCP/UDP 本地端口映射工具，内置混合后量子 Noise 协议（`Noise_NKpsk0_P384+MLKEM768_AESGCM_SHA512`）实现端到端加密与认证，并通过 [Yamux](https://github.com/hashicorp/yamux) 进行多路复用。项目采用纯 Go 编写（`CGO_ENABLED=0`），包含无头中继服务端（`hushgate-server`）与带系统托盘的原生跨平台桌面客户端（`hushgate`），适用于穿透防火墙、跳板机、HTTPS 反向代理及 CDN 访问内网 TCP/UDP 服务，无需维护 SSH 密钥或明文配置文件。

## 目录

- [功能特性](#功能特性)
- [安装与构建](#安装与构建)
- [快速开始](#快速开始)
- [服务端用法](#服务端用法)
- [桌面客户端](#桌面客户端)
- [架构与安全](#架构与安全)
- [开发与打包](#开发与打包)

## 功能特性

- **纯 Go 零 CGO** — 服务端 `hushgate-server` 与原生桌面客户端 `hushgate` 均支持 `CGO_ENABLED=0` 跨平台编译，覆盖 Windows、macOS 与 Linux（`amd64` / `arm64`）
- **混合后量子加密** — 1-RTT `Noise_NKpsk0_P384+MLKEM768_AESGCM_SHA512` 握手，结合 NIST P-384 ECDH、FIPS 203 ML-KEM-768 与 256 位预共享令牌，传输层采用 AES-256-GCM 加密
- **单串配对码（`hg_...`）** — 服务端首次启动自动生成并持久化密钥与令牌，重启配对码不变；配对码仅包含凭据，与服务器地址和外层 TLS 解耦，直连与反代场景通用
- **TCP / UDP / TCP+UDP 全协议映射** — 单个网关复用一条持久化 WebSocket + Yamux 隧道承载任意数量端口规则，完整传播 TCP 半关闭（`CloseWrite`），服务端为每个 UDP 对端维护独立出站 socket 实现 NAT 隔离
- **隐身 404 防护** — 路径不匹配、普通 HTTP 访问、携带浏览器 `Origin` 请求头或非合法 WebSocket 升级请求一律返回标准 `404 Not Found`
- **目标网段白名单与防 DNS 重绑定** — 可选 `--allow-cidr` 在服务端单次解析目标域名并校验 IPv4/IPv6 前缀，直接拨号已校验的 IP（TCP 支持 Happy-Eyeballs 双栈回退）
- **休眠唤醒与闪断自愈** — 集成 Yamux 心跳保活、带抖动指数退避重连、系统电源/网络事件监听与纯 Go 双时钟休眠看门狗，正常连接不断流，僵死连接快速恢复
- **原生桌面客户端与系统托盘** — 支持分组管理、端到端延迟探测、本机双栈（`127.0.0.1` + `[::1]`）或局域网共享绑定、实时连接监控与零 CGO 本地进程识别、中英文实时切换及 AES-256-GCM 本地加密存储

## 安装与构建

### 预编译二进制

前往 [GitHub Releases](https://github.com/d0rvin/hushgate/releases) 下载对应平台产物：

- **中继服务端**：`hushgate-server-<os>-<arch>`（Windows 为 `.exe`），支持 `linux`、`darwin`、`windows`（`amd64` / `arm64`）
- **桌面客户端**：
  - **Windows**：`hushgate-windows-<arch>.exe`（独立 GUI 可执行文件）
  - **macOS**（12.0+）：`hushgate-darwin-<arch>.dmg`（将 `HushGate.app` 拖入 `Applications`）
  - **Linux**：`hushgate-linux-<arch>.deb`（安装 `/usr/bin/hushgate`、桌面启动项及图标；依赖 GTK 3 `libgtk-3-0` 或 `libgtk-3-0t64`，推荐安装 `libayatana-appindicator3-1` 或 `libappindicator3-1` 以显示系统托盘）

可使用配套的 `.sha256sum` 文件校验完整性：

```sh
sha256sum -c hushgate-server-linux-amd64.sha256sum
```

### 从源码构建

构建需要 **Go 1.27.4** 或更高版本（见 [`go.mod`](go.mod)）。

使用 `make`（在 `./dist/` 中生成当前平台的客户端与服务端产物）：

```sh
git clone https://github.com/d0rvin/hushgate.git
cd hushgate
make build
```

在 Unix 系统安装服务端至 `/usr/local/bin`（可通过 `INSTALL_PATH` 覆盖）：

```sh
make install
```

也可不依赖 `make`，直接使用 `go build` 编译：

```sh
# 中继服务端（Linux / macOS）
CGO_ENABLED=0 go build -trimpath -ldflags "-w -s" -o hushgate-server ./cmd/server

# 桌面客户端（Linux / macOS）
CGO_ENABLED=0 go build -trimpath -ldflags "-w -s" -o hushgate ./cmd/ui
```

在 Windows PowerShell 中：

```powershell
$env:CGO_ENABLED = "0"
go build -trimpath -ldflags "-w -s" -o hushgate-server.exe ./cmd/server

# 可选：先生成 Windows 图标与版本信息 .syso 资源
go run ./scripts/gen_icons.go
go build -trimpath -ldflags "-w -s -H=windowsgui" -o hushgate.exe ./cmd/ui
```

## 快速开始

### 1. 启动中继服务端

在跳板机或远端主机上运行：

```sh
hushgate-server --listen :8443
```

首次启动会在 `~/.hushgate-server` 生成并持久化 P-384 静态私钥与 256 位令牌，并在终端输出配对码：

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

在终端中双击 `hg_...` 即可整段选中复制。除非指定 `--rotate`，服务端重启后配对码保持不变。

### 2. 在桌面客户端添加网关

1. 启动 `hushgate`，切换到 **网关** 页面，点击 **+ 添加网关**。
2. 填写 **服务器地址**（格式为 `host[:port][/path]`，例如直连填写 `192.0.2.10:8443`，反代填写 `tunnel.example.com`，无需填写 `ws://` 或 `wss://`）。
3. 粘贴终端输出的 `hg_...` **配对码**并保存。

### 3. 创建分组并添加端口映射

1. 切换到 **映射** 页面，点击 **+ 新建分组** 并关联刚才添加的网关。
2. 点击分组卡片上的 **+** 添加端口规则（例如本地端口 `15432` -> 远端 `10.0.1.20:5432`，协议可选 `TCP`、`UDP` 或 `TCP+UDP`）。
3. 本地客户端直接连接 `127.0.0.1:15432`（或 `[::1]:15432`）。点击任意规则卡片即可一键复制本地监听地址。

### 配合反向代理或 CDN 使用（WSS）

`hushgate-server` 仅监听明文 HTTP/WebSocket，所有数据均由内层 Noise 协议完成端到端加密与认证。若需通过公网 HTTPS/WSS（443 端口）接入，建议绑定本机回环地址并配置随机路径，在前端部署 Nginx、Caddy 或支持 WebSocket 的 CDN：

```sh
hushgate-server --listen 127.0.0.1:8443 --path /ws-9f3a2c8e --allow-cidr 10.0.0.0/8
```

Nginx 配置示例：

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

Caddyfile 示例：

```caddyfile
tunnel.example.com {
    reverse_proxy /ws-9f3a2c8e 127.0.0.1:8443
}
```

在桌面客户端的 **添加网关** 弹窗中：

- **服务器地址** 填写 `tunnel.example.com`（填写 `:443` 时会自动开启 TLS；若反代对外改写了 WebSocket 路径，可直接附加路径覆盖，如 `tunnel.example.com/custom-path`）。
- 开启 **启用 TLS**（使用 `wss://` 拨号，强制 TLS 1.2+，并遵循 `HTTP_PROXY`/`HTTPS_PROXY` 环境变量）。
- 若反代使用自签名或内网私有证书，可开启 **忽略证书校验**。即便外层跳过证书校验或由 CDN 终结 TLS，内层 Noise 仍会校验配对码中固定的服务端 P-384 公钥并对所有流量进行端到端加密。

## 服务端用法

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

Go 标准 `flag` 包同时兼容单横杠（`-listen`）与双横杠（`--listen`）参数格式。

### 参数说明

| 参数 | 默认值 | 合法范围 / 说明 |
| --- | --- | --- |
| `--listen` | `:8443` | 明文 HTTP/WebSocket 监听地址 |
| `--path` | `/ws` | 若省略前导 `/` 会自动补全（留空回退为 `/ws`），最长 512 字节，禁止空白字符、控制字符、`?`、`#`、`\` |
| `--data-dir` | `~/.hushgate-server` | 无法获取用户主目录时回退到 `.hushgate-server` |
| `--allow-cidr` | `""`（不限制） | 逗号分隔的 IPv4/IPv6 CIDR 列表，如 `10.0.0.0/8,fd00::/8` |
| `--rotate` | `false` | 启动时原子重新生成 `noise.key` 与 `token` |
| `--keepalive` | `5s` | `1s`–`60s` |
| `--dial-timeout` | `15s` | `1s`–`120s` |
| `--handshake-timeout` | `10s` | `3s`–`60s` |
| `--max-handshakes` | `64` | `1`–`4096`，最大并发预认证握手数 |
| `--udp-idle-timeout` | `30s` | `5s`–`600s` |
| `--udp-max-sessions` | `256` | `16`–`65535`，单条 Yamux 流最大并发 UDP 对端会话数 |
| `--clock-skew` | `5m` | `30s`–`30m` |
| `--shutdown-timeout` | `5s` | `1s`–`60s`，收到 `SIGINT`/`SIGTERM` 后的优雅关闭超时 |
| `--version` | `false` | 输出版本、提交哈希、Go 版本及平台信息后退出 |

### 目标网段白名单（`--allow-cidr`）

服务端默认允许转发至跳板机可达的任意地址。通过 `--allow-cidr` 可将出站 TCP/UDP 目标限制在指定内网网段：

```sh
hushgate-server --allow-cidr 10.0.0.0/8,172.16.0.0/12,192.168.0.0/16
```

- 对域名目标在服务端执行单次解析，将所有解析到的 IP（去除 IPv4-in-IPv6 映射及 IPv6 Zone）逐一与白名单比对，随后直接拨号已通过校验的具体 IP，杜绝校验与建连之间的 DNS 重绑定绕过。
- 若 TCP 域名解析出多个合法 IPv4/IPv6 地址，服务端采用 Happy-Eyeballs 交替并发回退（间隔 250ms）。TCP 目标会在返回 `StatusOK` 前完成预拨号，目标拒绝连接时客户端可立即感知失败。
- 被拦截的请求直接返回 `StatusDeniedACL`，不发起任何出站连接。

### 密钥与令牌存储及轮换

`hushgate-server` 启动时以 `0700` 权限创建 `--data-dir`，并通过原子写入（临时文件 + `0600` 权限 + `fsync` + 重命名）持久化以下凭据：

- `noise.key` — 48 字节原始 P-384 私钥标量（无填充 `base64url`）
- `token` — `hgt_` 前缀的 256 位预共享令牌（无填充 `base64url`）

如需吊销所有旧配对码并重新签发密钥和令牌，携带 `--rotate` 重启即可：

```sh
hushgate-server --rotate
```

### 隐身 404 机制

为防止主动扫描或浏览器跨站探测暴露中继端点，以下请求在 WebSocket 升级之前即返回标准 HTTP `404 Not Found`（附带 `Connection: close` 与读写超时限制），不泄露 `426` 或 `101` 状态码：

- 非 `GET` 方法或路径不等于 `--path`
- 包含非零 `Content-Length`、任意 `Transfer-Encoding` 或浏览器 `Origin` 请求头
- 未携带合法的 HTTP/1.1 WebSocket 升级头（`Upgrade: websocket`、`Connection: upgrade`、`Sec-WebSocket-Version: 13`、有效 16 字节 `Sec-WebSocket-Key`）
- 未协商精确的 `Sec-WebSocket-Protocol: hushgate.v2` 子协议
- 当前预认证握手并发数达到 `--max-handshakes` 上限

## 桌面客户端

`hushgate` 采用原生界面与单实例锁（重复启动自动聚焦已有窗口）。关闭主窗口后程序静默驻留系统托盘；托盘图标实时反映隧道健康状态（Windows/Linux 下绿色表示活跃、琥珀色表示重连中、灰色表示待机；macOS 下采用自适应单色模板图标），托盘菜单支持 **打开主窗口**、**全局暂停 / 恢复运行** 与 **退出**。

### 网关管理

- 通过 **服务器地址**（`host[:port][/path]`）与 `hg_...` **配对码** 添加/编辑远端中继网关，内置 **服务端命令** 一键复制弹窗。
- 支持 **直连**（`ws://`，自动绕过 `HTTP_PROXY`）与 **TLS**（`wss://`，遵循系统代理环境变量，可选 **忽略证书校验**）。
- 网关仅在存在已启用的关联分组时按需建连；修改网关名称会原地生效，不中断已有连接。

### 映射分组与端口规则

- 按 **分组** 归类同一网关下的端口规则，支持分组总开关、实时搜索过滤及一键 **测速**（端到端探测目标延迟）。
- 每条规则将本地端口（`1–65535`）映射至远端 `host:port`，支持 **TCP**、**UDP** 或 **TCP+UDP**，自动检测跨分组本地端口冲突，并在粘贴 `host:port` 或 `[::1]:port` 至远端主机框时自动拆分主机与端口。
- 默认监听本机双栈回环（`127.0.0.1:<port>` + `[::1]:<port>`）；开启 **允许局域网连接** 后在线热重绑至双栈通配地址 `:<port>`（`0.0.0.0` + `[::]`）。

### 实时连接与本地进程识别

- 提供 **活跃** 与 **已关闭**（保留最近 200 条）视图，实时展示累计/瞬时上下行速率、连接时长、路由链路（`规则 → 网关`），支持按进程、目标、端口、规则或网关过滤，以及单条断开或 **关闭全部**。
- 全平台零 CGO 识别本机回环发起进程：
  - **Windows**：`GetExtendedTcpTable` / `GetExtendedUdpTable` + `QueryFullProcessImageNameW`
  - **macOS**：通过 `purego` 调用 `sysctl`（`net.inet.{tcp,udp}.pcblist_n`）
  - **Linux**：解析 `/proc/net/{tcp,tcp6,udp,udp6}` 并并发受限地匹配 `/proc/<pid>/fd`
- 开启局域网访问后，来自非回环地址的客户端会自动标记为 `局域网`。

### 日志与高级设置

- **日志** 保留最近 100 条内存事件日志，按级别高亮展示网关连接、重连与端口监听状态。
- **设置** 支持 **简体中文 / English** 实时切换（首次启动依据 `LC_ALL`/`LANG` 自动检测）、**允许局域网连接**、**开机自启**（随系统登录后静默驻留托盘）、版本与 Commit ID 复制，以及 7 项热生效 **高级设置**：

| 设置项 | 默认值 | 合法范围 | 说明 |
| --- | --- | --- | --- |
| 握手超时 | `8s` | `3–60s` | WS/TLS 建连与 Noise 握手总超时 |
| 心跳间隔 | `5s` | `3–60s` | 客户端 Yamux 保活周期（修改后平滑重连活跃网关） |
| 最大重连间隔 | `15s` | `5–120s` | 断线抖动指数退避的上限时间（起始间隔 `1s`） |
| 闪断等待宽限 | `4s` | `1–30s` | 网关短暂重连期间新进连接的等待上限 |
| 建流超时 | `15s` | `3–60s` | 本地连入后通过隧道建立远端目标流的超时 |
| 定时探活间隔 | `30s` | `0` 或 `10–300s` | 后台自动探测目标延迟周期（填 `0` 关闭） |
| UDP 空闲超时 | `30s` | `10–600s` | 本地 UDP 映射空闲回收时间（仅热重绑 UDP，不影响活跃 TCP） |

### 本地加密存储

所有网关凭据、分组、规则与设置均以 **AES-256-GCM**（头部魔数 `HGV1` 作为 AAD，随机 12 字节 Nonce）加密保存为 `config.hg`（权限 `0600`），随机生成的 256 位主密钥独立保存在同目录 `.master.key`（权限 `0600`）：

- **macOS**：`~/Library/Application Support/HushGate/`
- **Windows**：`%AppData%\HushGate\`
- **Linux**：`$XDG_CONFIG_HOME/HushGate/`（默认 `~/.config/HushGate/`）

每次保存均采用临时文件 + `fsync` + 原子重命名写入。若既有 `config.hg` 无法读取或解密，程序会自动将其备份为 `config.hg.bak`（或带时间戳的 `config.hg.bak.<ts>`）后再以默认配置启动。

## 架构与安全

```plain
Local TCP/UDP Socket
  └── Yamux Stream (2 MiB window, 5m close timeout)
        └── Noise_NKpsk0_P384+MLKEM768_AESGCM_SHA512 (32 KiB max plaintext frames)
              └── WebSocket (binary, subprotocol "hushgate.v2")
                    └── Plain HTTP (ws://) or Outer TLS via Reverse Proxy / CDN (wss://)
```

### 混合后量子 Noise 协议（`Noise_NKpsk0_P384+MLKEM768_AESGCM_SHA512`）

- **协议原语**：基于 Noise Protocol Framework Rev.34 `NKpsk0` 与 HFS 扩展，组合 NIST `P-384` ECDH、Go 标准库 `crypto/mlkem`（FIPS 203 `ML-KEM-768`）、`AES-256-GCM` 与 `SHA-512`（Prologue 为 `"hushgate.v2"`）。
- **1-RTT 握手流程**：
  1. 客户端（`-> psk, e, es, [UnixSec || ek_c]`）：通过 `HKDF-SHA-512(info="hushgate.v2/psk")` 从服务端令牌派生 32 字节 PSK，结合配对码中的服务端静态 P-384 公钥计算 `es`，将 8 字节 UTC 时间戳与 1184 字节 ML-KEM-768 封装公钥加密后封装为定长 1257 字节 Msg 1（带 2 字节长度头共 1259 字节）。
  2. 服务端（`<- e, ee, ekem, []`）：先严格校验 Msg 1 长度并完成 AEAD 解密认证，**认证通过后**再校验时钟偏差、查询重放缓存并执行 ML-KEM-768 封装，最终返回服务端临时 P-384 公钥、1088 字节后量子密文与 16 字节认证标签（定长 1153 字节 Msg 2）。
- **传输加密**：握手完成后立即清零对称状态并拆分双向独立 `AES-256-GCM` 密钥，使用 96 位 Noise 递增 Nonce、单帧最大 32 KiB 明文，并设置每会话保守 `2^32` 帧上限以强制重协商密钥。

### 配对码格式（`hg_...`）

```plain
hg_ + base64url([0x01][49B 压缩 P-384 公钥][2B BE tokenLen][token][2B BE pathLen][path])
```

- 采用无填充 `base64url`（仅含 `[A-Za-z0-9_-]`），终端双击即可一键全选；粘贴时自动忽略换行与空白字符。
- 当 `--path` 为默认 `/ws` 时省略路径字段（`pathLen = 0`）以保持精简。
- 仅编码身份凭据，与服务器地址和外层 TLS 开关解耦，同一配对码可直接用于直连、端口映射、反向代理或 CDN。

### Yamux 多路复用与 UDP 帧封装

- 每个网关维护一条持久化 Yamux 会话（`MaxStreamWindowSize = 2 MiB`，`StreamCloseTimeout = 5m`，双向保活）。
- 每条流以紧凑二进制控制头起始：`[1B Version=0x01][1B Cmd][2B BE TargetLen][Target]`：
  - 支持 `0x01`（`CmdTCPDial`）、`0x02`（`CmdUDPStream`）、`0x03`（`CmdProbeTCP`）、`0x04`（`CmdProbeUDP`）
  - 服务端回复 `[1B Status][2B BE ExtraLen][Extra]`（`OK`、`DialFailed`、`DeniedACL`、`BadRequest`）。
- TCP 转发完整传播写端半关闭（`CloseWrite`）。
- UDP 规则复用单条持久化 Yamux 流，按 `[4B BE PeerID][2B BE PayloadLen][Payload]` 封装数据报（最大载荷 `65527` 字节，覆盖 IPv4/IPv6 最大 UDP 负载）：
  - 客户端按本地来源 `AddrPort` 分配 `uint32` `PeerID`，仅向本地已观测且未过期的对端回写数据报（**防反射**）。
  - 服务端为每个 `PeerID` 分配独立出站 UDP socket，保持完整 NAT 会话隔离，并通过 `--udp-max-sessions` 执行 LRU 淘汰与定期空闲清理。

### 重放、DoS 与 DNS 重绑定防护

- **预认证限流与限长**：Noise 认证完成前，单条 WebSocket 读取上限锁定为 `4096` 字节，并发握手数受 `--max-handshakes`（默认 `64`）限制。
- **时钟偏差与重放缓存**：Msg 1 内加密的 UTC 时间戳须在 `±--clock-skew`（默认 `±5m`）范围内；已见客户端临时公钥会写入容量 10,000 的有界 TTL 缓存（默认保留 `10m5s`，即 `max(2*DefaultMaxClockSkew+5s, 2*MaxClockSkew+5s)`）拒绝重放。
- **防 DNS 重绑定**：启用 `--allow-cidr` 时先完成单次解析与网段校验，再直接拨号已校验的 IP，避免二次解析落入未授权网段。
- **休眠唤醒与路由恢复**：收到系统唤醒/网络上线事件或纯 Go 双时钟（Wall + Monotonic）看门狗检测到时钟跳变时，客户端先向活跃网关发送 2 秒超时的 Yamux Ping 探测——连接正常则零中断保持，若遇半开/黑洞连接则通过 WebSocket `CloseNow()` 立即销毁并重连。

## 开发与打包

### Makefile 常用目标

| 目标 | 说明 |
| --- | --- |
| `make build` | 为当前平台构建桌面客户端（macOS `.dmg`、Linux `.deb`、Windows `.exe`）与服务端至 `./dist` |
| `make build-ui` / `make build-server` | 仅构建当前平台的桌面客户端或中继服务端 |
| `make icons` | 生成 `./assets` 品牌图标与 `./cmd/ui` 下的 Windows PE `.syso` 资源 |
| `make install` | 构建并将 `hushgate-server` 安装至 `INSTALL_PATH`（Unix，默认 `/usr/local/bin`） |
| `make build-cross` | 交叉编译 `PLATFORMS` 全部目标（`darwin/amd64`、`darwin/arm64`、`linux/amd64`、`linux/arm64`、`windows/amd64`、`windows/arm64`） |
| `make build-windows` / `build-darwin` / `build-linux` | 按操作系统交叉构建对应架构产物 |
| `make checksum` | 为 `./dist` 中每个产物生成对应的 `.sha256sum` 文件 |
| `make release` | 依次执行 `clean`、`build-cross` 与 `checksum` |
| `make test` | 运行 `go vet` 及全部单元测试与集成测试（`-shuffle=on -count=1`） |
| `make test-1tb` | 运行完整 1 TiB TLS 1.3 转发压力测试（`TestV2Forward1TB`，`HUSHGATE_TEST_1TB=1`） |
| `make clean` | 清理 `./dist`、生成的 `./assets` 及 `cmd/ui/*.syso` |
| `make tidy` / `make info` / `make help` | 执行 `go mod tidy`、查看构建信息或列出可用目标 |

### 打包说明

- **版本注入**：构建时传入 `VERSION=v1.2.3`（或在 Git 标签提交上构建），将自动通过 `-ldflags` 注入版本号与提交哈希。
- **macOS `.dmg` 与通用二进制**：在 macOS 上构建 `darwin/*` 时会自动组装 `HushGate.app`、执行签名（默认 `APPLE_SIGN_IDENTITY=-` 临时签名）并生成带纯 Go `.DS_Store` 拖拽布局的 ULMO 压缩 `.dmg`；在 Linux/Windows 上交叉构建 `darwin/*` 时会自动回退生成 `hushgate-darwin-<arch>.zip`。`scripts/package.go` 另支持 `-os darwin -arch universal`，无需 `lipo` 即可用纯 Go 合并 `arm64` + `amd64` 通用 Mach-O 二进制。
- **Linux `.deb`**：纯 Go 实现 Debian 2.0 打包（任意宿主系统均可构建，无需 `dpkg-deb`），内置 `/usr/bin/hushgate`、`/usr/share/applications/hushgate.desktop` 及多分辨率 hicolor 图标（`256x256`、`512x512`、SVG）；可通过 `DEB_MAINTAINER` 自定义维护者信息。
- **Windows `.exe`**：`make icons` 生成纯 Go COFF `.syso` 资源（`cmd/ui/rsrc_windows_{amd64,arm64}.syso`），为 `-H=windowsgui` 可执行文件嵌入应用图标、清单与版本信息。

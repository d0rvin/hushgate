package model

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

// Protocol specifies which L4 protocol(s) a forwarding rule handles.
type Protocol string

const (
	ProtoTCP  Protocol = "tcp"
	ProtoUDP  Protocol = "udp"
	ProtoBoth Protocol = "both"
)

func (p Protocol) Valid() bool {
	return p == ProtoTCP || p == ProtoUDP || p == ProtoBoth
}

func (p Protocol) HasTCP() bool {
	return p == ProtoTCP || p == ProtoBoth
}

func (p Protocol) HasUDP() bool {
	return p == ProtoUDP || p == ProtoBoth
}

// GatewayConfig defines a zero-config HushGate WS/WSS relay endpoint.
type GatewayConfig struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	TLS         bool   `json:"tls"`                    // false = ws:// direct, true = wss:// over outer TLS
	TLSInsecure bool   `json:"tls_insecure,omitempty"` // skip outer TLS certificate verification (for self-signed certs)
	Endpoint    string `json:"endpoint"`               // host[:port], e.g. jump.corp.internal:8080 or tunnel.example.com
	Path        string `json:"path"`                   // WebSocket path, e.g. /ws
	PublicKey   string `json:"public_key"`             // 66-char base64url P-384 compressed public key
	Token       string `json:"token"`                  // 256-bit pre-shared token
}

// WSURL returns the resolved WebSocket dial URL (wss:// when TLS is enabled, ws:// otherwise).
func (g GatewayConfig) WSURL() string {
	p := strings.TrimSpace(g.Path)
	if p == "" {
		p = "/ws"
	}
	if p[0] != '/' {
		p = "/" + p
	}
	scheme := "ws://"
	if g.TLS {
		scheme = "wss://"
	}
	return scheme + strings.TrimSpace(g.Endpoint) + p
}

// RuleConfig maps a local port to a remote address reachable from the gateway.
type RuleConfig struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Proto      Protocol `json:"proto"`
	LocalHost  string   `json:"local_host"` // defaults to 127.0.0.1
	LocalPort  int      `json:"local_port"`
	RemoteAddr string   `json:"remote_addr"` // host:port
	Enabled    bool     `json:"enabled"`
}

func (r RuleConfig) ListenAddr() string {
	return r.ListenAddrFor(false)
}

func (r RuleConfig) ListenAddrFor(allowLAN bool) string {
	port := strconv.Itoa(r.LocalPort)
	if allowLAN {
		return ":" + port
	}
	if r.LocalHost != "" && r.LocalHost != "0.0.0.0" && r.LocalHost != "::" {
		return net.JoinHostPort(r.LocalHost, port)
	}
	return net.JoinHostPort("127.0.0.1", port)
}

// BindAddrs returns the ordered local socket addresses to bind for this rule:
//   - allowLAN == true: dual-stack wildcard ":<port>" (accepts both IPv4 0.0.0.0 and IPv6 [::]).
//   - allowLAN == false: dual-stack loopback ["127.0.0.1:<port>", "[::1]:<port>"] by default,
//     or the explicit LocalHost if a custom address was configured.
func (r RuleConfig) BindAddrs(allowLAN bool) []string {
	port := strconv.Itoa(r.LocalPort)
	if allowLAN {
		return []string{":" + port}
	}
	switch r.LocalHost {
	case "", "127.0.0.1", "localhost", "0.0.0.0", "::":
		return []string{
			net.JoinHostPort("127.0.0.1", port),
			net.JoinHostPort("::1", port),
		}
	default:
		return []string{net.JoinHostPort(r.LocalHost, port)}
	}
}

func (r RuleConfig) NormalizedProto() Protocol {
	if r.Proto.Valid() {
		return r.Proto
	}
	return ProtoTCP
}

// GroupConfig bundles related port rules under one gateway and one toggle.
type GroupConfig struct {
	ID        string       `json:"id"`
	Name      string       `json:"name"`
	GatewayID string       `json:"gateway_id"`
	Enabled   bool         `json:"enabled"`
	Rules     []RuleConfig `json:"rules"`
}

const (
	DefaultHandshakeTimeoutSec = 8
	MinHandshakeTimeoutSec     = 3
	MaxHandshakeTimeoutSec     = 60

	DefaultKeepAliveSec = 5
	MinKeepAliveSec     = 3
	MaxKeepAliveSec     = 60

	DefaultMaxBackoffSec = 15
	MinMaxBackoffSec     = 5
	MaxMaxBackoffSec     = 120

	DefaultReconnectGraceSec = 4
	MinReconnectGraceSec     = 1
	MaxReconnectGraceSec     = 30

	DefaultDialTimeoutSec = 15
	MinDialTimeoutSec     = 3
	MaxDialTimeoutSec     = 60

	DefaultProbeIntervalSec = 30
	MinProbeIntervalSec     = 10
	MaxProbeIntervalSec     = 300

	DefaultUDPIdleTimeoutSec = 30
	MinUDPIdleTimeoutSec     = 10
	MaxUDPIdleTimeoutSec     = 600
)

// Settings stores user preferences and client-side connection tuning parameters.
type Settings struct {
	Language            string `json:"language"`                        // "zh" or "en"
	AllowLAN            bool   `json:"allow_lan"`                       // false=127.0.0.1+[::1], true=dual-stack :port (0.0.0.0+[::])
	HandshakeTimeoutSec int    `json:"handshake_timeout_sec,omitempty"` // default 8, range 3..60
	KeepAliveSec        int    `json:"keepalive_sec"`                   // default 5, range 3..60
	MaxBackoffSec       int    `json:"max_backoff_sec,omitempty"`       // default 15, range 5..120
	ReconnectGraceSec   int    `json:"reconnect_grace_sec,omitempty"`   // default 4, range 1..30
	DialTimeoutSec      int    `json:"dial_timeout_sec,omitempty"`      // default 15, range 3..60
	ProbeIntervalSec    int    `json:"probe_interval_sec"`              // default 30, 0=disabled or 10..300
	UDPIdleTimeoutSec   int    `json:"udp_idle_timeout_sec,omitempty"`  // default 30, range 10..600
}

func DefaultSettings() Settings {
	return Settings{
		Language:            "zh",
		HandshakeTimeoutSec: DefaultHandshakeTimeoutSec,
		KeepAliveSec:        DefaultKeepAliveSec,
		MaxBackoffSec:       DefaultMaxBackoffSec,
		ReconnectGraceSec:   DefaultReconnectGraceSec,
		DialTimeoutSec:      DefaultDialTimeoutSec,
		ProbeIntervalSec:    DefaultProbeIntervalSec,
		UDPIdleTimeoutSec:   DefaultUDPIdleTimeoutSec,
	}
}

// Normalize clamps out-of-range values and fills zeroed fields with safe defaults
// while preserving explicit ProbeIntervalSec == 0 (auto-probe disabled).
func (s Settings) Normalize() Settings {
	if s.Language != "en" && s.Language != "zh" {
		s.Language = "zh"
	}
	s.HandshakeTimeoutSec = clampOrDefault(s.HandshakeTimeoutSec, DefaultHandshakeTimeoutSec, MinHandshakeTimeoutSec, MaxHandshakeTimeoutSec)
	s.KeepAliveSec = clampOrDefault(s.KeepAliveSec, DefaultKeepAliveSec, MinKeepAliveSec, MaxKeepAliveSec)
	s.MaxBackoffSec = clampOrDefault(s.MaxBackoffSec, DefaultMaxBackoffSec, MinMaxBackoffSec, MaxMaxBackoffSec)
	s.ReconnectGraceSec = clampOrDefault(s.ReconnectGraceSec, DefaultReconnectGraceSec, MinReconnectGraceSec, MaxReconnectGraceSec)
	s.DialTimeoutSec = clampOrDefault(s.DialTimeoutSec, DefaultDialTimeoutSec, MinDialTimeoutSec, MaxDialTimeoutSec)
	if s.ProbeIntervalSec < 0 {
		s.ProbeIntervalSec = DefaultProbeIntervalSec
	} else if s.ProbeIntervalSec > 0 {
		s.ProbeIntervalSec = clampOrDefault(s.ProbeIntervalSec, DefaultProbeIntervalSec, MinProbeIntervalSec, MaxProbeIntervalSec)
	}
	s.UDPIdleTimeoutSec = clampOrDefault(s.UDPIdleTimeoutSec, DefaultUDPIdleTimeoutSec, MinUDPIdleTimeoutSec, MaxUDPIdleTimeoutSec)
	return s
}

// ValidateAdvanced strictly validates all 7 client-side connection parameters.
func (s Settings) ValidateAdvanced() error {
	if s.HandshakeTimeoutSec < MinHandshakeTimeoutSec || s.HandshakeTimeoutSec > MaxHandshakeTimeoutSec {
		return fmt.Errorf("handshake timeout must be between %d and %d seconds", MinHandshakeTimeoutSec, MaxHandshakeTimeoutSec)
	}
	if s.KeepAliveSec < MinKeepAliveSec || s.KeepAliveSec > MaxKeepAliveSec {
		return fmt.Errorf("keepalive interval must be between %d and %d seconds", MinKeepAliveSec, MaxKeepAliveSec)
	}
	if s.MaxBackoffSec < MinMaxBackoffSec || s.MaxBackoffSec > MaxMaxBackoffSec {
		return fmt.Errorf("max reconnect backoff must be between %d and %d seconds", MinMaxBackoffSec, MaxMaxBackoffSec)
	}
	if s.ReconnectGraceSec < MinReconnectGraceSec || s.ReconnectGraceSec > MaxReconnectGraceSec {
		return fmt.Errorf("reconnect grace must be between %d and %d seconds", MinReconnectGraceSec, MaxReconnectGraceSec)
	}
	if s.DialTimeoutSec < MinDialTimeoutSec || s.DialTimeoutSec > MaxDialTimeoutSec {
		return fmt.Errorf("stream dial timeout must be between %d and %d seconds", MinDialTimeoutSec, MaxDialTimeoutSec)
	}
	if s.ProbeIntervalSec != 0 && (s.ProbeIntervalSec < MinProbeIntervalSec || s.ProbeIntervalSec > MaxProbeIntervalSec) {
		return fmt.Errorf("probe interval must be 0 or between %d and %d seconds", MinProbeIntervalSec, MaxProbeIntervalSec)
	}
	if s.UDPIdleTimeoutSec < MinUDPIdleTimeoutSec || s.UDPIdleTimeoutSec > MaxUDPIdleTimeoutSec {
		return fmt.Errorf("UDP idle timeout must be between %d and %d seconds", MinUDPIdleTimeoutSec, MaxUDPIdleTimeoutSec)
	}
	return nil
}

func clampOrDefault(v, def, minVal, maxVal int) int {
	if v <= 0 {
		return def
	}
	if v < minVal {
		return minVal
	}
	if v > maxVal {
		return maxVal
	}
	return v
}

// AppConfig is the persisted root configuration.
type AppConfig struct {
	Version  int             `json:"version"`
	Gateways []GatewayConfig `json:"gateways"`
	Groups   []GroupConfig   `json:"groups"`
	Settings Settings        `json:"settings"`
}

func DefaultConfig() AppConfig {
	return AppConfig{
		Version:  1,
		Gateways: []GatewayConfig{},
		Groups:   []GroupConfig{},
		Settings: DefaultSettings(),
	}
}

// Clone deep-copies AppConfig so UI snapshots never race with engine mutations.
func (c AppConfig) Clone() AppConfig {
	out := AppConfig{
		Version:  c.Version,
		Settings: c.Settings,
		Gateways: make([]GatewayConfig, len(c.Gateways)),
		Groups:   make([]GroupConfig, len(c.Groups)),
	}
	copy(out.Gateways, c.Gateways)
	for i, g := range c.Groups {
		gc := g
		gc.Rules = make([]RuleConfig, len(g.Rules))
		copy(gc.Rules, g.Rules)
		out.Groups[i] = gc
	}
	return out
}

// HealthState drives the top-level tray logo color.
type HealthState string

const (
	HealthStandby      HealthState = "standby"      // Gray logo
	HealthReconnecting HealthState = "reconnecting" // Amber logo
	HealthActive       HealthState = "active"       // Green logo
)

// GatewayState represents the live lifecycle state of a single WS/WSS gateway.
type GatewayState string

const (
	GatewayStandby      GatewayState = "standby"
	GatewayConnecting   GatewayState = "connecting"
	GatewayConnected    GatewayState = "connected"
	GatewayReconnecting GatewayState = "reconnecting"
	GatewayUnreachable  GatewayState = "unreachable"
)

// GatewayStatus holds runtime telemetry for one gateway.
type GatewayStatus struct {
	ID            string       `json:"id"`
	State         GatewayState `json:"state"`
	RTTMs         int          `json:"rtt_ms"`
	ActiveStreams int          `json:"active_streams"`
	LastError     string       `json:"last_error,omitempty"`
}

// RuleStatus holds runtime telemetry for one forwarding rule.
type RuleStatus struct {
	RuleID     string `json:"rule_id"`
	ListenAddr string `json:"listen_addr"`
	Listening  bool   `json:"listening"`
	Probed     bool   `json:"probed"`
	Reachable  bool   `json:"reachable"`
	RTTMs      int    `json:"rtt_ms"`
	LastError  string `json:"last_error,omitempty"`
}

// LogEntry is a memory-only activity/self-healing event shown in the UI.
type LogEntry struct {
	Time    time.Time `json:"time"`
	Level   string    `json:"level"` // "info", "ok", "warn", "error"
	Message string    `json:"message"`
}

func (l LogEntry) FormatTime() string {
	return l.Time.Format("15:04:05")
}

// ConnInfo describes one live or recently closed forwarded TCP/UDP session for debugging.
type ConnInfo struct {
	ID            uint64    `json:"id"`
	Proto         Protocol  `json:"proto"`
	GroupName     string    `json:"group_name"`
	RuleName      string    `json:"rule_name"`
	GatewayName   string    `json:"gateway_name"`
	LocalPort     int       `json:"local_port"`
	SourceAddr    string    `json:"source_addr"`
	Process       string    `json:"process,omitempty"`
	RemoteAddr    string    `json:"remote_addr"`
	UploadBytes   int64     `json:"upload_bytes"`
	DownloadBytes int64     `json:"download_bytes"`
	UploadSpeed   int64     `json:"upload_speed"`
	DownloadSpeed int64     `json:"download_speed"`
	StartedAt     time.Time `json:"started_at"`
	ClosedAt      time.Time `json:"closed_at,omitempty"`
	Error         string    `json:"error,omitempty"`
}

// ConnSnapshot holds aggregate traffic stats and active/closed session lists.
type ConnSnapshot struct {
	TotalUpload   int64
	TotalDownload int64
	UploadSpeed   int64
	DownloadSpeed int64
	Active        []ConnInfo
	Closed        []ConnInfo
}

// Snapshot is an immutable point-in-time view consumed by the UI layer.
type Snapshot struct {
	Health                HealthState
	PausedAll             bool
	Config                AppConfig
	Gateways              map[string]GatewayStatus
	Rules                 map[string]RuleStatus
	Logs                  []LogEntry
	ActivePortCount       int
	ReachableGatewayCount int
}

func ValidateRule(r RuleConfig) error {
	if r.LocalPort < 1 || r.LocalPort > 65535 {
		return fmt.Errorf("invalid local port: %d", r.LocalPort)
	}
	host, portStr, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return fmt.Errorf("invalid remote addr %q: %w", r.RemoteAddr, err)
	}
	if strings.TrimSpace(host) == "" {
		return fmt.Errorf("invalid remote addr %q: empty host", r.RemoteAddr)
	}
	if portStr == "" {
		return fmt.Errorf("invalid remote addr %q: empty port", r.RemoteAddr)
	}
	for i := 0; i < len(portStr); i++ {
		if portStr[i] < '0' || portStr[i] > '9' {
			return fmt.Errorf("invalid remote addr %q: invalid port %q", r.RemoteAddr, portStr)
		}
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("invalid remote addr %q: invalid port %q", r.RemoteAddr, portStr)
	}
	if r.Proto != "" && !r.Proto.Valid() {
		return fmt.Errorf("unsupported protocol: %q", r.Proto)
	}
	return nil
}

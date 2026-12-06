package model

import (
	"fmt"
	"net"
	"strconv"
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

// GatewayConfig defines a zero-config HushGate WSS relay endpoint.
type GatewayConfig struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Endpoint    string `json:"endpoint"`    // host:port, e.g. jump.corp.internal:8443
	Path        string `json:"path"`        // WebSocket path, e.g. /ws
	Fingerprint string `json:"fingerprint"` // sha256:<64hex>
	Token       string `json:"token"`       // bearer token
}

func (g GatewayConfig) WSSURL() string {
	p := g.Path
	if p == "" {
		p = "/ws"
	}
	if p[0] != '/' {
		p = "/" + p
	}
	return "wss://" + g.Endpoint + p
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

// Settings stores user preferences.
type Settings struct {
	Language         string `json:"language"`           // "zh" or "en"
	AllowLAN         bool   `json:"allow_lan"`          // false=127.0.0.1+[::1], true=dual-stack :port (0.0.0.0+[::])
	KeepAliveSec     int    `json:"keepalive_sec"`      // default 5
	ProbeIntervalSec int    `json:"probe_interval_sec"` // default 30
}

func DefaultSettings() Settings {
	return Settings{
		Language:         "zh",
		KeepAliveSec:     5,
		ProbeIntervalSec: 30,
	}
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

// GatewayState represents the live lifecycle state of a single WSS gateway.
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
	UpdatedAt     time.Time    `json:"updated_at"`
}

// RuleStatus holds runtime telemetry for one forwarding rule.
type RuleStatus struct {
	RuleID     string    `json:"rule_id"`
	ListenAddr string    `json:"listen_addr"`
	Listening  bool      `json:"listening"`
	Probed     bool      `json:"probed"`
	Reachable  bool      `json:"reachable"`
	RTTMs      int       `json:"rtt_ms"`
	LastError  string    `json:"last_error,omitempty"`
	UpdatedAt  time.Time `json:"updated_at"`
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
	Closed        bool      `json:"closed"`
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
	if _, _, err := net.SplitHostPort(r.RemoteAddr); err != nil {
		return fmt.Errorf("invalid remote addr %q: %w", r.RemoteAddr, err)
	}
	if !r.NormalizedProto().Valid() {
		return fmt.Errorf("unsupported protocol: %q", r.Proto)
	}
	return nil
}

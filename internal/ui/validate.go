package ui

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/d0rvin/hushgate/internal/model"
	"github.com/d0rvin/hushgate/internal/protocol"
)

func (a *App) validateGroupName(snap model.Snapshot, name, editID string) string {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return a.tr("val.group_name_req")
	}
	if utf8.RuneCountInString(trimmed) > 40 {
		return a.tr("val.group_name_long")
	}
	for _, g := range snap.Config.Groups {
		if g.ID != editID && strings.EqualFold(strings.TrimSpace(g.Name), trimmed) {
			return a.tr("val.group_name_dup")
		}
	}
	return ""
}

func (a *App) validatePortText(raw string) (int, string) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, a.tr("val.port_req")
	}
	for _, ch := range s {
		if ch < '0' || ch > '9' {
			return 0, a.tr("val.port_range")
		}
	}
	p, err := strconv.Atoi(s)
	if err != nil || p < 1 || p > 65535 {
		return 0, a.tr("val.port_range")
	}
	return p, ""
}

func (a *App) validateLocalPort(snap model.Snapshot, raw string, proto model.Protocol, editRuleID string) (int, string) {
	port, errMsg := a.validatePortText(raw)
	if errMsg != "" {
		return 0, errMsg
	}
	for _, g := range snap.Config.Groups {
		for _, r := range g.Rules {
			if r.ID == editRuleID {
				continue
			}
			if r.LocalPort != port {
				continue
			}
			exProto := r.NormalizedProto()
			if (proto.HasTCP() && exProto.HasTCP()) || (proto.HasUDP() && exProto.HasUDP()) {
				return 0, fmt.Sprintf("%s (%s / %s)", a.tr("val.port_conflict"), g.Name, r.Name)
			}
		}
	}
	return port, ""
}

func (a *App) validateRemoteHost(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return a.tr("val.host_req")
	}
	if strings.ContainsAny(s, " \t\r\n/") {
		return a.tr("val.host_invalid")
	}
	// Accept valid IPv4 or IPv6 literal (with or without brackets).
	unbracketed := strings.TrimSuffix(strings.TrimPrefix(s, "["), "]")
	if _, err := netip.ParseAddr(unbracketed); err == nil {
		return ""
	}
	// Reject malformed dotted-numeric strings like "127.0.0.1123123" or "10.0.0.999"
	// that clearly look like mistyped IPv4 addresses rather than real domain names.
	if isNumericAndDots(s) {
		return a.tr("val.host_invalid")
	}
	if !isValidHostname(s) {
		return a.tr("val.host_invalid")
	}
	return ""
}

// tryAutoSplitHostPort detects when a user pastes "host:port" or "[::1]:port" into
// the Remote Host input and neatly splits it into (host, port, true).
func tryAutoSplitHostPort(raw string) (host, port string, ok bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", "", false
	}
	// Avoid splitting bare IPv6 addresses like "::1" or "fe80::1".
	if strings.Count(s, ":") > 1 && !strings.HasPrefix(s, "[") {
		return "", "", false
	}
	h, p, err := net.SplitHostPort(s)
	if err != nil || h == "" || p == "" {
		return "", "", false
	}
	for _, ch := range p {
		if ch < '0' || ch > '9' {
			return "", "", false
		}
	}
	return h, p, true
}

func (a *App) validateRuleName(name string) string {
	if utf8.RuneCountInString(strings.TrimSpace(name)) > 40 {
		return a.tr("val.rule_name_long")
	}
	return ""
}

func (a *App) validatePairingInput(snap model.Snapshot, raw, editGWID string) (protocol.PairingInfo, string) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return protocol.PairingInfo{}, a.tr("val.uri_req")
	}
	if !strings.HasPrefix(s, "hg://wss/") {
		return protocol.PairingInfo{}, a.tr("val.uri_prefix")
	}
	info, err := protocol.ParsePairingURI(s)
	if err != nil {
		msg := err.Error()
		if strings.Contains(msg, "endpoint") {
			return protocol.PairingInfo{}, a.tr("val.uri_endpoint")
		}
		return protocol.PairingInfo{}, a.tr("val.uri_incomplete")
	}
	for _, gw := range snap.Config.Gateways {
		if gw.ID != editGWID && strings.EqualFold(gw.Endpoint, info.Endpoint) && gw.Path == info.Path {
			return protocol.PairingInfo{}, a.tr("val.gw_dup")
		}
	}
	return info, ""
}

func isBindPermissionError(raw string) bool {
	s := strings.ToLower(strings.TrimSpace(raw))
	return strings.Contains(s, "permission denied") ||
		strings.Contains(s, "access is denied") ||
		strings.Contains(s, "access permissions") ||
		strings.Contains(s, "forbidden")
}

// friendlyNetError translates raw Go / OS network errors into concise localized text
// so internal error strings never leak into user-facing UI surfaces.
func (a *App) friendlyNetError(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return ""
	}
	switch {
	case strings.Contains(s, "fingerprint mismatch") || strings.Contains(s, "bad certificate"):
		return a.tr("err.cert_mismatch")
	case strings.Contains(s, "404") || strings.Contains(s, "status 401") || strings.Contains(s, "status 403"):
		return a.tr("err.auth_rejected")
	case strings.Contains(s, "allow-cidr") || strings.Contains(s, "denied by"):
		return a.tr("err.acl_denied")
	case isBindPermissionError(s):
		return a.tr("err.port_bind_denied")
	case strings.Contains(s, "address already in use") || strings.Contains(s, "only one usage of each socket") || strings.Contains(s, "listen tcp") || strings.Contains(s, "listen udp"):
		return a.tr("err.port_bind_busy")
	case strings.Contains(s, "refused"):
		return a.tr("err.conn_refused")
	case strings.Contains(s, "timeout") || strings.Contains(s, "deadline exceeded"):
		return a.tr("err.conn_timeout")
	case strings.Contains(s, "no such host") || strings.Contains(s, "lookup"):
		return a.tr("err.host_not_found")
	default:
		return a.tr("err.net_unreachable")
	}
}

func isNumericAndDots(s string) bool {
	hasDot := false
	for _, ch := range s {
		if ch == '.' {
			hasDot = true
			continue
		}
		if ch < '0' || ch > '9' {
			return false
		}
	}
	return hasDot
}

func isValidHostname(s string) bool {
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	s = strings.TrimSuffix(s, ".")
	labels := strings.Split(s, ".")
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 {
			return false
		}
		if lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
			return false
		}
		for i := 0; i < len(lbl); i++ {
			c := lbl[i]
			ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_'
			if !ok {
				return false
			}
		}
	}
	return true
}

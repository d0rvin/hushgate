package tunnel

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
)

// CIDRAllowlist restricts outbound target connections to configured IP prefixes.
// An empty allowlist allows all targets.
type CIDRAllowlist struct {
	prefixes []netip.Prefix
}

// ParseCIDRAllowlist parses a comma-separated list of CIDRs (e.g. "10.0.0.0/8,172.16.0.0/12").
func ParseCIDRAllowlist(raw string) (*CIDRAllowlist, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return &CIDRAllowlist{}, nil
	}
	parts := strings.Split(raw, ",")
	prefixes := make([]netip.Prefix, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			return nil, fmt.Errorf("invalid empty CIDR entry in %q", raw)
		}
		pfx, err := netip.ParsePrefix(p)
		if err != nil {
			return nil, fmt.Errorf("invalid CIDR %q: %w", p, err)
		}
		prefixes = append(prefixes, pfx.Masked())
	}
	if len(prefixes) == 0 {
		return nil, fmt.Errorf("allowlist %q contains no valid CIDRs", raw)
	}
	return &CIDRAllowlist{prefixes: prefixes}, nil
}

func (a *CIDRAllowlist) Empty() bool {
	return a == nil || len(a.prefixes) == 0
}

func (a *CIDRAllowlist) AllowAddr(addr netip.Addr) bool {
	if a.Empty() {
		return true
	}
	// Strip IPv4-in-IPv6 mapping and IPv6 zone for prefix matching (netip.Prefix.Contains
	// always returns false when a zone is present), while callers retain the original zone.
	addr = addr.Unmap().WithZone("")
	for _, p := range a.prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// ResolveAllAndCheck resolves host:port into all permitted IPv4/IPv6 addresses verified
// against the allowlist. Returning concrete resolved IPs prevents DNS-rebinding bypass
// between check and dial, while allowing callers to perform dual-stack IPv4/IPv6 fallback.
func (a *CIDRAllowlist) ResolveAllAndCheck(ctx context.Context, network, target string) (addrs []netip.Addr, port int, denied bool, err error) {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return nil, 0, false, fmt.Errorf("invalid target %q: %w", target, err)
	}
	port, err = net.DefaultResolver.LookupPort(ctx, network, portStr)
	if err != nil {
		return nil, 0, false, fmt.Errorf("invalid port %q: %w", portStr, err)
	}

	// Literal IP fast path (avoids DNS lookup; supports IPv4, IPv6, and IPv6 zones).
	if ip, parseErr := netip.ParseAddr(host); parseErr == nil {
		ip = ip.Unmap()
		if !a.AllowAddr(ip) {
			return nil, 0, true, fmt.Errorf("target IP %s denied by --allow-cidr", ip)
		}
		return []netip.Addr{ip}, port, false, nil
	}

	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, 0, false, fmt.Errorf("resolve %q: %w", host, err)
	}
	if len(ips) == 0 {
		return nil, 0, false, fmt.Errorf("no IP addresses resolved for %q", host)
	}

	allowed := make([]netip.Addr, 0, len(ips))
	seen := make(map[netip.Addr]struct{}, len(ips))
	for _, raw := range ips {
		ip := raw.Unmap()
		if _, dup := seen[ip]; dup {
			continue
		}
		if a.AllowAddr(ip) {
			seen[ip] = struct{}{}
			allowed = append(allowed, ip)
		}
	}
	if len(allowed) == 0 {
		return nil, 0, true, fmt.Errorf("all resolved IPs for %q denied by --allow-cidr", host)
	}
	return allowed, port, false, nil
}

// ResolveAndCheck resolves host:port and returns the first permitted IPv4/IPv6 target.
func (a *CIDRAllowlist) ResolveAndCheck(ctx context.Context, network, target string) (resolvedHostPort string, udpAddr *net.UDPAddr, denied bool, err error) {
	addrs, port, denied, err := a.ResolveAllAndCheck(ctx, network, target)
	if err != nil {
		return "", nil, denied, err
	}
	chosen := addrs[0]
	hp := net.JoinHostPort(chosen.String(), fmt.Sprintf("%d", port))
	if network == "udp" {
		return hp, udpAddrFromNetip(chosen, port), false, nil
	}
	return hp, nil, false, nil
}

func udpAddrFromNetip(ip netip.Addr, port int) *net.UDPAddr {
	ip = ip.Unmap()
	return &net.UDPAddr{
		IP:   ip.AsSlice(),
		Port: port,
		Zone: ip.Zone(),
	}
}

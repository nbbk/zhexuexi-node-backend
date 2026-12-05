package main

// IPv6 reporting (agent 0.1.16, goal-9 item ③, scheme A): the agent
// reports its own global unicast IPv6 address in the 60 s traffic
// report (health.ipv6) so the panel knows the address to put in v6
// subscription links. Detection is a fresh interface enumeration
// on every report — cheap (a few syscalls) and always current when
// an address is added or removed. A node without IPv6 reports
// nothing: the field is omitempty and is simply absent.
//
// "Global" means a routable public address: loopback, link-local,
// multicast, unique-local (fc00::/7) and documentation
// (2001:db8::/32) addresses are never reported. When several
// global addresses exist the choice is deterministic (lowest
// string sort), so the reported address does not flap between
// reports.

import (
	"net"
	"sort"
	"strings"
)

// isNonRoutableIPv6 reports whether ip is an IPv6 address that must
// never be reported as the node's public address.
func isNonRoutableIPv6(ip net.IP) bool {
	if ip == nil || ip.To4() != nil {
		return true
	}
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsMulticast() {
		return true
	}
	// Unique-local fc00::/7 (fc00::/8 + fd00::/8).
	if len(ip) >= 2 && ip[0] == 0xfc || len(ip) >= 2 && ip[0] == 0xfd {
		return true
	}
	// Documentation 2001:db8::/32.
	if len(ip) >= 4 && ip[0] == 0x20 && ip[1] == 0x01 && ip[2] == 0x0d && ip[3] == 0xb8 {
		return true
	}
	return false
}

// pickGlobalIPv6 returns the first global unicast IPv6 address in
// addrs (deterministic: lowest string sort), or "" when there is
// none. addrs are net.Addr values from Interface.Addrs()
// (*net.IPNet / *net.IPAddr).
func pickGlobalIPv6(addrs []net.Addr) string {
	var candidates []string
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		default:
			s := a.String()
			if i := strings.Index(s, "/"); i >= 0 {
				s = s[:i]
			}
			ip = net.ParseIP(s)
		}
		if ip == nil {
			continue
		}
		ip = ip.To16()
		if ip == nil || ip.To4() != nil {
			continue
		}
		if !ip.IsGlobalUnicast() || isNonRoutableIPv6(ip) {
			continue
		}
		candidates = append(candidates, ip.String())
	}
	if len(candidates) == 0 {
		return ""
	}
	sort.Strings(candidates)
	return candidates[0]
}

// detectGlobalIPv6 enumerates the up, non-loopback interfaces and
// returns the node's global unicast IPv6 address, or "" when the
// node has none.
func detectGlobalIPv6() string {
	ifs, err := net.Interfaces()
	if err != nil {
		return ""
	}
	var addrs []net.Addr
	for _, ifi := range ifs {
		if ifi.Flags&net.FlagUp == 0 || ifi.Flags&net.FlagLoopback != 0 {
			continue
		}
		as, err := ifi.Addrs()
		if err != nil {
			continue
		}
		addrs = append(addrs, as...)
	}
	return pickGlobalIPv6(addrs)
}

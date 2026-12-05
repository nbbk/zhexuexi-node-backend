package main

// Tests for IPv6 detection (agent 0.1.16, goal-9 item ③): the
// reported address must be a routable global unicast address, and
// a node without one reports nothing.

import (
	"net"
	"testing"
)

func ipNet016(s string) *net.IPNet {
	return &net.IPNet{IP: net.ParseIP(s), Mask: net.CIDRMask(64, 128)}
}

func TestPickGlobalIPv6_016(t *testing.T) {
	// Mixed bag: the global address wins over loopback,
	// link-local, ULA and documentation addresses.
	got := pickGlobalIPv6([]net.Addr{
		ipNet016("::1"),
		ipNet016("fe80::1"),
		ipNet016("fd00::1"),
		ipNet016("2001:db8::1"),
		&net.IPAddr{IP: net.ParseIP("2602:f988:211:4ad::766")},
		ipNet016("10.0.0.1"),
		ipNet016("192.168.1.1"),
	})
	if got != "2602:f988:211:4ad::766" {
		t.Errorf("pickGlobalIPv6 mixed = %q, want 2602:f988:211:4ad::766", got)
	}
	// No global address: empty, never fabricated.
	got = pickGlobalIPv6([]net.Addr{
		ipNet016("::1"),
		ipNet016("fe80::abcd"),
		ipNet016("fc00::1"),
		ipNet016("2001:db8::99"),
		ipNet016("10.0.0.1"),
	})
	if got != "" {
		t.Errorf("pickGlobalIPv6 no-global = %q, want empty", got)
	}
	// Empty input: empty.
	if got := pickGlobalIPv6(nil); got != "" {
		t.Errorf("pickGlobalIPv6 nil = %q, want empty", got)
	}
	// Several globals: deterministic, lowest string first.
	got = pickGlobalIPv6([]net.Addr{
		ipNet016("2602:f988:211:4ad::766"),
		ipNet016("2602:f7a3:0:900::a"),
		ipNet016("2001:4860:4860::8888"),
	})
	if got != "2001:4860:4860::8888" {
		t.Errorf("pickGlobalIPv6 multi = %q, want 2001:4860:4860::8888", got)
	}
	// Same address twice (two interfaces): still that address.
	got = pickGlobalIPv6([]net.Addr{
		ipNet016("2602:f988:211:4ad::766"),
		&net.IPAddr{IP: net.ParseIP("2602:f988:211:4ad::766")},
	})
	if got != "2602:f988:211:4ad::766" {
		t.Errorf("pickGlobalIPv6 dup = %q, want 2602:f988:211:4ad::766", got)
	}
	// Multicast is never reported.
	got = pickGlobalIPv6([]net.Addr{ipNet016("ff02::1"), ipNet016("2602:f7a3:0:900::a")})
	if got != "2602:f7a3:0:900::a" {
		t.Errorf("pickGlobalIPv6 multicast mix = %q, want 2602:f7a3:0:900::a", got)
	}
}

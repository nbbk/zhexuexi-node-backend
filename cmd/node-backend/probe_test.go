package main

import (
	"net"
	"testing"
)

// --- Upstream capability probe (agent 0.1.18) ---
//
// The probe runs against the fake SOCKS upstream (fake_socks_test.go),
// never against the real upstream (154.21.203.48:59475). Test-only
// credentials live only in this file.

func TestProbeUpstream(t *testing.T) {
	// Full capability: IPv6 CONNECT + TLS handshake ok, UDP
	// ASSOCIATE + echo ok.
	full := startFakeSocks(t, fakeSocksConfig{allowIPv6: true, udpEcho: true, tlsResponder: true})
	up := &configUpstream{Host: "127.0.0.1", Port: full.Port()}
	cap := probeUpstream(up)
	if !cap.IPv6 || !cap.UDP {
		t.Errorf("full upstream: cap = %+v, want ipv6+udp true", cap)
	}
	if cap.Host != "127.0.0.1" || cap.Port != full.Port() {
		t.Errorf("cap identity = %+v, want host 127.0.0.1 port %d", cap, full.Port())
	}

	// IPv6 refused (the real upstream's behaviour): ipv6 false, udp true.
	noV6 := startFakeSocks(t, fakeSocksConfig{allowIPv6: false, udpEcho: true})
	cap = probeUpstream(&configUpstream{Host: "127.0.0.1", Port: noV6.Port()})
	if cap.IPv6 {
		t.Errorf("no-v6 upstream: ipv6 = true, want false")
	}
	if !cap.UDP {
		t.Errorf("no-v6 upstream: udp = false, want true")
	}

	// CONNECT succeeds but the first bytes are reset (the real
	// upstream since 2026-12-10): ipv6 false, udp true. A
	// CONNECT-only probe would wrongly report ipv6 true here.
	resetV6 := startFakeSocks(t, fakeSocksConfig{allowIPv6: true, udpEcho: true, resetOnData: true})
	cap = probeUpstream(&configUpstream{Host: "127.0.0.1", Port: resetV6.Port()})
	if cap.IPv6 {
		t.Errorf("reset-on-data upstream: ipv6 = true, want false (CONNECT ok, data reset)")
	}
	if !cap.UDP {
		t.Errorf("reset-on-data upstream: udp = false, want true")
	}

	// CONNECT succeeds but nothing ever answers data (silent
	// drop): ipv6 false. Locks in the data-plane requirement —
	// a CONNECT success alone must never report ipv6 true.
	silentV6 := startFakeSocks(t, fakeSocksConfig{allowIPv6: true, udpEcho: true})
	cap = probeUpstream(&configUpstream{Host: "127.0.0.1", Port: silentV6.Port()})
	if cap.IPv6 {
		t.Errorf("silent upstream: ipv6 = true, want false (CONNECT ok, no data reply)")
	}
	if !cap.UDP {
		t.Errorf("silent upstream: udp = false, want true")
	}

	// ASSOCIATE refused (upstream has no UDP): udp false.
	noUDP := startFakeSocks(t, fakeSocksConfig{allowIPv6: true, udpEcho: true, refuseAssociate: true, tlsResponder: true})
	cap = probeUpstream(&configUpstream{Host: "127.0.0.1", Port: noUDP.Port()})
	if cap.UDP {
		t.Errorf("refuse-associate upstream: udp = true, want false")
	}
	if !cap.IPv6 {
		t.Errorf("refuse-associate upstream: ipv6 = false, want true")
	}

	// UDP ASSOCIATE ok but no reply (datagrams dropped): udp false.
	deadUDP := startFakeSocks(t, fakeSocksConfig{allowIPv6: true, udpEcho: false, tlsResponder: true})
	cap = probeUpstream(&configUpstream{Host: "127.0.0.1", Port: deadUDP.Port()})
	if cap.UDP {
		t.Errorf("dead-udp upstream: udp = true, want false")
	}

	// Relay address 0.0.0.0: the probe rewrites it to the
	// upstream Host (127.0.0.1 here) and the round trip works.
	zeroRelay := startFakeSocks(t, fakeSocksConfig{
		allowIPv6: true, udpEcho: true, relayAddr: net.ParseIP("0.0.0.0"), tlsResponder: true,
	})
	cap = probeUpstream(&configUpstream{Host: "127.0.0.1", Port: zeroRelay.Port()})
	if !cap.UDP {
		t.Errorf("0.0.0.0-relay upstream: udp = false, want true (rewritten to Host)")
	}

	// Auth: right credentials probe fine, wrong ones fail both.
	authed := startFakeSocks(t, fakeSocksConfig{
		username: "test-user", password: "test-pass",
		allowIPv6: true, udpEcho: true, tlsResponder: true,
	})
	cap = probeUpstream(&configUpstream{Host: "127.0.0.1", Port: authed.Port(), Username: "test-user", Password: "test-pass"})
	if !cap.IPv6 || !cap.UDP {
		t.Errorf("authed upstream (good creds): cap = %+v, want both true", cap)
	}
	cap = probeUpstream(&configUpstream{Host: "127.0.0.1", Port: authed.Port(), Username: "test-user", Password: "wrong-pass"})
	if cap.IPv6 || cap.UDP {
		t.Errorf("authed upstream (bad creds): cap = %+v, want both false", cap)
	}

	// Dead upstream (nothing listening): both false, fast.
	cap = probeUpstream(&configUpstream{Host: "127.0.0.1", Port: 1})
	if cap.IPv6 || cap.UDP {
		t.Errorf("dead upstream: cap = %+v, want both false", cap)
	}

	// Invalid config (bad port): both false, no dial attempted.
	cap = probeUpstream(&configUpstream{Host: "127.0.0.1", Port: 0})
	if cap.IPv6 || cap.UDP {
		t.Errorf("invalid upstream: cap = %+v, want both false", cap)
	}
}

func TestRewriteRelayAddr(t *testing.T) {
	host := "203.0.113.7"
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"loopback", "127.0.0.1", "203.0.113.7"},
		{"loopback 127.0.0.2", "127.0.0.2", "203.0.113.7"},
		{"unspecified v4", "0.0.0.0", "203.0.113.7"},
		{"unspecified v6", "::", "203.0.113.7"},
		{"loopback v6", "::1", "203.0.113.7"},
		{"private 10/8", "10.0.0.5", "203.0.113.7"},
		{"private 192.168/16", "192.168.1.1", "203.0.113.7"},
		{"private ULA", "fd00::1", "203.0.113.7"},
		{"public passes through", "203.0.113.99", "203.0.113.99"},
		{"public v6 passes through", "2606:4700:4700::1111", "2606:4700:4700::1111"},
	}
	for _, c := range cases {
		got, err := rewriteRelayAddr(net.ParseIP(c.in), host)
		if err != nil {
			t.Errorf("%s: rewrite error: %v", c.name, err)
			continue
		}
		if got.String() != c.want {
			t.Errorf("%s: rewrite(%s) = %s, want %s", c.name, c.in, got, c.want)
		}
	}
	// Empty host: error, so the caller fails the ASSOCIATE
	// closed instead of handing the core an unusable address.
	// (A hostname that does not resolve errors the same way;
	// this sandbox's resolver answers even for .invalid names,
	// so that case cannot be built here.)
	if _, err := rewriteRelayAddr(net.ParseIP("127.0.0.1"), ""); err == nil {
		t.Errorf("empty host: no error, want an error")
	}
	// Host is an IP literal: used as-is, no resolution.
	got, err := rewriteRelayAddr(net.ParseIP("127.0.0.1"), "198.51.100.9")
	if err != nil || got.String() != "198.51.100.9" {
		t.Errorf("IP-literal host: got %v err %v, want 198.51.100.9", got, err)
	}
}

func TestBuildDNSQuery(t *testing.T) {
	q := buildDNSQuery()
	if len(q) < 12+1+11+4 {
		t.Fatalf("query too short: %d bytes", len(q))
	}
	if q[0] != 0x12 || q[1] != 0x34 || q[2] != 0x01 || q[3] != 0x00 {
		t.Errorf("query header = %x, want 1234 0100 ...", q[:4])
	}
	if q[4] != 0x00 || q[5] != 0x01 {
		t.Errorf("query QDCOUNT = %x %x, want 0001", q[4], q[5])
	}
}

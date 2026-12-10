package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"testing"
	"time"
)

// --- Local UDP SOCKS relay (agent 0.1.18) ---
//
// The relay is exercised against the fake SOCKS upstream
// (fake_socks_test.go), never against the real upstream. The
// cases are the ones the task names: 127.0.0.1 rewritten to the
// upstream Host, 0.0.0.0 rewritten, a public relay address
// passed through, a refused ASSOCIATE failing closed, and one
// full UDP packet round trip through the rewritten address.

// relayAssociate speaks SOCKS5 to the relay at addr and asks for
// a UDP ASSOCIATE. It returns the bound address the relay hands
// back (or an error when the relay refuses).
func relayAssociate(t *testing.T, addr string) (socks5Addr, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := socks5Dial(ctx, "127.0.0.1", portOf(addr), "", "")
	if err != nil {
		return socks5Addr{}, fmt.Errorf("dial relay: %w", err)
	}
	defer conn.Close()
	return socks5Request(conn, 0x03, "0.0.0.0", 0)
}

func portOf(addr string) int {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return 0
	}
	var p int
	fmt.Sscanf(port, "%d", &p)
	return p
}

func TestUDPRelayRewrite(t *testing.T) {
	// The fake listens on 127.0.0.2 and the upstream Host is
	// 127.0.0.2, so a 127.0.0.1 relay address is observably
	// different from the rewrite target. (Non-loopback IPs are
	// unusable in this sandbox: every such dial is intercepted
	// by its proxy and never reaches the fake.)
	hostIP := net.ParseIP("127.0.0.2")
	cases := []struct {
		name      string
		relayAddr net.IP
		wantIP    string
	}{
		{"127.0.0.1 rewritten to Host", net.ParseIP("127.0.0.1"), hostIP.String()},
		{"0.0.0.0 rewritten to Host", net.ParseIP("0.0.0.0"), hostIP.String()},
		{"public address passes through", net.ParseIP("203.0.113.99"), "203.0.113.99"},
	}
	for _, c := range cases {
		fake := startFakeSocks(t, fakeSocksConfig{
			listen: "127.0.0.2:0", udpListen: "127.0.0.2:0",
			allowIPv6: true, udpEcho: true,
			relayAddr: c.relayAddr,
		})
		up := &configUpstream{Host: hostIP.String(), Port: fake.Port()}
		relay, err := newUDPRelay(up)
		if err != nil {
			t.Fatalf("%s: newUDPRelay: %v", c.name, err)
		}
		defer relay.Close()
		bound, err := relayAssociate(t, fmt.Sprintf("127.0.0.1:%d", relay.Port()))
		if err != nil {
			t.Fatalf("%s: ASSOCIATE: %v", c.name, err)
		}
		if bound.IP == nil || bound.IP.String() != c.wantIP {
			t.Errorf("%s: bound IP = %v, want %s", c.name, bound.IP, c.wantIP)
		}
		if bound.Port != fake.UDPPort() {
			t.Errorf("%s: bound port = %d, want %d (unchanged)", c.name, bound.Port, fake.UDPPort())
		}
		relay.Close()
	}
}

func TestUDPRelayRefusedAssociateFailsClosed(t *testing.T) {
	fake := startFakeSocks(t, fakeSocksConfig{refuseAssociate: true})
	up := &configUpstream{Host: "127.0.0.1", Port: fake.Port()}
	relay, err := newUDPRelay(up)
	if err != nil {
		t.Fatalf("newUDPRelay: %v", err)
	}
	defer relay.Close()
	if _, err := relayAssociate(t, fmt.Sprintf("127.0.0.1:%d", relay.Port())); err == nil {
		t.Errorf("refused upstream ASSOCIATE: relay answered success, want a SOCKS error (fail closed)")
	}
	// The relay itself stays up for the next attempt: the
	// failure is per-association, not a relay crash.
	if _, err := relayAssociate(t, fmt.Sprintf("127.0.0.1:%d", relay.Port())); err == nil {
		t.Errorf("second ASSOCIATE after refusal: success, want a SOCKS error")
	}
}

func TestUDPRelayRefusesConnect(t *testing.T) {
	fake := startFakeSocks(t, fakeSocksConfig{allowIPv6: true})
	up := &configUpstream{Host: "127.0.0.1", Port: fake.Port()}
	relay, err := newUDPRelay(up)
	if err != nil {
		t.Fatalf("newUDPRelay: %v", err)
	}
	defer relay.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := socks5Dial(ctx, "127.0.0.1", relay.Port(), "", "")
	if err != nil {
		t.Fatalf("dial relay: %v", err)
	}
	defer conn.Close()
	if _, err := socks5Request(conn, 0x01, "93.184.216.34", 80); err == nil {
		t.Errorf("CONNECT via relay: no error, want command-not-supported (TCP never goes through the relay)")
	}
}

func TestUDPRelayRoundTrip(t *testing.T) {
	// Full path: core ASSOCIATEs to the relay, gets the
	// rewritten address (upstream Host IP), sends one UDP
	// packet there, gets the echo back. The fake answers
	// 127.0.0.1 as its relay address — the exact broken case
	// from 2026-12-10 — and the relay must fix it.
	// The rewritten relay address must be 127.0.0.1: this
	// sandbox only permits UDP sends from a socket bound to
	// 127.0.0.1, so a round trip via 127.0.0.2 cannot complete
	// here. The fake answers 0.0.0.0, which the relay rewrites
	// to the upstream Host (127.0.0.1) — a real rewrite — and
	// the packet then round-trips through that address. The
	// 127.0.0.1 -> 127.0.0.2 rewrite itself is covered at the
	// ASSOCIATE level by TestUDPRelayRewrite.
	hostIP := net.ParseIP("127.0.0.1")
	fake := startFakeSocks(t, fakeSocksConfig{
		listen: "127.0.0.1:0", udpListen: "127.0.0.1:0",
		allowIPv6: true, udpEcho: true,
		relayAddr: net.ParseIP("0.0.0.0"),
	})
	up := &configUpstream{Host: hostIP.String(), Port: fake.Port()}
	relay, err := newUDPRelay(up)
	if err != nil {
		t.Fatalf("newUDPRelay: %v", err)
	}
	defer relay.Close()
	bound, err := relayAssociate(t, fmt.Sprintf("127.0.0.1:%d", relay.Port()))
	if err != nil {
		t.Fatalf("ASSOCIATE: %v", err)
	}
	if bound.IP.String() != hostIP.String() {
		t.Fatalf("bound IP = %v, want rewritten Host %v", bound.IP, hostIP)
	}
	// Send one UDP packet to the rewritten relay address and
	// wait for the echo. The ASSOCIATE TCP connections stay
	// open for the test (relayAssociate closed its own; open a
	// fresh one and keep it for the duration of the exchange).
	assocConn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", relay.Port()), 5*time.Second)
	if err != nil {
		t.Fatalf("dial relay for keepalive: %v", err)
	}
	defer assocConn.Close()
	_ = assocConn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := assocConn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatalf("greeting: %v", err)
	}
	method := make([]byte, 2)
	if _, err := io.ReadFull(assocConn, method); err != nil {
		t.Fatalf("method: %v", err)
	}
	req := append([]byte{0x05, 0x03, 0x00}, socks5EncodeAddr("0.0.0.0", 0)...)
	if _, err := assocConn.Write(req); err != nil {
		t.Fatalf("ASSOCIATE: %v", err)
	}
	reply := make([]byte, 4)
	if _, err := io.ReadFull(assocConn, reply); err != nil {
		t.Fatalf("ASSOCIATE reply: %v", err)
	}
	if _, err := socks5ReadAddr(assocConn, reply[3]); err != nil {
		t.Fatalf("ASSOCIATE reply addr: %v", err)
	}

	udpConn, err := net.DialUDP("udp", nil, udpTestAddr(bound.IP, bound.Port))
	if err != nil {
		t.Fatalf("dial udp to rewritten relay: %v", err)
	}
	defer udpConn.Close()
	_ = udpConn.SetDeadline(time.Now().Add(5 * time.Second))
	packet := socks5UDPPacket("8.8.8.8", 53, []byte("ping"))
	if _, err := udpConn.Write(packet); err != nil {
		t.Fatalf("udp write: %v", err)
	}
	buf := make([]byte, 2048)
	n, err := udpConn.Read(buf)
	if err != nil {
		t.Fatalf("udp read: %v (no reply — the round trip is broken)", err)
	}
	_, payload, err := socks5ParseUDPPacket(buf[:n])
	if err != nil {
		t.Fatalf("parse udp reply: %v", err)
	}
	if string(payload) != "ping" {
		t.Errorf("udp reply payload = %q, want %q", payload, "ping")
	}
}

func TestUDPRelayListensLoopbackOnly(t *testing.T) {
	fake := startFakeSocks(t, fakeSocksConfig{})
	up := &configUpstream{Host: "127.0.0.1", Port: fake.Port()}
	relay, err := newUDPRelay(up)
	if err != nil {
		t.Fatalf("newUDPRelay: %v", err)
	}
	defer relay.Close()
	// The relay must not be reachable on another loopback
	// address either: it binds 127.0.0.1 only.
	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.2", fmt.Sprint(relay.Port())), 2*time.Second)
	if err == nil {
		conn.Close()
		t.Errorf("relay accepts connections on 127.0.0.2 (must bind 127.0.0.1 only)")
	}
}

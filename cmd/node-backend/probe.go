// Upstream capability probe (agent 0.1.18).
//
// Runs inside the existing 60 s health-check tick (traffic
// reporter), once per distinct upstream per round, two short
// connections each — no new timers, no new polling, no resident
// load. Results feed the report-top-level upstream_caps (see
// egress.go) and the auto egress mode: an upstream only gets
// IPv6 traffic when the probe has actually seen it serve IPv6.
//
//   - IPv6: TCP CONNECT through the upstream SOCKS5 to a known
//     IPv6 literal (Cloudflare DNS), then a TLS handshake with
//     it. A CONNECT success alone does not prove the path —
//     the real upstream accepts the CONNECT and resets on the
//     first bytes (2026-12-10), so only a completed handshake
//     proves the v6 data plane. Any failure (dial, auth,
//     CONNECT refused, reset, handshake failure, timeout) = no IPv6.
//   - UDP: UDP ASSOCIATE to the upstream, then one DNS query
//     (to 8.8.8.8:53) sent through the relay address the upstream
//     returns — after the same rewrite the UDP relay applies
//     (rewriteRelayAddr: loopback/unspecified/private relay
//     addresses become the upstream's public IP). Any reply =
//     UDP works. No reply, a refused ASSOCIATE, or an
//     un-rewritable relay address = no UDP.
// A probe never logs or stores credentials; the fake upstream in
// probe_test.go uses test-only credentials that never leave the
// test process.

package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"time"
)

// probeIPv6Target is the IPv6 destination the v6 probe CONNECTs
// to through the upstream (Cloudflare DNS, IPv6 literal — the
// probe needs a target that is only reachable over IPv6) and
// then completes a TLS handshake with. The probe never contacts
// it directly, only via the upstream.
const probeIPv6Target = "2606:4700:4700::1111"

// probeIPv6Port is the CONNECT port for the v6 probe.
const probeIPv6Port = 443

// probeDNSTarget is the destination of the UDP probe's test
// packet: a DNS query to a public resolver over UDP. Any reply
// proves the UDP path works end to end.
const probeDNSTarget = "8.8.8.8"

// probeDNSPort is the UDP port of the probe's DNS query.
const probeDNSPort = 53

// probeTimeout bounds one probe step (TCP dial/handshake,
// CONNECT, ASSOCIATE, one UDP round trip). Two steps per
// upstream, sequential, inside the 60 s tick — a dead upstream
// costs at most ~6 s and never stalls the report.
const probeTimeout = 3 * time.Second

// probeUpstream probes one upstream proxy's capabilities and
// returns its capability record. It never returns an error:
// every failure mode is reported as false, so a dead or
// half-broken upstream degrades to IPv4-only / no-UDP instead
// of failing the tick.
func probeUpstream(u *configUpstream) upstreamCap {
	cap := upstreamCap{Host: u.Host, Port: u.Port}
	if err := u.validate(); err != nil {
		return cap
	}
	cap.IPv6 = probeUpstreamIPv6(u)
	cap.UDP = probeUpstreamUDP(u)
	return cap
}

// probeUpstreamIPv6 reports whether the IPv6 data plane works
// through the upstream: TCP CONNECT to an IPv6 literal, then a
// completed TLS handshake with it. A CONNECT success alone is
// NOT enough — the real upstream accepts the CONNECT and then
// resets on the first bytes (2026-12-10, fake upstream's
// resetOnData case); only a completed handshake proves the
// path carries data. Any failure (dial, auth, CONNECT refused,
// reset, handshake failure, timeout) = no IPv6.
func probeUpstreamIPv6(u *configUpstream) bool {
	ctx, cancel := context.WithTimeout(context.Background(), probeTimeout)
	defer cancel()
	conn, err := socks5Dial(ctx, u.Host, u.Port, u.Username, u.Password)
	if err != nil {
		return false
	}
	defer conn.Close()
	if _, err := socks5Request(conn, 0x01, probeIPv6Target, probeIPv6Port); err != nil {
		return false
	}
	// Data-plane check: complete a TLS handshake with the target
	// (Cloudflare DNS over TLS, SNI one.one.one.one). The probe
	// only needs the handshake to complete — the certificate is
	// never validated (InsecureSkipVerify), so a cert problem
	// cannot masquerade as a broken v6 path. The handshake runs
	// under the same probeTimeout context.
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	tlsConn := tls.Client(conn, &tls.Config{
		ServerName:         "one.one.one.one",
		InsecureSkipVerify: true,
	})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return false
	}
	_ = tlsConn.Close()
	return true
}

// probeUpstreamUDP reports whether a UDP round trip works
// through the upstream: ASSOCIATE, then one DNS query sent to
// the (rewritten) relay address, waiting for any reply.
func probeUpstreamUDP(u *configUpstream) bool {
	ctx, cancel := context.WithTimeout(context.Background(), probeTimeout)
	defer cancel()
	conn, err := socks5Dial(ctx, u.Host, u.Port, u.Username, u.Password)
	if err != nil {
		return false
	}
	defer conn.Close()
	bound, err := socks5Request(conn, 0x03, "0.0.0.0", 0)
	if err != nil {
		return false
	}
	relayIP, err := probeRelayIP(bound, u.Host)
	if err != nil {
		return false
	}
	udpConn, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: relayIP, Port: bound.Port})
	if err != nil {
		return false
	}
	defer udpConn.Close()
	_ = udpConn.SetDeadline(time.Now().Add(probeTimeout))
	packet := socks5UDPPacket(probeDNSTarget, probeDNSPort, buildDNSQuery())
	if _, err := udpConn.Write(packet); err != nil {
		return false
	}
	buf := make([]byte, 2048)
	n, err := udpConn.Read(buf)
	if err != nil || n == 0 {
		return false
	}
	// Any reply proves the path; the payload is not parsed (the
	// upstream relay may rewrite or truncate it — a reply at all
	// is the signal).
	return true
}

// probeRelayIP resolves a UDP ASSOCIATE reply's bound address to
// the IP the UDP test packet must be sent to: a domain is
// resolved, then the same rewrite as the UDP relay is applied
// (loopback/unspecified/private -> upstream public IP).
func probeRelayIP(bound socks5Addr, upstreamHost string) (net.IP, error) {
	if bound.Domain != "" {
		addrs, err := net.DefaultResolver.LookupIP(context.Background(), "ip", bound.Domain)
		if err != nil || len(addrs) == 0 {
			return nil, fmt.Errorf("resolve relay domain %q: %w", bound.Domain, err)
		}
		for _, a := range addrs {
			if a.To4() != nil {
				return rewriteRelayAddr(a, upstreamHost)
			}
		}
		return rewriteRelayAddr(addrs[0], upstreamHost)
	}
	if bound.IP == nil {
		return nil, fmt.Errorf("empty relay address in ASSOCIATE reply")
	}
	return rewriteRelayAddr(bound.IP, upstreamHost)
}

// buildDNSQuery builds a minimal DNS query (one question,
// example.com A, RD set). The response is never parsed — the
// probe only needs a well-formed query that a resolver answers.
func buildDNSQuery() []byte {
	q := []byte{
		0x12, 0x34, // ID
		0x01, 0x00, // flags: RD
		0x00, 0x01, // QDCOUNT = 1
		0x00, 0x00, // ANCOUNT = 0
		0x00, 0x00, // NSCOUNT = 0
		0x00, 0x00, // ARCOUNT = 0
	}
	// QNAME: example.com
	q = append(q, 0x07)
	q = append(q, []byte("example")...)
	q = append(q, 0x03)
	q = append(q, []byte("com")...)
	q = append(q, 0x00)
	// QTYPE A (1), QCLASS IN (1)
	q = append(q, 0x00, 0x01, 0x00, 0x01)
	return q
}

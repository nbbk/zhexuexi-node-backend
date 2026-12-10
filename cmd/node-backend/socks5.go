// Minimal SOCKS5 client (agent 0.1.18) + relay-address rewrite.
//
// Shared by the upstream capability probe (probe.go) and the UDP
// relay (udprelay.go). Only what those two need is implemented:
// greeting + username/password auth (RFC 1929), CONNECT,
// UDP ASSOCIATE, and reply parsing. No server side lives here
// (the relay's server side is in udprelay.go).
//
// The rewrite is the fix for the 2026-12-10 finding: the x-ui
// self-built upstream answers UDP ASSOCIATE with a relay address
// of 127.0.0.1 (later 0.0.0.0), and neither Xray 26.11.9 nor
// sing-box 1.14.4 replaces a loopback/unspecified relay address
// with the proxy's public IP — so the core sends UDP to its own
// loopback and everything times out. rewriteRelayAddr replaces
// a loopback, unspecified, private or link-local relay address
// with the upstream's Host value (its public IP; a hostname is
// resolved first), port unchanged. A relay address that is
// already public passes through untouched. If the Host cannot be
// resolved to an IP the rewrite fails — the caller must fail the
// ASSOCIATE closed, never hand the core the unusable address.

package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

// socks5Timeout bounds one SOCKS5 handshake / request round trip.
// The probe and the relay both run on the 60 s cadence, so a
// single slow upstream must never stall the tick.
const socks5Timeout = 3 * time.Second

// socks5Dial opens a TCP connection to a SOCKS5 proxy and runs the
// greeting (+ username/password auth when credentials are set).
// The returned conn is ready for one request (CONNECT or UDP
// ASSOCIATE). The caller owns it.
func socks5Dial(ctx context.Context, host string, port int, username, password string) (net.Conn, error) {
	d := &net.Dialer{}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, fmt.Sprint(port)))
	if err != nil {
		return nil, fmt.Errorf("dial socks %s:%d: %w", host, port, err)
	}
	if err := conn.SetDeadline(time.Now().Add(socks5Timeout)); err != nil {
		conn.Close()
		return nil, err
	}
	methods := []byte{0x00}
	if username != "" {
		methods = []byte{0x00, 0x02}
	}
	greeting := append([]byte{0x05, byte(len(methods))}, methods...)
	if _, err := conn.Write(greeting); err != nil {
		conn.Close()
		return nil, fmt.Errorf("socks greeting: %w", err)
	}
	choice := make([]byte, 2)
	if _, err := io.ReadFull(conn, choice); err != nil {
		conn.Close()
		return nil, fmt.Errorf("socks method selection: %w", err)
	}
	if choice[0] != 0x05 {
		conn.Close()
		return nil, fmt.Errorf("socks method selection version %d, want 5", choice[0])
	}
	switch choice[1] {
	case 0x00: // no auth
		return conn, nil
	case 0x02: // username/password (RFC 1929)
		if username == "" {
			conn.Close()
			return nil, fmt.Errorf("socks proxy wants username/password auth, none configured")
		}
		auth := []byte{0x01, byte(len(username))}
		auth = append(auth, []byte(username)...)
		auth = append(auth, byte(len(password)))
		auth = append(auth, []byte(password)...)
		if _, err := conn.Write(auth); err != nil {
			conn.Close()
			return nil, fmt.Errorf("socks auth: %w", err)
		}
		resp := make([]byte, 2)
		if _, err := io.ReadFull(conn, resp); err != nil {
			conn.Close()
			return nil, fmt.Errorf("socks auth reply: %w", err)
		}
		if resp[0] != 0x01 || resp[1] != 0x00 {
			conn.Close()
			return nil, fmt.Errorf("socks auth rejected (status %d)", resp[1])
		}
		return conn, nil
	default:
		conn.Close()
		return nil, fmt.Errorf("socks proxy offers no acceptable auth method (0x%02x)", choice[1])
	}
}

// socks5Addr is a parsed SOCKS5 address (ATYP 0x01/0x03/0x04).
type socks5Addr struct {
	// IP is set for ATYP 0x01/0x04; Domain for ATYP 0x03.
	IP     net.IP
	Domain string
	Port   int
}

// socks5EncodeAddr encodes host:port as a SOCKS5 address field:
// an IP literal as ATYP 0x01/0x04, anything else as a domain
// (ATYP 0x03, the proxy resolves it — the DNS-passthrough rule
// from 0.1.10).
func socks5EncodeAddr(host string, port int) []byte {
	if ip := net.ParseIP(strings.TrimSpace(host)); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			out := []byte{0x01}
			return append(append(out, v4...), byte(port>>8), byte(port))
		}
		out := []byte{0x04}
		return append(append(out, ip.To16()...), byte(port>>8), byte(port))
	}
	out := []byte{0x03, byte(len(host))}
	out = append(out, []byte(host)...)
	return append(out, byte(port>>8), byte(port))
}

// socks5Request sends one SOCKS5 request (cmd 0x01 CONNECT or
// 0x03 UDP ASSOCIATE) for host:port and reads the reply. On
// success it returns the bound address; on a non-zero reply code
// it returns an error carrying the code.
func socks5Request(conn net.Conn, cmd byte, host string, port int) (socks5Addr, error) {
	req := []byte{0x05, cmd, 0x00}
	req = append(req, socks5EncodeAddr(host, port)...)
	if _, err := conn.Write(req); err != nil {
		return socks5Addr{}, fmt.Errorf("socks request: %w", err)
	}
	return socks5ReadReply(conn)
}

// socks5ReadReply reads one SOCKS5 reply and returns the bound
// address (REP 0x00) or an error with the reply code.
func socks5ReadReply(conn net.Conn) (socks5Addr, error) {
	head := make([]byte, 4)
	if _, err := io.ReadFull(conn, head); err != nil {
		return socks5Addr{}, fmt.Errorf("socks reply: %w", err)
	}
	if head[0] != 0x05 {
		return socks5Addr{}, fmt.Errorf("socks reply version %d, want 5", head[0])
	}
	if head[1] != 0x00 {
		return socks5Addr{}, fmt.Errorf("socks request failed (reply 0x%02x)", head[1])
	}
	addr, err := socks5ReadAddr(conn, head[3])
	if err != nil {
		return socks5Addr{}, fmt.Errorf("socks reply address: %w", err)
	}
	return addr, nil
}

// socks5ReadAddr reads one SOCKS5 address field of the given ATYP
// (the 4-byte reply/request header has already been consumed).
func socks5ReadAddr(r io.Reader, atyp byte) (socks5Addr, error) {
	switch atyp {
	case 0x01:
		buf := make([]byte, 4+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return socks5Addr{}, err
		}
		return socks5Addr{IP: net.IP(buf[:4]), Port: int(binary.BigEndian.Uint16(buf[4:]))}, nil
	case 0x04:
		buf := make([]byte, 16+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return socks5Addr{}, err
		}
		return socks5Addr{IP: net.IP(buf[:16]), Port: int(binary.BigEndian.Uint16(buf[16:]))}, nil
	case 0x03:
		lenBuf := make([]byte, 1)
		if _, err := io.ReadFull(r, lenBuf); err != nil {
			return socks5Addr{}, err
		}
		buf := make([]byte, int(lenBuf[0])+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return socks5Addr{}, err
		}
		return socks5Addr{Domain: string(buf[:len(buf)-2]), Port: int(binary.BigEndian.Uint16(buf[len(buf)-2:]))}, nil
	default:
		return socks5Addr{}, fmt.Errorf("unknown address type 0x%02x", atyp)
	}
}

// socks5EncodeReplyAddr encodes a bound address for a SOCKS5
// reply (same wire shape as a request address).
func socks5EncodeReplyAddr(a socks5Addr) []byte {
	if a.Domain != "" {
		return socks5EncodeAddr(a.Domain, a.Port)
	}
	if a.IP == nil {
		return socks5EncodeAddr("0.0.0.0", 0)
	}
	return socks5EncodeAddr(a.IP.String(), a.Port)
}

// relayAddrNeedsRewrite reports whether a relay address from a
// UDP ASSOCIATE reply is unusable as-is: loopback (127.0.0.0/8,
// ::1), unspecified (0.0.0.0, ::), private (RFC 1918 / ULA) or
// link-local. Such an address is what a NAT-ed or loopback-bound
// self-built proxy reports; the core would send UDP to itself.
func relayAddrNeedsRewrite(ip net.IP) bool {
	if ip == nil {
		return true
	}
	return ip.IsLoopback() || ip.IsUnspecified() || ip.IsPrivate() || ip.IsLinkLocalUnicast()
}

// rewriteRelayAddr resolves a relay address to its usable form:
// a public address passes through untouched; a loopback /
// unspecified / private / link-local address is replaced with
// the upstream's Host value (its public IP), port unchanged.
// Host may be an IP literal (used as-is, even if it is itself
// loopback — that is what the panel configured) or a hostname
// (resolved, IPv4 preferred). Resolution failure is an error:
// the caller must fail the ASSOCIATE closed, never hand the
// core the unusable address.
func rewriteRelayAddr(ip net.IP, upstreamHost string) (net.IP, error) {
	if !relayAddrNeedsRewrite(ip) {
		return ip, nil
	}
	host := strings.TrimSpace(upstreamHost)
	if parsed := net.ParseIP(host); parsed != nil {
		return parsed, nil
	}
	if host == "" {
		return nil, fmt.Errorf("cannot rewrite relay address: upstream host is empty")
	}
	addrs, err := net.DefaultResolver.LookupIP(context.Background(), "ip", host)
	if err != nil {
		return nil, fmt.Errorf("resolve upstream host %q: %w", host, err)
	}
	for _, a := range addrs {
		if a.To4() != nil {
			return a, nil
		}
	}
	if len(addrs) > 0 {
		return addrs[0], nil
	}
	return nil, fmt.Errorf("resolve upstream host %q: no addresses", host)
}

// socks5UDPPacket wraps payload in a SOCKS5 UDP request header
// (RSV + FRAG + ATYP + DST + PORT + DATA) for dstHost:dstPort.
func socks5UDPPacket(dstHost string, dstPort int, payload []byte) []byte {
	out := []byte{0x00, 0x00, 0x00}
	out = append(out, socks5EncodeAddr(dstHost, dstPort)...)
	return append(out, payload...)
}

// socks5ParseUDPPacket splits a SOCKS5 UDP datagram into its
// destination and payload. A malformed datagram is an error.
func socks5ParseUDPPacket(b []byte) (socks5Addr, []byte, error) {
	if len(b) < 3+1+2 || b[0] != 0x00 || b[1] != 0x00 || b[2] != 0x00 {
		return socks5Addr{}, nil, fmt.Errorf("bad SOCKS UDP header")
	}
	addr, err := socks5ReadAddr(bytes.NewReader(b[4:]), b[3])
	if err != nil {
		return socks5Addr{}, nil, err
	}
	// socks5ReadAddr consumed the address; recompute its length.
	n := 0
	switch b[3] {
	case 0x01:
		n = 4 + 2
	case 0x04:
		n = 16 + 2
	case 0x03:
		n = 1 + int(b[4]) + 2
	}
	if 3+1+n > len(b) {
		return socks5Addr{}, nil, fmt.Errorf("truncated SOCKS UDP datagram")
	}
	return addr, b[3+1+n:], nil
}

// bytesReader is a minimal io.Reader over a byte slice (avoids
// importing bytes for one call site).
type bytesReader struct{ b []byte }

func (r bytesReader) Read(p []byte) (int, error) {
	if len(r.b) == 0 {
		return 0, io.EOF
	}
	n := copy(p, r.b)
	r.b = r.b[n:]
	return n, nil
}

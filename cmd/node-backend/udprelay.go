// Local UDP SOCKS relay (agent 0.1.18).
//
// The reliable fix for the 2026-12-10 finding: the upstream
// answers UDP ASSOCIATE with a loopback/unspecified relay address
// and the cores send UDP to their own loopback, so UDP via the
// upstream is dead. The agent runs one tiny SOCKS relay per
// distinct upstream, bound to 127.0.0.1 only, on an ephemeral
// port:
//
//   - The core's UDP goes to the relay (a socks outbound on
//     127.0.0.1:<port>), its TCP still goes straight to the
//     upstream — the routing rules split by network (see
//     egress.go), so CONNECT never passes through here.
//   - The core ASSOCIATEs to the relay; the relay ASSOCIATEs to
//     the upstream once, rewrites the relay address the upstream
//     returns (rewriteRelayAddr: loopback/unspecified/private
//     becomes the upstream's public Host, port unchanged) and
//     hands the rewritten address back to the core.
//   - After that the core sends UDP datagrams straight to the
//     upstream relay; no UDP data ever passes through the agent.
//     The agent only holds the two TCP control connections open
//     as a keepalive — when either side closes, both close.
//   - If the upstream refuses the ASSOCIATE (or its relay
//     address cannot be rewritten), the relay answers the core
//     with a SOCKS error: the ASSOCIATE fails closed, UDP for
//     that inbound does not work, the browser falls back to TCP
//     — and nothing ever leaks to direct.
//
// The relay only handles UDP ASSOCIATE (CMD 0x03). CONNECT and
// BIND are refused with "command not supported". Authentication
// between core and relay is none (loopback only); the relay
// authenticates to the upstream with the upstream's own
// credentials. No credential is ever logged.

package main

import (
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"sync"
	"time"
)

// udpRelay is one local SOCKS relay for one distinct upstream
// (one relay per host:port:username:password identity).
type udpRelay struct {
	upstream *configUpstream
	key      string

	listener net.Listener
	port     int

	mu     sync.Mutex
	conns  map[net.Conn]struct{}
	closed bool
	done   chan struct{}
	wg     sync.WaitGroup
}

// newUDPRelay starts a relay for upstream on 127.0.0.1:0
// (ephemeral port — the applier keeps the relay alive across
// applies so the rendered port stays stable).
func newUDPRelay(u *configUpstream) (*udpRelay, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("listen udp relay for %s:%d: %w", u.Host, u.Port, err)
	}
	r := &udpRelay{
		upstream: u,
		key:      upstreamIdentityKey(u),
		listener: ln,
		port:     ln.Addr().(*net.TCPAddr).Port,
		conns:    map[net.Conn]struct{}{},
		done:     make(chan struct{}),
	}
	r.wg.Add(1)
	go r.acceptLoop()
	return r, nil
}

// Port is the relay's 127.0.0.1 port (rendered into the cores'
// configs as the UDP relay socks outbound).
func (r *udpRelay) Port() int { return r.port }

// Close stops the relay: the listener closes and every live
// session (both TCP sides) closes with it. The cores then fail
// their next ASSOCIATE closed until a new relay is rendered.
func (r *udpRelay) Close() error {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil
	}
	r.closed = true
	conns := make([]net.Conn, 0, len(r.conns))
	for c := range r.conns {
		conns = append(conns, c)
	}
	r.mu.Unlock()
	_ = r.listener.Close()
	for _, c := range conns {
		_ = c.Close()
	}
	close(r.done)
	r.wg.Wait()
	return nil
}

func (r *udpRelay) track(c net.Conn) {
	r.mu.Lock()
	r.conns[c] = struct{}{}
	r.mu.Unlock()
}

func (r *udpRelay) untrack(c net.Conn) {
	r.mu.Lock()
	delete(r.conns, c)
	r.mu.Unlock()
}

func (r *udpRelay) acceptLoop() {
	defer r.wg.Done()
	for {
		conn, err := r.listener.Accept()
		if err != nil {
			return // listener closed
		}
		r.wg.Add(1)
		go func() {
			defer r.wg.Done()
			r.handleSession(conn)
		}()
	}
}

// handleSession serves one core connection: greeting (no-auth
// only), one request, then keepalive until either TCP side
// closes. Only UDP ASSOCIATE is served.
func (r *udpRelay) handleSession(client net.Conn) {
	r.track(client)
	defer func() {
		r.untrack(client)
		_ = client.Close()
	}()
	_ = client.SetDeadline(time.Now().Add(socks5Timeout))
	// Greeting: VER, NMETHODS, METHODS.
	head := make([]byte, 2)
	if _, err := io.ReadFull(client, head); err != nil {
		return
	}
	if head[0] != 0x05 || head[1] == 0 {
		return
	}
	methods := make([]byte, int(head[1]))
	if _, err := io.ReadFull(client, methods); err != nil {
		return
	}
	noAuth := false
	for _, m := range methods {
		if m == 0x00 {
			noAuth = true
		}
	}
	if !noAuth {
		_, _ = client.Write([]byte{0x05, 0xff})
		return
	}
	if _, err := client.Write([]byte{0x05, 0x00}); err != nil {
		return
	}
	// Request: VER, CMD, RSV, ATYP, ADDR, PORT.
	reqHead := make([]byte, 4)
	if _, err := io.ReadFull(client, reqHead); err != nil {
		return
	}
	if reqHead[0] != 0x05 {
		return
	}
	if _, err := socks5ReadAddr(client, reqHead[3]); err != nil {
		return
	}
	if reqHead[1] != 0x03 { // only UDP ASSOCIATE
		_, _ = client.Write([]byte{0x05, 0x07, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})
		return
	}
	upstream, err := r.associateUpstream()
	if err != nil {
		// Fail closed: the core's ASSOCIATE fails and its UDP
		// does not work (browser falls back to TCP). Never hand
		// the core a relay address that does not work.
		log.Printf("udp relay for %s:%d: upstream ASSOCIATE failed: %v", r.upstream.Host, r.upstream.Port, err)
		_, _ = client.Write([]byte{0x05, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})
		return
	}
	r.track(upstream.conn)
	defer func() {
		r.untrack(upstream.conn)
		_ = upstream.conn.Close()
	}()
	// Success: hand the core the rewritten relay address, then
	// hold both TCP control connections open as a keepalive.
	// No UDP data flows through this process.
	reply := []byte{0x05, 0x00, 0x00}
	reply = append(reply, socks5EncodeReplyAddr(upstream.bound)...)
	if _, err := client.Write(reply); err != nil {
		return
	}
	_ = client.SetDeadline(time.Time{})
	_ = upstream.conn.SetDeadline(time.Time{})
	clientGone := make(chan struct{})
	upstreamGone := make(chan struct{})
	go func() {
		_, _ = io.Copy(io.Discard, client)
		close(clientGone)
	}()
	go func() {
		_, _ = io.Copy(io.Discard, upstream.conn)
		close(upstreamGone)
	}()
	select {
	case <-clientGone:
	case <-upstreamGone:
	case <-r.done:
	}
}

// relayUpstream is one ASSOCIATE to the upstream: the TCP control
// connection plus the (rewritten) relay address it returned.
type relayUpstream struct {
	conn  net.Conn
	bound socks5Addr
}

// associateUpstream dials the upstream, ASSOCIATEs, and rewrites
// the relay address it returns (see rewriteRelayAddr). Any
// failure is an error: the core's ASSOCIATE fails closed.
func (r *udpRelay) associateUpstream() (*relayUpstream, error) {
	u := r.upstream
	ctx, cancel := context.WithTimeout(context.Background(), socks5Timeout)
	defer cancel()
	conn, err := socks5Dial(ctx, u.Host, u.Port, u.Username, u.Password)
	if err != nil {
		return nil, err
	}
	bound, err := socks5Request(conn, 0x03, "0.0.0.0", 0)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("upstream ASSOCIATE: %w", err)
	}
	rewritten, err := relayBoundAddr(bound, u.Host)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("rewrite relay address: %w", err)
	}
	return &relayUpstream{conn: conn, bound: rewritten}, nil
}

// relayBoundAddr resolves an ASSOCIATE reply's bound address to
// its usable form: a domain is resolved first, then the rewrite
// (loopback/unspecified/private -> upstream public IP).
func relayBoundAddr(bound socks5Addr, upstreamHost string) (socks5Addr, error) {
	if bound.Domain != "" {
		addrs, err := net.DefaultResolver.LookupIP(context.Background(), "ip", bound.Domain)
		if err != nil || len(addrs) == 0 {
			return socks5Addr{}, fmt.Errorf("resolve relay domain %q: %w", bound.Domain, err)
		}
		ip := addrs[0]
		for _, a := range addrs {
			if a.To4() != nil {
				ip = a
				break
			}
		}
		rewritten, err := rewriteRelayAddr(ip, upstreamHost)
		if err != nil {
			return socks5Addr{}, err
		}
		return socks5Addr{IP: rewritten, Port: bound.Port}, nil
	}
	if bound.IP == nil {
		return socks5Addr{}, fmt.Errorf("empty relay address in ASSOCIATE reply")
	}
	rewritten, err := rewriteRelayAddr(bound.IP, upstreamHost)
	if err != nil {
		return socks5Addr{}, err
	}
	return socks5Addr{IP: rewritten, Port: bound.Port}, nil
}

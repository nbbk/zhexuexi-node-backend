package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

// --- Fake SOCKS5 upstream (agent 0.1.18 test double) ---
//
// A minimal in-process SOCKS5 server for the capability probe and
// the UDP relay tests. It never forwards anything: CONNECT only
// answers success/failure per config, ASSOCIATE only answers
// with a configured relay address, and its UDP socket only echoes
// datagrams back. Credentials here are test-only ("test-user" /
// "test-pass" style) and never leave the test process.

// fakeSocksConfig tunes one fake upstream.
type fakeSocksConfig struct {
	// listen is the TCP listen address, "127.0.0.1:0" by default.
	// Use "0.0.0.0:0" when the test dials it via a non-loopback IP.
	listen string
	// username/password: empty = no auth; set = require it.
	username string
	password string
	// allowIPv6: CONNECT to an IPv6 literal succeeds; when false
	// it is refused (the real upstream's behaviour).
	allowIPv6 bool
	// resetOnData: CONNECT succeeds, but the first bytes the
	// client sends are answered with a TCP reset — the real
	// upstream's behaviour since 2026-12-10 (CONNECT ok, data
	// reset). The probe must report IPv6 false for this fake.
	resetOnData bool
	// tlsResponder: after a successful CONNECT, complete a TLS
	// server handshake (self-signed test cert) instead of just
	// closing. The probe's data-plane check needs a peer that
	// answers the handshake; without this the probe reports
	// IPv6 false even when CONNECT succeeds.
	tlsResponder bool
	// refuseAssociate: ASSOCIATE is refused (upstream has no UDP).
	refuseAssociate bool
	// relayAddr is the bound address ASSOCIATE replies with;
	// nil = 127.0.0.1. Set 0.0.0.0 or a public IP to exercise
	// the rewrite / passthrough paths.
	relayAddr net.IP
	// udpListen is the UDP socket's listen address,
	// "127.0.0.1:0" by default. The sandbox forbids UDP sends
	// from a wildcard-bound socket ("operation not permitted"),
	// so the fake binds one loopback address and echoes from
	// it; tests that dial via 127.0.0.2 set "127.0.0.2:0".
	udpListen string
	// udpEcho: the UDP socket answers datagrams (echoing the
	// payload). When false, datagrams are dropped (UDP dead).
	udpEcho bool
}

type fakeSocks struct {
	t   *testing.T
	cfg fakeSocksConfig

	mu         sync.Mutex
	listener   net.Listener
	udpConn    *net.UDPConn
	udpPort    int
	connects   []string
	associates int
	done       chan struct{}
	wg         sync.WaitGroup
}

// fakeTLSCert is a self-signed certificate for the fake's TLS
// responder (the probe uses InsecureSkipVerify, so any cert will
// do). Generated once per test binary; ECDSA P-256 keeps it fast.
var fakeTLSCert = sync.OnceValues(func() (tls.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "fake-upstream.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"one.one.one.one"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyBytes, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyBytes})
	return tls.X509KeyPair(certPEM, keyPEM)
})

// startFakeSocks starts the fake upstream and registers its
// cleanup with t.
func startFakeSocks(t *testing.T, cfg fakeSocksConfig) *fakeSocks {
	t.Helper()
	if cfg.listen == "" {
		cfg.listen = "127.0.0.1:0"
	}
	ln, err := net.Listen("tcp", cfg.listen)
	if err != nil {
		t.Fatalf("fake socks listen: %v", err)
	}
	if cfg.udpListen == "" {
		cfg.udpListen = "127.0.0.1:0"
	}
	udpAddr, err := net.ResolveUDPAddr("udp", cfg.udpListen)
	if err != nil {
		t.Fatalf("fake socks udp addr: %v", err)
	}
	uc, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		t.Fatalf("fake socks udp listen: %v", err)
	}
	f := &fakeSocks{
		t: t, cfg: cfg, listener: ln, udpConn: uc,
		udpPort: uc.LocalAddr().(*net.UDPAddr).Port,
		done:    make(chan struct{}),
	}
	f.wg.Add(2)
	go f.acceptLoop()
	go f.udpLoop()
	t.Cleanup(f.Close)
	return f
}

// Port is the fake's TCP port; UDPPort its UDP relay port.
func (f *fakeSocks) Port() int { return f.listener.Addr().(*net.TCPAddr).Port }
func (f *fakeSocks) UDPPort() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.udpPort
}

func (f *fakeSocks) Close() {
	select {
	case <-f.done:
		return
	default:
	}
	close(f.done)
	_ = f.listener.Close()
	_ = f.udpConn.Close()
	f.wg.Wait()
}

func (f *fakeSocks) acceptLoop() {
	defer f.wg.Done()
	for {
		conn, err := f.listener.Accept()
		if err != nil {
			return
		}
		f.wg.Add(1)
		go func() {
			defer f.wg.Done()
			f.handleConn(conn)
		}()
	}
}

func (f *fakeSocks) handleConn(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	head := make([]byte, 2)
	if _, err := io.ReadFull(conn, head); err != nil {
		return
	}
	if head[0] != 0x05 || head[1] == 0 {
		return
	}
	methods := make([]byte, int(head[1]))
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}
	wantAuth := f.cfg.username != ""
	var method byte = 0xff
	for _, m := range methods {
		if wantAuth && m == 0x02 {
			method = 0x02
		}
		if !wantAuth && m == 0x00 {
			method = 0x00
		}
	}
	if _, err := conn.Write([]byte{0x05, method}); err != nil {
		return
	}
	if method == 0xff {
		return
	}
	if method == 0x02 {
		// Username/password subnegotiation (RFC 1929).
		ver := make([]byte, 2)
		if _, err := io.ReadFull(conn, ver); err != nil {
			return
		}
		if ver[0] != 0x01 {
			return
		}
		ulen := int(ver[1])
		ubuf := make([]byte, ulen+1)
		if _, err := io.ReadFull(conn, ubuf); err != nil {
			return
		}
		plen := int(ubuf[ulen])
		pbuf := make([]byte, plen)
		if _, err := io.ReadFull(conn, pbuf); err != nil {
			return
		}
		status := byte(0x00)
		if string(ubuf[:ulen]) != f.cfg.username || string(pbuf) != f.cfg.password {
			status = 0x01
		}
		if _, err := conn.Write([]byte{0x01, status}); err != nil {
			return
		}
		if status != 0x00 {
			return
		}
	}
	req := make([]byte, 4)
	if _, err := io.ReadFull(conn, req); err != nil {
		return
	}
	if req[0] != 0x05 {
		return
	}
	addr, err := socks5ReadAddr(conn, req[3])
	if err != nil {
		return
	}
	target := addr.Domain
	if addr.IP != nil {
		target = addr.IP.String()
	}
	switch req[1] {
	case 0x01: // CONNECT
		f.mu.Lock()
		f.connects = append(f.connects, fmt.Sprintf("%s:%d", target, addr.Port))
		f.mu.Unlock()
		if addr.IP != nil && addr.IP.To4() == nil && !f.cfg.allowIPv6 {
			_, _ = conn.Write([]byte{0x05, 0x08, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})
			return
		}
		_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0x7f, 0x00, 0x00, 0x01, 0x00, 0x00})
		if f.cfg.resetOnData {
			// The real upstream's behaviour (2026-12-10):
			// CONNECT succeeds, the first bytes are answered
			// with a reset. Read one byte, then close with
			// RST (SO_LINGER 0) — the probe's handshake must
			// fail on it.
			buf := make([]byte, 1)
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			_, _ = conn.Read(buf)
			if tc, ok := conn.(*net.TCPConn); ok {
				_ = tc.SetLinger(0)
			}
			return // deferred Close() sends the RST
		}
		if f.cfg.tlsResponder {
			// Complete a TLS server handshake so the probe's
			// data-plane check can succeed. The probe only
			// needs the handshake to complete.
			cert, err := fakeTLSCert()
			if err != nil {
				f.t.Logf("fake tls cert: %v", err)
				return
			}
			tlsConn := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{cert}})
			_ = tlsConn.SetDeadline(time.Now().Add(5 * time.Second))
			if err := tlsConn.Handshake(); err != nil {
				return
			}
			// Handshake done: the probe has its answer. Hold
			// briefly so the client reads the final flight,
			// then close.
			time.Sleep(100 * time.Millisecond)
			return
		}
		// Hold the connection briefly so the client can read
		// the reply, then close (no forwarding — the mock
		// never relays).
		time.Sleep(100 * time.Millisecond)
	case 0x03: // UDP ASSOCIATE
		f.mu.Lock()
		f.associates++
		f.mu.Unlock()
		if f.cfg.refuseAssociate {
			_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})
			return
		}
		relayIP := f.cfg.relayAddr
		if relayIP == nil {
			relayIP = net.ParseIP("127.0.0.1")
		}
		reply := []byte{0x05, 0x00, 0x00}
		reply = append(reply, socks5EncodeAddr(relayIP.String(), f.UDPPort())...)
		if _, err := conn.Write(reply); err != nil {
			return
		}
		// Hold the ASSOCIATE control connection open until the
		// test ends (like a real proxy): the client only closes
		// it when done. Read until EOF.
		_ = conn.SetDeadline(time.Time{})
		_, _ = io.Copy(io.Discard, conn)
	default:
		_, _ = conn.Write([]byte{0x05, 0x07, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})
	}
}

func (f *fakeSocks) udpLoop() {
	defer f.wg.Done()
	buf := make([]byte, 2048)
	for {
		n, src, err := f.udpConn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if !f.cfg.udpEcho {
			continue
		}
		dst, payload, err := socks5ParseUDPPacket(buf[:n])
		if err != nil {
			continue
		}
		// Echo the payload back, addressed as if from the
		// requested destination. The reply must come from this
		// socket's own port (the client dialled it connected),
		// so it is sent by temporarily connecting the socket
		// to the sender and writing — this sandbox blocks
		// sendto from an unconnected socket ("operation not
		// permitted") but allows send on a connected one
		// (verified 2026-12-10). The socket is disconnected
		// (AF_UNSPEC) right after, so the next datagram from
		// any peer is still received.
		resp := socks5UDPPacket(dstString(dst), dst.Port, payload)
		f.udpEchoConnected(resp, src)
	}
}

// udpEchoConnected sends resp to src from this socket's own
// bound port: connect the (Go-managed, nonblocking) socket to
// src, Write, then disconnect with AF_UNSPEC so the socket
// keeps receiving from any peer. A failure is logged, not
// fatal: the test that waits for the echo fails on timeout.
func (f *fakeSocks) udpEchoConnected(resp []byte, src *net.UDPAddr) {
	raw, err := f.udpConn.SyscallConn()
	if err != nil {
		f.t.Logf("udp echo: SyscallConn: %v", err)
		return
	}
	var connErr error
	_ = raw.Control(func(fd uintptr) {
		ip := src.IP.To4()
		if ip == nil {
			connErr = fmt.Errorf("non-IPv4 sender %v", src)
			return
		}
		var addr [4]byte
		copy(addr[:], ip)
		connErr = syscall.Connect(int(fd), &syscall.SockaddrInet4{Port: src.Port, Addr: addr})
	})
	if connErr != nil {
		f.t.Logf("udp echo: connect to %v: %v", src, connErr)
		return
	}
	if _, err := f.udpConn.Write(resp); err != nil {
		f.t.Logf("udp echo: write to %v: %v", src, err)
	}
	_ = raw.Control(func(fd uintptr) {
		var unspec syscall.RawSockaddr
		unspec.Family = syscall.AF_UNSPEC
		_, _, _ = syscall.Syscall(syscall.SYS_CONNECT, fd, uintptr(unsafe.Pointer(&unspec)), unsafe.Sizeof(unspec))
	})
}

func dstString(a socks5Addr) string {
	if a.Domain != "" {
		return a.Domain
	}
	if a.IP != nil {
		return a.IP.String()
	}
	return "0.0.0.0"
}

// udpTestAddr builds the destination for one UDP test packet.
func udpTestAddr(ip net.IP, port int) *net.UDPAddr {
	return &net.UDPAddr{IP: ip, Port: port}
}

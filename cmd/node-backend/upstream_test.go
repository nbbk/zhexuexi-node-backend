package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// --- Upstream SOCKS5 DNS passthrough (agent 0.1.10) ---
//
// The rendered socks upstream outbound must hand the proxy the target
// domain unresolved (ATYP 0x03), not a locally resolved IP (ATYP
// 0x01): the whole point of a residential SOCKS5 upstream is that
// DNS happens at the proxy end. The proof runs the real cores
// against a minimal Python SOCKS5 mock (testdata/mock_socks5.py)
// that only logs the CONNECT target and never forwards.
//
// Only the TCP path is exercised: the sandbox forbids loopback UDP,
// so SOCKS5 UDP associate end-to-end stays for real-device
// verification (the outbound shape is the same for both; Xray and
// sing-box both route UDP through the socks outbound).

// mockSocks5Port is the mock proxy port; coreInboundPort is the
// SOCKS5 inbound the test core listens on. Fixed high ports: the
// test cores run one at a time, never in parallel.
const (
	mockSocks5Port     = 11180
	xrayInboundPort    = 12201
	singboxInboundPort = 12202
)

// startMockSocks5 starts the Python mock on 127.0.0.1:mockSocks5Port
// and returns the process (killed by the caller). user/pass are empty
// for no-auth.
func startMockSocks5(t *testing.T, dir, logPath, user, pass string) *exec.Cmd {
	t.Helper()
	script, err := filepath.Abs(filepath.Join("testdata", "mock_socks5.py"))
	if err != nil {
		t.Fatalf("resolve mock script path: %v", err)
	}
	if _, err := os.Stat(script); err != nil {
		t.Skipf("no mock script at %s", script)
	}
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skipf("no python3 for the SOCKS5 mock")
	}
	args := []string{script, "--port", fmt.Sprint(mockSocks5Port), "--log", logPath}
	if user != "" {
		args = append(args, "--user", user, "--pass", pass)
	}
	cmd := exec.Command("python3", args...)
	cmd.Dir = dir
	var errBuf bytes.Buffer
	cmd.Stderr = &errBuf
	if err := cmd.Start(); err != nil {
		t.Fatalf("start mock socks5: %v", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		if t.Failed() {
			t.Logf("mock stderr: %s", errBuf.String())
		}
	})
	waitPort(t, fmt.Sprintf("127.0.0.1:%d", mockSocks5Port), 10*time.Second)
	return cmd
}

// waitPort waits until addr accepts a TCP connection.
func waitPort(t *testing.T, addr string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", addr, 500*time.Millisecond)
		if err == nil {
			conn.Close()
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("port %s never opened within %s", addr, timeout)
}

// socks5ConnectDomain speaks SOCKS5 (no auth) to the inbound at addr
// and asks for a CONNECT to domain:port with ATYP 0x03. The reply is
// read best-effort: the mock closes after answering, so the relay
// fails by design — the mock log line is the evidence, not the reply.
func socks5ConnectDomain(t *testing.T, addr, domain string, port int) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial socks inbound: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatalf("write greeting: %v", err)
	}
	method := make([]byte, 2)
	if _, err := readFull(conn, method); err != nil {
		t.Fatalf("read method selection: %v", err)
	}
	if method[0] != 0x05 || method[1] != 0x00 {
		t.Fatalf("method selection = %v, want [5 0] (no auth)", method)
	}
	req := []byte{0x05, 0x01, 0x00, 0x03, byte(len(domain))}
	req = append(req, []byte(domain)...)
	req = append(req, byte(port>>8), byte(port))
	if _, err := conn.Write(req); err != nil {
		t.Fatalf("write CONNECT: %v", err)
	}
	// Best-effort read of the reply (10 bytes); EOF/error is fine.
	reply := make([]byte, 10)
	_, _ = readFull(conn, reply)
}

// readFull is io.ReadFull without importing io in this file's header
// twice (kept local so the test file stays self-contained).
func readFull(conn net.Conn, buf []byte) (int, error) {
	total := 0
	for total < len(buf) {
		n, err := conn.Read(buf[total:])
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

// assertMockLogged waits for the mock log to contain the expected
// line, and fails if it never appears.
func assertMockLogged(t *testing.T, logPath, want string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if data, err := os.ReadFile(logPath); err == nil && strings.Contains(string(data), want) {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	data, _ := os.ReadFile(logPath)
	t.Fatalf("mock log %q never contained %q (log: %q)", logPath, want, string(data))
}

// TestUpstreamDNSPassthrough runs the real Xray binary (with auth)
// and the real sing-box binary (without auth) against the mock
// SOCKS5 proxy, using the exact outbound objects the renderers
// produce, and asserts the proxy receives the domain itself
// (ATYP=3), not a locally resolved IP (ATYP=1).
func TestUpstreamDNSPassthrough(t *testing.T) {
	xrayBin := os.Getenv("XRAY_BIN")
	if xrayBin == "" {
		xrayBin = filepath.Join(os.Getenv("HOME"), "workspace", "toolchains", "xray", "xray")
	}
	if _, err := os.Stat(xrayBin); err != nil {
		t.Skipf("no xray binary at %s", xrayBin)
	}
	sbBin := realSingboxBin(t)

	// --- Xray, with proxy auth ---
	t.Run("xray", func(t *testing.T) {
		dir := t.TempDir()
		logPath := filepath.Join(dir, "mock.log")
		startMockSocks5(t, dir, logPath, "res-user", "res-pass")
		doc := testRealityDoc()
		doc.Upstream = &configUpstream{Host: "127.0.0.1", Port: mockSocks5Port, Username: "res-user", Password: "res-pass"}
		// 0.1.18: fallback render needs the egress ctx (relay port
		// for the node upstream). The domain CONNECT below must
		// still reach the mock: the ::/0 block rule only matches
		// literal IPv6 destinations, never domains.
		data, _, _, _, err := renderXrayConfig(doc, 10085, "", "", relayCtx(t, false, nil, map[*configUpstream]int{doc.Upstream: 18091}))
		if err != nil {
			t.Fatalf("render: %v", err)
		}
		var cfg map[string]any
		if err := json.Unmarshal(data, &cfg); err != nil {
			t.Fatalf("decode rendered config: %v", err)
		}
		// Swap the inbounds for a plain SOCKS5 door; outbounds and
		// routing stay exactly as rendered.
		cfg["inbounds"] = []any{map[string]any{
			"port": xrayInboundPort, "listen": "127.0.0.1", "protocol": "socks",
			"settings": map[string]any{"auth": "noauth", "udp": true},
		}}
		wrapped, err := json.Marshal(cfg)
		if err != nil {
			t.Fatalf("encode wrapped config: %v", err)
		}
		cfgPath := filepath.Join(dir, "xray.json")
		if err := os.WriteFile(cfgPath, wrapped, 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}
		cmd := exec.Command(xrayBin, "run", "-config", cfgPath)
		var outBuf bytes.Buffer
		cmd.Stdout = &outBuf
		cmd.Stderr = &outBuf
		if err := cmd.Start(); err != nil {
			t.Fatalf("start xray: %v", err)
		}
		defer func() {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}()
		waitPort(t, "127.0.0.1:12201", 10*time.Second)
		socks5ConnectDomain(t, "127.0.0.1:12201", "example.com", 80)
		assertMockLogged(t, logPath, "ATYP=3 DST=example.com PORT=80 CMD=1")
	})

	// --- sing-box, without proxy auth ---
	t.Run("singbox", func(t *testing.T) {
		dir := t.TempDir()
		logPath := filepath.Join(dir, "mock.log")
		startMockSocks5(t, dir, logPath, "", "")
		certsDir := filepath.Join(dir, "certs")
		writeTestCert(t, certsDir, 1, "node.example.com")
		doc := testSingboxDoc()
		doc.Upstream = &configUpstream{Host: "127.0.0.1", Port: mockSocks5Port}
		// 0.1.18: fallback render needs the egress ctx (relay port
		// for the node upstream). The rendered rules name the real
		// inbound tags, so after swapping the inbounds for the
		// SOCKS door the rules are re-pointed at it; the domain
		// CONNECT below must still reach the mock.
		data, _, _, _, err := renderSingboxConfig(doc, certsDir, relayCtx(t, false, nil, map[*configUpstream]int{doc.Upstream: 18091}))
		if err != nil {
			t.Fatalf("render: %v", err)
		}
		var cfg map[string]any
		if err := json.Unmarshal(data, &cfg); err != nil {
			t.Fatalf("decode rendered config: %v", err)
		}
		cfg["inbounds"] = []any{map[string]any{
			"type": "socks", "tag": "socks-in",
			"listen": "127.0.0.1", "listen_port": singboxInboundPort,
		}}
		if route, ok := cfg["route"].(map[string]any); ok {
			if rules, ok := route["rules"].([]any); ok {
				for _, r := range rules {
					if m, ok := r.(map[string]any); ok {
						m["inbound"] = []any{"socks-in"}
					}
				}
			}
		}
		delete(cfg, "experimental")
		wrapped, err := json.Marshal(cfg)
		if err != nil {
			t.Fatalf("encode wrapped config: %v", err)
		}
		cfgPath := filepath.Join(dir, "sing-box.json")
		if err := os.WriteFile(cfgPath, wrapped, 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}
		cmd := exec.Command(sbBin, "run", "-c", cfgPath)
		var outBuf bytes.Buffer
		cmd.Stdout = &outBuf
		cmd.Stderr = &outBuf
		if err := cmd.Start(); err != nil {
			t.Fatalf("start sing-box: %v", err)
		}
		defer func() {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}()
		waitPort(t, "127.0.0.1:12202", 10*time.Second)
		socks5ConnectDomain(t, "127.0.0.1:12202", "example.com", 80)
		assertMockLogged(t, logPath, "ATYP=3 DST=example.com PORT=80 CMD=1")
	})
}

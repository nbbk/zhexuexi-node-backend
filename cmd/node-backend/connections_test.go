package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Connection-source collection (0.1.20): sing-box INFO pairing,
// Xray access-log parsing, aggregation, degradation, INFO
// suppression, and the two render changes.

func TestSingboxConnPairing(t *testing.T) {
	p := newSingboxConnParser()
	from := "INFO[0001] [2634438628 0ms] inbound/socks[socks-in]: inbound connection from 127.0.0.1:35140"
	to := "INFO[0001] [2634438628 0ms] inbound/socks[socks-in]: [u-sub-su-test@node#socks-in] inbound connection to example.com:443"
	if _, ok := p.feed(from); ok {
		t.Fatal("from line alone must not complete a pair")
	}
	rc, ok := p.feed(to)
	if !ok {
		t.Fatal("to line should complete the pair")
	}
	want := rawConnection{identity: "u-sub-su-test@node#socks-in", sourceIP: "127.0.0.1", protocol: "socks", tag: "socks-in", singbox: true}
	if rc != want {
		t.Errorf("paired = %+v, want %+v", rc, want)
	}
	if p.pendingLen() != 0 {
		t.Errorf("pending = %d after pair, want 0", p.pendingLen())
	}
	// Reverse order (to before from) pairs too.
	p2 := newSingboxConnParser()
	if _, ok := p2.feed(to); ok {
		t.Fatal("to line alone must not complete a pair")
	}
	if rc, ok := p2.feed(from); !ok || rc != want {
		t.Errorf("reverse pair = %+v ok=%v, want %+v", rc, ok, want)
	}
	// A to-line without a user never pairs.
	p3 := newSingboxConnParser()
	_, _ = p3.feed("INFO[0002] [99 0ms] inbound/hysteria2[hy2-443]: inbound connection from 203.0.113.7:40000")
	if _, ok := p3.feed("INFO[0002] [99 0ms] inbound/hysteria2[hy2-443]: inbound connection to example.com:443"); ok {
		t.Error("user-less to-line must not pair")
	}
	// Non-connection lines are ignored.
	for _, line := range []string{
		"INFO[0000] sing-box started",
		"INFO[0001] [2634438628 0ms] outbound/direct[direct]: outbound connection to example.com:443",
		"INFO[0001] [2634438628 0ms] router: match[0] inbound=socks-in => route(direct)",
		"",
	} {
		if _, ok := p.feed(line); ok {
			t.Errorf("feed(%q) paired, want ignored", line)
		}
	}
}

func TestSingboxConnUDPAndIPv6(t *testing.T) {
	p := newSingboxConnParser()
	_, _ = p.feed("INFO[0010] [777 1ms] inbound/hysteria2[hy2-443]: inbound packet connection from [2001:db8::1]:53000")
	rc, ok := p.feed("INFO[0010] [777 1ms] inbound/hysteria2[hy2-443]: [u-sub-su-1@node#hy2-443] inbound packet connection to 8.8.8.8:53")
	if !ok {
		t.Fatal("UDP pair should complete")
	}
	if rc.sourceIP != "2001:db8::1" || rc.protocol != "hysteria2" || rc.tag != "hy2-443" {
		t.Errorf("UDP pair = %+v", rc)
	}
}

func TestSingboxConnANSI(t *testing.T) {
	// Coloured level tag + coloured fields, as sing-box emits
	// with colour enabled; the writer strips ANSI before feeding.
	raw := "\x1b[36mINFO\x1b[0m[0001] [2634438628 0ms] inbound/tuic[tuic-443]: inbound connection from 198.51.100.9:41000"
	line := stripANSI(raw)
	if !isSingboxInfoLine(line) {
		t.Errorf("stripped line not recognised as INFO: %q", line)
	}
	p := newSingboxConnParser()
	if _, ok := p.feed(line); ok {
		t.Fatal("from line alone must not pair")
	}
	rc, ok := p.feed(stripANSI("\x1b[36mINFO\x1b[0m[0001] [2634438628 0ms] inbound/tuic[tuic-443]: [u-sub-su-1@node#tuic-443] inbound connection to example.com:443"))
	if !ok || rc.sourceIP != "198.51.100.9" || rc.protocol != "tuic" {
		t.Errorf("ANSI pair = %+v ok=%v", rc, ok)
	}
	if stripANSI("plain") != "plain" {
		t.Error("stripANSI must leave plain text alone")
	}
}

func TestSingboxPendingBoundAndTTL(t *testing.T) {
	p := newSingboxConnParser()
	now := time.Unix(1800000000, 0)
	p.now = func() time.Time { return now }
	for i := 0; i < connPendingMax+500; i++ {
		_, _ = p.feed(fmt.Sprintf("INFO[0001] [%d 0ms] inbound/socks[socks-in]: inbound connection from 203.0.113.1:%d", 100000+i, 20000+i%40000))
	}
	if got := p.pendingLen(); got > connPendingMax {
		t.Errorf("pending = %d, want <= %d", got, connPendingMax)
	}
	// Entries older than the TTL are swept on the next feed.
	now = now.Add(connPendingTTL + time.Second)
	_, _ = p.feed("INFO[0001] [999999 0ms] inbound/socks[socks-in]: inbound connection from 203.0.113.2:30000")
	if got := p.pendingLen(); got != 1 {
		t.Errorf("pending after TTL sweep = %d, want 1", got)
	}
}

func TestParseXrayAccessLine(t *testing.T) {
	rc, ok := parseXrayAccessLine("2026/12/14 09:10:06.731758 from 127.0.0.1:55762 accepted tcp:example.com:443 [reality-443 >> direct] email: u-sub-su-test@node#reality-443")
	if !ok {
		t.Fatal("accepted+email line should parse")
	}
	if rc.identity != "u-sub-su-test@node#reality-443" || rc.sourceIP != "127.0.0.1" || rc.tag != "reality-443" || rc.singbox {
		t.Errorf("parsed = %+v", rc)
	}
	// IPv6 source, no #tag suffix: tag falls back to the bracket.
	rc, ok = parseXrayAccessLine("2026/12/14 09:10:06.731758 from [2001:db8::5]:55762 accepted tcp:example.com:443 [trojan-20050 >> direct] email: u-sub-su-1@node")
	if !ok || rc.sourceIP != "2001:db8::5" || rc.tag != "trojan-20050" {
		t.Errorf("IPv6 parse = %+v ok=%v", rc, ok)
	}
	// Network-prefixed source.
	rc, ok = parseXrayAccessLine("2026/12/14 09:10:06.731758 from tcp:203.0.113.8:55762 accepted tcp:example.com:443 [reality-443 >> direct] email: u-sub-su-1@node#reality-443")
	if !ok || rc.sourceIP != "203.0.113.8" {
		t.Errorf("tcp: source parse = %+v ok=%v", rc, ok)
	}
	// No email (SS shared password / SOCKS single account): skip.
	if _, ok := parseXrayAccessLine("2026/12/14 09:10:06.731758 from 203.0.113.8:55762 accepted tcp:example.com:443 [ss-8388 >> direct]"); ok {
		t.Error("email-less line must be skipped")
	}
	// Rejected: skip even with an email.
	if _, ok := parseXrayAccessLine("2026/12/14 09:10:06.731758 from 203.0.113.8:55762 rejected tcp:example.com:443 [reality-443 >> block] email: u-sub-su-1@node#reality-443"); ok {
		t.Error("rejected line must be skipped")
	}
	if _, ok := parseXrayAccessLine("garbage"); ok {
		t.Error("garbage must be skipped")
	}
}

func TestXrayAccessReaderIncremental(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "xray-access.log")
	line := func(ip string) string {
		return fmt.Sprintf("2026/12/14 09:10:06.731758 from %s:55762 accepted tcp:example.com:443 [reality-443 >> direct] email: u-sub-su-1@node#reality-443\n", ip)
	}
	// History before the reader starts is not reported.
	if err := os.WriteFile(path, []byte(line("203.0.113.1")), 0o600); err != nil {
		t.Fatal(err)
	}
	r := newXrayAccessReader(path)
	if got := r.readWindow(); len(got) != 0 {
		t.Errorf("history reported: %+v", got)
	}
	// New complete lines are read once; a partial line waits.
	f, _ := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	_, _ = f.WriteString(line("203.0.113.2") + strings.TrimSuffix(line("203.0.113.3"), "\n"))
	_ = f.Close()
	got := r.readWindow()
	if len(got) != 1 || got[0].sourceIP != "203.0.113.2" {
		t.Fatalf("first window = %+v, want only .2", got)
	}
	f, _ = os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	_, _ = f.WriteString("\n")
	_ = f.Close()
	got = r.readWindow()
	if len(got) != 1 || got[0].sourceIP != "203.0.113.3" {
		t.Fatalf("second window = %+v, want only .3", got)
	}
	if got := r.readWindow(); len(got) != 0 {
		t.Errorf("re-read reported again: %+v", got)
	}
	// Truncation under the reader (size < offset) restarts at 0.
	if err := os.Truncate(path, 0); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(line("203.0.113.4")), 0o600); err != nil {
		t.Fatal(err)
	}
	got = r.readWindow()
	if len(got) != 1 || got[0].sourceIP != "203.0.113.4" {
		t.Errorf("after truncate window = %+v, want .4", got)
	}
	// Missing file degrades to no rows.
	r2 := newXrayAccessReader(filepath.Join(dir, "nope.log"))
	if got := r2.readWindow(); got != nil {
		t.Errorf("missing file = %+v, want nil", got)
	}
}

func TestXrayAccessReaderTruncatesOversize(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "xray-access.log")
	// One valid line, then padding past the truncate threshold
	// made of email-less lines (skipped, but they still count
	// toward the file size).
	var b strings.Builder
	b.WriteString("2026/12/14 09:10:06.731758 from 203.0.113.9:55762 accepted tcp:example.com:443 [reality-443 >> direct] email: u-sub-su-1@node#reality-443\n")
	pad := "2026/12/14 09:10:06.731758 from 203.0.113.9:55762 accepted tcp:example.com:443 [ss-8388 >> direct]\n"
	for b.Len() <= xrayAccessTruncateAt {
		b.WriteString(pad)
	}
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	r := &xrayAccessReader{path: path} // offset 0: read it all (tail-bounded)
	got := r.readWindow()
	// The read is tail-bounded to 4 MiB, so the first valid line
	// may be skipped; what matters: no error, bounded rows, and
	// the file truncated in place afterwards.
	if len(got) > connAggMax {
		t.Errorf("rows = %d, want <= %d", len(got), connAggMax)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Size() != 0 {
		t.Errorf("access file size after tick = %d, want 0 (truncated)", fi.Size())
	}
	if r.offset != 0 {
		t.Errorf("offset = %d after truncate, want 0", r.offset)
	}
}

func TestBuildConnectionRows(t *testing.T) {
	users := map[string]configUser{
		"u-sub-su-1@node":    {UserID: "subuser:su-1", Email: "u-sub-su-1@node"},
		"u-merged-ms-1@node": {UserID: "indmerged:ms-1", Email: "u-merged-ms-1@node"},
	}
	proto := map[string]string{"reality-443": "vless", "trojan-20050": "trojan"}
	raw := []rawConnection{
		{identity: "u-sub-su-1@node#reality-443", sourceIP: "203.0.113.1", tag: "reality-443"},
		{identity: "u-sub-su-1@node#reality-443", sourceIP: "203.0.113.1", tag: "reality-443"}, // dup
		{identity: "u-sub-su-1@node#hy2-443", sourceIP: "203.0.113.1", protocol: "hysteria2", tag: "hy2-443", singbox: true},
		{identity: "u-merged-ms-1@node#trojan-20050", sourceIP: "198.51.100.2", tag: "trojan-20050"},
		{identity: "u-sub-su-gone@node#reality-443", sourceIP: "198.51.100.3", tag: "reality-443"}, // unknown user: derived key
		{identity: "u-sub-su-1@node#unknown-tag", sourceIP: "198.51.100.4", tag: "unknown-tag"},    // unknown protocol: ""
		{identity: "u-sub-su-1@node#reality-443", sourceIP: "not-an-ip", tag: "reality-443"},       // invalid IP: dropped
	}
	rows := buildConnectionRows(raw, users, nil, proto)
	want := []trafficConnectionRow{
		{UserKey: "indmerged:ms-1", SourceIP: "198.51.100.2", Protocol: "trojan", InboundTag: "trojan-20050"},
		{UserKey: "subuser:su-1", SourceIP: "198.51.100.4", Protocol: "", InboundTag: "unknown-tag"},
		{UserKey: "subuser:su-1", SourceIP: "203.0.113.1", Protocol: "hysteria2", InboundTag: "hy2-443"},
		{UserKey: "subuser:su-1", SourceIP: "203.0.113.1", Protocol: "vless", InboundTag: "reality-443"},
		{UserKey: "subuser:su-gone", SourceIP: "198.51.100.3", Protocol: "vless", InboundTag: "reality-443"},
	}
	if len(rows) != len(want) {
		t.Fatalf("rows = %+v, want %+v", rows, want)
	}
	for i := range want {
		if rows[i] != want[i] {
			t.Errorf("rows[%d] = %+v, want %+v", i, rows[i], want[i])
		}
	}
	if got := buildConnectionRows(nil, users, nil, proto); got != nil {
		t.Errorf("empty raw = %+v, want nil (field omitted)", got)
	}
}

func TestBuildConnectionRowsTruncates1000(t *testing.T) {
	raw := make([]rawConnection, 0, 1500)
	for i := 0; i < 1500; i++ {
		raw = append(raw, rawConnection{
			identity: "u-sub-su-1@node#reality-443",
			sourceIP: fmt.Sprintf("203.0.%d.%d", i/256, i%256),
			tag:      "reality-443",
		})
	}
	rows := buildConnectionRows(raw, nil, nil, map[string]string{"reality-443": "vless"})
	if len(rows) != connectionsMaxRows {
		t.Errorf("rows = %d, want %d", len(rows), connectionsMaxRows)
	}
}

func TestConnAggregatorBoundAndDrain(t *testing.T) {
	a := newConnAggregator()
	for i := 0; i < connAggMax+100; i++ {
		a.add(rawConnection{identity: "u-sub-su-1@node#t", sourceIP: fmt.Sprintf("203.0.%d.%d", i/256, i%256), tag: "t"})
	}
	got := a.drain()
	if len(got) != connAggMax {
		t.Errorf("drained %d, want cap %d", len(got), connAggMax)
	}
	if again := a.drain(); again != nil {
		t.Errorf("second drain = %+v, want nil", again)
	}
}

// TestCollectConnectionsDegrades: a missing access file leaves
// the sing-box half intact, and no collection at all yields nil
// (the report field is omitted) — the tick never depends on it.
func TestCollectConnectionsDegrades(t *testing.T) {
	dir := t.TempDir()
	cfg := &Config{SpoolPath: filepath.Join(dir, "spool.json")}
	sbSup := newCoreSupervisor("sing-box", "sing-box", filepath.Join(dir, "sing-box.json"), "run", "-c", "x")
	rep := &trafficReporter{cfg: cfg, sbSup: sbSup, accessReader: newXrayAccessReader(filepath.Join(dir, "missing.log"))}
	users := map[string]configUser{"u-sub-su-1@node": {UserID: "subuser:su-1", Email: "u-sub-su-1@node"}}
	if rows := rep.collectConnections(users, nil); rows != nil {
		t.Errorf("no collection = %+v, want nil", rows)
	}
	sbSup.connAgg.add(rawConnection{identity: "u-sub-su-1@node#hy2-443", sourceIP: "203.0.113.5", protocol: "hysteria2", tag: "hy2-443", singbox: true})
	rows := rep.collectConnections(users, nil)
	if len(rows) != 1 || rows[0].UserKey != "subuser:su-1" || rows[0].Protocol != "hysteria2" {
		t.Errorf("sing-box-only rows = %+v", rows)
	}
}

// TestSingboxWriterSuppressesInfo: INFO lines feed the parser and
// are not forwarded; WARN/ERROR forward; error lines still enter
// the ring buffer, INFO never does.
func TestSingboxWriterSuppressesInfo(t *testing.T) {
	var out bytes.Buffer
	buf := newRingLog()
	w := newCoreLogWriter(&out, buf)
	w.suppressInfo = true
	agg := newConnAggregator()
	parser := newSingboxConnParser()
	w.onLine = func(line string) {
		if rc, ok := parser.feed(line); ok {
			agg.add(rc)
		}
	}
	// Split writes mid-line, as exec pipes do.
	_, _ = w.Write([]byte("INFO[0001] [42 0ms] inbound/hysteria2[hy2-443]: inbound connection from 203.0.113.6:50000\nINFO[0001] [42 0ms] inbound/hysteria2[hy2-443]: [u-sub-su-1@node#hy2-443] inbound conn"))
	_, _ = w.Write([]byte("ection to example.com:443\n"))
	_, _ = w.Write([]byte("WARN[0002] dial failed, retrying\n"))
	_, _ = w.Write([]byte("ERROR[0003] inbound failed: panic: boom\n"))
	got := out.String()
	if strings.Contains(got, "INFO[") || strings.Contains(got, "203.0.113.6") {
		t.Errorf("INFO line forwarded to agent log:\n%s", got)
	}
	if !strings.Contains(got, "WARN[0002] dial failed") || !strings.Contains(got, "ERROR[0003]") {
		t.Errorf("WARN/ERROR not forwarded:\n%s", got)
	}
	drained := agg.drain()
	if len(drained) != 1 || drained[0].sourceIP != "203.0.113.6" {
		t.Errorf("aggregator = %+v, want the paired connection", drained)
	}
	for _, line := range buf.Lines(0) {
		if strings.Contains(line, "INFO[") || strings.Contains(line, "203.0.113.6") {
			t.Errorf("connection line in ring buffer (health.logs): %q", line)
		}
	}
}

// TestRenderConnectionLogSettings: sing-box renders log level
// info; Xray renders log.access when a path is given and omits
// it when empty (the degradation path).
func TestRenderConnectionLogSettings(t *testing.T) {
	sbData, _, _, _, err := renderSingboxConfig(testSingboxDoc(), "")
	if err != nil {
		t.Fatalf("renderSingboxConfig: %v", err)
	}
	sb := decodeSingbox(t, sbData)
	logBlock, _ := sb["log"].(map[string]any)
	if logBlock["level"] != "info" {
		t.Errorf("sing-box log level = %v, want info", logBlock["level"])
	}

	access := filepath.Join(t.TempDir(), "xray-access.log")
	xData, _, _, _, err := renderXrayConfig(testRealityDoc(), 10085, "", access)
	if err != nil {
		t.Fatalf("renderXrayConfig with access: %v", err)
	}
	x := parseXrayJSON(t, xData)
	xlog, _ := x.m["log"].(map[string]any)
	if xlog["access"] != access || xlog["loglevel"] != "warning" {
		t.Errorf("xray log block = %v, want access=%s loglevel=warning", xlog, access)
	}

	xData, _, _, _, err = renderXrayConfig(testRealityDoc(), 10085, "", "")
	if err != nil {
		t.Fatalf("renderXrayConfig without access: %v", err)
	}
	x = parseXrayJSON(t, xData)
	xlog, _ = x.m["log"].(map[string]any)
	if _, present := xlog["access"]; present {
		t.Errorf("empty access path must omit the key: %v", xlog)
	}
}

// TestConnectionsReportJSON: the field rides at the report top
// level with the panel's key names, and is omitted when empty.
func TestConnectionsReportJSON(t *testing.T) {
	rep := trafficReport{Connections: []trafficConnectionRow{
		{UserKey: "subuser:su-1", SourceIP: "203.0.113.1", Protocol: "vless", InboundTag: "reality-443"},
	}}
	data, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"connections":[`, `"user_key":"subuser:su-1"`, `"source_ip":"203.0.113.1"`, `"protocol":"vless"`, `"inbound_tag":"reality-443"`} {
		if !strings.Contains(string(data), want) {
			t.Errorf("report JSON missing %s: %s", want, data)
		}
	}
	data, err = json.Marshal(trafficReport{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "connections") {
		t.Errorf("empty connections must be omitted: %s", data)
	}
}

// TestInboundProtocolsMapping: tag->protocol comes from the last
// applied doc, lowercased.
func TestInboundProtocolsMapping(t *testing.T) {
	ap := newConfigApplier(&Config{}, nil, nil)
	if got := ap.inboundProtocols(); got != nil {
		t.Errorf("no doc = %v, want nil", got)
	}
	ap.lastDoc = &nodeConfig{Inbounds: []configInbound{
		{InboundTag: "reality-443", Protocol: "VLESS"},
		{InboundTag: "hy2-443", Protocol: "hysteria2"},
		{InboundTag: "", Protocol: "trojan"},
	}}
	got := ap.inboundProtocols()
	if got["reality-443"] != "vless" || got["hy2-443"] != "hysteria2" || len(got) != 2 {
		t.Errorf("inboundProtocols = %v", got)
	}
}

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// --- Egress IP-version routing (agent 0.1.18, panel 1.4.99) ---
//
// egress_ip_version per inbound (auto/v4/v6, missing = auto):
// only inbounds with an upstream are affected; the version rules
// sit before the upstream rules in both renderers, and only ever
// block — an upstream inbound never routes to direct.

func TestParseEgressIPVersion(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"", "auto"},
		{"auto", "auto"},
		{"AUTO", "auto"},
		{"v4", "v4"},
		{"V4", "v4"},
		{"v6", "v6"},
		{" v6 ", "v6"},
		{"bogus", "auto"},
		{"direct", "auto"}, // the cut "v6 via direct" option never parses back in
	}
	for _, c := range cases {
		if got := parseEgressIPVersion(c.in); got != c.want {
			t.Errorf("parseEgressIPVersion(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestEffectiveAllow(t *testing.T) {
	capV6 := upstreamCap{Host: "203.0.113.10", Port: 11080, IPv6: true}
	capNoV6 := upstreamCap{Host: "203.0.113.10", Port: 11080, IPv6: false}
	cases := []struct {
		name   string
		mode   string
		nodeV6 bool
		cap    upstreamCap
		wantV4 bool
		wantV6 bool
	}{
		{"v4 always v4-only", "v4", true, capV6, true, false},
		{"v4 without node v6", "v4", false, capNoV6, true, false},
		{"v6 always v6-only", "v6", false, capNoV6, false, true},
		{"v6 with node v6", "v6", true, capV6, false, true},
		{"auto both when node + probe agree", "auto", true, capV6, true, true},
		{"auto v4-only when node has no v6", "auto", false, capV6, true, false},
		{"auto v4-only when probe saw no v6", "auto", true, capNoV6, true, false},
		{"auto v4-only when unprobed", "auto", true, upstreamCap{}, true, false},
		{"missing mode is auto", "", true, capV6, true, true},
		{"unknown mode is auto", "bogus", true, capV6, true, true},
	}
	for _, c := range cases {
		v4, v6 := effectiveAllow(c.mode, c.nodeV6, c.cap)
		if v4 != c.wantV4 || v6 != c.wantV6 {
			t.Errorf("%s: effectiveAllow = (%v,%v), want (%v,%v)", c.name, v4, v6, c.wantV4, c.wantV6)
		}
	}
}

func TestUpstreamCapsStoreRev(t *testing.T) {
	s := newUpstreamCapsStore()
	if s.Rev() != 0 {
		t.Fatalf("fresh store rev = %d, want 0", s.Rev())
	}
	s.Set([]upstreamCap{{Host: "203.0.113.10", Port: 11080, IPv6: false, UDP: false}})
	if s.Rev() != 1 {
		t.Fatalf("first set rev = %d, want 1", s.Rev())
	}
	// Same values again: no bump (a stable false must not
	// restart the cores every minute).
	s.Set([]upstreamCap{{Host: "203.0.113.10", Port: 11080, IPv6: false, UDP: false}})
	if s.Rev() != 1 {
		t.Fatalf("identical set rev = %d, want 1", s.Rev())
	}
	s.Set([]upstreamCap{{Host: "203.0.113.10", Port: 11080, IPv6: true, UDP: false}})
	if s.Rev() != 2 {
		t.Fatalf("changed set rev = %d, want 2", s.Rev())
	}
	if c, ok := s.Get("203.0.113.10", 11080); !ok || !c.IPv6 {
		t.Errorf("Get = %+v %v, want ipv6=true", c, ok)
	}
	if _, ok := s.Get("203.0.113.99", 11080); ok {
		t.Errorf("Get for unprobed upstream returned a cap")
	}
	s.Set([]upstreamCap{
		{Host: "203.0.113.20", Port: 1080},
		{Host: "203.0.113.10", Port: 11080, IPv6: true},
	})
	snap := s.Snapshot()
	if len(snap) != 2 || snap[0].Host != "203.0.113.10" || snap[1].Host != "203.0.113.20" {
		t.Errorf("Snapshot = %+v, want sorted by host", snap)
	}
}

// relayCtx builds an egress ctx with fake relay ports for the
// given upstreams (tests render, they do not run relays).
func relayCtx(t *testing.T, nodeV6 bool, caps []upstreamCap, ports map[*configUpstream]int) egressCtx {
	t.Helper()
	ctx := egressCtx{NodeHasIPv6: nodeV6, Caps: map[string]upstreamCap{}, RelayPorts: map[string]int{}}
	for _, c := range caps {
		ctx.Caps[upstreamCapKey(c.Host, c.Port)] = c
	}
	for u, p := range ports {
		ctx.RelayPorts[upstreamIdentityKey(u)] = p
	}
	return ctx
}

// xrayRules pulls the routing rules out of a rendered Xray config.
func xrayRules(t *testing.T, data []byte) []map[string]any {
	t.Helper()
	p := parseXrayJSON(t, data)
	raw, ok := strMap(t, p.m["routing"])["rules"].([]any)
	if !ok {
		t.Fatalf("routing rules missing: %v", p.m["routing"])
	}
	out := make([]map[string]any, 0, len(raw))
	for _, r := range raw {
		out = append(out, strMap(t, r))
	}
	return out
}

// ruleHasIP reports whether an Xray rule blocks the given CIDR.
func ruleHasIP(rule map[string]any, cidr string) bool {
	ips, ok := rule["ip"].([]any)
	if !ok {
		return false
	}
	for _, v := range ips {
		if v == cidr {
			return true
		}
	}
	return false
}

// ruleTags returns an Xray rule's inboundTag list as strings.
func ruleTags(rule map[string]any) []string {
	raw, ok := rule["inboundTag"].([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, v := range raw {
		if s, ok := v.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// TestEgressXrayThreeModes: one follow inbound (node upstream)
// rendered under v4 / v6 / auto, plus the no-upstream identity
// check and the missing-relay failure.
func TestEgressXrayThreeModes(t *testing.T) {
	nodeUp := &configUpstream{Host: "203.0.113.10", Port: 11080, Username: "res-user", Password: "res-pass"}
	base := func() *nodeConfig {
		doc := testRealityDoc()
		doc.Upstream = nodeUp
		doc.Inbounds[0].UpstreamMode = "follow" // reality-443
		doc.Inbounds[1].UpstreamMode = "direct" // xhttp-443
		doc.Inbounds[2].UpstreamMode = "direct" // hy2-443 (Xray skips it)
		return doc
	}
	ctx := relayCtx(t, false, nil, map[*configUpstream]int{nodeUp: 18091})

	// v4: block ::/0 for reality-443, TCP -> upstream, UDP -> relay.
	doc := base()
	doc.Inbounds[0].EgressIPVersion = "v4"
	data, _, _, _, err := renderXrayConfig(doc, 10085, "", "", ctx)
	if err != nil {
		t.Fatalf("render v4: %v", err)
	}
	rules := xrayRules(t, data)
	if len(rules) != 4 {
		t.Fatalf("v4 rules = %d, want api + block + tcp + udp: %v", len(rules), rules)
	}
	if block := rules[1]; block["outboundTag"] != "block" || !ruleHasIP(block, "::/0") || ruleHasIP(block, "0.0.0.0/0") {
		t.Errorf("v4 block rule = %v, want ip [::/0] -> block", block)
	} else if tags := ruleTags(block); len(tags) != 1 || tags[0] != "reality-443" {
		t.Errorf("v4 block rule tags = %v, want [reality-443]", tags)
	}
	if tcp := rules[2]; tcp["outboundTag"] != "upstream" || tcp["network"] != "tcp" {
		t.Errorf("v4 tcp rule = %v, want network tcp -> upstream", tcp)
	}
	if udp := rules[3]; udp["outboundTag"] != "upstream-relay" || udp["network"] != "udp" {
		t.Errorf("v4 udp rule = %v, want network udp -> upstream-relay", udp)
	}
	p := parseXrayJSON(t, data)
	relay := findOutbound(t, p.m, "upstream-relay")
	srv := strMap(t, strMap(t, relay["settings"])["servers"].([]any)[0])
	if srv["address"] != "127.0.0.1" || srv["port"] != float64(18091) {
		t.Errorf("relay outbound server = %v, want 127.0.0.1:18091", srv)
	}
	if findOutbound(t, p.m, "upstream")["protocol"] != "socks" {
		t.Errorf("upstream outbound missing")
	}
	// No rule may send an upstream inbound to direct.
	for _, r := range rules {
		if r["outboundTag"] == "direct" {
			if tags := ruleTags(r); len(tags) > 0 {
				t.Errorf("rule routes an inbound to direct: %v", r)
			}
		}
	}

	// v6: block 0.0.0.0/0, same TCP/UDP split.
	doc = base()
	doc.Inbounds[0].EgressIPVersion = "v6"
	data, _, _, _, err = renderXrayConfig(doc, 10085, "", "", ctx)
	if err != nil {
		t.Fatalf("render v6: %v", err)
	}
	rules = xrayRules(t, data)
	if len(rules) != 4 {
		t.Fatalf("v6 rules = %d, want 4: %v", len(rules), rules)
	}
	if block := rules[1]; block["outboundTag"] != "block" || !ruleHasIP(block, "0.0.0.0/0") || ruleHasIP(block, "::/0") {
		t.Errorf("v6 block rule = %v, want ip [0.0.0.0/0] -> block", block)
	}
	if rules[2]["network"] != "tcp" || rules[2]["outboundTag"] != "upstream" {
		t.Errorf("v6 tcp rule = %v", rules[2])
	}
	if rules[3]["network"] != "udp" || rules[3]["outboundTag"] != "upstream-relay" {
		t.Errorf("v6 udp rule = %v", rules[3])
	}

	// auto with node v6 + probed upstream v6: no block rule.
	doc = base()
	doc.Inbounds[0].EgressIPVersion = "auto"
	ctxBoth := relayCtx(t, true, []upstreamCap{{Host: "203.0.113.10", Port: 11080, IPv6: true}}, map[*configUpstream]int{nodeUp: 18091})
	data, _, _, _, err = renderXrayConfig(doc, 10085, "", "", ctxBoth)
	if err != nil {
		t.Fatalf("render auto+both: %v", err)
	}
	rules = xrayRules(t, data)
	if len(rules) != 3 {
		t.Fatalf("auto+both rules = %d, want api + tcp + udp (no block): %v", len(rules), rules)
	}
	if rules[1]["outboundTag"] != "upstream" || rules[1]["network"] != "tcp" {
		t.Errorf("auto+both tcp rule = %v", rules[1])
	}
	if rules[2]["outboundTag"] != "upstream-relay" || rules[2]["network"] != "udp" {
		t.Errorf("auto+both udp rule = %v", rules[2])
	}

	// auto unprobed (no caps): v4-only block, like v4.
	doc = base()
	data, _, _, _, err = renderXrayConfig(doc, 10085, "", "", ctx)
	if err != nil {
		t.Fatalf("render auto-unprobed: %v", err)
	}
	rules = xrayRules(t, data)
	if len(rules) != 4 || rules[1]["outboundTag"] != "block" || !ruleHasIP(rules[1], "::/0") {
		t.Errorf("auto-unprobed rules = %v, want a ::/0 block first", rules)
	}

	// Missing relay port: render error, fail closed.
	doc = base()
	doc.Inbounds[0].EgressIPVersion = "v4"
	if _, _, _, _, err := renderXrayConfig(doc, 10085, "", "", egressCtx{}); err == nil {
		t.Errorf("render without relay port: no error, want a render error")
	}
}

// TestEgressNoUpstreamByteIdentical: without any upstream the
// renderers must be byte-identical with and without an egress ctx.
func TestEgressNoUpstreamByteIdentical(t *testing.T) {
	doc := testRealityDoc()
	plain, _, _, _, err := renderXrayConfig(doc, 10085, "", "")
	if err != nil {
		t.Fatalf("render xray plain: %v", err)
	}
	withCtx, _, _, _, err := renderXrayConfig(doc, 10085, "", "", egressCtx{NodeHasIPv6: true})
	if err != nil {
		t.Fatalf("render xray with ctx: %v", err)
	}
	if string(plain) != string(withCtx) {
		t.Fatalf("no-upstream xray render changed with an egress ctx")
	}
	certsDir := filepath.Join(t.TempDir(), "certs")
	writeTestCert(t, certsDir, 1, "node.example.com")
	sdoc := testSingboxDoc()
	splain, _, _, _, err := renderSingboxConfig(sdoc, certsDir)
	if err != nil {
		t.Fatalf("render sing-box plain: %v", err)
	}
	swctx, _, _, _, err := renderSingboxConfig(sdoc, certsDir, egressCtx{NodeHasIPv6: true})
	if err != nil {
		t.Fatalf("render sing-box with ctx: %v", err)
	}
	if string(splain) != string(swctx) {
		t.Fatalf("no-upstream sing-box render changed with an egress ctx")
	}
}

// singboxRules pulls the route rules out of a rendered sing-box config.
func singboxRules(t *testing.T, data []byte) []map[string]any {
	t.Helper()
	decoded := decodeSingbox(t, data)
	route, ok := decoded["route"].(map[string]any)
	if !ok {
		t.Fatalf("route missing: %v", decoded["route"])
	}
	raw, ok := route["rules"].([]any)
	if !ok {
		return nil
	}
	out := make([]map[string]any, 0, len(raw))
	for _, r := range raw {
		out = append(out, strMap(t, r))
	}
	return out
}

// TestEgressSingboxThreeModes mirrors TestEgressXrayThreeModes
// for the sing-box renderer (ip_version block rules).
func TestEgressSingboxThreeModes(t *testing.T) {
	certsDir := filepath.Join(t.TempDir(), "certs")
	writeTestCert(t, certsDir, 1, "node.example.com")
	nodeUp := &configUpstream{Host: "203.0.113.10", Port: 11080, Username: "res-user", Password: "res-pass"}
	base := func() *nodeConfig {
		doc := testSingboxDoc()
		doc.Upstream = nodeUp
		doc.Inbounds[0].UpstreamMode = "custom" // hy2-443: own proxy
		doc.Inbounds[0].UpstreamHost = "203.0.113.30"
		doc.Inbounds[0].UpstreamPort = 1080
		doc.Inbounds[0].UpstreamUsername = "cu"
		doc.Inbounds[0].UpstreamPassword = "cp"
		doc.Inbounds[1].UpstreamMode = "follow" // tuic-443: node upstream
		doc.Inbounds[2].UpstreamMode = "direct" // anytls-443
		return doc
	}
	customUp := &configUpstream{Host: "203.0.113.30", Port: 1080, Username: "cu", Password: "cp"}
	ctx := relayCtx(t, false, nil, map[*configUpstream]int{nodeUp: 18091, customUp: 18092})

	// v4 on hy2-443, v6 on tuic-443: two block rules (grouped),
	// then tcp/udp per outbound (sorted: upstream first).
	doc := base()
	doc.Inbounds[0].EgressIPVersion = "v4"
	doc.Inbounds[1].EgressIPVersion = "v6"
	data, _, _, _, err := renderSingboxConfig(doc, certsDir, ctx)
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	rules := singboxRules(t, data)
	if len(rules) != 6 {
		t.Fatalf("rules = %d, want 2 block + 2 tcp + 2 udp: %v", len(rules), rules)
	}
	// Block rules first: v6-block (ip_version 6) for hy2, then
	// v4-block (ip_version 4) for tuic.
	if rules[0]["outbound"] != "block" || rules[0]["ip_version"] != float64(6) {
		t.Errorf("first block rule = %v, want ip_version 6 -> block", rules[0])
	}
	if inb, ok := rules[0]["inbound"].([]any); !ok || len(inb) != 1 || inb[0] != "hy2-443" {
		t.Errorf("first block rule inbound = %v, want [hy2-443]", rules[0]["inbound"])
	}
	if rules[1]["outbound"] != "block" || rules[1]["ip_version"] != float64(4) {
		t.Errorf("second block rule = %v, want ip_version 4 -> block", rules[1])
	}
	if inb, ok := rules[1]["inbound"].([]any); !ok || len(inb) != 1 || inb[0] != "tuic-443" {
		t.Errorf("second block rule inbound = %v, want [tuic-443]", rules[1]["inbound"])
	}
	// TCP/UDP split, sorted by outbound tag ("upstream" first).
	if rules[2]["outbound"] != "upstream" || rules[2]["network"] != "tcp" {
		t.Errorf("node tcp rule = %v", rules[2])
	}
	if rules[3]["outbound"] != "upstream-relay" || rules[3]["network"] != "udp" {
		t.Errorf("node udp rule = %v", rules[3])
	}
	if rules[4]["outbound"] != "upstream-hy2-443" || rules[4]["network"] != "tcp" {
		t.Errorf("custom tcp rule = %v", rules[4])
	}
	if rules[5]["outbound"] != "upstream-relay-hy2-443" || rules[5]["network"] != "udp" {
		t.Errorf("custom udp rule = %v", rules[5])
	}
	decoded := decodeSingbox(t, data)
	if route := decoded["route"].(map[string]any); route["final"] != "direct" {
		t.Errorf("route final = %v, want direct", route["final"])
	}
	relay := findOutbound(t, decoded, "upstream-relay")
	if relay["type"] != "socks" || relay["server"] != "127.0.0.1" || relay["server_port"] != float64(18091) {
		t.Errorf("relay outbound = %v, want socks 127.0.0.1:18091", relay)
	}
	if findOutbound(t, decoded, "upstream-relay-hy2-443")["server_port"] != float64(18092) {
		t.Errorf("custom relay outbound has the wrong port")
	}

	// auto with node v6 + probed v6 on both upstreams: no blocks.
	doc = base()
	ctxBoth := relayCtx(t, true,
		[]upstreamCap{{Host: "203.0.113.10", Port: 11080, IPv6: true}, {Host: "203.0.113.30", Port: 1080, IPv6: true}},
		map[*configUpstream]int{nodeUp: 18091, customUp: 18092})
	data, _, _, _, err = renderSingboxConfig(doc, certsDir, ctxBoth)
	if err != nil {
		t.Fatalf("render auto+both: %v", err)
	}
	rules = singboxRules(t, data)
	if len(rules) != 4 {
		t.Fatalf("auto+both rules = %d, want 2 tcp + 2 udp (no block): %v", len(rules), rules)
	}
	for _, r := range rules {
		if r["outbound"] == "block" {
			t.Errorf("auto+both carries a block rule: %v", r)
		}
	}

	// Missing relay port: render error, fail closed.
	doc = base()
	if _, _, _, _, err := renderSingboxConfig(doc, certsDir, egressCtx{}); err == nil {
		t.Errorf("render without relay port: no error, want a render error")
	}
}

// TestEgressFallbackPlan: old panel (no modes at all) — the whole
// node via the node upstream, split TCP/UDP, per-inbound version
// rules still applied, final stays direct (sing-box) / catch-all
// rules (Xray).
func TestEgressFallbackPlan(t *testing.T) {
	nodeUp := &configUpstream{Host: "203.0.113.10", Port: 11080}
	ctx := relayCtx(t, false, nil, map[*configUpstream]int{nodeUp: 18091})

	// Xray fallback: api + block(::/0, both inbounds) + tcp + udp catch-alls.
	doc := testRealityDoc()
	doc.Upstream = nodeUp
	data, _, _, _, err := renderXrayConfig(doc, 10085, "", "", ctx)
	if err != nil {
		t.Fatalf("render xray fallback: %v", err)
	}
	rules := xrayRules(t, data)
	if len(rules) != 4 {
		t.Fatalf("xray fallback rules = %d, want api + block + tcp + udp: %v", len(rules), rules)
	}
	if block := rules[1]; block["outboundTag"] != "block" || !ruleHasIP(block, "::/0") {
		t.Errorf("xray fallback block = %v, want ::/0 -> block", block)
	} else if tags := ruleTags(block); len(tags) != 2 || tags[0] != "reality-443" || tags[1] != "xhttp-443" {
		t.Errorf("xray fallback block tags = %v, want [reality-443 xhttp-443]", tags)
	}
	if rules[2]["network"] != "tcp" || rules[2]["outboundTag"] != "upstream" || len(ruleTags(rules[2])) != 0 {
		t.Errorf("xray fallback tcp = %v, want catch-all network tcp -> upstream", rules[2])
	}
	if rules[3]["network"] != "udp" || rules[3]["outboundTag"] != "upstream-relay" {
		t.Errorf("xray fallback udp = %v, want catch-all network udp -> upstream-relay", rules[3])
	}

	// sing-box fallback: block + tcp + udp over all rendered tags, final direct.
	certsDir := filepath.Join(t.TempDir(), "certs")
	writeTestCert(t, certsDir, 1, "node.example.com")
	sdoc := testSingboxDoc()
	sdoc.Upstream = nodeUp
	sdata, _, _, _, err := renderSingboxConfig(sdoc, certsDir, ctx)
	if err != nil {
		t.Fatalf("render sing-box fallback: %v", err)
	}
	decoded := decodeSingbox(t, sdata)
	if route := decoded["route"].(map[string]any); route["final"] != "direct" {
		t.Errorf("sing-box fallback final = %v, want direct (explicit rules now carry the fallback)", route["final"])
	}
	srules := singboxRules(t, sdata)
	if len(srules) != 3 {
		t.Fatalf("sing-box fallback rules = %d, want block + tcp + udp: %v", len(srules), srules)
	}
	if srules[0]["outbound"] != "block" || srules[0]["ip_version"] != float64(6) {
		t.Errorf("sing-box fallback block = %v, want ip_version 6 -> block", srules[0])
	}
	if srules[1]["network"] != "tcp" || srules[1]["outbound"] != "upstream" {
		t.Errorf("sing-box fallback tcp = %v", srules[1])
	}
	if srules[2]["network"] != "udp" || srules[2]["outbound"] != "upstream-relay" {
		t.Errorf("sing-box fallback udp = %v", srules[2])
	}
	if inb, ok := srules[1]["inbound"].([]any); !ok || len(inb) != 3 {
		t.Errorf("sing-box fallback tcp inbound = %v, want all 3 rendered tags", srules[1]["inbound"])
	}
}

// TestEgressConfigDecoding: the panel's egress_ip_version field
// decodes (and an old panel body without it decodes to auto).
func TestEgressConfigDecoding(t *testing.T) {
	body := `{"ok":true,"node_id":1,"config_version":3,"inbounds":[
		{"inbound_tag":"reality-443","protocol":"vless","enabled":true,"upstream_mode":"follow","egress_ip_version":"v4"},
		{"inbound_tag":"hy2-443","protocol":"hysteria2","enabled":true,"upstream_mode":"custom","upstream_host":"203.0.113.30","upstream_port":1080}
	]}`
	var nc nodeConfig
	if err := json.Unmarshal([]byte(body), &nc); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if nc.Inbounds[0].EgressIPVersion != "v4" {
		t.Errorf("reality egress = %q, want v4", nc.Inbounds[0].EgressIPVersion)
	}
	if nc.Inbounds[1].EgressIPVersion != "" {
		t.Errorf("hy2 egress = %q, want empty (missing = auto)", nc.Inbounds[1].EgressIPVersion)
	}
	if parseEgressIPVersion(nc.Inbounds[1].EgressIPVersion) != "auto" {
		t.Errorf("missing mode does not parse as auto")
	}
}

// TestValidateEgressConfigs runs the real cores' own check over
// the new rendering (v4 block + split tcp/udp + relay outbound).
func TestValidateEgressConfigs(t *testing.T) {
	xrayBin := realXrayBin(t)
	sbBin := realSingboxBin(t)
	nodeUp := &configUpstream{Host: "203.0.113.10", Port: 11080}
	ctx := relayCtx(t, false, nil, map[*configUpstream]int{nodeUp: 18091})

	doc := testRealityDoc()
	doc.Upstream = nodeUp
	doc.Inbounds[0].UpstreamMode = "follow"
	doc.Inbounds[0].EgressIPVersion = "v4"
	doc.Inbounds[1].UpstreamMode = "direct"
	doc.Inbounds[2].UpstreamMode = "direct"
	data, _, _, _, err := renderXrayConfig(doc, 10085, "", "", ctx)
	if err != nil {
		t.Fatalf("render xray: %v", err)
	}
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "xray.json")
	if err := os.WriteFile(cfgPath, data, 0o600); err != nil {
		t.Fatalf("write xray config: %v", err)
	}
	if err := validateXrayConfig(xrayBin, cfgPath); err != nil {
		t.Fatalf("real xray rejected the egress config: %v", err)
	}

	certsDir := filepath.Join(dir, "certs")
	writeTestCert(t, certsDir, 1, "node.example.com")
	sdoc := testSingboxDoc()
	sdoc.Upstream = nodeUp
	sdoc.Inbounds[0].UpstreamMode = "follow"
	sdoc.Inbounds[0].EgressIPVersion = "v4"
	sdoc.Inbounds[1].UpstreamMode = "direct"
	sdoc.Inbounds[2].UpstreamMode = "direct"
	sdata, _, _, _, err := renderSingboxConfig(sdoc, certsDir, ctx)
	if err != nil {
		t.Fatalf("render sing-box: %v", err)
	}
	sbPath := filepath.Join(dir, "sing-box.json")
	if err := os.WriteFile(sbPath, sdata, 0o600); err != nil {
		t.Fatalf("write sing-box config: %v", err)
	}
	if err := validateSingboxConfig(sbBin, sbPath); err != nil {
		t.Fatalf("real sing-box rejected the egress config: %v", err)
	}
}

// TestReporterProbeUpstreams: the 60 s tick probes each distinct
// upstream once (fake probe here) and the report carries the
// results as top-level upstream_caps; with no upstreams the key
// is absent, and the health block never carries it (0.1.19: the
// panel reads it at the top level and its strict decoder rejects
// it inside health).
func TestReporterProbeUpstreams(t *testing.T) {
	dir := t.TempDir()
	cfg := &Config{
		XrayPath: fakeBinary(t, "if [ \"$2\" = \"-test\" ]; then exit 0; fi\nsleep 300"), XrayConfigPath: filepath.Join(dir, "xray.json"),
		APIPort: 10085, ControlAddr: "127.0.0.1:0",
		SpoolPath: filepath.Join(dir, "spool.json"),
	}
	sup := newSupervisor(cfg.XrayPath, cfg.XrayConfigPath)
	ap := newConfigApplier(cfg, sup, nil)
	defer sup.Stop()
	if err := sup.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	waitFor(t, 5*time.Second, "xray to start", sup.IsRunning)
	rep := newTrafficReporter(cfg, nil, sup, nil, ap, nil)
	reportOf := func() trafficReport {
		return rep.buildReport(time.Unix(1799999400, 0), time.Unix(1799999460, 0), statsDelta{}, nil, nil)
	}

	// No applied config yet: nothing to probe, no key.
	rep.probeUpstream = func(u *configUpstream) upstreamCap {
		t.Errorf("probe ran with no applied config (upstream %s:%d)", u.Host, u.Port)
		return upstreamCap{}
	}
	rep.probeUpstreams()
	got := reportOf()
	if got.UpstreamCaps != nil {
		t.Errorf("report upstream_caps = %+v, want nil (nothing probed)", got.UpstreamCaps)
	}
	data, err := json.Marshal(got)
	if err != nil {
		t.Fatalf("marshal report: %v", err)
	}
	if strings.Contains(string(data), "upstream_caps") {
		t.Errorf("report JSON must not contain upstream_caps before any probe: %s", data)
	}
	if strings.Contains(string(data), `"health":{`) {
		var m map[string]any
		if err := json.Unmarshal(data, &m); err != nil {
			t.Fatalf("unmarshal report: %v", err)
		}
		if h, ok := m["health"].(map[string]any); ok {
			if _, ok := h["upstream_caps"]; ok {
				t.Errorf("health block must not contain upstream_caps: %s", data)
			}
		}
	}

	// Two inbounds share one node upstream, one has its own:
	// two distinct probes, sorted in the report list.
	nodeUp := &configUpstream{Host: "203.0.113.10", Port: 11080}
	doc := testRealityDoc()
	doc.Upstream = nodeUp
	doc.Inbounds[0].UpstreamMode = "follow"
	doc.Inbounds[1].UpstreamMode = "custom"
	doc.Inbounds[1].UpstreamHost = "203.0.113.30"
	doc.Inbounds[1].UpstreamPort = 1080
	ap.lastDoc = doc
	probed := map[string]bool{}
	rep.probeUpstream = func(u *configUpstream) upstreamCap {
		probed[upstreamCapKey(u.Host, u.Port)] = true
		return upstreamCap{Host: u.Host, Port: u.Port, IPv6: u.Port == 11080, UDP: true}
	}
	rep.probeUpstreams()
	if len(probed) != 2 || !probed["203.0.113.10:11080"] || !probed["203.0.113.30:1080"] {
		t.Errorf("probed = %v, want one probe per distinct upstream", probed)
	}
	got = reportOf()
	if len(got.UpstreamCaps) != 2 {
		t.Fatalf("report upstream_caps = %+v, want 2 entries", got.UpstreamCaps)
	}
	if got.UpstreamCaps[0].Host != "203.0.113.10" || !got.UpstreamCaps[0].IPv6 || !got.UpstreamCaps[0].UDP {
		t.Errorf("caps[0] = %+v, want node upstream ipv6+udp true", got.UpstreamCaps[0])
	}
	if got.UpstreamCaps[1].Host != "203.0.113.30" || got.UpstreamCaps[1].IPv6 || !got.UpstreamCaps[1].UDP {
		t.Errorf("caps[1] = %+v, want custom upstream ipv6 false udp true", got.UpstreamCaps[1])
	}
	data, err = json.Marshal(got)
	if err != nil {
		t.Fatalf("marshal report: %v", err)
	}
	if !strings.Contains(string(data), `"upstream_caps":[{"host":"203.0.113.10","port":11080,"ipv6":true,"udp":true},{"host":"203.0.113.30","port":1080,"ipv6":false,"udp":true}]`) {
		t.Errorf("report JSON upstream_caps shape wrong: %s", data)
	}
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatalf("unmarshal report: %v", err)
	}
	if h, ok := m["health"].(map[string]any); ok {
		if _, ok := h["upstream_caps"]; ok {
			t.Errorf("health block must not contain upstream_caps: %s", data)
		}
	}
}

// TestApplyIfCapsChanged: a probe round that proves upstream IPv6
// flips an auto inbound from v4-only to both-versions, and the
// applier re-renders (real Xray restarts, new render drops the
// ::/0 block). A second call with no caps change restarts nothing.
func TestApplyIfCapsChanged(t *testing.T) {
	xrayBin := realXrayBin(t)
	dir := t.TempDir()
	cfg := &Config{
		XrayPath: xrayBin, XrayConfigPath: filepath.Join(dir, "xray.json"),
		APIPort: 10086, ControlAddr: "127.0.0.1:0",
	}
	sup := newSupervisor(xrayBin, cfg.XrayConfigPath)
	ap := newConfigApplier(cfg, sup, nil)
	ap.nodeHasIPv6 = func() bool { return true }
	defer sup.Stop()

	doc := testRealXrayDoc(10086, 24444, 28444)
	doc.Upstream = &configUpstream{Host: "203.0.113.10", Port: 11080, Username: "res-user", Password: "res-pass"}
	doc.Inbounds[0].UpstreamMode = "follow" // reality-443, auto, unprobed
	doc.Inbounds[1].UpstreamMode = "direct" // xhttp-443
	doc.Inbounds[2].UpstreamMode = "direct" // hy2-443 (Xray skips it)
	if err := ap.apply(doc); err != nil {
		t.Fatalf("apply #1: %v", err)
	}
	waitFor(t, 5*time.Second, "xray to start", sup.IsRunning)
	pid1 := sup.Status().PID
	before, err := os.ReadFile(cfg.XrayConfigPath)
	if err != nil {
		t.Fatalf("read xray.json: %v", err)
	}
	if !strings.Contains(string(before), `"::/0"`) {
		t.Fatalf("apply #1 render lacks the ::/0 block (auto unprobed must be v4-only):\n%s", string(before))
	}

	// No caps change: no re-apply, no restart.
	if err := ap.applyIfCapsChanged(); err != nil {
		t.Fatalf("applyIfCapsChanged (no change): %v", err)
	}
	if pid := sup.Status().PID; pid != pid1 {
		t.Fatalf("no caps change restarted xray: %d -> %d", pid1, pid)
	}

	// Probe proves IPv6: re-render must drop the block and restart.
	ap.capsStore().Set([]upstreamCap{{Host: "203.0.113.10", Port: 11080, IPv6: true, UDP: false}})
	if err := ap.applyIfCapsChanged(); err != nil {
		t.Fatalf("applyIfCapsChanged (v6 proved): %v", err)
	}
	waitFor(t, 5*time.Second, "xray to restart", sup.IsRunning)
	pid2 := sup.Status().PID
	if pid2 == pid1 {
		t.Fatalf("caps change did not restart xray (structure should have changed)")
	}
	after, err := os.ReadFile(cfg.XrayConfigPath)
	if err != nil {
		t.Fatalf("read xray.json after: %v", err)
	}
	if strings.Contains(string(after), `"::/0"`) {
		t.Fatalf("re-render still blocks ::/0 after the probe proved IPv6:\n%s", string(after))
	}
	if !strings.Contains(string(after), `"upstream-relay"`) {
		t.Fatalf("re-render lacks the upstream-relay outbound:\n%s", string(after))
	}

	// Settled: a second call restarts nothing.
	if err := ap.applyIfCapsChanged(); err != nil {
		t.Fatalf("applyIfCapsChanged (settled): %v", err)
	}
	if pid := sup.Status().PID; pid != pid2 {
		t.Fatalf("settled caps change restarted xray: %d -> %d", pid2, pid)
	}
}

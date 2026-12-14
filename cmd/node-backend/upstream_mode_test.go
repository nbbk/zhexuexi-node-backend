package main

import (
	"os"
	"path/filepath"
	"sort"
	"testing"
)

// --- Upstream per inbound, three modes (agent 0.1.13, panel 1.4.51) ---
//
// Each inbound now carries an upstream mode instead of a bool flag:
//   - "follow": walk the node-level upstream ("upstream" outbound);
//   - "custom": this inbound's own proxy, rendered as an
//     "upstream-<tag>" socks outbound; inbounds sharing the same
//     address/port/username/password share one outbound, tagged
//     after the first inbound (sorted) in the group;
//   - "direct": never via a proxy.
// "" (or an unknown value) falls back to the legacy bool flag:
// nil = old panel, whole node via upstream; true = follow,
// false = direct. A custom proxy that fails validation is a render
// error (fail closed), same as a bad node-level upstream.

func sortedCopy1448(in []string) []string {
	out := append([]string(nil), in...)
	sort.Strings(out)
	return out
}

func TestUpstreamOutboundsForRendered(t *testing.T) {
	nodeUp := &configUpstream{Host: "203.0.113.10", Port: 11080, Username: "res-user", Password: "res-pass"}
	customA := func(tag string) configInbound {
		return configInbound{InboundTag: tag, Enabled: true, UpstreamMode: "custom",
			UpstreamHost: "203.0.113.30", UpstreamPort: 1080, UpstreamUsername: "cu", UpstreamPassword: "cp"}
	}
	doc := &nodeConfig{
		Upstream: nodeUp,
		Inbounds: []configInbound{
			{InboundTag: "reality-443", Enabled: true, UpstreamMode: "follow"},
			customA("hy2-443"),
			customA("tuic-443"), // same proxy as hy2-443: dedup into one outbound
			{InboundTag: "anytls-443", Enabled: true, UpstreamMode: "custom",
				UpstreamHost: "203.0.113.30", UpstreamPort: 1080, UpstreamUsername: "cu", UpstreamPassword: "other"}, // same host/port/user, different password: separate outbound
			{InboundTag: "xhttp-443", Enabled: true, UpstreamMode: "direct"},
			{InboundTag: "legacy-on", Enabled: true, Upstream: boolPtr1448(true)},
			{InboundTag: "legacy-off", Enabled: true, Upstream: boolPtr1448(false)},
			{InboundTag: "legacy-nil", Enabled: true},                                                     // old panel: fallback only when no rules exist
			{InboundTag: "bogus-mode", Enabled: true, UpstreamMode: "bogus", Upstream: boolPtr1448(true)}, // unknown mode: legacy bool
			{InboundTag: "off-443", Enabled: false, UpstreamMode: "custom"},                               // disabled: never resolved
		},
	}
	rules, outbounds, fallback, err := upstreamOutboundsForRendered(doc,
		[]string{"reality-443", "hy2-443", "tuic-443", "anytls-443", "xhttp-443", "legacy-on", "legacy-off", "legacy-nil", "bogus-mode"})
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	if fallback {
		t.Errorf("fallback = true, want false (explicit rules exist)")
	}
	if got := sortedCopy1448(rules["upstream"]); len(got) != 3 || got[0] != "bogus-mode" || got[1] != "legacy-on" || got[2] != "reality-443" {
		t.Errorf("upstream rule tags = %v, want [bogus-mode legacy-on reality-443]", got)
	}
	if got := rules["upstream-hy2-443"]; len(got) != 2 || got[0] != "hy2-443" || got[1] != "tuic-443" {
		t.Errorf("upstream-hy2-443 rule tags = %v, want [hy2-443 tuic-443] (dedup)", got)
	}
	if got := rules["upstream-anytls-443"]; len(got) != 1 || got[0] != "anytls-443" {
		t.Errorf("upstream-anytls-443 rule tags = %v, want [anytls-443]", got)
	}
	if len(rules) != 3 {
		t.Errorf("rules = %v, want exactly 3 outbound tags", rules)
	}
	if outbounds["upstream"] != nodeUp {
		t.Errorf("upstream outbound is not the node-level proxy")
	}
	if outbounds["upstream-hy2-443"] == nil || outbounds["upstream-hy2-443"].Host != "203.0.113.30" || outbounds["upstream-hy2-443"].Port != 1080 {
		t.Errorf("upstream-hy2-443 outbound = %+v, want the custom proxy", outbounds["upstream-hy2-443"])
	}
	if outbounds["upstream-anytls-443"] == nil || outbounds["upstream-anytls-443"].Password != "other" {
		t.Errorf("upstream-anytls-443 outbound = %+v, want the other-password proxy", outbounds["upstream-anytls-443"])
	}

	// Follow with no node-level upstream: direct, no outbound.
	docNoNode := &nodeConfig{Inbounds: []configInbound{
		{InboundTag: "a-443", Enabled: true, UpstreamMode: "follow"},
		{InboundTag: "b-443", Enabled: true, UpstreamMode: "direct"},
	}}
	rules, outbounds, fallback, err = upstreamOutboundsForRendered(docNoNode, []string{"a-443", "b-443"})
	if err != nil || fallback || len(rules) != 0 || len(outbounds) != 0 {
		t.Errorf("follow-without-node = rules %v outbounds %v fallback %v err %v, want all empty", rules, outbounds, fallback, err)
	}

	// All legacy nil + node upstream: old-panel fallback.
	docNil := &nodeConfig{Upstream: nodeUp, Inbounds: []configInbound{
		{InboundTag: "a-443", Enabled: true},
		{InboundTag: "b-443", Enabled: true},
	}}
	_, outbounds, fallback, err = upstreamOutboundsForRendered(docNil, []string{"a-443", "b-443"})
	if err != nil || !fallback || outbounds["upstream"] != nodeUp {
		t.Errorf("nil-flags = fallback %v outbounds %v err %v, want fallback with the node proxy", fallback, outbounds, err)
	}

	// All legacy nil, no node upstream: direct, no fallback.
	docNilNoUp := &nodeConfig{Inbounds: []configInbound{{InboundTag: "a-443", Enabled: true}}}
	_, outbounds, fallback, err = upstreamOutboundsForRendered(docNilNoUp, []string{"a-443"})
	if err != nil || fallback || len(outbounds) != 0 {
		t.Errorf("nil-flags-no-upstream = fallback %v outbounds %v err %v, want all empty", fallback, outbounds, err)
	}

	// Invalid custom proxies are render errors. A tag this core
	// never rendered (or a disabled inbound) is not validated.
	badCases := []struct {
		name string
		in   configInbound
	}{
		{"missing host", configInbound{InboundTag: "bad-443", Enabled: true, UpstreamMode: "custom", UpstreamPort: 1080}},
		{"port 0", configInbound{InboundTag: "bad-443", Enabled: true, UpstreamMode: "custom", UpstreamHost: "203.0.113.30", UpstreamPort: 0}},
		{"port 70000", configInbound{InboundTag: "bad-443", Enabled: true, UpstreamMode: "custom", UpstreamHost: "203.0.113.30", UpstreamPort: 70000}},
		{"username without password", configInbound{InboundTag: "bad-443", Enabled: true, UpstreamMode: "custom", UpstreamHost: "203.0.113.30", UpstreamPort: 1080, UpstreamUsername: "cu"}},
		{"password without username", configInbound{InboundTag: "bad-443", Enabled: true, UpstreamMode: "custom", UpstreamHost: "203.0.113.30", UpstreamPort: 1080, UpstreamPassword: "cp"}},
	}
	for _, bc := range badCases {
		badDoc := &nodeConfig{Inbounds: []configInbound{bc.in}}
		if _, _, _, err := upstreamOutboundsForRendered(badDoc, []string{"bad-443"}); err == nil {
			t.Errorf("%s: no error, want a render error", bc.name)
		}
	}
	// Same bad inbound, but not rendered: no error.
	badDoc := &nodeConfig{Inbounds: []configInbound{badCases[0].in}}
	if _, _, _, err := upstreamOutboundsForRendered(badDoc, []string{"other-443"}); err != nil {
		t.Errorf("unrendered bad custom: err %v, want nil", err)
	}
}

func TestUpstreamModeXray(t *testing.T) {
	doc := testRealityDoc()
	doc.Upstream = &configUpstream{Host: "203.0.113.10", Port: 11080, Username: "res-user", Password: "res-pass"}
	doc.Inbounds[0].UpstreamMode = "follow" // reality-443: node upstream
	doc.Inbounds[1].UpstreamMode = "custom" // xhttp-443: own proxy
	doc.Inbounds[1].UpstreamHost = "203.0.113.30"
	doc.Inbounds[1].UpstreamPort = 1080
	doc.Inbounds[1].UpstreamUsername = "cu"
	doc.Inbounds[1].UpstreamPassword = "cp"
	doc.Inbounds[2].UpstreamMode = "direct" // hy2-443: direct (and skipped by Xray anyway)
	// 0.1.18: both upstream inbounds are auto/unprobed (v4-only),
	// so they share one ::/0 block rule ahead of the split rules.
	ctx := relayCtx(t, false, nil, map[*configUpstream]int{
		doc.Upstream: 18091,
		&configUpstream{Host: "203.0.113.30", Port: 1080, Username: "cu", Password: "cp"}: 18092,
	})
	data, _, _, _, err := renderXrayConfig(doc, 10085, "", "", ctx)
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	p := parseXrayJSON(t, data)
	if findOutbound(t, p.m, "upstream")["protocol"] != "socks" {
		t.Errorf("upstream outbound missing")
	}
	custom := findOutbound(t, p.m, "upstream-xhttp-443")
	if custom["protocol"] != "socks" {
		t.Errorf("upstream-xhttp-443 outbound missing")
	}
	settings := strMap(t, custom["settings"])
	servers, ok := settings["servers"].([]any)
	if !ok || len(servers) != 1 {
		t.Fatalf("custom outbound servers = %v, want one server", settings["servers"])
	}
	srv := strMap(t, servers[0])
	if srv["address"] != "203.0.113.30" || srv["port"] != float64(1080) {
		t.Errorf("custom outbound server = %v, want 203.0.113.30:1080", srv)
	}
	users, ok := srv["users"].([]any)
	if !ok || len(users) != 1 || strMap(t, users[0])["user"] != "cu" || strMap(t, users[0])["pass"] != "cp" {
		t.Errorf("custom outbound users = %v, want [{cu cp}]", srv["users"])
	}
	routing := strMap(t, p.m["routing"])
	if _, ok := routing["final"]; ok {
		t.Errorf("routing carries a final key (Xray has no such field): %v", routing)
	}
	rules, ok := routing["rules"].([]any)
	if !ok || len(rules) != 6 {
		t.Fatalf("routing rules = %v, want api + block + tcp/udp follow + tcp/udp custom", routing["rules"])
	}
	block := strMap(t, rules[1])
	if block["outboundTag"] != "block" || !ruleHasIP(block, "::/0") {
		t.Errorf("block rule = %v, want ip [::/0] -> block", block)
	} else if tags := ruleTags(block); len(tags) != 2 || tags[0] != "reality-443" || tags[1] != "xhttp-443" {
		t.Errorf("block rule tags = %v, want [reality-443 xhttp-443]", tags)
	}
	follow := strMap(t, rules[2])
	if follow["outboundTag"] != "upstream" || follow["network"] != "tcp" {
		t.Errorf("follow tcp rule = %v, want network tcp -> upstream", follow)
	}
	tags, ok := follow["inboundTag"].([]any)
	if !ok || len(tags) != 1 || tags[0] != "reality-443" {
		t.Errorf("follow rule inboundTag = %v, want [reality-443]", follow["inboundTag"])
	}
	followUDP := strMap(t, rules[3])
	if followUDP["outboundTag"] != "upstream-relay" || followUDP["network"] != "udp" {
		t.Errorf("follow udp rule = %v, want network udp -> upstream-relay", followUDP)
	}
	customRule := strMap(t, rules[4])
	if customRule["outboundTag"] != "upstream-xhttp-443" || customRule["network"] != "tcp" {
		t.Errorf("custom tcp rule = %v, want network tcp -> upstream-xhttp-443", customRule)
	}
	tags, ok = customRule["inboundTag"].([]any)
	if !ok || len(tags) != 1 || tags[0] != "xhttp-443" {
		t.Errorf("custom rule inboundTag = %v, want [xhttp-443]", customRule["inboundTag"])
	}
	customUDP := strMap(t, rules[5])
	if customUDP["outboundTag"] != "upstream-relay-xhttp-443" || customUDP["network"] != "udp" {
		t.Errorf("custom udp rule = %v, want network udp -> upstream-relay-xhttp-443", customUDP)
	}

	// Dedup: two custom inbounds on the same proxy, no node
	// upstream at all — one shared outbound, one rule.
	docDedup := testRealityDoc()
	docDedup.Upstream = nil
	for i := 0; i < 2; i++ {
		docDedup.Inbounds[i].UpstreamMode = "custom"
		docDedup.Inbounds[i].UpstreamHost = "203.0.113.30"
		docDedup.Inbounds[i].UpstreamPort = 1080
		docDedup.Inbounds[i].UpstreamUsername = "cu"
		docDedup.Inbounds[i].UpstreamPassword = "cp"
	}
	docDedup.Inbounds[2].UpstreamMode = "direct"
	dataDedup, _, _, _, err := renderXrayConfig(docDedup, 10085, "", "", relayCtx(t, false, nil, map[*configUpstream]int{
		&configUpstream{Host: "203.0.113.30", Port: 1080, Username: "cu", Password: "cp"}: 18092,
	}))
	if err != nil {
		t.Fatalf("render dedup: %v", err)
	}
	pDedup := parseXrayJSON(t, dataDedup)
	if hasOutbound1448(pDedup.m, "upstream") {
		t.Errorf("dedup render still carries a node-level upstream outbound")
	}
	if findOutbound(t, pDedup.m, "upstream-reality-443")["protocol"] != "socks" {
		t.Errorf("upstream-reality-443 outbound missing")
	}
	rulesDedup, ok := strMap(t, pDedup.m["routing"])["rules"].([]any)
	if !ok || len(rulesDedup) != 4 {
		t.Fatalf("dedup routing rules = %v, want api + block + tcp + udp", pDedup.m["routing"])
	}
	if blockDedup := strMap(t, rulesDedup[1]); blockDedup["outboundTag"] != "block" || !ruleHasIP(blockDedup, "::/0") {
		t.Errorf("dedup block rule = %v, want ip [::/0] -> block", blockDedup)
	}
	ruleDedup := strMap(t, rulesDedup[2])
	if ruleDedup["outboundTag"] != "upstream-reality-443" || ruleDedup["network"] != "tcp" {
		t.Errorf("dedup rule = %v, want network tcp -> upstream-reality-443", ruleDedup)
	}
	tagsDedup, ok := ruleDedup["inboundTag"].([]any)
	if !ok || len(tagsDedup) != 2 || tagsDedup[0] != "reality-443" || tagsDedup[1] != "xhttp-443" {
		t.Errorf("dedup rule inboundTag = %v, want [reality-443 xhttp-443] sorted", ruleDedup["inboundTag"])
	}
	if udpDedup := strMap(t, rulesDedup[3]); udpDedup["outboundTag"] != "upstream-relay-reality-443" || udpDedup["network"] != "udp" {
		t.Errorf("dedup udp rule = %v, want network udp -> upstream-relay-reality-443", udpDedup)
	}

	// Invalid custom proxy: render error, fail closed.
	docBad := testRealityDoc()
	docBad.Inbounds[1].UpstreamMode = "custom"
	docBad.Inbounds[1].UpstreamHost = ""
	docBad.Inbounds[1].UpstreamPort = 1080
	if _, _, _, _, err := renderXrayConfig(docBad, 10085, "", ""); err == nil {
		t.Errorf("custom without host: no error, want a render error")
	}
}

func TestValidateXrayConfigUpstreamMode(t *testing.T) {
	xrayBin := os.Getenv("XRAY_BIN")
	if xrayBin == "" {
		xrayBin = filepath.Join(os.Getenv("HOME"), "workspace", "toolchains", "xray", "xray")
	}
	if _, err := os.Stat(xrayBin); err != nil {
		t.Skipf("no xray binary at %s", xrayBin)
	}
	doc := testRealityDoc()
	doc.Upstream = &configUpstream{Host: "203.0.113.10", Port: 11080}
	doc.Inbounds[0].UpstreamMode = "follow"
	doc.Inbounds[1].UpstreamMode = "custom"
	doc.Inbounds[1].UpstreamHost = "203.0.113.30"
	doc.Inbounds[1].UpstreamPort = 1080
	doc.Inbounds[2].UpstreamMode = "direct"
	data, _, _, _, err := renderXrayConfig(doc, 10085, "", "", relayCtx(t, false, nil, map[*configUpstream]int{
		doc.Upstream: 18091,
		&configUpstream{Host: "203.0.113.30", Port: 1080}: 18092,
	}))
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "xray.json")
	if err := os.WriteFile(cfgPath, data, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	if err := validateXrayConfig(xrayBin, cfgPath); err != nil {
		t.Fatalf("real xray rejected the per-inbound upstream-mode config: %v", err)
	}
}

func TestUpstreamModeSingbox(t *testing.T) {
	certsDir := filepath.Join(t.TempDir(), "certs")
	writeTestCert(t, certsDir, 1, "node.example.com")
	doc := testSingboxDoc()
	doc.Upstream = &configUpstream{Host: "203.0.113.10", Port: 11080, Username: "res-user", Password: "res-pass"}
	doc.Inbounds[0].UpstreamMode = "custom" // hy2-443: own proxy
	doc.Inbounds[0].UpstreamHost = "203.0.113.30"
	doc.Inbounds[0].UpstreamPort = 1080
	doc.Inbounds[0].UpstreamUsername = "cu"
	doc.Inbounds[0].UpstreamPassword = "cp"
	doc.Inbounds[1].UpstreamMode = "follow" // tuic-443: node upstream
	doc.Inbounds[2].UpstreamMode = "direct" // anytls-443: direct
	doc.Inbounds[3].UpstreamMode = "follow" // reality-443: not a sing-box inbound, must not force anything
	// 0.1.18: both upstream inbounds are auto/unprobed (v4-only),
	// so they share one ip_version 6 block rule ahead of the split rules.
	ctx := relayCtx(t, false, nil, map[*configUpstream]int{
		doc.Upstream: 18091,
		&configUpstream{Host: "203.0.113.30", Port: 1080, Username: "cu", Password: "cp"}: 18092,
	})
	data, _, _, _, err := renderSingboxConfig(doc, certsDir, ctx)
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	decoded := decodeSingbox(t, data)
	if findOutbound(t, decoded, "upstream")["type"] != "socks" {
		t.Errorf("upstream outbound missing")
	}
	custom := findOutbound(t, decoded, "upstream-hy2-443")
	if custom["type"] != "socks" || custom["server"] != "203.0.113.30" || custom["server_port"] != float64(1080) {
		t.Errorf("upstream-hy2-443 outbound = %v, want socks 203.0.113.30:1080", custom)
	}
	if custom["username"] != "cu" || custom["password"] != "cp" {
		t.Errorf("upstream-hy2-443 auth = %v/%v, want cu/cp", custom["username"], custom["password"])
	}
	route, ok := decoded["route"].(map[string]any)
	if !ok {
		t.Fatalf("route missing: %v", decoded["route"])
	}
	if route["final"] != "direct" {
		t.Errorf("route final = %v, want direct", route["final"])
	}
	rules, ok := route["rules"].([]any)
	if !ok || len(rules) != 5 {
		t.Fatalf("route rules = %v, want block + tcp/udp follow + tcp/udp custom", route["rules"])
	}
	r0 := strMap(t, rules[0])
	if r0["outbound"] != "block" || r0["ip_version"] != float64(6) {
		t.Errorf("block rule = %v, want ip_version 6 -> block", r0)
	}
	inb, ok := r0["inbound"].([]any)
	if !ok || len(inb) != 2 || inb[0] != "hy2-443" || inb[1] != "tuic-443" {
		t.Errorf("block rule inbound = %v, want [hy2-443 tuic-443] sorted", r0["inbound"])
	}
	r1 := strMap(t, rules[1])
	if r1["outbound"] != "upstream" || r1["network"] != "tcp" {
		t.Errorf("follow tcp rule = %v, want network tcp -> upstream", r1)
	}
	inb, ok = r1["inbound"].([]any)
	if !ok || len(inb) != 1 || inb[0] != "tuic-443" {
		t.Errorf("follow rule inbound = %v, want [tuic-443]", r1["inbound"])
	}
	r2 := strMap(t, rules[2])
	if r2["outbound"] != "upstream-relay" || r2["network"] != "udp" {
		t.Errorf("follow udp rule = %v, want network udp -> upstream-relay", r2)
	}
	r3 := strMap(t, rules[3])
	if r3["outbound"] != "upstream-hy2-443" || r3["network"] != "tcp" {
		t.Errorf("custom tcp rule = %v, want network tcp -> upstream-hy2-443", r3)
	}
	inb, ok = r3["inbound"].([]any)
	if !ok || len(inb) != 1 || inb[0] != "hy2-443" {
		t.Errorf("custom rule inbound = %v, want [hy2-443]", r3["inbound"])
	}
	r4 := strMap(t, rules[4])
	if r4["outbound"] != "upstream-relay-hy2-443" || r4["network"] != "udp" {
		t.Errorf("custom udp rule = %v, want network udp -> upstream-relay-hy2-443", r4)
	}

	// Dedup: hy2 + tuic on the same custom proxy, no node upstream.
	docDedup := testSingboxDoc()
	docDedup.Upstream = nil
	for i := 0; i < 2; i++ {
		docDedup.Inbounds[i].UpstreamMode = "custom"
		docDedup.Inbounds[i].UpstreamHost = "203.0.113.30"
		docDedup.Inbounds[i].UpstreamPort = 1080
		docDedup.Inbounds[i].UpstreamUsername = "cu"
		docDedup.Inbounds[i].UpstreamPassword = "cp"
	}
	docDedup.Inbounds[2].UpstreamMode = "direct"
	dataDedup, _, _, _, err := renderSingboxConfig(docDedup, certsDir, relayCtx(t, false, nil, map[*configUpstream]int{
		&configUpstream{Host: "203.0.113.30", Port: 1080, Username: "cu", Password: "cp"}: 18092,
	}))
	if err != nil {
		t.Fatalf("render dedup: %v", err)
	}
	decDedup := decodeSingbox(t, dataDedup)
	if hasOutbound1448(decDedup, "upstream") {
		t.Errorf("dedup render still carries a node-level upstream outbound")
	}
	if findOutbound(t, decDedup, "upstream-hy2-443")["type"] != "socks" {
		t.Errorf("upstream-hy2-443 outbound missing")
	}
	routeDedup, ok := decDedup["route"].(map[string]any)
	if !ok || routeDedup["final"] != "direct" {
		t.Errorf("dedup route = %v, want final direct", decDedup["route"])
	}
	rulesDedup, ok := routeDedup["rules"].([]any)
	if !ok || len(rulesDedup) != 3 {
		t.Fatalf("dedup route rules = %v, want block + tcp + udp", routeDedup["rules"])
	}
	if rb := strMap(t, rulesDedup[0]); rb["outbound"] != "block" || rb["ip_version"] != float64(6) {
		t.Errorf("dedup block rule = %v, want ip_version 6 -> block", rb)
	}
	rd := strMap(t, rulesDedup[1])
	if rd["outbound"] != "upstream-hy2-443" || rd["network"] != "tcp" {
		t.Errorf("dedup rule outbound = %v, want network tcp -> upstream-hy2-443", rd["outbound"])
	}
	inbDedup, ok := rd["inbound"].([]any)
	if !ok || len(inbDedup) != 2 || inbDedup[0] != "hy2-443" || inbDedup[1] != "tuic-443" {
		t.Errorf("dedup rule inbound = %v, want [hy2-443 tuic-443] sorted", rd["inbound"])
	}
	if ru := strMap(t, rulesDedup[2]); ru["outbound"] != "upstream-relay-hy2-443" || ru["network"] != "udp" {
		t.Errorf("dedup udp rule = %v, want network udp -> upstream-relay-hy2-443", ru)
	}

	// Mode "" everywhere (old panel): fallback, final upstream.
	docNil := testSingboxDoc()
	docNil.Upstream = &configUpstream{Host: "203.0.113.10", Port: 11080}
	dataNil, _, _, _, err := renderSingboxConfig(docNil, certsDir, relayCtx(t, false, nil, map[*configUpstream]int{docNil.Upstream: 18091}))
	if err != nil {
		t.Fatalf("render nil modes: %v", err)
	}
	routeNil, ok := decodeSingbox(t, dataNil)["route"].(map[string]any)
	if !ok || routeNil["final"] != "direct" {
		t.Errorf("nil-modes route = %v, want final direct (0.1.18: explicit rules carry the fallback)", decodeSingbox(t, dataNil)["route"])
	}
	rulesNil, ok := routeNil["rules"].([]any)
	if !ok || len(rulesNil) != 3 {
		t.Fatalf("nil-modes route rules = %v, want block + tcp + udp", routeNil)
	}
	if rb := strMap(t, rulesNil[0]); rb["outbound"] != "block" || rb["ip_version"] != float64(6) {
		t.Errorf("nil-modes block rule = %v, want ip_version 6 -> block", rb)
	}
	if rt := strMap(t, rulesNil[1]); rt["outbound"] != "upstream" || rt["network"] != "tcp" {
		t.Errorf("nil-modes tcp rule = %v, want network tcp -> upstream", rt)
	}
	if ru := strMap(t, rulesNil[2]); ru["outbound"] != "upstream-relay" || ru["network"] != "udp" {
		t.Errorf("nil-modes udp rule = %v, want network udp -> upstream-relay", ru)
	}
}

func TestValidateSingboxConfigUpstreamMode(t *testing.T) {
	bin := realSingboxBin(t)
	certsDir := filepath.Join(t.TempDir(), "certs")
	writeTestCert(t, certsDir, 1, "node.example.com")
	doc := testSingboxDoc()
	doc.Upstream = &configUpstream{Host: "203.0.113.10", Port: 11080}
	doc.Inbounds[0].UpstreamMode = "custom"
	doc.Inbounds[0].UpstreamHost = "203.0.113.30"
	doc.Inbounds[0].UpstreamPort = 1080
	doc.Inbounds[1].UpstreamMode = "follow"
	doc.Inbounds[2].UpstreamMode = "direct"
	data, _, _, _, err := renderSingboxConfig(doc, certsDir, relayCtx(t, false, nil, map[*configUpstream]int{
		doc.Upstream: 18091,
		&configUpstream{Host: "203.0.113.30", Port: 1080}: 18092,
	}))
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "sing-box.json")
	if err := os.WriteFile(cfgPath, data, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	if err := validateSingboxConfig(bin, cfgPath); err != nil {
		t.Fatalf("real sing-box rejected the per-inbound upstream-mode config: %v", err)
	}
}

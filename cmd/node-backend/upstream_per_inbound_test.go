package main

import (
	"os"
	"path/filepath"
	"testing"
)

// --- Upstream per inbound (agent 0.1.12, panel 1.4.48) ---
//
// Each inbound carries an Upstream flag now: only flagged inbounds
// route through the node upstream SOCKS5 proxy, the rest stay direct.
// Three shapes, per core:
//   - some flags on: Xray gets a rule matching only those inboundTags;
//     sing-box gets a route rule with the same inbound list and final
//     stays "direct".
//   - all flags off: no upstream outbound, no rule, final direct.
//   - all flags nil (old panel): the 0.1.10/0.1.11 catch-all — Xray
//     network tcp,udp rule, sing-box final "upstream". (The Xray
//     catch-all shape is already covered by TestRenderUpstreamXray;
//     the sing-box one by TestRenderUpstreamSingbox.)

func boolPtr1448(b bool) *bool { return &b }

// hasOutbound1448 reports whether the rendered config has an outbound
// with this tag (findOutbound fatals when missing, so absence needs
// its own check).
func hasOutbound1448(doc map[string]any, tag string) bool {
	raw, ok := doc["outbounds"].([]any)
	if !ok {
		return false
	}
	for _, r := range raw {
		if m, ok := r.(map[string]any); ok && m["tag"] == tag {
			return true
		}
	}
	return false
}

func TestUpstreamPerInboundXray(t *testing.T) {
	doc := testRealityDoc()
	doc.Upstream = &configUpstream{Host: "203.0.113.10", Port: 11080, Username: "res-user", Password: "res-pass"}
	// reality-443 walks the proxy; xhttp-443 and hy2-443 stay direct.
	doc.Inbounds[0].Upstream = boolPtr1448(true)
	doc.Inbounds[1].Upstream = boolPtr1448(false)
	doc.Inbounds[2].Upstream = boolPtr1448(false)
	// 0.1.18: the flagged inbound is auto/unprobed (v4-only).
	data, _, _, _, err := renderXrayConfig(doc, 10085, "", "", relayCtx(t, false, nil, map[*configUpstream]int{doc.Upstream: 18091}))
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	p := parseXrayJSON(t, data)
	if findOutbound(t, p.m, "upstream")["protocol"] != "socks" {
		t.Errorf("upstream outbound missing")
	}
	routing := strMap(t, p.m["routing"])
	if _, ok := routing["final"]; ok {
		t.Errorf("routing carries a final key (Xray has no such field): %v", routing)
	}
	rules, ok := routing["rules"].([]any)
	if !ok || len(rules) != 4 {
		t.Fatalf("routing rules = %v, want api + block + tcp + udp", routing["rules"])
	}
	if rule := strMap(t, rules[0]); rule["outboundTag"] != "api" {
		t.Errorf("first rule = %v, want the api rule", rule)
	}
	if block := strMap(t, rules[1]); block["outboundTag"] != "block" || !ruleHasIP(block, "::/0") {
		t.Errorf("block rule = %v, want ip [::/0] -> block", block)
	}
	rule := strMap(t, rules[2])
	if rule["outboundTag"] != "upstream" || rule["network"] != "tcp" {
		t.Errorf("upstream tcp rule = %v, want network tcp -> upstream", rule)
	}
	tags, ok := rule["inboundTag"].([]any)
	if !ok || len(tags) != 1 || tags[0] != "reality-443" {
		t.Errorf("upstream rule inboundTag = %v, want [reality-443]", rule["inboundTag"])
	}
	if udp := strMap(t, rules[3]); udp["outboundTag"] != "upstream-relay" || udp["network"] != "udp" {
		t.Errorf("upstream udp rule = %v, want network udp -> upstream-relay", udp)
	}

	// All flags off: no upstream outbound, only the api rule.
	docOff := testRealityDoc()
	docOff.Upstream = &configUpstream{Host: "203.0.113.10", Port: 11080}
	for i := range docOff.Inbounds {
		docOff.Inbounds[i].Upstream = boolPtr1448(false)
	}
	dataOff, _, _, _, err := renderXrayConfig(docOff, 10085, "", "")
	if err != nil {
		t.Fatalf("render all-off: %v", err)
	}
	pOff := parseXrayJSON(t, dataOff)
	if hasOutbound1448(pOff.m, "upstream") {
		t.Errorf("all-off render still carries an upstream outbound")
	}
	rulesOff, ok := strMap(t, pOff.m["routing"])["rules"].([]any)
	if !ok || len(rulesOff) != 1 {
		t.Errorf("all-off routing rules = %v, want only the api rule", pOff.m["routing"])
	}
}

func TestValidateXrayConfigPerInboundUpstream(t *testing.T) {
	xrayBin := os.Getenv("XRAY_BIN")
	if xrayBin == "" {
		xrayBin = filepath.Join(os.Getenv("HOME"), "workspace", "toolchains", "xray", "xray")
	}
	if _, err := os.Stat(xrayBin); err != nil {
		t.Skipf("no xray binary at %s", xrayBin)
	}
	doc := testRealityDoc()
	doc.Upstream = &configUpstream{Host: "203.0.113.10", Port: 11080}
	doc.Inbounds[0].Upstream = boolPtr1448(true)
	doc.Inbounds[1].Upstream = boolPtr1448(false)
	doc.Inbounds[2].Upstream = boolPtr1448(false)
	data, _, _, _, err := renderXrayConfig(doc, 10085, "", "", relayCtx(t, false, nil, map[*configUpstream]int{doc.Upstream: 18091}))
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "xray.json")
	if err := os.WriteFile(cfgPath, data, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	if err := validateXrayConfig(xrayBin, cfgPath); err != nil {
		t.Fatalf("real xray rejected the per-inbound upstream config: %v", err)
	}
}

func TestUpstreamPerInboundSingbox(t *testing.T) {
	certsDir := filepath.Join(t.TempDir(), "certs")
	writeTestCert(t, certsDir, 1, "node.example.com")
	doc := testSingboxDoc()
	doc.Upstream = &configUpstream{Host: "203.0.113.10", Port: 11080, Username: "res-user", Password: "res-pass"}
	// hy2-443 walks the proxy; tuic-443 and anytls-443 stay direct.
	// reality-443 is not a sing-box inbound at all.
	doc.Inbounds[0].Upstream = boolPtr1448(true)
	doc.Inbounds[1].Upstream = boolPtr1448(false)
	doc.Inbounds[2].Upstream = boolPtr1448(false)
	// 0.1.18: the flagged inbound is auto/unprobed (v4-only).
	data, _, _, _, err := renderSingboxConfig(doc, certsDir, relayCtx(t, false, nil, map[*configUpstream]int{doc.Upstream: 18091}))
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	decoded := decodeSingbox(t, data)
	if findOutbound(t, decoded, "upstream")["type"] != "socks" {
		t.Errorf("upstream outbound missing")
	}
	route, ok := decoded["route"].(map[string]any)
	if !ok {
		t.Fatalf("route missing: %v", decoded["route"])
	}
	if route["final"] != "direct" {
		t.Errorf("route final = %v, want direct (only flagged inbounds go via upstream)", route["final"])
	}
	rules, ok := route["rules"].([]any)
	if !ok || len(rules) != 3 {
		t.Fatalf("route rules = %v, want block + tcp + udp", route["rules"])
	}
	if rb := strMap(t, rules[0]); rb["outbound"] != "block" || rb["ip_version"] != float64(6) {
		t.Errorf("block rule = %v, want ip_version 6 -> block", rb)
	}
	r0 := strMap(t, rules[1])
	if r0["outbound"] != "upstream" || r0["network"] != "tcp" {
		t.Errorf("rule outbound = %v, want network tcp -> upstream", r0["outbound"])
	}
	inb, ok := r0["inbound"].([]any)
	if !ok || len(inb) != 1 || inb[0] != "hy2-443" {
		t.Errorf("rule inbound = %v, want [hy2-443]", r0["inbound"])
	}
	if ru := strMap(t, rules[2]); ru["outbound"] != "upstream-relay" || ru["network"] != "udp" {
		t.Errorf("udp rule = %v, want network udp -> upstream-relay", ru)
	}

	// All flags off: no upstream outbound, no rules, final direct.
	docOff := testSingboxDoc()
	docOff.Upstream = &configUpstream{Host: "203.0.113.10", Port: 11080}
	for i := range docOff.Inbounds {
		docOff.Inbounds[i].Upstream = boolPtr1448(false)
	}
	dataOff, _, _, _, err := renderSingboxConfig(docOff, certsDir)
	if err != nil {
		t.Fatalf("render all-off: %v", err)
	}
	decOff := decodeSingbox(t, dataOff)
	if hasOutbound1448(decOff, "upstream") {
		t.Errorf("all-off render still carries an upstream outbound")
	}
	routeOff, ok := decOff["route"].(map[string]any)
	if !ok || routeOff["final"] != "direct" {
		t.Errorf("all-off route = %v, want final direct", decOff["route"])
	}
	if _, ok := routeOff["rules"]; ok {
		t.Errorf("all-off route carries rules: %v", routeOff)
	}

	// All flags nil (old panel): fallback, final upstream, no rules.
	docNil := testSingboxDoc()
	docNil.Upstream = &configUpstream{Host: "203.0.113.10", Port: 11080}
	dataNil, _, _, _, err := renderSingboxConfig(docNil, certsDir, relayCtx(t, false, nil, map[*configUpstream]int{docNil.Upstream: 18091}))
	if err != nil {
		t.Fatalf("render nil flags: %v", err)
	}
	routeNil, ok := decodeSingbox(t, dataNil)["route"].(map[string]any)
	if !ok || routeNil["final"] != "direct" {
		t.Errorf("nil-flags route = %v, want final direct (0.1.18: explicit rules carry the fallback)", decodeSingbox(t, dataNil)["route"])
	}
	rulesNil, ok := routeNil["rules"].([]any)
	if !ok || len(rulesNil) != 3 {
		t.Fatalf("nil-flags route rules = %v, want block + tcp + udp", routeNil)
	}
	if rb := strMap(t, rulesNil[0]); rb["outbound"] != "block" || rb["ip_version"] != float64(6) {
		t.Errorf("nil-flags block rule = %v, want ip_version 6 -> block", rb)
	}
	if rt := strMap(t, rulesNil[1]); rt["outbound"] != "upstream" || rt["network"] != "tcp" {
		t.Errorf("nil-flags tcp rule = %v, want network tcp -> upstream", rt)
	}
	if ru := strMap(t, rulesNil[2]); ru["outbound"] != "upstream-relay" || ru["network"] != "udp" {
		t.Errorf("nil-flags udp rule = %v, want network udp -> upstream-relay", ru)
	}
}

func TestValidateSingboxConfigPerInboundUpstream(t *testing.T) {
	bin := realSingboxBin(t)
	certsDir := filepath.Join(t.TempDir(), "certs")
	writeTestCert(t, certsDir, 1, "node.example.com")
	doc := testSingboxDoc()
	doc.Upstream = &configUpstream{Host: "203.0.113.10", Port: 11080}
	doc.Inbounds[0].Upstream = boolPtr1448(true)
	doc.Inbounds[1].Upstream = boolPtr1448(false)
	doc.Inbounds[2].Upstream = boolPtr1448(false)
	data, _, _, _, err := renderSingboxConfig(doc, certsDir, relayCtx(t, false, nil, map[*configUpstream]int{doc.Upstream: 18091}))
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "sing-box.json")
	if err := os.WriteFile(cfgPath, data, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	if err := validateSingboxConfig(bin, cfgPath); err != nil {
		t.Fatalf("real sing-box rejected the per-inbound upstream config: %v", err)
	}
}

// TestUpstreamTagsForRendered checks the shared per-inbound decision:
// only rendered tags count, disabled inbounds never trigger the old-
// panel fallback, and the tag list comes out sorted.
func TestUpstreamTagsForRendered(t *testing.T) {
	doc := &nodeConfig{Inbounds: []configInbound{
		{InboundTag: "b-443", Enabled: true, Upstream: boolPtr1448(true)},
		{InboundTag: "a-443", Enabled: true, Upstream: boolPtr1448(true)},
		{InboundTag: "c-443", Enabled: true, Upstream: boolPtr1448(false)},
		{InboundTag: "off-443", Enabled: false}, // nil flag, disabled: must not trigger fallback
		{InboundTag: "gone-443", Enabled: true}, // nil flag, not rendered: must not trigger fallback
	}}
	tags, fallback := upstreamTagsForRendered(doc, []string{"a-443", "b-443", "c-443"})
	if fallback {
		t.Errorf("fallback = true, want false (no rendered inbound is unflagged)")
	}
	if len(tags) != 2 || tags[0] != "a-443" || tags[1] != "b-443" {
		t.Errorf("tags = %v, want [a-443 b-443] sorted", tags)
	}
	// One rendered inbound never flagged: fallback, and the flagged
	// tags still come out (the caller prefers the explicit list).
	tags2, fallback2 := upstreamTagsForRendered(doc, []string{"a-443", "gone-443"})
	if !fallback2 {
		t.Errorf("fallback = false, want true (gone-443 is rendered and unflagged)")
	}
	if len(tags2) != 1 || tags2[0] != "a-443" {
		t.Errorf("tags = %v, want [a-443]", tags2)
	}
}

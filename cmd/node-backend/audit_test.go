package main

// Audit interception (agent 0.1.21): audit_rules render first in
// both cores' routing, bad rules are skipped one by one, and an
// empty/missing list renders byte-identical to before.

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

func auditRulesSample() []configAuditRule {
	return []configAuditRule{
		{Name: "blocked-a", Kind: "domain", Pattern: "example-blocked.com"},
		{Name: "blocked-b", Kind: "regexp", Pattern: `^ads[0-9]*\.example\.net$`},
	}
}

// TestValidAuditRules: normalisation, de-duplication, and every bad
// shape skipped without dropping the good rules around it.
func TestValidAuditRules(t *testing.T) {
	rules := []configAuditRule{
		{Name: "a", Kind: "domain", Pattern: ".Example.COM"},
		{Name: "dup", Kind: "domain", Pattern: "example.com"},
		{Name: "b", Kind: "regexp", Pattern: `^x\.example\.org$`},
		{Name: "bad-re", Kind: "regexp", Pattern: `[unclosed`},
		{Name: "bad-kind", Kind: "keyword", Pattern: "example.com"},
		{Name: "empty", Kind: "domain", Pattern: "  "},
		{Name: "long", Kind: "domain", Pattern: strings.Repeat("a", 513) + ".com"},
		{Name: "wild", Kind: "domain", Pattern: "*.example.com"},
		{Name: "slash", Kind: "domain", Pattern: "example.com/path"},
		{Name: "space", Kind: "domain", Pattern: "exa mple.com"},
		{Name: "c", Kind: "DOMAIN", Pattern: "other.example.net"},
	}
	domains, regexps := validAuditRules(rules)
	if len(domains) != 2 || domains[0] != "example.com" || domains[1] != "other.example.net" {
		t.Errorf("domains = %v, want [example.com other.example.net]", domains)
	}
	if len(regexps) != 1 || regexps[0] != `^x\.example\.org$` {
		t.Errorf("regexps = %v, want the one good regexp", regexps)
	}

	// Count cap: rules past 200 are skipped, the first 200 stand.
	many := make([]configAuditRule, 0, 205)
	for i := 0; i < 205; i++ {
		many = append(many, configAuditRule{Name: "r", Kind: "domain", Pattern: "d" + strings.Repeat("x", i%7) + ".example.com"})
	}
	domains, _ = validAuditRules(many)
	if len(domains) == 0 || len(domains) > 200 {
		t.Errorf("capped domains = %d, want 1..200", len(domains))
	}

	// Missing/empty = no audit.
	if d, r := validAuditRules(nil); d != nil || r != nil {
		t.Errorf("nil rules -> %v %v, want nil nil", d, r)
	}
}

// TestAuditRulesDecode: the panel JSON shape decodes, and a config
// without audit_rules (old panel) decodes with none.
func TestAuditRulesDecode(t *testing.T) {
	var nc nodeConfig
	body := []byte(`{"ok":true,"audit_rules":[{"name":"a","kind":"domain","pattern":"example.com"},{"name":"b","kind":"regexp","pattern":"^x$"}]}`)
	if err := json.Unmarshal(body, &nc); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(nc.AuditRules) != 2 || nc.AuditRules[0].Pattern != "example.com" || nc.AuditRules[1].Kind != "regexp" {
		t.Errorf("audit_rules = %+v", nc.AuditRules)
	}
	var old nodeConfig
	if err := json.Unmarshal([]byte(`{"ok":true}`), &old); err != nil {
		t.Fatalf("decode old: %v", err)
	}
	if old.AuditRules != nil {
		t.Errorf("old panel audit_rules = %v, want nil", old.AuditRules)
	}
}

// TestRenderAuditXray: the audit rule is the first routing rule,
// ahead of api and of the IP-version/upstream rules, with no
// inbound restriction; empty rules render byte-identical.
func TestRenderAuditXray(t *testing.T) {
	plain, plainSHA, _, _, err := renderXrayConfig(testRealityDoc(), 10085, "", "")
	if err != nil {
		t.Fatalf("render plain: %v", err)
	}

	doc := testRealityDoc()
	doc.AuditRules = auditRulesSample()
	// Upstream on the whole node (old-panel fallback): the audit
	// rule must still win over the version block + catch-alls.
	doc.Upstream = &configUpstream{Host: "203.0.113.10", Port: 11080}
	ctx := relayCtx(t, false, nil, map[*configUpstream]int{doc.Upstream: 18091})
	data, sha, _, _, err := renderXrayConfig(doc, 10085, "", "", ctx)
	if err != nil {
		t.Fatalf("render audit+upstream: %v", err)
	}
	if sha == plainSHA {
		t.Errorf("audit render SHA equals plain SHA; a rule change would not reload the core")
	}
	// Structure SHA (the hot-apply vs restart decision) must move
	// too: routing is part of the structure, only clients strip.
	plainStruct, err := structureSHA(plain)
	if err != nil {
		t.Fatal(err)
	}
	auditStruct, err := structureSHA(data)
	if err != nil {
		t.Fatal(err)
	}
	if plainStruct == auditStruct {
		t.Errorf("structure SHA unchanged by audit rules; apply would hot-path past them")
	}

	rules := xrayRules(t, data)
	if len(rules) != 5 {
		t.Fatalf("rules = %d, want audit+api+block+tcp+udp: %v", len(rules), rules)
	}
	first := rules[0]
	if first["type"] != "field" || first["outboundTag"] != "block" {
		t.Errorf("first rule = %v, want field -> block", first)
	}
	if _, ok := first["inboundTag"]; ok {
		t.Errorf("audit rule carries inboundTag %v; every inbound must be intercepted", first["inboundTag"])
	}
	dom, ok := first["domain"].([]any)
	if !ok || len(dom) != 2 || dom[0] != "domain:example-blocked.com" || dom[1] != `regexp:^ads[0-9]*\.example\.net$` {
		t.Errorf("audit domain list = %v", first["domain"])
	}
	if rules[1]["outboundTag"] != "api" {
		t.Errorf("second rule = %v, want api", rules[1])
	}
	if rules[2]["outboundTag"] != "block" || !ruleHasIP(rules[2], "::/0") {
		t.Errorf("third rule = %v, want IP-version block after audit", rules[2])
	}
	if rules[3]["outboundTag"] != "upstream" || rules[4]["outboundTag"] != "upstream-relay" {
		t.Errorf("upstream rules = %v / %v, want after audit", rules[3], rules[4])
	}

	// Empty list: byte-identical to no audit_rules at all.
	empty := testRealityDoc()
	empty.AuditRules = []configAuditRule{}
	dataEmpty, shaEmpty, _, _, err := renderXrayConfig(empty, 10085, "", "")
	if err != nil {
		t.Fatalf("render empty audit: %v", err)
	}
	if string(dataEmpty) != string(plain) || shaEmpty != plainSHA {
		t.Errorf("empty audit_rules changed the Xray render")
	}

	// Only bad rules: render still succeeds, no audit rule, and the
	// result is the plain render (a bad rule never breaks the core).
	bad := testRealityDoc()
	bad.AuditRules = []configAuditRule{
		{Name: "bad-re", Kind: "regexp", Pattern: `[unclosed`},
		{Name: "bad-kind", Kind: "keyword", Pattern: "example.com"},
	}
	dataBad, _, _, _, err := renderXrayConfig(bad, 10085, "", "")
	if err != nil {
		t.Fatalf("render bad audit rules: %v", err)
	}
	if string(dataBad) != string(plain) {
		t.Errorf("all-bad audit rules changed the Xray render")
	}
}

// TestRenderAuditSingbox: domain_suffix + domain_regex rules first,
// ahead of IP-version/upstream rules; empty renders byte-identical
// and rule-free route stays rule-free.
func TestRenderAuditSingbox(t *testing.T) {
	certsDir := filepath.Join(t.TempDir(), "certs")
	writeTestCert(t, certsDir, 1, "node.example.com")
	plain, plainSHA, _, _, err := renderSingboxConfig(testSingboxDoc(), certsDir)
	if err != nil {
		t.Fatalf("render plain: %v", err)
	}
	if route := decodeSingbox(t, plain)["route"].(map[string]any); route["rules"] != nil {
		t.Fatalf("plain route carries rules: %v", route)
	}

	doc := testSingboxDoc()
	doc.AuditRules = auditRulesSample()
	doc.Upstream = &configUpstream{Host: "203.0.113.10", Port: 11080}
	ctx := relayCtx(t, false, nil, map[*configUpstream]int{doc.Upstream: 18091})
	data, sha, _, _, err := renderSingboxConfig(doc, certsDir, ctx)
	if err != nil {
		t.Fatalf("render audit+upstream: %v", err)
	}
	if sha == plainSHA {
		t.Errorf("audit render SHA equals plain SHA; a rule change would not reload the core")
	}
	route := decodeSingbox(t, data)["route"].(map[string]any)
	raw, ok := route["rules"].([]any)
	if !ok || len(raw) < 4 {
		t.Fatalf("route rules = %v, want audit suffix+regex, version block, upstream...", route["rules"])
	}
	rules := make([]map[string]any, 0, len(raw))
	for _, r := range raw {
		rules = append(rules, r.(map[string]any))
	}
	suffix, ok := rules[0]["domain_suffix"].([]any)
	if !ok || len(suffix) != 1 || suffix[0] != "example-blocked.com" || rules[0]["outbound"] != "block" {
		t.Errorf("first rule = %v, want domain_suffix -> block", rules[0])
	}
	if _, ok := rules[0]["inbound"]; ok {
		t.Errorf("audit rule carries inbound %v; every inbound must be intercepted", rules[0]["inbound"])
	}
	regex, ok := rules[1]["domain_regex"].([]any)
	if !ok || len(regex) != 1 || regex[0] != `^ads[0-9]*\.example\.net$` || rules[1]["outbound"] != "block" {
		t.Errorf("second rule = %v, want domain_regex -> block", rules[1])
	}
	// Everything after the audit pair is version-block / upstream.
	for _, r := range rules[2:] {
		if r["domain_suffix"] != nil || r["domain_regex"] != nil {
			t.Errorf("audit rule not first: %v in %v", r, rules)
		}
	}
	if rules[2]["ip_version"] == nil {
		t.Errorf("third rule = %v, want IP-version block after audit", rules[2])
	}

	empty := testSingboxDoc()
	empty.AuditRules = []configAuditRule{}
	dataEmpty, shaEmpty, _, _, err := renderSingboxConfig(empty, certsDir)
	if err != nil {
		t.Fatalf("render empty audit: %v", err)
	}
	if string(dataEmpty) != string(plain) || shaEmpty != plainSHA {
		t.Errorf("empty audit_rules changed the sing-box render")
	}

	bad := testSingboxDoc()
	bad.AuditRules = []configAuditRule{{Name: "bad-re", Kind: "regexp", Pattern: `[unclosed`}}
	dataBad, _, _, _, err := renderSingboxConfig(bad, certsDir)
	if err != nil {
		t.Fatalf("render bad audit rules: %v", err)
	}
	if string(dataBad) != string(plain) {
		t.Errorf("all-bad audit rules changed the sing-box render")
	}
}

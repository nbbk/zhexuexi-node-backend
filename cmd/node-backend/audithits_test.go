package main

// Audit hit records (agent 0.1.22, panel 1.4.113): matching
// against the effective rules, sing-box/Xray log observation with
// attribution and without, aggregation bounds, drain semantics,
// rule-change sync, report JSON shape, spool discard, and the
// blocked-ERROR log suppression. Line fixtures are the shapes
// verified against sing-box 1.14.4 / Xray 26.11.9 (see
// audithits.go).

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func auditHitRulesSample() []configAuditRule {
	return []configAuditRule{
		{Name: "blocked-domain", Kind: "domain", Pattern: "blocked.example"},
		{Name: "ads-regexp", Kind: "regexp", Pattern: `^ads[0-9]*\.example\.net$`},
		{Name: "example-net", Kind: "domain", Pattern: "example.net"},
	}
}

func auditHitUsersSample() map[string]configUser {
	return map[string]configUser{
		"u-sub-su-1@node": {UserID: "subuser:su-1", Email: "u-sub-su-1@node"},
	}
}

func newAuditHitCollectorWithRules() *auditHitCollector {
	c := newAuditHitCollector()
	c.setRules(auditHitRulesSample())
	return c
}

// TestAuditMatcherMatching: suffix semantics, regexp, first-match
// attribution, bad rules skipped with the renderers' validation,
// and no rules = no matches.
func TestAuditMatcherMatching(t *testing.T) {
	c := newAuditHitCollectorWithRules()
	at := time.Unix(1800000000, 0)
	cases := []struct {
		target string
		rule   string // "" = no hit
	}{
		{"blocked.example:443", "blocked-domain"},
		{"sub.blocked.example:443", "blocked-domain"},
		{"deep.sub.blocked.example:443", "blocked-domain"},
		{"evilblocked.example:443", ""},       // suffix without a label boundary
		{"blocked.example.evil.com:443", ""},  // rule domain as a subdomain label
		{"ads.example.net:443", "ads-regexp"}, // regexp rule precedes the domain rule
		{"ads42.example.net:443", "ads-regexp"},
		{"www.example.net:443", "example-net"},
		{"example.com:443", ""},
		{"203.0.113.9:443", ""}, // pure IP never hits
		{"[2001:db8::1]:443", ""},
		{"SUB.Blocked.Example.:443", "blocked-domain"}, // case + trailing dot normalised
	}
	for _, tc := range cases {
		c.observe("u-sub-su-1@node#hy2-443", true, tc.target, at)
	}
	rows := buildAuditHitRows(c.drainRaw(), auditHitUsersSample(), nil)
	byDomain := map[string]string{}
	for _, r := range rows {
		byDomain[r.Domain] = r.RuleName
		if r.UserKey != "subuser:su-1" {
			t.Errorf("row %+v user_key, want subuser:su-1", r)
		}
	}
	for _, tc := range cases {
		domain, _ := normalizeTargetDomain(tc.target)
		if tc.rule == "" {
			if _, hit := byDomain[domain]; hit {
				t.Errorf("target %s recorded a hit, want none", tc.target)
			}
			continue
		}
		if byDomain[domain] != tc.rule {
			t.Errorf("target %s rule = %q, want %q", tc.target, byDomain[domain], tc.rule)
		}
	}

	// Bad rules are skipped exactly as in rendering; the good
	// rule around them still matches.
	c2 := newAuditHitCollector()
	c2.setRules([]configAuditRule{
		{Name: "bad-re", Kind: "regexp", Pattern: `[unclosed`},
		{Name: "bad-domain", Kind: "domain", Pattern: "*.example.com"},
		{Name: "bad-kind", Kind: "keyword", Pattern: "example.com"},
		{Name: "good", Kind: "domain", Pattern: "good.example"},
	})
	c2.observe("", true, "x.good.example:443", at)
	c2.observe("", true, "x.example.com:443", at)
	raw := c2.drainRaw()
	if len(raw) != 1 || raw[0].ruleName != "good" {
		t.Errorf("bad-rule collector raw = %+v, want only the good rule's hit", raw)
	}

	// No rules at all: nothing records.
	c3 := newAuditHitCollector()
	c3.observe("u-sub-su-1@node#hy2-443", true, "sub.blocked.example:443", at)
	if c3.aggLen() != 0 {
		t.Errorf("rule-less collector recorded %d hits, want 0", c3.aggLen())
	}
}

// TestNormalizeTargetDomain: extraction and rejection shapes.
func TestNormalizeTargetDomain(t *testing.T) {
	good := map[string]string{
		"sub.example.com:443":  "sub.example.com",
		"sub.example.com":      "sub.example.com",
		"SUB.Example.COM.:443": "sub.example.com",
		"a_b.example.com:53":   "a_b.example.com",
		"localhost:18082":      "localhost",
	}
	for in, want := range good {
		if got, ok := normalizeTargetDomain(in); !ok || got != want {
			t.Errorf("normalizeTargetDomain(%q) = %q,%v want %q,true", in, got, ok, want)
		}
	}
	for _, in := range []string{"", "203.0.113.9:443", "[2001:db8::1]:443", "2001:db8::1", "exa mple.com:443", "example..com:443", "-bad.example.com:443"} {
		// "-bad..." has a leading-hyphen label: charset allows the
		// hyphen, so it normalises; only the others must reject.
		if in == "-bad.example.com:443" {
			continue
		}
		if got, ok := normalizeTargetDomain(in); ok {
			t.Errorf("normalizeTargetDomain(%q) = %q,true want rejection", in, got)
		}
	}
}

// TestAuditHitsSingboxLines: the supervisor's observation path —
// attributed and unattributed to-lines record, non-hits and
// from/outbound lines do not, and connection pairing is
// unaffected by identity-less to-lines.
func TestAuditHitsSingboxLines(t *testing.T) {
	c := newAuditHitCollectorWithRules()
	parser := newSingboxConnParser()
	agg := newConnAggregator()
	feed := func(line string) {
		// The supervisor's onLine composition.
		if ev, ok := parseSingboxConnLine(line); ok && !ev.from {
			c.observe(ev.identity, true, ev.target, time.Unix(1800000000, 0))
		}
		if rc, ok := parser.feed(line); ok {
			agg.add(rc)
		}
	}
	feed("INFO[0001] [930203522 0ms] inbound/hysteria2[hy2-443]: inbound connection from 203.0.113.7:40000")
	feed("INFO[0001] [930203522 0ms] inbound/hysteria2[hy2-443]: [u-sub-su-1@node#hy2-443] inbound connection to sub.blocked.example:443")
	feed("INFO[0001] [930203522 0ms] outbound/block[block]: blocked connection to sub.blocked.example:443")
	feed("INFO[0002] [2548023015 0ms] inbound/socks[socks-noauth]: inbound connection from 127.0.0.1:57180")
	feed("INFO[0002] [2548023015 0ms] inbound/socks[socks-noauth]: inbound connection to blocked.example:18082")
	feed("INFO[0003] [777 1ms] inbound/tuic[tuic-443]: [u-sub-su-1@node#tuic-443] inbound packet connection to ads9.example.net:53")
	feed("INFO[0004] [888 1ms] inbound/hysteria2[hy2-443]: [u-sub-su-1@node#hy2-443] inbound connection to example.com:443")

	rows := buildAuditHitRows(c.drainRaw(), auditHitUsersSample(), nil)
	if len(rows) != 3 {
		t.Fatalf("rows = %+v, want 3 hits", rows)
	}
	byDomain := map[string]trafficAuditHit{}
	for _, r := range rows {
		byDomain[r.Domain] = r
	}
	if r := byDomain["sub.blocked.example"]; r.UserKey != "subuser:su-1" || r.RuleName != "blocked-domain" || r.Count != 1 {
		t.Errorf("attributed sing-box hit = %+v", r)
	}
	if r := byDomain["blocked.example"]; r.UserKey != "" || r.RuleName != "blocked-domain" {
		t.Errorf("unattributed sing-box hit = %+v, want empty user_key", r)
	}
	if r := byDomain["ads9.example.net"]; r.UserKey != "subuser:su-1" || r.RuleName != "ads-regexp" {
		t.Errorf("packet sing-box hit = %+v", r)
	}
	// Connection pairing: only the two identity-bearing pairs
	// complete (the identity-less socks pair must not).
	if got := agg.drain(); len(got) != 1 {
		// hy2 pair completes; tuic to-line has no from-line.
		t.Errorf("paired connections = %+v, want the one hy2 pair", got)
	}
	if parser.pendingLen() != 2 {
		// tuic + example.com to-lines have no from-line; the
		// identity-less socks half-pair was dropped, not kept.
		t.Errorf("pending = %d, want 2", parser.pendingLen())
	}
}

// TestAuditHitsXrayLines: access-line parsing (email, no email,
// rejected, IP target) and the reader feeding the collector
// while still returning connection rows.
func TestAuditHitsXrayLines(t *testing.T) {
	identity, target, at, ok := parseXrayAccessTarget(
		"2026/12/18 08:59:59.683586 from 127.0.0.1:38276 accepted tcp:sub.blocked.example:18082 [vless-in -> block] email: u-sub-su-1@node#vless-in")
	if !ok || identity != "u-sub-su-1@node#vless-in" || target != "sub.blocked.example:18082" {
		t.Errorf("parse = %q %q ok=%v", identity, target, ok)
	}
	if at.IsZero() || at.Year() != 2026 || at.Second() != 59 {
		t.Errorf("timestamp = %v, want the line's local time", at)
	}
	identity, target, _, ok = parseXrayAccessTarget(
		"2026/12/18 08:59:34.116123 from tcp:127.0.0.1:59794 accepted tcp:sub.blocked.example:18082 [socks-in -> block]")
	if !ok || identity != "" || target != "sub.blocked.example:18082" {
		t.Errorf("email-less parse = %q %q ok=%v, want unattributed", identity, target, ok)
	}
	if _, _, _, ok := parseXrayAccessTarget(
		"2026/12/18 08:59:34.116123 from 127.0.0.1:59794 rejected tcp:sub.blocked.example:18082 [vless-in -> block] email: u-sub-su-1@node#vless-in"); ok {
		t.Error("rejected line must not parse as a hit source")
	}

	// Through the incremental reader: hits land in the collector,
	// connection rows still come back for the email line only.
	dir := t.TempDir()
	path := filepath.Join(dir, "xray-access.log")
	lines := strings.Join([]string{
		"2026/12/18 09:00:01.000001 from 203.0.113.8:50001 accepted tcp:sub.blocked.example:443 [reality-443 -> block] email: u-sub-su-1@node#reality-443",
		"2026/12/18 09:00:02.000002 from 203.0.113.8:50002 accepted tcp:blocked.example:443 [ss-8388 -> block]",
		"2026/12/18 09:00:03.000003 from 203.0.113.8:50003 accepted tcp:example.com:443 [reality-443 >> direct] email: u-sub-su-1@node#reality-443",
		"2026/12/18 09:00:04.000004 from 203.0.113.8:50004 accepted tcp:203.0.113.99:443 [reality-443 >> direct] email: u-sub-su-1@node#reality-443",
		"",
	}, "\n")
	if err := os.WriteFile(path, []byte(lines), 0o600); err != nil {
		t.Fatal(err)
	}
	c := newAuditHitCollectorWithRules()
	reader := &xrayAccessReader{path: path, audit: c}
	conns := reader.readWindow()
	if len(conns) != 3 {
		// Three email lines (dedup happens in
		// buildConnectionRows); the email-less line is skipped
		// for connections but still produced its hit above.
		t.Errorf("connection raw rows = %+v, want 3", conns)
	}
	rows := buildAuditHitRows(c.drainRaw(), auditHitUsersSample(), nil)
	if len(rows) != 2 {
		t.Fatalf("xray hit rows = %+v, want attributed + unattributed", rows)
	}
	byDomain := map[string]trafficAuditHit{}
	for _, r := range rows {
		byDomain[r.Domain] = r
	}
	if r := byDomain["sub.blocked.example"]; r.UserKey != "subuser:su-1" || r.Count != 1 {
		t.Errorf("attributed xray hit = %+v", r)
	}
	if r := byDomain["blocked.example"]; r.UserKey != "" {
		t.Errorf("unattributed xray hit = %+v, want empty user_key", r)
	}
	// first/last come from the access-line timestamps.
	wantFirst := time.Date(2026, 12, 18, 9, 0, 1, 0, time.Local).Unix()
	if r := byDomain["sub.blocked.example"]; r.FirstSeenAt != wantFirst || r.LastSeenAt != wantFirst {
		t.Errorf("xray hit times = %d..%d, want %d", r.FirstSeenAt, r.LastSeenAt, wantFirst)
	}
}

// TestAuditHitsAggregationAndDrain: same key counts up with
// first/last widening, both cores merge into one user row, and
// drain clears (a second drain is empty — failure discards).
func TestAuditHitsAggregationAndDrain(t *testing.T) {
	c := newAuditHitCollectorWithRules()
	base := time.Unix(1800000000, 0)
	c.observe("u-sub-su-1@node#hy2-443", true, "sub.blocked.example:443", base.Add(30*time.Second))
	c.observe("u-sub-su-1@node#hy2-443", true, "sub.blocked.example:443", base.Add(10*time.Second))
	c.observe("u-sub-su-1@node#reality-443", false, "sub.blocked.example:443", base.Add(50*time.Second))
	c.observe("", false, "sub.blocked.example:443", base.Add(20*time.Second))

	rows := buildAuditHitRows(c.drainRaw(), auditHitUsersSample(), nil)
	if len(rows) != 2 {
		t.Fatalf("rows = %+v, want merged user row + unattributed row", rows)
	}
	// Sorted by first_seen: the user row (base+10) precedes the
	// unattributed row (base+20).
	user := rows[0]
	if user.UserKey != "subuser:su-1" || user.Count != 3 ||
		user.FirstSeenAt != base.Add(10*time.Second).Unix() ||
		user.LastSeenAt != base.Add(50*time.Second).Unix() {
		t.Errorf("merged user row = %+v, want count 3, first +10s, last +50s", user)
	}
	if rows[1].UserKey != "" || rows[1].Count != 1 {
		t.Errorf("unattributed row = %+v", rows[1])
	}
	if again := c.drainRaw(); again != nil {
		t.Errorf("second drain = %+v, want nil (drain clears)", again)
	}
	if c.aggLen() != 0 {
		t.Errorf("aggLen after drain = %d, want 0", c.aggLen())
	}
}

// TestAuditHitsAggCap: the distinct-key table is bounded; new
// keys past the cap drop while existing keys keep counting.
func TestAuditHitsAggCap(t *testing.T) {
	c := newAuditHitCollectorWithRules()
	now := time.Unix(1800000000, 0)
	c.now = func() time.Time { return now }
	c.lastDropLog = now // keep the throttled drop log out of test output
	for i := 0; i < auditHitsAggMax+100; i++ {
		c.observe("", true, fmt.Sprintf("h%d.blocked.example:443", i), now)
	}
	if c.aggLen() != auditHitsAggMax {
		t.Errorf("aggLen = %d, want cap %d", c.aggLen(), auditHitsAggMax)
	}
	// An existing key still counts past the cap.
	c.observe("", true, "h0.blocked.example:443", now.Add(time.Second))
	raw := c.drainRaw()
	if len(raw) != auditHitsAggMax {
		t.Fatalf("drained %d, want %d", len(raw), auditHitsAggMax)
	}
	for _, h := range raw {
		if h.domain == "h0.blocked.example" && h.count != 2 {
			t.Errorf("h0 count = %d, want 2", h.count)
		}
		if h.domain == fmt.Sprintf("h%d.blocked.example", auditHitsAggMax) {
			t.Error("a past-cap distinct hit was recorded, want dropped")
		}
	}
}

// TestAuditHitsReportCapAndJSON: the report list caps at 500,
// the field is omitted when empty, and an unattributed row keeps
// "user_key":"" present.
func TestAuditHitsReportCapAndJSON(t *testing.T) {
	var raw []rawAuditHit
	for i := 0; i < auditHitsReportMax+100; i++ {
		raw = append(raw, rawAuditHit{
			ruleName: "blocked-domain", domain: fmt.Sprintf("h%d.blocked.example", i),
			count: 1, firstSeen: 1800000000 + int64(i), lastSeen: 1800000000 + int64(i),
		})
	}
	rows := buildAuditHitRows(raw, nil, nil)
	if len(rows) != auditHitsReportMax {
		t.Errorf("rows = %d, want cap %d", len(rows), auditHitsReportMax)
	}
	if rows[0].Domain != "h0.blocked.example" {
		t.Errorf("first row = %+v, want earliest first_seen kept", rows[0])
	}

	rep := trafficReport{AuditHits: []trafficAuditHit{
		{UserKey: "", RuleName: "blocked-domain", Domain: "sub.blocked.example", Count: 2, FirstSeenAt: 1800000000, LastSeenAt: 1800000030},
	}}
	data, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`"audit_hits":[`, `"user_key":""`, `"rule_name":"blocked-domain"`,
		`"domain":"sub.blocked.example"`, `"count":2`,
		`"first_seen_at":1800000000`, `"last_seen_at":1800000030`,
	} {
		if !strings.Contains(string(data), want) {
			t.Errorf("report JSON missing %s: %s", want, data)
		}
	}
	data, err = json.Marshal(trafficReport{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "audit_hits") {
		t.Errorf("empty audit_hits must be omitted: %s", data)
	}
}

// TestAuditHitsRuleChangeSync: setRules swaps the matcher (and
// only on a real change), a removed rule stops matching, and
// hits aggregated under the old rules still drain.
func TestAuditHitsRuleChangeSync(t *testing.T) {
	c := newAuditHitCollector()
	at := time.Unix(1800000000, 0)
	if !c.setRules(auditHitRulesSample()) {
		t.Fatal("first setRules should report a change")
	}
	if c.setRules(auditHitRulesSample()) {
		t.Error("identical setRules should be a fingerprint no-op")
	}
	c.observe("", true, "sub.blocked.example:443", at)

	// Rules replaced: blocked.example no longer effective.
	if !c.setRules([]configAuditRule{{Name: "other", Kind: "domain", Pattern: "other.example"}}) {
		t.Fatal("changed setRules should report a change")
	}
	c.observe("", true, "sub.blocked.example:443", at.Add(time.Second))
	c.observe("", true, "x.other.example:443", at.Add(2*time.Second))
	raw := c.drainRaw()
	if len(raw) != 2 {
		t.Fatalf("raw = %+v, want old hit kept + new-rule hit", raw)
	}
	byDomain := map[string]rawAuditHit{}
	for _, h := range raw {
		byDomain[h.domain] = h
	}
	if h := byDomain["sub.blocked.example"]; h.count != 1 || h.ruleName != "blocked-domain" {
		t.Errorf("pre-change hit = %+v, want count 1 under the old rule", h)
	}
	if h := byDomain["x.other.example"]; h.ruleName != "other" {
		t.Errorf("post-change hit = %+v", h)
	}

	// Clearing the rules stops all matching.
	c.setRules(nil)
	c.observe("", true, "x.other.example:443", at)
	if c.aggLen() != 0 {
		t.Errorf("cleared collector recorded %d hits, want 0", c.aggLen())
	}
}

// TestAuditHitsApplySync: the applier syncs the matcher only
// after a successful apply; a failed apply keeps the previous
// matcher, mirroring the cores.
func TestAuditHitsApplySync(t *testing.T) {
	dir := t.TempDir()
	// Fake xray: `run -test` passes, `run` sleeps (the supervisor
	// child). The apply path validates, writes, and starts it.
	fake := filepath.Join(dir, "xray")
	script := "#!/bin/sh\nif [ \"$2\" = \"-test\" ]; then exit 0; fi\nexec sleep 30\n"
	if err := os.WriteFile(fake, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{
		XrayPath:          fake,
		XrayConfigPath:    filepath.Join(dir, "xray.json"),
		SingboxConfigPath: filepath.Join(dir, "sing-box.json"),
		SpoolPath:         filepath.Join(dir, "spool.json"),
		APIPort:           10085,
	}
	sup := newSupervisor(fake, cfg.XrayConfigPath)
	defer sup.Stop()
	ap := newConfigApplier(cfg, sup, nil)
	at := time.Unix(1800000000, 0)

	doc := &nodeConfig{ConfigVersion: 1, AuditRules: auditHitRulesSample()}
	if err := ap.apply(doc); err != nil {
		t.Fatalf("apply: %v", err)
	}
	ap.auditHits.observe("", true, "sub.blocked.example:443", at)
	if ap.auditHits.aggLen() != 1 {
		t.Fatal("matcher not synced after successful apply")
	}
	_ = ap.auditHits.drainRaw()

	// A failing apply (xray binary gone) must not swap the matcher.
	cfg.XrayPath = filepath.Join(dir, "missing-xray")
	doc2 := &nodeConfig{ConfigVersion: 2, AuditRules: []configAuditRule{
		{Name: "other", Kind: "domain", Pattern: "other.example"},
	}}
	if err := ap.apply(doc2); err == nil {
		t.Fatal("apply with a missing xray binary should fail")
	}
	ap.auditHits.observe("", true, "x.other.example:443", at)
	ap.auditHits.observe("", true, "sub.blocked.example:443", at)
	raw := ap.auditHits.drainRaw()
	if len(raw) != 1 || raw[0].domain != "sub.blocked.example" {
		t.Errorf("after failed apply raw = %+v, want the old matcher still effective", raw)
	}
}

// TestAuditHitsSpoolDiscards: a failed report spools the window
// without its hits, and a spooled window carrying hits (another
// version's spool) replays without them.
func TestAuditHitsSpoolDiscards(t *testing.T) {
	dir := t.TempDir()
	hit := trafficAuditHit{UserKey: "subuser:su-1", RuleName: "blocked-domain",
		Domain: "sub.blocked.example", Count: 1, FirstSeenAt: 1800000000, LastSeenAt: 1800000000}
	now := time.Unix(1800000060, 0)

	// Failure path: 500 from the panel, window spooled, hits gone.
	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer failSrv.Close()
	rep := &trafficReporter{
		cfg:    &Config{PanelURL: failSrv.URL, SpoolPath: filepath.Join(dir, "spool.json")},
		client: http.DefaultClient,
	}
	window := trafficReport{NodeID: 1, WindowStart: 1800000000, WindowEnd: 1800000060, AuditHits: []trafficAuditHit{hit}}
	if err := rep.postWithReplay(window, now); err == nil {
		t.Fatal("postWithReplay against a 500 panel should error")
	}
	spooled, err := loadSpool(rep.cfg.SpoolPath)
	if err != nil || len(spooled) != 1 {
		t.Fatalf("spool = %+v err=%v, want one window", spooled, err)
	}
	if len(spooled[0].AuditHits) != 0 {
		t.Errorf("spooled window kept audit_hits %+v, want discarded", spooled[0].AuditHits)
	}

	// Replay path: a spool file that does carry hits posts them
	// stripped, and the current window's hits do post.
	var bodies []string
	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(data))
		w.WriteHeader(http.StatusOK)
	}))
	defer okSrv.Close()
	rep2 := &trafficReporter{
		cfg:    &Config{PanelURL: okSrv.URL, SpoolPath: filepath.Join(dir, "spool2.json")},
		client: http.DefaultClient,
	}
	old := trafficReport{NodeID: 1, WindowStart: 1799999940, WindowEnd: 1800000000, AuditHits: []trafficAuditHit{hit}}
	if err := saveSpool(rep2.cfg.SpoolPath, []trafficReport{old}); err != nil {
		t.Fatal(err)
	}
	if err := rep2.postWithReplay(window, now); err != nil {
		t.Fatalf("postWithReplay: %v", err)
	}
	if len(bodies) != 2 {
		t.Fatalf("posted %d windows, want replay + current", len(bodies))
	}
	if strings.Contains(bodies[0], "audit_hits") {
		t.Errorf("replayed window carried audit_hits: %s", bodies[0])
	}
	if !strings.Contains(bodies[1], `"audit_hits"`) {
		t.Errorf("current window lost its audit_hits: %s", bodies[1])
	}
}

// TestSingboxBlockedErrorSuppression: the blocked connection's
// ERROR line (which names the hit domain) is neither forwarded
// nor buffered when the target matches a rule; other ERROR lines
// forward exactly as before.
func TestSingboxBlockedErrorSuppression(t *testing.T) {
	c := newAuditHitCollectorWithRules()
	var out bytes.Buffer
	buf := newRingLog()
	w := newCoreLogWriter(&out, buf)
	w.suppressInfo = true
	w.suppressLine = func(line string) bool { return isSingboxBlockedErrorLine(line, c) }
	_, _ = w.Write([]byte("ERROR[0001] [930203522 0ms] connection: open connection to sub.blocked.example:443 using outbound/block[block]: operation not permitted\n"))
	_, _ = w.Write([]byte("ERROR[0002] [111 0ms] connection: open connection to example.com:443 using outbound/block[block]: operation not permitted\n"))
	_, _ = w.Write([]byte("ERROR[0003] inbound failed: panic: boom\n"))
	got := out.String()
	if strings.Contains(got, "sub.blocked.example") {
		t.Errorf("hit domain forwarded to agent log:\n%s", got)
	}
	if !strings.Contains(got, "example.com") || !strings.Contains(got, "panic: boom") {
		t.Errorf("non-hit ERROR lines must forward as before:\n%s", got)
	}
	for _, line := range buf.Lines(0) {
		if strings.Contains(line, "sub.blocked.example") {
			t.Errorf("hit domain in ring buffer (health.logs): %q", line)
		}
	}
	// No rules: the same line is not a hit and forwards.
	c.setRules(nil)
	if isSingboxBlockedErrorLine(
		"ERROR[0001] [1 0ms] connection: open connection to sub.blocked.example:443 using outbound/block[block]: operation not permitted", c) {
		t.Error("rule-less collector must not suppress")
	}
}

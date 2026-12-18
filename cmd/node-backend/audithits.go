package main

// Audit hit records (agent 0.1.22, panel 1.4.113): when a
// connection's target domain matches a currently effective audit
// rule (audit.go), the agent records a hit and reports it in the
// traffic report's optional top-level `audit_hits` field:
// [{user_key, rule_name, domain, count, first_seen_at,
// last_seen_at}] with unix-second timestamps. An empty user_key
// means the connection carried no user identity (unattributed).
// No hits in a window sends no field at all (omitempty).
//
// Release order matters: the panel must be upgraded to 1.4.113
// FIRST. Its strict decoder rejects unknown fields, so an older
// panel would 400 every report that carries audit_hits. Only
// after the panel accepts the field may this agent ship.
//
// Observation reuses the existing connection-log chain (0.1.20,
// connections.go); no new polling, no new core settings:
//
//   - sing-box INFO "inbound connection to <target>" lines (the
//     supervisor's log writer already consumes them). Verified
//     against sing-box 1.14.4: a connection blocked by the audit
//     route rule still logs this line first, with the
//     "[<identity>]" prefix when the inbound authenticated a user
//     and without it when it did not, then an
//     "outbound/block[block]: blocked connection to ..." INFO
//     line and an ERROR line naming the target. The INFO lines
//     never reach the agent log / journald (existing suppression);
//     the ERROR line is additionally suppressed when its target
//     matches an audit rule (see isSingboxBlockedErrorLine), so a
//     hit domain never lands in the journal or health.logs — it
//     only ever rides the audit_hits field.
//   - Xray access-log "accepted" lines (the reporter already
//     reads the file incrementally each tick). Verified against
//     Xray 26.11.9: a blocked connection still logs
//     "accepted tcp:<target> [<tag> -> block]" with
//     "email: <identity>" when the inbound has per-user identity
//     (VLESS/Trojan) and without an email when it does not
//     (shadowsocks shared password, SOCKS single account). The
//     access file itself is the pre-existing 0.1.20 collection
//     source (0600, agent-read only); hits add nothing to the
//     agent log / journald.
//
// Only a target domain matching a currently effective rule is
// recorded; normal access is never recorded, and a pure-IP target
// is never a hit (the audit engine matches domains only). Hits
// aggregate per (identity, rule, domain) between report ticks and
// merge to (user_key, rule_name, domain) at drain time. The
// aggregation table and the per-report list are both bounded
// (auditHitsAggMax / auditHitsReportMax); past the table bound,
// new distinct hits are dropped (existing keys keep counting)
// and the drop count is logged throttled, without any domain,
// rule, or user in the log line. Draining clears the table: a
// failed report discards its hits rather than accumulating them
// (postWithReplay strips audit_hits from anything it spools).

import (
	"crypto/sha256"
	"encoding/hex"
	"log"
	"net"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// trafficAuditHit is one aggregated audit hit in a report window
// (panel 1.4.113 contract). UserKey is "" for an unattributed hit
// and is always present in the JSON, as are the other fields.
type trafficAuditHit struct {
	UserKey     string `json:"user_key"`
	RuleName    string `json:"rule_name"`
	Domain      string `json:"domain"`
	Count       int64  `json:"count"`
	FirstSeenAt int64  `json:"first_seen_at"`
	LastSeenAt  int64  `json:"last_seen_at"`
}

const (
	// auditHitsAggMax bounds the distinct (identity, rule,
	// domain) keys aggregated between ticks, so a flood of
	// distinct audited subdomains cannot grow agent memory
	// without limit on a small node.
	auditHitsAggMax = 1024
	// auditHitsReportMax caps one report's audit_hits list.
	auditHitsReportMax = 500
	// auditHitsDropLogEvery throttles the dropped-hits log line.
	auditHitsDropLogEvery = time.Minute
)

// auditMatcher is the compiled, pre-validated rule set used on
// the connection-log hot path: domain suffixes compare directly
// and regexps are pre-compiled once per rule change, never per
// log line. Rules keep panel order; the first match wins, so a
// domain matching two rules is attributed to the earlier one.
type auditMatcher struct {
	rules []validatedAuditRule
}

// match returns the name of the first rule matching domain
// (already normalised by normalizeTargetDomain).
func (m *auditMatcher) match(domain string) (string, bool) {
	if m == nil {
		return "", false
	}
	for _, r := range m.rules {
		switch r.kind {
		case "domain":
			if domain == r.pattern || strings.HasSuffix(domain, "."+r.pattern) {
				return r.name, true
			}
		case "regexp":
			if r.re != nil && r.re.MatchString(domain) {
				return r.name, true
			}
		}
	}
	return "", false
}

// rawAuditHit is one aggregated hit before user_key mapping.
// Identity is the metering identity as logged (sing-box user name
// or Xray email, both base#tag); "" is unattributed.
type rawAuditHit struct {
	identity  string
	singbox   bool
	ruleName  string
	domain    string
	count     int64
	firstSeen int64
	lastSeen  int64
}

type auditHitKey struct {
	identity string
	singbox  bool
	ruleName string
	domain   string
}

// auditHitCollector owns the current matcher and the aggregation
// table. The sing-box log writer observes from the core's output
// goroutines, the reporter observes Xray access lines and drains
// once per tick, and the config applier swaps the matcher after
// each successful apply. All methods are safe for concurrent use;
// the matcher swap is atomic so the hot path never locks for it.
type auditHitCollector struct {
	matcher atomic.Pointer[auditMatcher]

	mu          sync.Mutex
	rulesFP     string
	agg         map[auditHitKey]*rawAuditHit
	dropped     int64
	lastDropLog time.Time
	now         func() time.Time // tests override
}

func newAuditHitCollector() *auditHitCollector {
	return &auditHitCollector{agg: map[auditHitKey]*rawAuditHit{}, now: time.Now}
}

// setRules replaces the effective matcher with the rules from a
// successfully applied config. Bad rules are skipped with the
// same validation as the renderers (validatedAuditRules), so the
// matcher's notion of "effective" never drifts from what the
// cores actually block. An unchanged rule list is a no-op (the
// fingerprint check), so calling this on every apply is cheap.
// Hits already aggregated under the previous rules are kept: they
// were hits when they happened and drain on the next tick.
func (c *auditHitCollector) setRules(rules []configAuditRule) bool {
	var b strings.Builder
	for _, r := range rules {
		b.WriteString(r.Name)
		b.WriteByte(0)
		b.WriteString(r.Kind)
		b.WriteByte(0)
		b.WriteString(r.Pattern)
		b.WriteByte(0)
	}
	sum := sha256.Sum256([]byte(b.String()))
	fp := hex.EncodeToString(sum[:])
	c.mu.Lock()
	if fp == c.rulesFP {
		c.mu.Unlock()
		return false
	}
	c.rulesFP = fp
	c.mu.Unlock()
	c.matcher.Store(&auditMatcher{rules: validatedAuditRules(rules)})
	return true
}

// hasRules reports whether any audit rule is currently effective
// (the log writer's cheap gate before parsing a line for hits).
func (c *auditHitCollector) hasRules() bool {
	m := c.matcher.Load()
	return m != nil && len(m.rules) > 0
}

// observe records one connection target ("host:port" as logged)
// when it is a domain matching a current audit rule. Anything
// else — no rules, a pure-IP target, a non-matching domain —
// records nothing and, on the no-rules path, costs one atomic
// load. The domain is never logged here.
func (c *auditHitCollector) observe(identity string, singbox bool, target string, at time.Time) {
	m := c.matcher.Load()
	if m == nil || len(m.rules) == 0 {
		return
	}
	domain, ok := normalizeTargetDomain(target)
	if !ok {
		return
	}
	ruleName, ok := m.match(domain)
	if !ok {
		return
	}
	c.add(identity, singbox, ruleName, domain, at)
}

// matchTarget reports whether a logged target matches a current
// audit rule, without recording anything (the sing-box blocked
// ERROR line suppression check).
func (c *auditHitCollector) matchTarget(target string) bool {
	m := c.matcher.Load()
	if m == nil || len(m.rules) == 0 {
		return false
	}
	domain, ok := normalizeTargetDomain(target)
	if !ok {
		return false
	}
	_, ok = m.match(domain)
	return ok
}

// add aggregates one hit. Past auditHitsAggMax distinct keys a
// new key is dropped and counted; an existing key always keeps
// counting. The drop count logs at most once a minute and never
// carries a domain, rule, or user.
func (c *auditHitCollector) add(identity string, singbox bool, ruleName, domain string, at time.Time) {
	if at.IsZero() {
		at = c.now()
	}
	ts := at.Unix()
	key := auditHitKey{identity: identity, singbox: singbox, ruleName: ruleName, domain: domain}
	c.mu.Lock()
	defer c.mu.Unlock()
	if h, ok := c.agg[key]; ok {
		h.count++
		if ts < h.firstSeen {
			h.firstSeen = ts
		}
		if ts > h.lastSeen {
			h.lastSeen = ts
		}
		return
	}
	if len(c.agg) >= auditHitsAggMax {
		c.dropped++
		if now := c.now(); now.Sub(c.lastDropLog) >= auditHitsDropLogEvery {
			log.Printf("audit hits: aggregation table full (%d distinct), %d new hit(s) dropped since last note", auditHitsAggMax, c.dropped)
			c.dropped = 0
			c.lastDropLog = now
		}
		return
	}
	c.agg[key] = &rawAuditHit{
		identity: identity, singbox: singbox, ruleName: ruleName, domain: domain,
		count: 1, firstSeen: ts, lastSeen: ts,
	}
}

// drainRaw returns everything aggregated since the last drain and
// clears the table (one report window). A failed report discards
// these hits; they are never re-aggregated or accumulated.
func (c *auditHitCollector) drainRaw() []rawAuditHit {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.agg) == 0 {
		return nil
	}
	out := make([]rawAuditHit, 0, len(c.agg))
	for _, h := range c.agg {
		out = append(out, *h)
	}
	c.agg = map[auditHitKey]*rawAuditHit{}
	return out
}

// aggLen is the aggregation table size (tests).
func (c *auditHitCollector) aggLen() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.agg)
}

// normalizeTargetDomain extracts and normalises the domain from a
// logged connection target ("sub.example.com:443", a bare host, or
// a bracketed literal). Pure-IP targets, junk, and over-long
// names return ok=false: the audit engine matches domains only,
// so an IP target is never a hit even if a regexp would match
// its text. Underscores are allowed in labels (a regexp rule can
// legitimately match such a host in the cores, so the matcher
// must not be stricter than the block it mirrors).
func normalizeTargetDomain(target string) (string, bool) {
	target = strings.TrimSpace(target)
	if target == "" {
		return "", false
	}
	host, _, err := net.SplitHostPort(target)
	if err != nil {
		host = target
		if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
			host = host[1 : len(host)-1]
		} else if strings.Contains(host, ":") {
			return "", false // bare IPv6 or junk, never a domain
		}
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "" || len(host) > 253 || net.ParseIP(host) != nil {
		return "", false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 {
			return "", false
		}
		for i := 0; i < len(label); i++ {
			ch := label[i]
			if (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_' {
				continue
			}
			return "", false
		}
	}
	return host, true
}

// userKeyForAuditHit maps one raw hit's identity to the panel
// user_key, with the same mapping as connection rows: sing-box
// names through userKeyForSingboxName, Xray emails through the
// user snapshot / userKeyForEmail. No identity is "" (unattributed).
func userKeyForAuditHit(h rawAuditHit, users map[string]configUser, targets []vlessTarget) string {
	if h.identity == "" {
		return ""
	}
	if h.singbox {
		key, _ := userKeyForSingboxName(h.identity, users, targets)
		return key
	}
	base, _, _ := splitStatsEmail(h.identity)
	if u, known := users[base]; known {
		return userKey(u)
	}
	return userKeyForEmail(base)
}

// buildAuditHitRows merges raw hits into report rows keyed by
// (user_key, rule_name, domain) — the same user arriving via both
// cores, or via two inbound tags, is one row with summed count
// and widened first/last. Rows sort by first_seen_at, then
// user_key, rule_name, domain, and truncate to
// auditHitsReportMax (the truncation count is logged without any
// domain, rule, or user).
func buildAuditHitRows(raw []rawAuditHit, users map[string]configUser, targets []vlessTarget) []trafficAuditHit {
	if len(raw) == 0 {
		return nil
	}
	type rowKey struct{ userKey, ruleName, domain string }
	merged := map[rowKey]*trafficAuditHit{}
	for _, h := range raw {
		k := rowKey{userKeyForAuditHit(h, users, targets), h.ruleName, h.domain}
		if row, ok := merged[k]; ok {
			row.Count += h.count
			if h.firstSeen < row.FirstSeenAt {
				row.FirstSeenAt = h.firstSeen
			}
			if h.lastSeen > row.LastSeenAt {
				row.LastSeenAt = h.lastSeen
			}
			continue
		}
		merged[k] = &trafficAuditHit{
			UserKey: k.userKey, RuleName: k.ruleName, Domain: k.domain,
			Count: h.count, FirstSeenAt: h.firstSeen, LastSeenAt: h.lastSeen,
		}
	}
	rows := make([]trafficAuditHit, 0, len(merged))
	for _, row := range merged {
		rows = append(rows, *row)
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].FirstSeenAt != rows[j].FirstSeenAt {
			return rows[i].FirstSeenAt < rows[j].FirstSeenAt
		}
		if rows[i].UserKey != rows[j].UserKey {
			return rows[i].UserKey < rows[j].UserKey
		}
		if rows[i].RuleName != rows[j].RuleName {
			return rows[i].RuleName < rows[j].RuleName
		}
		return rows[i].Domain < rows[j].Domain
	})
	if len(rows) > auditHitsReportMax {
		log.Printf("audit hits: %d rows this window exceed the %d report cap; the rest are dropped", len(rows), auditHitsReportMax)
		rows = rows[:auditHitsReportMax]
	}
	return rows
}

// parseXrayAccessTarget extracts the audit-relevant parts of one
// Xray access-log line: the target ("host:port"), the email
// identity ("" when the line has none — shadowsocks shared
// password, SOCKS single account), and the line's timestamp
// (zero when unparseable; the caller substitutes the read time).
// Only "accepted" lines count: a blocked connection logs as
// accepted into the block outbound (verified, see the file
// comment), and rejected lines are handshake/auth failures whose
// target was never routed.
//
//	2026/12/18 08:59:59.683586 from 127.0.0.1:38276 accepted tcp:sub.example.com:18082 [vless-in -> block] email: u-sub-su-test@node#vless-in
func parseXrayAccessTarget(line string) (identity, target string, at time.Time, ok bool) {
	i := strings.Index(line, " from ")
	if i < 0 {
		return "", "", time.Time{}, false
	}
	fields := strings.Fields(line[i+len(" from "):])
	if len(fields) < 3 || fields[1] != "accepted" {
		return "", "", time.Time{}, false
	}
	target = fields[2]
	for _, p := range []string{"tcp:", "udp:"} {
		if strings.HasPrefix(target, p) {
			target = target[len(p):]
			break
		}
	}
	if j := strings.Index(line, " email: "); j >= 0 {
		if emailFields := strings.Fields(line[j+len(" email: "):]); len(emailFields) > 0 {
			identity = emailFields[0]
		}
	}
	// The line starts "2006/01/02 15:04:05.999999" in the node's
	// local time. A parse failure only loses the exact hit time.
	head := strings.Fields(line)
	if len(head) >= 2 {
		if ts, err := time.ParseInLocation("2006/01/02 15:04:05.999999", head[0]+" "+head[1], time.Local); err == nil {
			at = ts
		}
	}
	return identity, target, at, true
}

// isSingboxBlockedErrorLine reports whether a (ANSI-stripped)
// sing-box log line is the ERROR a blocked connection produces —
// "ERROR[...] [<id> <dur>] connection: open connection to
// <target> using outbound/block[block]: operation not permitted"
// (verified against sing-box 1.14.4; the packet variant is
// handled too) — and its target matches a current audit rule.
// Such lines are suppressed entirely: a hit domain must not land
// in the agent log / journald or the health.logs ring buffer; it
// only rides the audit_hits report field. An ERROR line whose
// target matches no rule forwards exactly as before.
func isSingboxBlockedErrorLine(line string, c *auditHitCollector) bool {
	if c == nil {
		return false
	}
	for _, marker := range []string{
		"connection: open connection to ",
		"connection: open packet connection to ",
	} {
		i := strings.Index(line, marker)
		if i < 0 {
			continue
		}
		rest := line[i+len(marker):]
		j := strings.Index(rest, " using outbound/block[block]:")
		if j < 0 {
			return false
		}
		return c.matchTarget(rest[:j])
	}
	return false
}

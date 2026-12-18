// Audit interception (agent 0.1.21): the panel may send audit_rules
// with the node config — domain rules whose traffic must be blocked
// on this node. Each rule is {name, kind, pattern}: kind "domain" is
// a domain suffix (the domain itself and every subdomain), kind
// "regexp" is a regular expression matched against the target
// domain. Missing or empty audit_rules means no audit interception
// (an old panel never sends the field), and both cores then render
// byte-identical to before.
//
// The audit rules render FIRST in both cores' routing (Xray routing
// rules, sing-box route rules), ahead of the IP-version block rules
// and the upstream rules: an audited domain is blocked on every
// inbound, including inbounds whose egress goes through an upstream
// proxy — the block wins before any upstream route is considered,
// so audited traffic never leaves via the upstream either
// (fail-closed, no leak). The rules carry no inbound restriction.
//
// A bad rule never breaks the render: rules past the count cap, with
// an empty or over-long pattern, an unknown kind, an invalid domain
// pattern, or a regexp that does not compile are skipped one by one
// (and logged once each); the remaining rules still apply and the
// cores keep serving. The panel validates on its side too; this is
// the second guard, same as the hop-range and port checks.

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"log"
	"regexp"
	"strings"
	"sync"
)

// Audit rule limits (panel contract): at most 200 rules per node
// config, each pattern at most 512 bytes.
const (
	maxAuditRules      = 200
	maxAuditPatternLen = 512
)

// configAuditRule is one audit rule from GET /api/v1/node/config.
// Name is the panel-side display name (logging only); Kind is
// "domain" or "regexp"; Pattern is the domain suffix or the regexp.
type configAuditRule struct {
	Name    string `json:"name"`
	Kind    string `json:"kind"`
	Pattern string `json:"pattern"`
}

// auditSkipLogged remembers which bad rules have already been
// logged, keyed by a hash of name/kind/pattern/reason: both
// renderers validate on every apply, and a permanently bad rule
// must not spam the journal every cycle. It only grows with
// distinct bad rules the panel actually sent.
var auditSkipLogged sync.Map

func logAuditSkip(r configAuditRule, reason string) {
	sum := sha256.Sum256([]byte(r.Name + "\x00" + r.Kind + "\x00" + r.Pattern + "\x00" + reason))
	key := hex.EncodeToString(sum[:])
	if _, loaded := auditSkipLogged.LoadOrStore(key, true); loaded {
		return
	}
	name := strings.TrimSpace(r.Name)
	if len(name) > 64 {
		name = name[:64] + "..."
	}
	log.Printf("audit rule %q (kind %q) skipped: %s", name, r.Kind, reason)
}

// validAuditDomain reports whether p is a usable domain-suffix
// pattern: dot-separated labels of letters, digits and hyphens (an
// internationalised domain arrives as punycode, which fits). A
// pattern with spaces, slashes, wildcards or empty labels would
// make the cores reject the whole config, so it is skipped here
// instead — one bad rule never takes the core down.
func validAuditDomain(p string) bool {
	if p == "" || len(p) > 253 {
		return false
	}
	for _, label := range strings.Split(p, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' {
				continue
			}
			return false
		}
	}
	return true
}

// validatedAuditRule is one audit rule that passed validation:
// the panel name (hit attribution, 0.1.22), the normalised kind,
// the normalised pattern (lower-cased suffix for domain, the raw
// pattern for regexp), and the pre-compiled regexp (regexp kind
// only).
type validatedAuditRule struct {
	name    string
	kind    string
	pattern string
	re      *regexp.Regexp
}

// validatedAuditRules is the single validation pass behind both
// the renderers and the hit matcher (0.1.22): panel order,
// de-duplicated per (kind, pattern) — the first rule with a given
// pattern stands, later duplicates drop. Bad rules are skipped
// and logged (see the file comment); the result is empty for a
// missing/empty audit_rules.
func validatedAuditRules(rules []configAuditRule) []validatedAuditRule {
	seen := map[string]bool{}
	var out []validatedAuditRule
	for i, r := range rules {
		if i >= maxAuditRules {
			logAuditSkip(r, "over the 200-rule limit")
			continue
		}
		pattern := strings.TrimSpace(r.Pattern)
		if pattern == "" {
			logAuditSkip(r, "empty pattern")
			continue
		}
		if len(pattern) > maxAuditPatternLen {
			logAuditSkip(r, "pattern over 512 bytes")
			continue
		}
		kind := strings.ToLower(strings.TrimSpace(r.Kind))
		switch kind {
		case "domain":
			// Normalise: a leading dot or upper case from the
			// panel means the same suffix in both cores.
			pattern = strings.ToLower(strings.TrimPrefix(pattern, "."))
			if !validAuditDomain(pattern) {
				logAuditSkip(r, "invalid domain pattern")
				continue
			}
		case "regexp":
			re, err := regexp.Compile(pattern)
			if err != nil {
				logAuditSkip(r, "regexp does not compile")
				continue
			}
			if !seen[kind+"\x00"+pattern] {
				seen[kind+"\x00"+pattern] = true
				out = append(out, validatedAuditRule{
					name: strings.TrimSpace(r.Name), kind: kind, pattern: pattern, re: re,
				})
			}
			continue
		default:
			logAuditSkip(r, "unknown kind")
			continue
		}
		if !seen[kind+"\x00"+pattern] {
			seen[kind+"\x00"+pattern] = true
			out = append(out, validatedAuditRule{
				name: strings.TrimSpace(r.Name), kind: kind, pattern: pattern,
			})
		}
	}
	return out
}

// validAuditRules splits the panel's audit rules into the domain
// suffixes and regexps that may render, in panel order, de-duplicated.
// Bad rules are skipped and logged (see the file comment); the
// result is empty for a missing/empty audit_rules, which both
// renderers treat as "no audit rules, render as before".
func validAuditRules(rules []configAuditRule) (domains, regexps []string) {
	for _, r := range validatedAuditRules(rules) {
		if r.kind == "domain" {
			domains = append(domains, r.pattern)
		} else {
			regexps = append(regexps, r.pattern)
		}
	}
	return domains, regexps
}

// xrayAuditRule builds the Xray routing rule for the audit rules,
// or nil when there are none: one field rule whose domain list
// carries "domain:<suffix>" and "regexp:<pattern>" entries into
// the blackhole "block" outbound. No inboundTag: every inbound is
// intercepted.
func xrayAuditRule(domains, regexps []string) map[string]any {
	if len(domains) == 0 && len(regexps) == 0 {
		return nil
	}
	list := make([]string, 0, len(domains)+len(regexps))
	for _, d := range domains {
		list = append(list, "domain:"+d)
	}
	for _, re := range regexps {
		list = append(list, "regexp:"+re)
	}
	return map[string]any{"type": "field", "domain": list, "outboundTag": "block"}
}

// singboxAuditRules builds the sing-box route rules for the audit
// rules: a domain_suffix rule and/or a domain_regex rule into the
// "block" outbound, no inbound restriction. Empty when there are
// no audit rules.
func singboxAuditRules(domains, regexps []string) []any {
	var out []any
	if len(domains) > 0 {
		out = append(out, map[string]any{"domain_suffix": domains, "outbound": "block"})
	}
	if len(regexps) > 0 {
		out = append(out, map[string]any{"domain_regex": regexps, "outbound": "block"})
	}
	return out
}

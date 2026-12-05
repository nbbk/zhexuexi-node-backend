package main

// Port hopping (agent 0.1.16, goal-9 item ②): firewall forwarding,
// not real hopping.
//
// The node keeps serving on its main port (443 unchanged) while the
// firewall DNATs one UDP port range onto it, so a client that
// cannot reach 443 can retry on a random port inside the range.
// 443 stays the primary port; the range is only a fallback.
//
// The panel sends the range as hop_ports ("20000-30000"): a global
// default on the config document plus a per-inbound override. Only
// HY2/TUIC inbounds (UDP, sing-box) get rules; other protocols
// never do. sing-box rendering is untouched (still a single Port).
//
// Rules are rebuilt idempotently on every successful config apply
// (and therefore on agent start, whose first pull is a full pull):
// the old table/chain is dropped and recreated, so a reboot — which
// wipes kernel firewall state — is healed by the next pull without
// iptables-persistent or any other on-disk firewall state. A rule
// build failure is logged and surfaced in health.last_error, but
// never fails the config apply: the main ports keep working, only
// the fallback range is missing.
//
// Backend: nft first, iptables as fallback. Both are driven through
// hopRunner so tests can record the exact commands.

import (
	"fmt"
	"os/exec"
	"sort"
	"strconv"
	"strings"
)

// hopRule is one DNAT/redirect: UDP ports [lo, hi] forward to the
// inbound's main port.
type hopRule struct {
	lo, hi int
	port   int
	tag    string
}

// parseHopPorts parses "20000-30000" into a port range. Both ends
// must be 1–65535 and lo <= hi. Anything else is an error (fail
// closed: a malformed range builds no rule).
func parseHopPorts(s string) (lo, hi int, err error) {
	s = strings.TrimSpace(s)
	parts := strings.Split(s, "-")
	if len(parts) != 2 {
		return 0, 0, fmt.Errorf("invalid hop_ports %q (want \"lo-hi\")", s)
	}
	lo, err = strconv.Atoi(strings.TrimSpace(parts[0]))
	if err != nil || lo < 1 || lo > 65535 {
		return 0, 0, fmt.Errorf("invalid hop_ports %q (bad lower port)", s)
	}
	hi, err = strconv.Atoi(strings.TrimSpace(parts[1]))
	if err != nil || hi < 1 || hi > 65535 {
		return 0, 0, fmt.Errorf("invalid hop_ports %q (bad upper port)", s)
	}
	if lo > hi {
		return 0, 0, fmt.Errorf("invalid hop_ports %q (lower port above upper port)", s)
	}
	return lo, hi, nil
}

// hopProtocols are the inbounds port hopping applies to: UDP
// inbounds served by sing-box. Anything else (VLESS/Trojan/SS/...)
// never gets a DNAT rule, even if the panel sent it a hop_ports.
func isHopProtocol(protocol string) bool {
	switch strings.ToLower(strings.TrimSpace(protocol)) {
	case "hysteria2", "tuic":
		return true
	default:
		return false
	}
}

// desiredHopRules derives the DNAT rules for one pulled config:
// per-inbound hop_ports wins, otherwise the document-level default;
// empty everywhere means no hopping. It returns the rules plus one
// error per refused inbound (bad range, or the range covers an
// enabled inbound's own port, or ranges overlap each other) — a
// refused inbound is skipped, the others still get their rules.
// Rules are sorted by (lo, port, tag) so the applied firewall
// state is deterministic.
func desiredHopRules(doc *nodeConfig) ([]hopRule, []error) {
	if doc == nil {
		return nil, nil
	}
	var globalOK bool
	var globalLo, globalHi int
	if strings.TrimSpace(doc.HopPorts) != "" {
		lo, hi, err := parseHopPorts(doc.HopPorts)
		if err != nil {
			return nil, []error{fmt.Errorf("global hop_ports: %w", err)}
		}
		globalOK, globalLo, globalHi = true, lo, hi
	}
	// Enabled inbound ports (any protocol): a hop range must not
	// cover one of them. The panel validates this too; the agent
	// is the second guard (e.g. a Trojan on 20050 inside
	// 20000-30000 must never be shadowed by a UDP redirect).
	enabledPorts := map[int]string{}
	for i := range doc.Inbounds {
		in := &doc.Inbounds[i]
		if !in.Enabled {
			continue
		}
		if _, ok := enabledPorts[in.Port]; !ok {
			enabledPorts[in.Port] = in.InboundTag
		}
	}
	var rules []hopRule
	var errs []error
	for i := range doc.Inbounds {
		in := &doc.Inbounds[i]
		if !in.Enabled || !isHopProtocol(in.Protocol) {
			continue
		}
		hopStr := strings.TrimSpace(in.HopPorts)
		lo, hi := globalLo, globalHi
		hasRange := globalOK
		if hopStr != "" {
			var err error
			lo, hi, err = parseHopPorts(hopStr)
			if err != nil {
				errs = append(errs, fmt.Errorf("inbound %s: %w", in.InboundTag, err))
				continue
			}
			hasRange = true
		}
		if !hasRange {
			continue
		}
		conflictTag := ""
		conflictPort := 0
		for p := lo; p <= hi; p++ {
			if tag, ok := enabledPorts[p]; ok {
				conflictTag, conflictPort = tag, p
				break
			}
		}
		if conflictTag != "" {
			errs = append(errs, fmt.Errorf("inbound %s: hop range %d-%d covers enabled inbound %s (port %d)", in.InboundTag, lo, hi, conflictTag, conflictPort))
			continue
		}
		rules = append(rules, hopRule{lo: lo, hi: hi, port: in.Port, tag: in.InboundTag})
	}
	sort.Slice(rules, func(i, j int) bool {
		if rules[i].lo != rules[j].lo {
			return rules[i].lo < rules[j].lo
		}
		if rules[i].port != rules[j].port {
			return rules[i].port < rules[j].port
		}
		return rules[i].tag < rules[j].tag
	})
	// Overlapping ranges with different targets are ambiguous
	// (first match wins in the firewall): keep the first, refuse
	// the rest.
	var kept []hopRule
	for _, r := range rules {
		overlap := false
		for _, k := range kept {
			if r.lo <= k.hi && k.lo <= r.hi {
				errs = append(errs, fmt.Errorf("inbound %s: hop range %d-%d overlaps %s (%d-%d)", r.tag, r.lo, r.hi, k.tag, k.lo, k.hi))
				overlap = true
				break
			}
		}
		if !overlap {
			kept = append(kept, r)
		}
	}
	return kept, errs
}

// hopRunner runs external firewall commands. Production uses
// os/exec; tests substitute a recorder.
type hopRunner struct {
	lookPath func(string) (string, error)
	run      func(name string, args []string, stdin string) error
}

// defaultHopRunner builds the production runner.
func defaultHopRunner() *hopRunner {
	return &hopRunner{
		lookPath: exec.LookPath,
		run: func(name string, args []string, stdin string) error {
			cmd := exec.Command(name, args...)
			if stdin != "" {
				cmd.Stdin = strings.NewReader(stdin)
			}
			if out, err := cmd.CombinedOutput(); err != nil {
				return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
			}
			return nil
		},
	}
}

// hopNftScript renders the whole nft table for the wanted rules:
// one table, one prerouting chain, one redirect per rule. The
// caller deletes the table first, so applying this script is an
// idempotent rebuild.
func hopNftScript(rules []hopRule) string {
	var b strings.Builder
	b.WriteString("table ip node-backend-hop {\n")
	b.WriteString("\tchain prerouting {\n")
	b.WriteString("\t\ttype nat hook prerouting priority dstnat; policy accept;\n")
	for _, r := range rules {
		fmt.Fprintf(&b, "\t\tudp dport %d-%d redirect to :%d\n", r.lo, r.hi, r.port)
	}
	b.WriteString("\t}\n")
	b.WriteString("}\n")
	return b.String()
}

// applyHopRules rebuilds the firewall state for rules,
// idempotently: stale rules are dropped first, then the wanted
// ones are (re)created. With no rules it only clears the stale
// state. Backend: nft when present, iptables otherwise; neither
// present is an error. Errors from the "delete stale state" step
// are ignored (absent state is the normal case); errors from
// creating the wanted state are returned.
func applyHopRules(r *hopRunner, rules []hopRule) error {
	if r == nil {
		r = defaultHopRunner()
	}
	if _, err := r.lookPath("nft"); err == nil {
		// Delete-then-create: nft refuses to re-add an existing
		// table, so drop it first (error = nothing there, fine).
		_ = r.run("nft", []string{"delete", "table", "ip", "node-backend-hop"}, "")
		if len(rules) == 0 {
			return nil
		}
		return r.run("nft", []string{"-f", "-"}, hopNftScript(rules))
	}
	if _, err := r.lookPath("iptables"); err == nil {
		// Dedicated chain; the PREROUTING jump is added once and
		// left in place while rules exist.
		_ = r.run("iptables", []string{"-t", "nat", "-N", "NODE-BACKEND-HOP"}, "")
		_ = r.run("iptables", []string{"-t", "nat", "-F", "NODE-BACKEND-HOP"}, "")
		if len(rules) == 0 {
			_ = r.run("iptables", []string{"-t", "nat", "-D", "PREROUTING", "-p", "udp", "-j", "NODE-BACKEND-HOP"}, "")
			_ = r.run("iptables", []string{"-t", "nat", "-X", "NODE-BACKEND-HOP"}, "")
			return nil
		}
		if err := r.run("iptables", []string{"-t", "nat", "-C", "PREROUTING", "-p", "udp", "-j", "NODE-BACKEND-HOP"}, ""); err != nil {
			if err := r.run("iptables", []string{"-t", "nat", "-A", "PREROUTING", "-p", "udp", "-j", "NODE-BACKEND-HOP"}, ""); err != nil {
				return err
			}
		}
		for _, rule := range rules {
			dport := fmt.Sprintf("%d:%d", rule.lo, rule.hi)
			if err := r.run("iptables", []string{"-t", "nat", "-A", "NODE-BACKEND-HOP", "-p", "udp", "--dport", dport, "-j", "REDIRECT", "--to-ports", strconv.Itoa(rule.port)}, ""); err != nil {
				return err
			}
		}
		return nil
	}
	return fmt.Errorf("port hopping needs nft or iptables, neither is installed")
}

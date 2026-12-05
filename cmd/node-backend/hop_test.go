package main

// Tests for port hopping (agent 0.1.16, goal-9 item ②): range
// parsing, rule derivation (global default + per-inbound override,
// conflict and overlap refusal), and the nft/iptables rebuild
// commands recorded through a fake runner — no real firewall is
// touched.

import (
	"errors"
	"strings"
	"testing"
)

func TestParseHopPorts016(t *testing.T) {
	cases := []struct {
		in      string
		wantLo  int
		wantHi  int
		wantErr bool
	}{
		{"20000-30000", 20000, 30000, false},
		{" 20000 - 30000 ", 20000, 30000, false},
		{"443-443", 443, 443, false},
		{"1-65535", 1, 65535, false},
		{"", 0, 0, true},
		{"20000", 0, 0, true},
		{"30000-20000", 0, 0, true},
		{"0-100", 0, 0, true},
		{"20000-65536", 0, 0, true},
		{"abc-30000", 0, 0, true},
		{"20000-30000-40000", 0, 0, true},
		{"-30000", 0, 0, true},
	}
	for _, c := range cases {
		lo, hi, err := parseHopPorts(c.in)
		if c.wantErr {
			if err == nil {
				t.Errorf("parseHopPorts(%q) = %d-%d, want error", c.in, lo, hi)
			}
			continue
		}
		if err != nil || lo != c.wantLo || hi != c.wantHi {
			t.Errorf("parseHopPorts(%q) = %d-%d err=%v, want %d-%d", c.in, lo, hi, err, c.wantLo, c.wantHi)
		}
	}
}

func hopDoc016(global string, inbounds ...configInbound) *nodeConfig {
	return &nodeConfig{OK: true, NodeID: 1, ConfigVersion: 1, HopPorts: global, Inbounds: inbounds}
}

func TestDesiredHopRules016(t *testing.T) {
	hy2 := func(tag string, port int, hop string) configInbound {
		return configInbound{InboundTag: tag, Protocol: "hysteria2", Port: port, Enabled: true, HopPorts: hop}
	}
	tuic := func(tag string, port int, hop string) configInbound {
		return configInbound{InboundTag: tag, Protocol: "tuic", Port: port, Enabled: true, HopPorts: hop}
	}
	// Global default applies to HY2/TUIC only, not to VLESS.
	rules, errs := desiredHopRules(hopDoc016("20000-30000",
		hy2("hy2-443", 443, ""),
		configInbound{InboundTag: "reality-443", Protocol: "vless", Port: 443, Enabled: true},
	))
	if len(errs) != 0 || len(rules) != 1 || rules[0].port != 443 || rules[0].lo != 20000 || rules[0].hi != 30000 {
		t.Errorf("global default: rules=%+v errs=%v", rules, errs)
	}
	// Per-inbound override wins over the global default.
	rules, errs = desiredHopRules(hopDoc016("20000-30000", hy2("hy2-443", 443, "21000-22000")))
	if len(errs) != 0 || len(rules) != 1 || rules[0].lo != 21000 || rules[0].hi != 22000 {
		t.Errorf("override: rules=%+v errs=%v", rules, errs)
	}
	// No range anywhere: no rules, no errors.
	rules, errs = desiredHopRules(hopDoc016("", hy2("hy2-443", 443, ""), tuic("tuic-443", 444, "")))
	if len(rules) != 0 || len(errs) != 0 {
		t.Errorf("no range: rules=%+v errs=%v", rules, errs)
	}
	// Disabled inbound is skipped.
	rules, errs = desiredHopRules(hopDoc016("20000-30000",
		configInbound{InboundTag: "hy2-off", Protocol: "hysteria2", Port: 443, Enabled: false},
	))
	if len(rules) != 0 || len(errs) != 0 {
		t.Errorf("disabled: rules=%+v errs=%v", rules, errs)
	}
	// Bad per-inbound range: that inbound is refused, the other
	// still gets its rule.
	rules, errs = desiredHopRules(hopDoc016("",
		hy2("hy2-bad", 443, "30000-20000"),
		tuic("tuic-443", 444, "20000-30000"),
	))
	if len(rules) != 1 || rules[0].tag != "tuic-443" || len(errs) != 1 || !strings.Contains(errs[0].Error(), "hy2-bad") {
		t.Errorf("bad range: rules=%+v errs=%v", rules, errs)
	}
	// Bad global range: no rules at all.
	_, errs = desiredHopRules(hopDoc016("xx-yy", hy2("hy2-443", 443, "")))
	if len(errs) != 1 || !strings.Contains(errs[0].Error(), "global hop_ports") {
		t.Errorf("bad global: errs=%v", errs)
	}
	// Range covering another enabled inbound's port (Trojan on
	// 20050, the 9929 shape) is refused.
	rules, errs = desiredHopRules(hopDoc016("",
		hy2("hy2-443", 443, "20000-30000"),
		configInbound{InboundTag: "trojan-20050", Protocol: "trojan", Port: 20050, Enabled: true},
	))
	if len(rules) != 0 || len(errs) != 1 || !strings.Contains(errs[0].Error(), "trojan-20050") {
		t.Errorf("conflict: rules=%+v errs=%v", rules, errs)
	}
	// A range covering the inbound's own port is refused too.
	rules, errs = desiredHopRules(hopDoc016("", hy2("hy2-443", 443, "400-500")))
	if len(rules) != 0 || len(errs) != 1 {
		t.Errorf("self conflict: rules=%+v errs=%v", rules, errs)
	}
	// Overlapping ranges with different targets: first kept,
	// second refused.
	rules, errs = desiredHopRules(hopDoc016("",
		hy2("hy2-443", 443, "20000-25000"),
		tuic("tuic-8443", 8443, "24000-30000"),
	))
	if len(rules) != 1 || rules[0].tag != "hy2-443" || len(errs) != 1 || !strings.Contains(errs[0].Error(), "overlaps") {
		t.Errorf("overlap: rules=%+v errs=%v", rules, errs)
	}
	// Same range, same port (two inbounds sharing one main port
	// cannot happen after the sing-box UDP check, but if it did
	// the rules must not double-apply): identical lo/hi/port
	// collapse to one rule only when tags differ — here they
	// overlap, so the second is refused.
	rules, errs = desiredHopRules(hopDoc016("",
		hy2("hy2-a", 443, "20000-30000"),
		hy2("hy2-b", 443, "20000-30000"),
	))
	if len(rules) != 1 || len(errs) != 1 {
		t.Errorf("identical ranges: rules=%+v errs=%v", rules, errs)
	}
}

// fakeHopRunner records firewall commands instead of running them.
type fakeHopRunner struct {
	calls  []hopCall
	nft    bool
	ipt    bool
	failOn int // call index to fail, -1 = never
	err    error
}

type hopCall struct {
	name  string
	args  []string
	stdin string
}

func (f *fakeHopRunner) runner() *hopRunner {
	return &hopRunner{
		lookPath: func(name string) (string, error) {
			if name == "nft" && f.nft {
				return "/usr/sbin/nft", nil
			}
			if name == "iptables" && f.ipt {
				return "/usr/sbin/iptables", nil
			}
			return "", errors.New("not found")
		},
		run: func(name string, args []string, stdin string) error {
			idx := len(f.calls)
			f.calls = append(f.calls, hopCall{name, append([]string(nil), args...), stdin})
			if f.failOn == idx {
				if f.err != nil {
					return f.err
				}
				return errors.New("fake failure")
			}
			return nil
		},
	}
}

func TestApplyHopRulesNft016(t *testing.T) {
	f := &fakeHopRunner{nft: true, failOn: -1}
	rules := []hopRule{{lo: 20000, hi: 25000, port: 443, tag: "hy2-443"}, {lo: 26000, hi: 30000, port: 8443, tag: "tuic-8443"}}
	if err := applyHopRules(f.runner(), rules); err != nil {
		t.Fatalf("applyHopRules nft: %v", err)
	}
	if len(f.calls) != 2 {
		t.Fatalf("nft calls = %d, want 2 (delete table + nft -f)", len(f.calls))
	}
	if f.calls[0].name != "nft" || strings.Join(f.calls[0].args, " ") != "delete table ip node-backend-hop" {
		t.Errorf("call 0 = %v, want nft delete table", f.calls[0])
	}
	if f.calls[1].name != "nft" || len(f.calls[1].args) != 2 || f.calls[1].args[0] != "-f" || f.calls[1].args[1] != "-" {
		t.Errorf("call 1 = %v, want nft -f -", f.calls[1])
	}
	script := f.calls[1].stdin
	for _, want := range []string{
		"table ip node-backend-hop",
		"type nat hook prerouting priority dstnat",
		"udp dport 20000-25000 redirect to :443",
		"udp dport 26000-30000 redirect to :8443",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("nft script missing %q:\n%s", want, script)
		}
	}
	// Empty rules: only the delete, no -f call (stale state cleared).
	f2 := &fakeHopRunner{nft: true, failOn: -1}
	if err := applyHopRules(f2.runner(), nil); err != nil {
		t.Fatalf("applyHopRules nft empty: %v", err)
	}
	if len(f2.calls) != 1 || f2.calls[0].args[0] != "delete" {
		t.Errorf("empty rules calls = %v, want only delete table", f2.calls)
	}
	// A failure creating the table is returned.
	f3 := &fakeHopRunner{nft: true, failOn: 1, err: errors.New("nft died")}
	if err := applyHopRules(f3.runner(), rules); err == nil || !strings.Contains(err.Error(), "nft died") {
		t.Errorf("applyHopRules nft failure = %v, want nft died", err)
	}
}

func TestApplyHopRulesIptables016(t *testing.T) {
	f := &fakeHopRunner{ipt: true, failOn: -1}
	rules := []hopRule{{lo: 20000, hi: 30000, port: 443, tag: "hy2-443"}}
	if err := applyHopRules(f.runner(), rules); err != nil {
		t.Fatalf("applyHopRules iptables: %v", err)
	}
	joined := ""
	for _, c := range f.calls {
		joined += c.name + " " + strings.Join(c.args, " ") + "\n"
	}
	for _, want := range []string{
		"iptables -t nat -N NODE-BACKEND-HOP",
		"iptables -t nat -F NODE-BACKEND-HOP",
		"iptables -t nat -C PREROUTING -p udp -j NODE-BACKEND-HOP",
		"iptables -t nat -A NODE-BACKEND-HOP -p udp --dport 20000:30000 -j REDIRECT --to-ports 443",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("iptables calls missing %q:\n%s", want, joined)
		}
	}
	// Empty rules: jump removed, chain flushed and deleted.
	f2 := &fakeHopRunner{ipt: true, failOn: -1}
	if err := applyHopRules(f2.runner(), nil); err != nil {
		t.Fatalf("applyHopRules iptables empty: %v", err)
	}
	joined = ""
	for _, c := range f2.calls {
		joined += c.name + " " + strings.Join(c.args, " ") + "\n"
	}
	for _, want := range []string{
		"iptables -t nat -D PREROUTING -p udp -j NODE-BACKEND-HOP",
		"iptables -t nat -X NODE-BACKEND-HOP",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("iptables empty calls missing %q:\n%s", want, joined)
		}
	}
	// Neither tool installed: error.
	f3 := &fakeHopRunner{failOn: -1}
	if err := applyHopRules(f3.runner(), rules); err == nil || !strings.Contains(err.Error(), "neither is installed") {
		t.Errorf("applyHopRules no tool = %v, want neither-installed error", err)
	}
}

// TestApplierHopRules016: the configApplier hook — a successful
// apply rebuilds the firewall rules for the new config, and a
// firewall failure is surfaced in health.last_error without
// failing the apply (the main ports keep working).
func TestApplierHopRules016(t *testing.T) {
	nc := hopDoc016("",
		configInbound{InboundTag: "hy2-443", Protocol: "hysteria2", Port: 443, Enabled: true, HopPorts: "20000-30000"},
	)
	f := &fakeHopRunner{nft: true, failOn: -1}
	ap := &configApplier{hopRun: f.runner()}
	if err := ap.applyHopRules(nc); err != nil {
		t.Fatalf("applyHopRules: %v", err)
	}
	if len(f.calls) != 2 || !strings.Contains(f.calls[1].stdin, "redirect to :443") {
		t.Errorf("applier hop calls = %+v, want nft rebuild with redirect to :443", f.calls)
	}
	// No hop range anywhere: stale state is cleared (delete only).
	f2 := &fakeHopRunner{nft: true, failOn: -1}
	ap2 := &configApplier{hopRun: f2.runner()}
	if err := ap2.applyHopRules(hopDoc016("")); err != nil {
		t.Fatalf("applyHopRules empty: %v", err)
	}
	if len(f2.calls) != 1 || f2.calls[0].args[0] != "delete" {
		t.Errorf("applier hop empty calls = %+v, want only delete table", f2.calls)
	}
	// Firewall failure: error returned (the caller in apply()
	// logs it into last_error and still returns nil).
	f3 := &fakeHopRunner{nft: true, failOn: 1, err: errors.New("nft died")}
	ap3 := &configApplier{hopRun: f3.runner()}
	if err := ap3.applyHopRules(nc); err == nil || !strings.Contains(err.Error(), "nft died") {
		t.Errorf("applyHopRules failure = %v, want nft died", err)
	}
	// Nil runner (an applier built without one): skipped silently.
	ap4 := &configApplier{}
	if err := ap4.applyHopRules(nc); err != nil {
		t.Errorf("applyHopRules nil runner = %v, want nil", err)
	}
}

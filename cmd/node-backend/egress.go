// Egress IP-version routing + upstream capability reporting
// (agent 0.1.18, panel 1.4.99).
//
// Background (verified 2026-12-10, do not re-probe the real
// upstream): the residential SOCKS5 upstream on the pilot nodes
// serves TCP to IPv4, refuses IPv6 CONNECT, and answers UDP
// ASSOCIATE with a loopback relay address (127.0.0.1, later
// 0.0.0.0) that neither Xray 26.11.9 nor sing-box 1.14.4 rewrites
// to the proxy's public IP — so UDP via the upstream is dead and
// clients that prefer IPv6 fail outright (YouTube/Google do not
// open on either device).
//
// Hard invariant (never violated, any mode, any failure): traffic
// from an inbound that has an upstream must exit through that
// upstream's IP. It must never fall back to direct, and a failure
// must fail closed (the connection fails; the browser falls back
// to TCP). There is no "v6 via direct" option — it was cut by
// decision and must not be re-added.
//
//   - egress_ip_version (panel field, per inbound, "auto"/"v4"/
//     "v6", missing = auto) picks the allowed IP versions for
//     that inbound, only where the inbound has an upstream.
//   - auto = both versions via the upstream when the node has a
//     global IPv6 AND the probe has seen this upstream serve
//     IPv6; otherwise IPv4 only (IPv6 blocked). An unprobed
//     upstream counts as "no IPv6".
//   - The version rules sit BEFORE the upstream rules in both
//     renderers. sing-box uses ip_version; Xray uses ip CIDR
//     (::/0 for IPv6, 0.0.0.0/0 for IPv4) into the blackhole
//     "block" outbound. Inbounds without an upstream render
//     byte-identical to before.
//   - UDP for an upstream inbound goes through the local UDP
//     relay (udprelay.go), never straight to the upstream: the
//     TCP rule points at the upstream socks outbound, the UDP
//     rule at the "upstream-relay-*" socks outbound on
//     127.0.0.1. The relay rewrites the loopback/unspecified/
//     private relay address the upstream returns to the
//     upstream's public IP; after that the core talks UDP
//     straight to the upstream relay, not through the agent.
//
// upstreamCap is one probed upstream's capability, reported to
// the panel in the 60 s traffic report as upstream_caps at the
// report top level (exact JSON shape: {"host","port","ipv6","udp"}).
// Unprobed or failed = false. The panel must accept the field
// first (1.4.99): its decodeJSON rejects unknown fields, so a
// 0.1.18 agent released before the panel accepts upstream_caps
// would get every traffic report rejected with 400 (same ordering
// rule as health.ipv6 in 0.1.16, see traffic.go). 0.1.19 fix: the
// field was nested in health in 0.1.18, which the panel rejects —
// it now rides at the report top level, where the panel reads it.

package main

import (
	"fmt"
	"sort"
	"strings"
	"sync"
)

// Egress IP-version modes (panel field egress_ip_version).
const (
	egressAuto = "auto"
	egressV4   = "v4"
	egressV6   = "v6"
)

// parseEgressIPVersion normalises the panel's egress_ip_version
// value: "auto"/"v4"/"v6" pass through, "" (old panel / never
// set) means auto, anything unknown is treated as auto — the
// same fail-soft rule as the unknown UpstreamMode fallback in
// client.go. It never errors: an unknown value must not break
// the render, and auto is the fail-closed default (IPv4 only
// until the probe proves IPv6).
func parseEgressIPVersion(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case egressV4:
		return egressV4
	case egressV6:
		return egressV6
	default:
		return egressAuto
	}
}

// upstreamCap is one upstream proxy's probed capability. JSON
// field names are the agent->panel contract (see the file
// comment); do not rename them without the panel side.
type upstreamCap struct {
	Host string `json:"host"`
	Port int    `json:"port"`
	IPv6 bool   `json:"ipv6"`
	UDP  bool   `json:"udp"`
}

// upstreamCapKey keys a capability by address (host:port).
func upstreamCapKey(host string, port int) string {
	return fmt.Sprintf("%s:%d", strings.TrimSpace(host), port)
}

// upstreamIdentityKey keys one distinct upstream proxy including
// its credentials: two inbounds share a relay/outbound only when
// host, port, username and password all match (same rule as the
// customGroups key in upstreamOutboundsForRendered).
func upstreamIdentityKey(u *configUpstream) string {
	if u == nil {
		return ""
	}
	return strings.Join([]string{u.Host, fmt.Sprint(u.Port), u.Username, u.Password}, "\x00")
}

// effectiveAllow resolves an inbound's egress mode to the IP
// versions it may use. cap is the probed capability for this
// inbound's upstream (zero value = unprobed = no IPv6).
//   - v4: IPv4 only, IPv6 blocked.
//   - v6: IPv6 only, IPv4 blocked.
//   - auto: both via the upstream when the node has a global
//     IPv6 AND the probe saw this upstream serve IPv6;
//     otherwise IPv4 only.
//
// The result always allows at least one version; there is no
// mode that allows neither, and no path here ever returns
// "direct" — blocking is the only failure mode.
func effectiveAllow(mode string, nodeHasIPv6 bool, cap upstreamCap) (allowV4, allowV6 bool) {
	switch parseEgressIPVersion(mode) {
	case egressV4:
		return true, false
	case egressV6:
		return false, true
	default: // auto
		if nodeHasIPv6 && cap.IPv6 {
			return true, true
		}
		return true, false
	}
}

// upstreamCapsStore holds the latest probe results, shared
// between the traffic reporter (writer, one 60 s tick) and the
// config applier (reader at render time). Rev bumps only when
// a probe round actually changes a value, so the applier can
// tell "caps changed since the last render" without comparing
// maps — and a stable false stays quiet instead of restarting
// the cores every minute.
type upstreamCapsStore struct {
	mu   sync.Mutex
	caps map[string]upstreamCap
	rev  int
}

func newUpstreamCapsStore() *upstreamCapsStore {
	return &upstreamCapsStore{caps: map[string]upstreamCap{}}
}

// Set records one probe round's results (one entry per distinct
// upstream). Rev bumps only if a value changed or an upstream
// appears for the first time.
func (s *upstreamCapsStore) Set(results []upstreamCap) {
	s.mu.Lock()
	defer s.mu.Unlock()
	changed := false
	for _, c := range results {
		key := upstreamCapKey(c.Host, c.Port)
		if old, ok := s.caps[key]; !ok || old != c {
			s.caps[key] = c
			changed = true
		}
	}
	if changed {
		s.rev++
	}
}

// Get returns the stored capability for host:port, or false when
// nothing has been probed yet (callers treat that as no IPv6).
func (s *upstreamCapsStore) Get(host string, port int) (upstreamCap, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.caps[upstreamCapKey(host, port)]
	return c, ok
}

// Snapshot returns the stored capabilities sorted by host, then
// port, for the deterministic upstream_caps list.
func (s *upstreamCapsStore) Snapshot() []upstreamCap {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]upstreamCap, 0, len(s.caps))
	for _, c := range s.caps {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Host != out[j].Host {
			return out[i].Host < out[j].Host
		}
		return out[i].Port < out[j].Port
	})
	return out
}

// Rev returns the change counter (see Set).
func (s *upstreamCapsStore) Rev() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rev
}

// egressCtx carries the dynamic egress inputs a render needs:
// whether this node has a global IPv6, the latest probe results
// (by host:port), and the local UDP relay ports (by upstream
// identity key). A zero ctx means "nothing probed, no relays":
// auto inbounds render IPv4-only, and any inbound that needs a
// relay fails the render (fail closed — a missing relay port is
// a programming error, never a silent direct route).
type egressCtx struct {
	NodeHasIPv6 bool
	Caps        map[string]upstreamCap
	RelayPorts  map[string]int
}

// firstEgressCtx returns the first ctx passed to a renderer, or
// the zero ctx when none was passed (renderers take a variadic
// ctx so the ~30 existing no-upstream call sites stay
// byte-identical without edits).
func firstEgressCtx(ctxs []egressCtx) egressCtx {
	if len(ctxs) == 0 {
		return egressCtx{}
	}
	return ctxs[0]
}

// relayTagFor derives the UDP relay outbound tag from an upstream
// outbound tag: "upstream" -> "upstream-relay",
// "upstream-<first-tag>" -> "upstream-relay-<first-tag>".
func relayTagFor(upstreamTag string) string {
	if upstreamTag == "upstream" {
		return "upstream-relay"
	}
	return "upstream-relay-" + strings.TrimPrefix(upstreamTag, "upstream-")
}

// egressRoute is one rendered inbound's egress: which socks
// outbound its TCP goes to, which local relay outbound its UDP
// goes to, and which IP versions are allowed.
type egressRoute struct {
	OutboundTag string
	RelayTag    string
	RelayPort   int
	AllowV4     bool
	AllowV6     bool
}

// egressPlan resolves the egress of every rendered inbound tag
// that routes via an upstream, for one core's render. It returns
// the per-tag routes, the outbound tag -> proxy config map (for
// rendering the socks outbounds), and fallback=true when an old
// panel sent no mode at all and the whole node goes via the
// node-level proxy (the 0.1.10/0.1.11 behaviour) — in that case
// every rendered tag routes via "upstream" with its own
// per-inbound egress_ip_version still applied. A missing relay
// port for a needed upstream is a render error (fail closed).
func egressPlan(doc *nodeConfig, renderedTags []string, ctx egressCtx) (routes map[string]egressRoute, outbounds map[string]*configUpstream, fallback bool, err error) {
	rules, outbounds, fallback, err := upstreamOutboundsForRendered(doc, renderedTags)
	if err != nil {
		return nil, nil, false, err
	}
	byTag := map[string]*configInbound{}
	for i := range doc.Inbounds {
		in := &doc.Inbounds[i]
		if !in.Enabled {
			continue
		}
		byTag[in.InboundTag] = in
	}
	routes = map[string]egressRoute{}
	add := func(tag, outboundTag string) error {
		u := outbounds[outboundTag]
		if u == nil {
			return fmt.Errorf("inbound %s: no upstream for outbound %q", tag, outboundTag)
		}
		port, ok := ctx.RelayPorts[upstreamIdentityKey(u)]
		if !ok {
			return fmt.Errorf("inbound %s: no UDP relay for upstream %s:%d (relay not started)", tag, u.Host, u.Port)
		}
		mode := ""
		if in := byTag[tag]; in != nil {
			mode = in.EgressIPVersion
		}
		cap, _ := ctx.Caps[upstreamCapKey(u.Host, u.Port)]
		allowV4, allowV6 := effectiveAllow(mode, ctx.NodeHasIPv6, cap)
		routes[tag] = egressRoute{
			OutboundTag: outboundTag,
			RelayTag:    relayTagFor(outboundTag),
			RelayPort:   port,
			AllowV4:     allowV4,
			AllowV6:     allowV6,
		}
		return nil
	}
	if fallback {
		for _, tag := range renderedTags {
			// The Xray API door ("api") is in renderedTags but
			// is not an egress inbound: its own rule is first
			// and wins, so it must not enter the plan (and
			// must not appear in the version block rules).
			if tag == "api" {
				continue
			}
			if err := add(tag, "upstream"); err != nil {
				return nil, nil, false, err
			}
		}
		return routes, outbounds, true, nil
	}
	for outboundTag, tags := range rules {
		for _, tag := range tags {
			if err := add(tag, outboundTag); err != nil {
				return nil, nil, false, err
			}
		}
	}
	return routes, outbounds, false, nil
}

// egressBlockGroups groups tags by what must be blocked, for
// compact version rules: tags that block the same versions share
// one rule. The key is (blockV4, blockV6); groups come out in a
// deterministic order (block-V6-only first, then block-V4-only,
// then both — both cannot happen from effectiveAllow, but the
// grouping does not assume it).
func egressBlockGroups(routes map[string]egressRoute, tags []string) []struct {
	BlockV4 bool
	BlockV6 bool
	Tags    []string
} {
	byKey := map[[2]bool][]string{}
	for _, tag := range tags {
		r, ok := routes[tag]
		if !ok {
			continue
		}
		key := [2]bool{!r.AllowV4, !r.AllowV6}
		if !key[0] && !key[1] {
			continue
		}
		byKey[key] = append(byKey[key], tag)
	}
	order := [][2]bool{{false, true}, {true, false}, {true, true}}
	var out []struct {
		BlockV4 bool
		BlockV6 bool
		Tags    []string
	}
	for _, k := range order {
		if tags, ok := byKey[k]; ok {
			sort.Strings(tags)
			out = append(out, struct {
				BlockV4 bool
				BlockV6 bool
				Tags    []string
			}{BlockV4: k[0], BlockV6: k[1], Tags: tags})
		}
	}
	return out
}

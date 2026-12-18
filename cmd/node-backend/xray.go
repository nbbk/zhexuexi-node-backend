package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"sort"
	"strings"
)

// XrayVersion is the pinned Xray-core version (build plan §2, §15.2):
// the install script downloads exactly this release.
const XrayVersion = "26.11.9"

// defaultXrayPath is where the install script puts the Xray binary.
const defaultXrayPath = "/usr/local/bin/xray"

// defaultAPIPort is the Xray gRPC API port (dokodemo-door), loopback only.
// The panel's inbound API (10085) is a different port on a different
// machine; the agent's API port is local to the node.
const defaultAPIPort = 10085

// xrayInbound is one enabled inbound rendered into the Xray config.
// Slice 2 renders VLESS over REALITY / XHTTP / TLS; slice 6 adds
// shadowsocks (SS and SS2022, same protocol, method differs) and
// SOCKS5 (password auth). Other protocols are skipped (sing-box cores
// are later slices) and logged.
//
// Listen addresses follow the variable principle (2026-11-23): the
// public inbound listen comes from the panel config (in.Listen, empty
// means 0.0.0.0); only the api inbound is pinned to 127.0.0.1, and
// that is a security invariant, not a deployment value — the gRPC API
// must never listen on a public address.
type xrayInbound struct {
	Tag            string `json:"tag"`
	Port           int    `json:"port"`
	Listen         string `json:"listen"`
	Protocol       string `json:"protocol"`
	Settings       any    `json:"settings"`
	StreamSettings any    `json:"streamSettings,omitempty"`
}

// xrayConfig is the rendered Xray config document (JSON). Keys follow
// Xray's infra/conf format.
type xrayConfig struct {
	Log       map[string]any `json:"log"`
	API       map[string]any `json:"api"`
	Stats     map[string]any `json:"stats"`
	Policy    map[string]any `json:"policy"`
	Inbounds  []xrayInbound  `json:"inbounds"`
	Outbounds []any          `json:"outbounds"`
	Routing   map[string]any `json:"routing"`
}

// renderXrayConfig renders the panel config doc into an Xray config
// document. It returns the JSON bytes and their SHA-256 hex (used to
// decide whether the running Xray needs a restart), the tags skipped
// because they are not Xray inbounds, and the tags skipped because
// their certificate is not on disk yet (slice 7 delivers
// certificates; a missing cert skips the inbound and logs, it never
// renders a TLS inbound without one — fail-closed, same as the
// sing-box renderer).
//
// Rules (build plan §6, §7):
//   - api dokodemo-door on 127.0.0.1:APIPort, always present;
//   - VLESS + REALITY (+Vision flow) -> reality inbound on the panel port;
//   - VLESS + XHTTP + REALITY -> xhttp inbound (server only, never in
//     subscriptions); clients get no flow (XHTTP + Vision is invalid);
//   - VLESS + TLS + Vision -> tls inbound; the certificate comes from
//     the panel (slice 7) via CertRef -> <certsDir>/<ref>.crt/.key,
//     rendered as tlsSettings certificates (serverName from SNI);
//     without the certificate file the inbound is skipped, not
//     rendered;
//   - Trojan + TLS -> trojan inbound; clients authenticate with their
//     VLESS UUID as password (the same one-credential-per-user rule
//     as HY2/TUIC/AnyTLS), certificate likewise via CertRef;
//   - shadowsocks -> SS / SS2022 inbound (slice 6): settings carry
//     method + the inbound-shared password; a method starting with
//     "2022-" is SS2022, anything else is plain SS. No streamSettings:
//     SS UDP behaviour is Xray's default, not something the agent sets;
//   - socks -> SOCKS5 inbound (slice 6): password auth with one
//     account (user/pass from the panel config). No streamSettings;
//   - any other protocol (hysteria2, tuic, anytls, vmess, ...) is
//     skipped and the skip is returned in skippedTags;
//   - two enabled Xray inbounds on the same TCP port is an error
//     (the panel already guards this; the agent is the last line).
//     The check covers the slice 6 inbounds too: SS and SOCKS5 listen
//     on TCP as well as UDP, so they share the usedTCPPorts map.
//   - upstream SOCKS5 (agent 0.1.10, per-inbound since 0.1.12,
//     one upstream per inbound since 0.1.13): when doc.Upstream
//     is set, follow inbounds route to a "upstream" socks outbound;
//     a custom inbound routes to its own "upstream-<tag>" socks
//     outbound (same address/port/username/password shared across
//     inbounds, tagged after the first one); direct inbounds stay
//     on freedom/direct. An old panel that never sends the mode
//     falls back to the catch-all rule (whole node via proxy).
//     Routing is by inboundTag rules; there is NO routing.final in
//     Xray: Xray 26.11.9 silently ignores an unknown "final" key (verified live —
//     traffic went to direct, the first outbound — while `xray run
//     -test` still passed), and a rule with no matcher fields is
//     rejected ("no effective fields"), so the network matcher is
//     the catch-all. The socks outbound sends the target domain to
//     the proxy (ATYP 0x03) instead of resolving it locally —
//     verified live against Xray 26.11.9, see agent-020-changes.md.
//   - egress IP versions + UDP relay (agent 0.1.18, panel
//     1.4.99): each upstream inbound's TCP goes to its upstream
//     socks outbound and its UDP to the local relay outbound
//     ("upstream-relay[-<tag>]", 127.0.0.1:<relay-port> — the
//     relay rewrites the loopback relay address the upstream
//     returns to the upstream's public IP, see udprelay.go);
//     IP-version block rules (ip ::/0 / 0.0.0.0/0 -> block) sit
//     BEFORE the upstream rules and only ever block — an
//     upstream inbound never routes to direct, in any mode or
//     failure. The version rules come from egressPlan (egress.go)
//     and need the egress ctx (probe results + relay ports);
//     without a ctx an upstream inbound fails the render
//     (fail closed). Inbounds without an upstream render
//     byte-identical to before.
//   - audit interception (agent 0.1.21, see audit.go): the panel's
//     audit_rules render as the FIRST routing rule (domain suffix /
//     regexp -> block, no inbound restriction), ahead of the api,
//     IP-version and upstream rules; empty = byte-identical.
//     UDP goes through the relay outbound via UDP associate;
//     sandbox loopback UDP cannot be tested locally, so UDP
//     end-to-end is left for real-device verification.
func renderXrayConfig(doc *nodeConfig, apiPort int, certsDir string, accessLogPath string, egress ...egressCtx) (configJSON []byte, sha string, skippedTags []string, needsCertTags []string, err error) {
	if apiPort <= 0 || apiPort > 65535 {
		return nil, "", nil, nil, fmt.Errorf("invalid api port %d", apiPort)
	}
	if doc.Upstream != nil {
		if err := doc.Upstream.validate(); err != nil {
			return nil, "", nil, nil, fmt.Errorf("upstream: %w", err)
		}
	}
	inbounds := []xrayInbound{
		{
			Tag:      "api",
			Port:     apiPort,
			Listen:   "127.0.0.1",
			Protocol: "dokodemo-door",
			Settings: map[string]any{"address": "127.0.0.1"},
		},
	}
	usedTCPPorts := map[int]string{}
	for _, in := range doc.Inbounds {
		if !in.Enabled {
			continue
		}
		var xb *xrayInbound
		var skip bool
		switch strings.ToLower(in.Protocol) {
		case "vless":
			// Slice 4: per-inbound assignment — only users assigned to
			// this inbound go into its clients list; a user with no
			// inbounds field goes everywhere (old behaviour).
			xb, skip, err = renderVLESSInbound(in, vlessClientsForInbound(doc.Users, in.InboundTag), certsDir)
		case "trojan":
			xb, skip, err = renderTrojanInbound(in, doc.Users, certsDir)
		case "shadowsocks":
			xb, skip, err = renderShadowsocksInbound(in)
		case "socks":
			xb, skip, err = renderSocksInbound(in)
		default:
			skippedTags = append(skippedTags, in.InboundTag)
			continue
		}
		if err != nil {
			if skip && errors.Is(err, errNeedCert) {
				needsCertTags = append(needsCertTags, in.InboundTag)
				continue
			}
			return nil, "", nil, nil, fmt.Errorf("inbound %s: %w", in.InboundTag, err)
		}
		if skip {
			skippedTags = append(skippedTags, in.InboundTag)
			continue
		}
		if prev, ok := usedTCPPorts[xb.Port]; ok {
			return nil, "", nil, nil, fmt.Errorf("TCP port %d is used by both %s and %s", xb.Port, prev, xb.Tag)
		}
		usedTCPPorts[xb.Port] = xb.Tag
		inbounds = append(inbounds, *xb)
	}
	sort.Strings(skippedTags)
	sort.Strings(needsCertTags)

	outbounds := []any{
		map[string]any{"protocol": "freedom", "tag": "direct"},
		map[string]any{"protocol": "blackhole", "tag": "block"},
	}
	rules := []any{}
	// 0.1.21: audit interception first (audit.go) — before the api
	// rule and, below, before the IP-version block and upstream
	// rules, so an audited domain is blocked on every inbound,
	// upstream inbounds included. The api door targets 127.0.0.1
	// (no domain), so the domain rule can never catch it. No audit
	// rules = no rule added, byte-identical to before.
	if audit := xrayAuditRule(validAuditRules(doc.AuditRules)); audit != nil {
		rules = append(rules, audit)
	}
	rules = append(rules, map[string]any{"type": "field", "inboundTag": []string{"api"}, "outboundTag": "api"})
	{
		// v1.4.51 / agent 0.1.13: one upstream per inbound. Follow
		// inbounds go through the node-level "upstream" outbound,
		// custom inbounds through their own "upstream-<tag>"
		// outbound, direct inbounds stay on the default first
		// outbound. The api rule above still wins for the API door
		// (rules are first-match). Old panel (mode never sent):
		// the catch-all keeps the 0.1.10/0.1.11 behaviour. With no
		// upstream anywhere the plan is empty and the config is
		// byte-identical to before.
		//
		// 0.1.18: the egress plan (egress.go) splits each upstream
		// inbound's TCP (to its upstream socks outbound) from its
		// UDP (to the local relay outbound), and puts IP-version
		// block rules (ip CIDR -> block) ahead of both. The block
		// rules only ever block: no rule in this block routes an
		// upstream inbound to direct, in any mode or failure.
		renderedTags := make([]string, 0, len(inbounds))
		for _, ib := range inbounds {
			renderedTags = append(renderedTags, ib.Tag)
		}
		plan, upOutbounds, upFallback, err := egressPlan(doc, renderedTags, firstEgressCtx(egress))
		if err != nil {
			return nil, "", nil, nil, fmt.Errorf("upstream: %w", err)
		}
		// Relay outbounds (one per distinct upstream, loopback
		// only): appended sorted by tag, next to the upstream
		// outbounds they belong to.
		relayTags := map[string]int{}
		for _, r := range plan {
			relayTags[r.RelayTag] = r.RelayPort
		}
		sortedRelayTags := make([]string, 0, len(relayTags))
		for tag := range relayTags {
			sortedRelayTags = append(sortedRelayTags, tag)
		}
		sort.Strings(sortedRelayTags)
		// Upstream outbounds, sorted by tag (as before), each
		// followed by nothing — relay outbounds go after them.
		upTags := make([]string, 0)
		seenUp := map[string]bool{}
		for _, r := range plan {
			if !seenUp[r.OutboundTag] {
				seenUp[r.OutboundTag] = true
				upTags = append(upTags, r.OutboundTag)
			}
		}
		sort.Strings(upTags)
		for _, tag := range upTags {
			outbounds = append(outbounds, renderUpstreamOutboundTag(upOutbounds[tag], tag))
		}
		for _, tag := range sortedRelayTags {
			outbounds = append(outbounds, renderUpstreamOutboundTag(&configUpstream{Host: "127.0.0.1", Port: relayTags[tag]}, tag))
		}
		// Version block rules first (grouped by blocked version),
		// then per-outbound TCP/UDP rules. In fallback mode the
		// catch-all rules carry no inboundTag (whole node via
		// proxy, as before) but the block rules are still
		// per-inbound, so each inbound keeps its own mode.
		for _, g := range egressBlockGroups(plan, renderedTags) {
			ip := []string{}
			if g.BlockV6 {
				ip = append(ip, "::/0")
			}
			if g.BlockV4 {
				ip = append(ip, "0.0.0.0/0")
			}
			rules = append(rules, map[string]any{"type": "field", "inboundTag": g.Tags, "ip": ip, "outboundTag": "block"})
		}
		if upFallback {
			rules = append(rules, map[string]any{"type": "field", "network": "tcp", "outboundTag": "upstream"})
			rules = append(rules, map[string]any{"type": "field", "network": "udp", "outboundTag": "upstream-relay"})
		} else {
			// Per-outbound rules, grouped by outbound tag:
			// one TCP rule + one UDP rule per upstream outbound.
			byOutbound := map[string][]string{}
			for tag, r := range plan {
				byOutbound[r.OutboundTag] = append(byOutbound[r.OutboundTag], tag)
			}
			for _, tag := range upTags {
				tags := byOutbound[tag]
				sort.Strings(tags)
				relayTag := relayTagFor(tag)
				rules = append(rules, map[string]any{"type": "field", "inboundTag": tags, "network": "tcp", "outboundTag": tag})
				rules = append(rules, map[string]any{"type": "field", "inboundTag": tags, "network": "udp", "outboundTag": relayTag})
			}
		}
	}
	routing := map[string]any{"rules": rules}

	// 0.1.20: log.access feeds connection-source collection
	// (the reporter reads the file incrementally each tick).
	// An empty path renders no access key — the apply path
	// passes "" when the file cannot be created, so a broken
	// access path never stops the core. Adding the key changes
	// the config SHA/structure once, so the first apply after
	// upgrading restarts Xray (expected).
	logCfg := map[string]any{"loglevel": "warning"}
	if accessLogPath != "" {
		logCfg["access"] = accessLogPath
	}
	cfg := xrayConfig{
		Log: logCfg,
		API: map[string]any{
			"tag":      "api",
			"services": []string{"HandlerService", "LoggerService", "StatsService"},
		},
		Stats: map[string]any{},
		Policy: map[string]any{
			"levels": map[string]any{
				"0": map[string]any{"statsUserUplink": true, "statsUserDownlink": true},
			},
			"system": map[string]any{"statsInboundUplink": true, "statsInboundDownlink": true},
		},
		Inbounds:  inbounds,
		Outbounds: outbounds,
		Routing:   routing,
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return nil, "", nil, nil, fmt.Errorf("encode xray config: %w", err)
	}
	sum := sha256.Sum256(data)
	return data, hex.EncodeToString(sum[:]), skippedTags, needsCertTags, nil
}

// renderUpstreamOutbound renders the SOCKS5 upstream outbound
// (agent 0.1.10). The shape is Xray 26.11.9's socks outbound:
// servers[].address/port, with users omitted when there is no
// authentication (an empty users list would fail validation).
// Routing to it is an inboundTag rule (or the catch-all for the
// old-panel fallback), not routing.final — Xray has no
// such field (see renderXrayConfig).
func renderUpstreamOutbound(u *configUpstream) map[string]any {
	return renderUpstreamOutboundTag(u, "upstream")
}

// renderUpstreamOutboundTag is renderUpstreamOutbound with an
// explicit tag (agent 0.1.13): custom inbounds get
// "upstream-<first-tag>" outbounds.
func renderUpstreamOutboundTag(u *configUpstream, tag string) map[string]any {
	server := map[string]any{"address": u.Host, "port": u.Port}
	if u.Username != "" {
		server["users"] = []any{map[string]any{"user": u.Username, "pass": u.Password}}
	}
	return map[string]any{
		"protocol": "socks",
		"tag":      tag,
		"settings": map[string]any{"servers": []any{server}},
	}
}

// vlessClients turns panel users into VLESS client entries. Disabled
// users and users without a UUID are left out. The email is the Xray
// user>>> stats key (u-sub-<id>@node / u-merged-<id>@node, same as the
// old D10 agent interface); flow is set per inbound, not here.
func vlessClients(users []configUser) []map[string]any {
	return vlessClientsForInbound(users, "")
}

// vlessClientsForInbound is vlessClients filtered to one inbound:
// a user with an empty inbounds field belongs everywhere; a user
// with a list belongs only to the listed tags. An empty tag means
// "no filtering" (the whole list, as before slice 4). The rendered
// email is the per-inbound stats identity (0.1.11): base email +
// "#<tag>", so Xray counts this user separately on each inbound
// instead of merging all of their traffic under one user>>> counter.
func vlessClientsForInbound(users []configUser, tag string) []map[string]any {
	clients := []map[string]any{}
	for _, u := range users {
		if u.Disabled || strings.TrimSpace(u.VLESSUUID) == "" {
			continue
		}
		if tag != "" && len(u.Inbounds) > 0 && !slicesContains(u.Inbounds, tag) {
			continue
		}
		clients = append(clients, map[string]any{
			"id":    u.VLESSUUID,
			"email": statsEmail(u.Email, tag),
		})
	}
	return clients
}

// slicesContains reports whether s holds v.
func slicesContains(s []string, v string) bool {
	for _, e := range s {
		if e == v {
			return true
		}
	}
	return false
}

// inboundListen resolves a panel inbound's listen address: the
// configured value, or 0.0.0.0 when empty. An invalid value is an
// error (fail closed: never render a config Xray cannot bind).
func inboundListen(in configInbound) (string, error) {
	l := strings.TrimSpace(in.Listen)
	if l == "" {
		return "0.0.0.0", nil
	}
	if net.ParseIP(l) == nil {
		return "", fmt.Errorf("invalid listen address %q", l)
	}
	return l, nil
}

// renderShadowsocksInbound renders one SS / SS2022 inbound (slice 6).
// Both are the Xray "shadowsocks" protocol; the method alone tells them
// apart ("2022-..." methods are SS2022). The password is shared by the
// whole inbound, not per user, so no client list is rendered. Missing
// method or password is an error: the inbound was explicitly enabled,
// so rendering it half-configured would fail closed later at Xray
// startup with a worse message. Default ports (SS 8388) come from the
// panel template; the agent never invents a port.
func renderShadowsocksInbound(in configInbound) (*xrayInbound, bool, error) {
	if in.Port <= 0 || in.Port > 65535 {
		return nil, false, fmt.Errorf("invalid port %d", in.Port)
	}
	listen, err := inboundListen(in)
	if err != nil {
		return nil, false, err
	}
	method := strings.TrimSpace(in.SSMethod)
	if method == "" {
		return nil, false, fmt.Errorf("missing shadowsocks method")
	}
	if strings.TrimSpace(in.SSPassword) == "" {
		return nil, false, fmt.Errorf("missing shadowsocks password")
	}
	return &xrayInbound{
		Tag:      in.InboundTag,
		Port:     in.Port,
		Listen:   listen,
		Protocol: "shadowsocks",
		Settings: map[string]any{"method": method, "password": in.SSPassword},
	}, false, nil
}

// renderSocksInbound renders one SOCKS5 inbound (slice 6). Xray's
// "socks" protocol with password auth and a single account (user/pass
// from the panel config). Missing credentials are an error, same
// reasoning as renderShadowsocksInbound. The default port (1080)
// comes from the panel template; the agent never invents a port.
func renderSocksInbound(in configInbound) (*xrayInbound, bool, error) {
	if in.Port <= 0 || in.Port > 65535 {
		return nil, false, fmt.Errorf("invalid port %d", in.Port)
	}
	listen, err := inboundListen(in)
	if err != nil {
		return nil, false, err
	}
	user := strings.TrimSpace(in.SocksUsername)
	if user == "" {
		return nil, false, fmt.Errorf("missing socks username")
	}
	if strings.TrimSpace(in.SocksPassword) == "" {
		return nil, false, fmt.Errorf("missing socks password")
	}
	return &xrayInbound{
		Tag:      in.InboundTag,
		Port:     in.Port,
		Listen:   listen,
		Protocol: "socks",
		Settings: map[string]any{
			"auth": "password",
			"accounts": []map[string]any{
				{"user": user, "pass": in.SocksPassword},
			},
		},
	}, false, nil
}

// renderVLESSInbound renders one VLESS inbound. skip=true means the
// combination is not an Xray inbound in this slice; a skip caused by
// a missing certificate file carries errNeedCert (the caller sorts
// it into needsCertTags) instead of an error, so one inbound without
// its certificate never blocks the rest of the config.
func renderVLESSInbound(in configInbound, users []map[string]any, certsDir string) (*xrayInbound, bool, error) {
	if in.Port <= 0 || in.Port > 65535 {
		return nil, false, fmt.Errorf("invalid port %d", in.Port)
	}
	listen, err := inboundListen(in)
	if err != nil {
		return nil, false, err
	}
	clients := make([]map[string]any, 0, len(users))
	switch strings.ToLower(in.Transport) {
	case "reality":
		if in.Security != "reality" {
			return nil, true, nil
		}
		for _, c := range users {
			cc := map[string]any{"id": c["id"], "email": c["email"]}
			if f := strings.TrimSpace(in.Flow); f != "" {
				cc["flow"] = f
			}
			clients = append(clients, cc)
		}
		reality, err := realitySettings(in)
		if err != nil {
			return nil, false, err
		}
		return &xrayInbound{
			Tag:      in.InboundTag,
			Port:     in.Port,
			Listen:   listen,
			Protocol: "vless",
			Settings: map[string]any{"clients": clients, "decryption": "none"},
			StreamSettings: map[string]any{
				"network":         "tcp",
				"security":        "reality",
				"realitySettings": reality,
			},
		}, false, nil
	case "xhttp":
		if in.Security != "reality" {
			return nil, true, nil
		}
		// XHTTP clients must not carry a flow (XHTTP + Vision is invalid
		// in Xray); the panel's xhttp inbound has no flow set.
		for _, c := range users {
			clients = append(clients, map[string]any{"id": c["id"], "email": c["email"]})
		}
		reality, err := realitySettings(in)
		if err != nil {
			return nil, false, err
		}
		return &xrayInbound{
			Tag:      in.InboundTag,
			Port:     in.Port,
			Listen:   listen,
			Protocol: "vless",
			Settings: map[string]any{"clients": clients, "decryption": "none"},
			StreamSettings: map[string]any{
				"network":         "xhttp",
				"security":        "reality",
				"realitySettings": reality,
				"xhttpSettings": map[string]any{
					"path": "/",
					"mode": "auto",
				},
			},
		}, false, nil
	case "tcp":
		switch in.Security {
		case "tls":
			// TLS certificate from the panel (slice 7): CertRef ->
			// <certsDir>/<ref>.crt/.key. Missing file skips this
			// inbound (fail-closed); the apply logs it and the
			// inbound appears once the certificate is delivered.
			crt, key, err := certFiles(certsDir, in.CertRef)
			if err != nil {
				return nil, true, errNeedCert
			}
			for _, c := range users {
				cc := map[string]any{"id": c["id"], "email": c["email"]}
				if f := strings.TrimSpace(in.Flow); f != "" {
					cc["flow"] = f
				}
				clients = append(clients, cc)
			}
			return &xrayInbound{
				Tag:      in.InboundTag,
				Port:     in.Port,
				Listen:   listen,
				Protocol: "vless",
				Settings: map[string]any{"clients": clients, "decryption": "none"},
				StreamSettings: map[string]any{
					"network":     "tcp",
					"security":    "tls",
					"tlsSettings": xrayTLSSettings(in, crt, key),
				},
			}, false, nil
		case "none":
			// Plain TCP VLESS is deliberately not served: no camouflage.
			return nil, true, nil
		default:
			return nil, true, nil
		}
	default:
		return nil, true, nil
	}
}

// errNeedCert marks a skip caused by a missing certificate file:
// the inbound is not rendered, but the rest of the config still
// applies (fail-closed per inbound, not per config).
var errNeedCert = errors.New("certificate file not on disk yet")

// xrayTLSSettings builds the Xray tlsSettings block for a TLS
// inbound: serverName from SNI (falling back to Domain) and the
// panel-issued certificate files resolved via CertRef.
func xrayTLSSettings(in configInbound, crt, key string) map[string]any {
	tlsSettings := map[string]any{
		"certificates": []map[string]any{
			{"certificateFile": crt, "keyFile": key},
		},
	}
	if name := tlsServerName(in); name != "" {
		tlsSettings["serverName"] = name
	}
	return tlsSettings
}

// tlsServerName is the TLS server name for an Xray TLS inbound: the
// SNI (the panel requires a real domain for TLS inbounds), falling
// back to the Domain field.
func tlsServerName(in configInbound) string {
	if d := strings.TrimSpace(in.SNI); d != "" {
		return d
	}
	return strings.TrimSpace(in.Domain)
}

// renderTrojanInbound renders one Trojan inbound (slice 7, TLS only).
// Each user authenticates with their VLESS UUID as the Trojan
// password — the same one-credential-per-user rule as HY2/TUIC/
// AnyTLS — filtered by the slice 4 per-inbound assignment, with the
// email kept for stats. A non-TLS Trojan is skipped (no camouflage
// without TLS); a missing certificate file skips with errNeedCert.
func renderTrojanInbound(in configInbound, users []configUser, certsDir string) (*xrayInbound, bool, error) {
	if in.Port <= 0 || in.Port > 65535 {
		return nil, false, fmt.Errorf("invalid port %d", in.Port)
	}
	listen, err := inboundListen(in)
	if err != nil {
		return nil, false, err
	}
	if strings.ToLower(in.Transport) != "tcp" || strings.ToLower(in.Security) != "tls" {
		return nil, true, nil
	}
	crt, key, err := certFiles(certsDir, in.CertRef)
	if err != nil {
		return nil, true, errNeedCert
	}
	clients := []map[string]any{}
	for _, u := range vlessClientsForInbound(users, in.InboundTag) {
		clients = append(clients, map[string]any{"password": u["id"], "email": u["email"]})
	}
	return &xrayInbound{
		Tag:      in.InboundTag,
		Port:     in.Port,
		Listen:   listen,
		Protocol: "trojan",
		Settings: map[string]any{"clients": clients},
		StreamSettings: map[string]any{
			"network":     "tcp",
			"security":    "tls",
			"tlsSettings": xrayTLSSettings(in, crt, key),
		},
	}, false, nil
}

// realitySettings builds the REALITY server block. No minClientVer
// is written (0.1.2): third-party clients report versions that do
// not compare against the Xray core version, and pinning it refused
// them (Shadowrocket 2.2.93 on the pilot node).
func realitySettings(in configInbound) (map[string]any, error) {
	if strings.TrimSpace(in.RealityPrivateKey) == "" {
		return nil, fmt.Errorf("missing reality private key")
	}
	if strings.TrimSpace(in.RealityShortID) == "" {
		return nil, fmt.Errorf("missing reality short id")
	}
	serverNames := strings.TrimSpace(in.RealityServerName)
	if serverNames == "" {
		serverNames = strings.TrimSpace(in.SNI)
	}
	if serverNames == "" {
		return nil, fmt.Errorf("missing reality server name (SNI)")
	}
	names := []string{}
	for _, n := range strings.Split(serverNames, ",") {
		if n = strings.TrimSpace(n); n != "" {
			names = append(names, n)
		}
	}
	dest := strings.TrimSpace(in.RealityDest)
	if dest == "" {
		dest = "www.example.com:443"
	}
	return map[string]any{
		"show":        false,
		"dest":        dest,
		"xver":        0,
		"serverNames": names,
		"privateKey":  in.RealityPrivateKey,
		"shortIds":    []string{in.RealityShortID},
	}, nil
}

// validateXrayConfig runs `xray run -test -c <path>` and returns an
// error carrying the binary's output tail when the config is invalid.
// The config is never applied without passing this check.
func validateXrayConfig(xrayPath, configPath string) error {
	cmd := exec.Command(xrayPath, "run", "-test", "-c", configPath)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		tail := strings.TrimSpace(out.String())
		if len(tail) > 800 {
			tail = tail[len(tail)-800:]
		}
		return fmt.Errorf("xray config test failed: %v: %s", err, tail)
	}
	return nil
}

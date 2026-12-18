package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"
)

// configInbound is one inbound from GET /api/v1/node/config. Field
// names match the panel's NodeInbound JSON (panel/node_backend.go).
type configInbound struct {
	NodeID             int64  `json:"node_id"`
	InboundID          int64  `json:"inbound_id"`
	InboundTag         string `json:"inbound_tag"`
	Protocol           string `json:"protocol"`
	Transport          string `json:"transport"`
	Security           string `json:"security"`
	Port               int    `json:"port"`
	Listen             string `json:"listen"`
	SNI                string `json:"sni"`
	Domain             string `json:"domain"`
	RealityPrivateKey  string `json:"reality_private_key"`
	RealityPublicKey   string `json:"reality_public_key"`
	RealityShortID     string `json:"reality_short_id"`
	RealityDest        string `json:"reality_dest"`
	RealityServerName  string `json:"reality_server_names"`
	RealityFingerprint string `json:"reality_fingerprint"`
	CertRef            int64  `json:"cert_ref"`
	Flow               string `json:"flow"`
	SSMethod           string `json:"ss_method"`
	SSPassword         string `json:"ss_password"`
	SocksUsername      string `json:"socks_username"`
	SocksPassword      string `json:"socks_password"`
	// Upstream walks the node upstream SOCKS5 proxy (agent 0.1.12,
	// panel 1.4.48): true = this inbound's egress goes through the
	// proxy, false = direct. nil = the panel never sent the field
	// (old panel) — the renderers fall back to whole-node upstream
	// (the 0.1.10/0.1.11 behaviour).
	Upstream *bool `json:"upstream,omitempty"`
	// UpstreamMode is the per-inbound upstream mode (agent 0.1.13,
	// panel 1.4.51): "follow" = walk the node-level upstream,
	// "custom" = this inbound's own upstream (UpstreamHost/Port/
	// Username/Password), "direct" = never via a proxy. "" (old
	// panel / old data) = fall back to the legacy Upstream bool
	// above; an unknown value is treated the same way.
	UpstreamMode     string `json:"upstream_mode,omitempty"`
	UpstreamHost     string `json:"upstream_host,omitempty"`
	UpstreamPort     int    `json:"upstream_port,omitempty"`
	UpstreamUsername string `json:"upstream_username,omitempty"`
	UpstreamPassword string `json:"upstream_password,omitempty"`
	// EgressIPVersion is the per-inbound egress IP version
	// (agent 0.1.18, panel 1.4.99): "auto" / "v4" / "v6".
	// Missing (old panel) means auto. Only meaningful on an
	// inbound that has an upstream; direct inbounds ignore it.
	// The agent's config decode is lenient (json.Unmarshal in
	// pullConfig), so an old panel that never sends the field
	// and a new panel that does both decode fine.
	EgressIPVersion string `json:"egress_ip_version,omitempty"`
	// HopPorts is the UDP port-hopping range for this inbound
	// (agent 0.1.16, goal-9 item ②, panel 1.4.76): "20000-30000".
	// Empty means fall back to the document-level default; empty
	// there too means no hopping for this inbound. Only HY2/TUIC
	// inbounds get DNAT rules; other protocols ignore the field.
	// The range must not cover any enabled inbound's own port
	// (the panel validates this too; the agent is the second
	// guard). sing-box rendering is untouched (still a single
	// Port); the range is realised by firewall DNAT, applied on
	// every successful config apply.
	HopPorts string `json:"hop_ports,omitempty"`
	Enabled  bool   `json:"enabled"`
}

// configUser is one user from GET /api/v1/node/config. VLESSUUID is
// this user's UUID on this node; Email is the Xray user>>> stats key.
// Inbounds (slice 4) is the per-inbound assignment: the tags of the
// inbounds this user may use. Missing or empty means all inbounds.
// Flow (agent 0.1.17) is the per-inbound VLESS flow, annotated by
// byInboundSets from the inbound's target and by the disk parser
// from the rendered client — it is never sent by the panel on a
// user, and it is compared per inbound tag, never on the merged
// base-keyed set (one user may carry different flows on different
// inbounds). json:"-" keeps it out of every JSON encoding.
type configUser struct {
	UserID    string   `json:"user_id"`
	Kind      string   `json:"kind"`
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Email     string   `json:"email"`
	VLESSUUID string   `json:"vless_uuid"`
	Disabled  bool     `json:"disabled"`
	Inbounds  []string `json:"inbounds,omitempty"`
	Flow      string   `json:"-"`
}

// configCert is one panel-issued certificate from GET
// /api/v1/node/config (slice 7): Ref matches the inbound CertRef,
// Crt/Key are the PEM bodies. Only certificates referenced by this
// node's TLS inbounds are included.
type configCert struct {
	Ref int64  `json:"ref"`
	Crt string `json:"crt"`
	Key string `json:"key"`
}

// configUpstream is the node-level upstream SOCKS5 proxy from GET
// /api/v1/node/config (agent 0.1.10). It only appears when the panel
// has an upstream configured for this node; absent means direct
// egress, exactly as before. Username/Password are empty when the
// proxy has no authentication.
type configUpstream struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
}

// validate checks an upstream proxy config: host must be a non-empty
// hostname or IP, port 1-65535, and username/password must be both
// empty (no auth) or both set. A panel-sent upstream that fails
// validation is a render error (fail closed: never render a
// half-configured outbound).
func (u *configUpstream) validate() error {
	if strings.TrimSpace(u.Host) == "" {
		return fmt.Errorf("missing upstream host")
	}
	if u.Port <= 0 || u.Port > 65535 {
		return fmt.Errorf("invalid upstream port %d", u.Port)
	}
	if (u.Username == "") != (u.Password == "") {
		return fmt.Errorf("upstream username and password must be both set or both empty")
	}
	return nil
}

// upstreamTagsForRendered splits one core's rendered inbound tags
// into the per-inbound upstream decision (agent 0.1.12). tags are the
// rendered tags whose Upstream flag is true; hasUnflagged is true
// when a rendered, enabled inbound never got a flag (nil) — an old
// panel that does not send the field. Only tags this core actually
// rendered count: a tag the core skipped (wrong protocol, missing
// cert, disabled) never reaches the rules, so it must not force the
// other core's fallback either. Callers: tags non-empty = route only
// those tags via upstream; tags empty + hasUnflagged = old panel,
// whole node via upstream (0.1.10/0.1.11); both empty = all direct.
func upstreamTagsForRendered(doc *nodeConfig, renderedTags []string) (tags []string, hasUnflagged bool) {
	byTag := map[string]*bool{}
	for i := range doc.Inbounds {
		in := &doc.Inbounds[i]
		if !in.Enabled {
			continue
		}
		byTag[in.InboundTag] = in.Upstream
	}
	for _, tag := range renderedTags {
		flag, ok := byTag[tag]
		if !ok {
			continue
		}
		if flag == nil {
			hasUnflagged = true
			continue
		}
		if *flag {
			tags = append(tags, tag)
		}
	}
	sort.Strings(tags)
	return tags, hasUnflagged
}

// upstreamOutboundsForRendered resolves the egress of every
// rendered inbound tag (agent 0.1.13, panel 1.4.51) and returns the
// outbound plan: rules maps outbound tag -> rendered inbound tags
// routed to it, outbounds maps outbound tag -> proxy config,
// fallback is true when an old panel sent no mode at all and the
// node has an upstream (whole node via the node-level proxy, the
// 0.1.10/0.1.11 behaviour). Custom proxies with the same
// address/port/username/password share one outbound, tagged after
// the first inbound (sorted) in the group, e.g. "upstream-hy2-443".
// The node-level proxy keeps the single "upstream" outbound for
// follow inbounds. A custom proxy that fails validation is a render
// error (fail closed: never render a half-configured outbound —
// same as a bad node-level upstream). Only rendered tags are
// resolved: a tag this core skipped never reaches the rules.
func upstreamOutboundsForRendered(doc *nodeConfig, renderedTags []string) (rules map[string][]string, outbounds map[string]*configUpstream, fallback bool, err error) {
	rules = map[string][]string{}
	outbounds = map[string]*configUpstream{}
	byTag := map[string]*configInbound{}
	for i := range doc.Inbounds {
		in := &doc.Inbounds[i]
		if !in.Enabled {
			continue
		}
		byTag[in.InboundTag] = in
	}
	legacySeen := false
	// customGroups keyed by host/port/username/password, values are
	// the sorted inbound tags sharing that proxy.
	customGroups := map[string][]string{}
	customProxy := map[string]*configUpstream{}
	for _, tag := range renderedTags {
		in, ok := byTag[tag]
		if !ok {
			continue
		}
		switch in.UpstreamMode {
		case "follow":
			if doc.Upstream != nil {
				rules["upstream"] = append(rules["upstream"], tag)
				outbounds["upstream"] = doc.Upstream
			}
		case "custom":
			u := &configUpstream{
				Host:     in.UpstreamHost,
				Port:     in.UpstreamPort,
				Username: in.UpstreamUsername,
				Password: in.UpstreamPassword,
			}
			if verr := u.validate(); verr != nil {
				return nil, nil, false, fmt.Errorf("inbound %s upstream: %w", tag, verr)
			}
			key := strings.Join([]string{u.Host, fmt.Sprint(u.Port), u.Username, u.Password}, "\x00")
			customGroups[key] = append(customGroups[key], tag)
			customProxy[key] = u
		case "direct":
			// Direct: no rule, no outbound.
		default:
			// "" or unknown: legacy bool flag (0.1.12).
			if in.Upstream == nil {
				legacySeen = true
				continue
			}
			if *in.Upstream && doc.Upstream != nil {
				rules["upstream"] = append(rules["upstream"], tag)
				outbounds["upstream"] = doc.Upstream
			}
		}
	}
	for key, tags := range customGroups {
		sort.Strings(tags)
		outTag := "upstream-" + tags[0]
		rules[outTag] = tags
		outbounds[outTag] = customProxy[key]
	}
	if len(rules) == 0 && legacySeen && doc.Upstream != nil {
		fallback = true
		outbounds["upstream"] = doc.Upstream
	}
	return rules, outbounds, fallback, nil
}

// configAgentUpgrade is the self-upgrade instruction the panel sends
// with the node config (panel 1.4.53). Absent or empty target =
// no upgrade. The panel sets it from its global TargetAgentVersion;
// the agent never queries GitHub itself for what to upgrade to.
type configAgentUpgrade struct {
	TargetVersion string `json:"target_version"`
	// Assets maps runtime.GOARCH ("amd64"/"arm64") to its download.
	Assets map[string]configAgentAsset `json:"assets"`
}

// configAgentAsset is one arch's download URL and expected SHA-256
// (the .sha256 file from the GitHub Release, verified by the panel
// when the target version was set).
type configAgentAsset struct {
	URL    string `json:"url"`
	SHA256 string `json:"sha256"`
}

// nodeConfig is the body of GET /api/v1/node/config. Certs arrive
// with the config in slice 7 (build plan §12 slice 7) and are
// written to <config-dir>/certs/<ref>.crt/.key by syncCerts.
type nodeConfig struct {
	OK            bool                `json:"ok"`
	NodeID        int                 `json:"node_id"`
	ConfigVersion int                 `json:"config_version"`
	ETag          string              `json:"etag"`
	Deleted       bool                `json:"deleted"`
	Inbounds      []configInbound     `json:"inbounds"`
	Users         []configUser        `json:"users"`
	Certs         []configCert        `json:"certs"`
	Upstream      *configUpstream     `json:"upstream,omitempty"`
	AgentUpgrade  *configAgentUpgrade `json:"agent_upgrade,omitempty"`
	// Watchdog tuning (agent 0.1.15, panel 1.4.75): the panel may
	// send these with the node config. All three are pointers so
	// "not sent" (an old panel, or never configured) is distinct
	// from an explicit value and falls back to the defaults
	// (enabled, 35% of total memory, 3 consecutive samples).
	// Out-of-range values are clamped to the panel UI ranges
	// (percent 10–90, count 1–10). They take effect on the next
	// 60 s pull; the agent never needs a restart for a tuning
	// change. The 10-minute cooldown and the "3 restarts in an
	// hour, then stop and alert" rule are fixed and never sent.
	WatchdogEnabled          *bool `json:"watchdog_enabled,omitempty"`
	WatchdogThresholdPercent *int  `json:"watchdog_threshold_percent,omitempty"`
	WatchdogConsecutive      *int  `json:"watchdog_consecutive,omitempty"`
	// HopPorts is the document-level default port-hopping range
	// (agent 0.1.16, goal-9 item ②, panel 1.4.76): "20000-30000".
	// A per-inbound hop_ports overrides it; empty everywhere
	// means no hopping. Only HY2/TUIC inbounds get DNAT rules.
	HopPorts string `json:"hop_ports,omitempty"`
	// AuditRules is the audit interception list (agent 0.1.21):
	// domain rules blocked on every inbound, rendered first in
	// both cores' routing (see audit.go). Missing or empty (an
	// old panel) means no audit interception.
	AuditRules []configAuditRule `json:"audit_rules,omitempty"`
	Error      string            `json:"error"`
}

// pullStatus describes the outcome of one config pull.
type pullStatus string

const (
	// pullOK: 200 with a live config.
	pullOK pullStatus = "ok"
	// pullNotModified: 304, config unchanged.
	pullNotModified pullStatus = "not-modified"
	// pullDeleted: 200 with deleted=true, the node was removed on the panel.
	pullDeleted pullStatus = "deleted"
)

// newHTTPClient builds the mTLS client used for config pulls. It presents
// the client certificate obtained at join time. rootCAs is nil in
// production (system roots); tests pass their own CA pool.
func newHTTPClient(cfg *Config, rootCAs *x509.CertPool) (*http.Client, error) {
	cert, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("load client certificate %s / %s: %w", cfg.CertFile, cfg.KeyFile, err)
	}
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		RootCAs:      rootCAs,
	}
	if cfg.Insecure {
		tlsCfg.InsecureSkipVerify = true //nolint:gosec // explicit config from join --insecure
	}
	return &http.Client{
		Transport: &http.Transport{TLSClientConfig: tlsCfg},
		Timeout:   30 * time.Second,
	}, nil
}

// userKey is the panel's kind:id identity for a user, used as the
// user_key in traffic reports. It comes from the pulled config's
// user_id field ("subuser:su-1" / "merged:ms-1"); when the field is
// absent it is derived from the Xray email, whose format is the one
// the panel actually emits (u-sub-<id>@node / u-merged-<id>@node,
// not the build plan's user-<id>@panel example).
func userKey(u configUser) string {
	if strings.TrimSpace(u.UserID) != "" {
		return u.UserID
	}
	return userKeyForEmail(u.Email)
}

// statsEmail is the metering identity of a user on one inbound
// (agent 0.1.11): the base Xray email with "#<tag>" appended, so
// Xray's user>>> counters (global per user, no inbound dimension)
// become per (user, inbound) counters. The tag is part of the
// identity, not of the user: the panel never sees it, buildReport
// splits it back out (splitStatsEmail). An empty tag means "no
// suffix" (the pre-0.1.11 shape, kept for paths that render without
// an inbound context).
func statsEmail(base, tag string) string {
	if strings.TrimSpace(tag) == "" {
		return base
	}
	return base + "#" + tag
}

// splitStatsEmail undoes statsEmail: ("u-sub-<id>@node#reality-443")
// -> ("u-sub-<id>@node", "reality-443", true). The split is on the
// LAST "#": base emails never contain one, and a tag is taken
// verbatim. No "#" means no suffix (false).
func splitStatsEmail(s string) (base, tag string, ok bool) {
	i := strings.LastIndex(s, "#")
	if i < 0 {
		return s, "", false
	}
	return s[:i], s[i+1:], true
}

// userKeyForEmail derives the kind:id key from an Xray email. An
// unrecognised email is returned as-is rather than dropped: the
// traffic row must survive, and the panel can still match it.
// (0.1.11: a stats identity may carry a "#<tag>" suffix; it is
// stripped first, the key is derived from the base email.)
func userKeyForEmail(email string) string {
	if base, _, ok := splitStatsEmail(email); ok {
		email = base
	}
	if rest, ok := strings.CutPrefix(email, "u-sub-"); ok {
		if id, ok := strings.CutSuffix(rest, "@node"); ok {
			return "subuser:" + id
		}
	}
	if rest, ok := strings.CutPrefix(email, "u-merged-"); ok {
		if id, ok := strings.CutSuffix(rest, "@node"); ok {
			return "merged:" + id
		}
	}
	return email
}

// postTraffic posts one traffic window to POST /api/v1/node/traffic
// with the mTLS client. Any transport error or non-2xx status is an
// error (the caller spools the window for replay).
func postTraffic(client *http.Client, panelURL string, rep trafficReport) error {
	data, err := json.Marshal(rep)
	if err != nil {
		return fmt.Errorf("encode traffic report: %w", err)
	}
	req, err := http.NewRequest(http.MethodPost, panelURL+"/api/v1/node/traffic", bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("build traffic request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Node-Backend-Version", Version)
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("POST %s/api/v1/node/traffic: %w", panelURL, err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("panel returned status %d for traffic report", resp.StatusCode)
	}
	return nil
}

// pullConfig fetches GET /api/v1/node/config once. etag is the value from
// the previous successful pull ("" on the first pull) and is sent as
// If-None-Match. A 304 returns (pullNotModified, nil, nil). Any transport
// error, unexpected status or malformed body returns a non-nil error.
func pullConfig(client *http.Client, panelURL, etag string) (pullStatus, *nodeConfig, error) {
	req, err := http.NewRequest(http.MethodGet, panelURL+"/api/v1/node/config", nil)
	if err != nil {
		return "", nil, fmt.Errorf("build config request: %w", err)
	}
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	req.Header.Set("X-Node-Backend-Version", Version)

	resp, err := client.Do(req)
	if err != nil {
		return "", nil, fmt.Errorf("GET %s/api/v1/node/config: %w", panelURL, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotModified {
		return pullNotModified, nil, nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return "", nil, fmt.Errorf("read config response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		var errBody nodeConfig
		if json.Unmarshal(body, &errBody) == nil && errBody.Error != "" {
			return "", nil, fmt.Errorf("panel returned status %d: %s", resp.StatusCode, errBody.Error)
		}
		return "", nil, fmt.Errorf("panel returned status %d", resp.StatusCode)
	}
	var nc nodeConfig
	if err := json.Unmarshal(body, &nc); err != nil {
		return "", nil, fmt.Errorf("parse config response: %w", err)
	}
	if !nc.OK {
		return "", nil, fmt.Errorf("panel reported failure: %s", nc.Error)
	}
	if nc.Deleted {
		return pullDeleted, &nc, nil
	}
	return pullOK, &nc, nil
}

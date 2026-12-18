package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

// PollInterval is the config pull interval (slice 1: pull only).
const PollInterval = 60 * time.Second

// State is the persisted pull state at <state-dir>/state.json.
type State struct {
	ConfigVersion int    `json:"config_version"`
	ETag          string `json:"etag"`
	LastPull      string `json:"last_pull"`
	// Self-upgrade pending state (panel 1.4.53, agent 0.1.14; see
	// upgrade.go). The panel sets the target through the config
	// document; pullOnce reconciles these fields on every 200, and
	// the run loop acts on them once per cycle. They must survive
	// a 304 (the target change itself flips the ETag, so afterwards
	// every pull is a 304 until the next real config change) and
	// survive the agent restart that an upgrade performs —
	// otherwise a failed upgrade would never be retried.
	PendingTargetVersion   string                      `json:"pending_target_version,omitempty"`
	PendingAssets          map[string]configAgentAsset `json:"pending_assets,omitempty"`
	PendingAttempts        int                         `json:"pending_attempts,omitempty"`
	PendingNextRetryUnix   int64                       `json:"pending_next_retry_unix,omitempty"`
	PendingPreviousVersion string                      `json:"pending_previous_version,omitempty"`
	PendingSinceUnix       int64                       `json:"pending_since_unix,omitempty"`
	FailedVersion          string                      `json:"failed_version,omitempty"`
	FailedAt               string                      `json:"failed_at,omitempty"`
}

// configApplier applies a pulled panel config to Xray: render, test,
// write, then start or restart the supervised child (slice 2). A render
// or validation failure leaves the running Xray untouched and is
// returned so the caller can log it; the next config change retries.
//
// Slice 5 adds the same treatment for sing-box (HY2 / TUIC /
// AnyTLS): render, test, write, then start or restart the sing-box
// supervisor. sing-box has no hot-apply API, so any sing-box config
// change is a full rewrite + restart; the restart must complete
// within 5 s (supervisor Restart bounds it at 10 s). When the
// rendered sing-box config has no inbounds, sing-box is stopped
// (a core with nothing to serve does not run).
//
// Slice 3: a change that only touches users (add/remove/rotate) is
// hot-applied through the Xray API (AlterInbound, see alter.go) with
// no restart. The applier remembers the applied user set and the
// "structure" of the applied config (the rendered config with user
// lists stripped) so it can tell the two apart. On agent restart
// the applied set is seeded from the xray.json on disk.
//
// Slice 4 bug fix (2026-11-23, highest priority): the apply
// decision is made from the in-memory applied set ONLY, never from
// the disk file. The 0.1.3 code returned early when the fresh render
// was byte-identical to the disk xray.json — but hot-applied users
// were never written to disk, so the disk stayed at the old user
// set; removing a hot-added user then rendered exactly the stale
// disk file and the removal was silently skipped (the 23:30 disable
// of user 001 never took effect; the 23:38 re-enable only surfaced
// it as an adu "duplicate"). A second half of the same fix: after
// a successful hot apply the rendered config is now written to
// disk too, so disk and running state agree again and a later
// agent restart seeds the true set. A disk-write failure is only
// logged — the running state is already correct and the next pull
// re-syncs from the panel.
type configApplier struct {
	cfg   *Config
	sup   *supervisor
	sbSup *supervisor // sing-box supervisor (slice 5); nil = no sing-box

	mu      sync.Mutex
	version int
	// alter applies user deltas to a running Xray; nil means the
	// default cliAlterClient (tests inject a fake).
	alter alterClient
	// appliedUsers is the user set last applied to Xray, keyed by
	// email; appliedByInbound is the same set split per VLESS
	// inbound tag (slice 4: per-inbound assignment); appliedTargets
	// is the VLESS inbound list of the last applied config;
	// appliedStructure is its stripped-structure SHA.
	appliedUsers     map[string]configUser
	appliedByInbound map[string]map[string]configUser
	appliedTargets   []vlessTarget
	appliedStructure string
	// appliedSingboxSHA is the SHA of the last applied sing-box
	// config; appliedSingboxTags are its enabled inbound tags
	// (for traffic attribution); sbSeeded reports whether they
	// were loaded (from disk or from a previous apply).
	appliedSingboxSHA  string
	appliedSingboxTags []string
	sbSeeded           bool
	// seeded reports whether appliedUsers/appliedStructure were
	// loaded (from disk or from a previous apply in this process).
	seeded bool
	// lastErr is the last apply failure, cleared by a successful
	// apply; it feeds the health block (slice 4).
	lastErr string
	// wdSettings is the effective watchdog tuning from the last
	// applied panel config (0.1.15, goal-9 item ⑧); defaults
	// until the first apply that carries the fields.
	wdSettings watchdogSettings
	// hopRun drives the firewall for port hopping (0.1.16,
	// goal-9 item ②); production uses defaultHopRunner, tests
	// override it. Nil means no hopping support (applyHopRules
	// is skipped).
	hopRun *hopRunner
	// relays are the local UDP SOCKS relays (0.1.18), one per
	// distinct upstream identity, keyed by upstreamIdentityKey.
	// A relay lives across applies so its rendered 127.0.0.1
	// port stays stable; it is stopped when its upstream
	// disappears from the config. Guarded by mu (see
	// syncRelays: network work happens outside the lock).
	relays map[string]*udpRelay
	// lastDoc is the last config passed to apply (0.1.18): the
	// probe's upstream list and the caps-change re-apply read
	// it. Set on every apply, even when the render fails.
	lastDoc *nodeConfig
	// caps is the shared probe-result store (0.1.18): the
	// traffic reporter writes it, the render reads it.
	caps *upstreamCapsStore
	// lastCapsRev is the caps revision the last successful
	// apply rendered with (0.1.18); a newer revision means a
	// probe round changed something and the config must be
	// re-rendered (auto mode may have flipped).
	lastCapsRev int
	// auditHits is the audit-hit collector (0.1.22): the matcher
	// swaps to a config's audit_rules only after that config
	// applies successfully, so hit observation always mirrors
	// the rules the cores actually block with. Wired into the
	// sing-box supervisor here; the reporter drains it and
	// wires it into the Xray access reader.
	auditHits *auditHitCollector
	// nodeHasIPv6 reports whether this node has a global IPv6
	// (0.1.18, for the auto egress mode); nil means the
	// default detectGlobalIPv6() != "". Tests override it.
	nodeHasIPv6 func() bool
}

// newConfigApplier builds an applier for cfg. sbSup may be nil (tests
// and Xray-only nodes): sing-box is then not managed at all.
func newConfigApplier(cfg *Config, sup *supervisor, sbSup *supervisor) *configApplier {
	a := &configApplier{cfg: cfg, sup: sup, sbSup: sbSup, wdSettings: defaultWatchdogSettings(), hopRun: defaultHopRunner(), relays: map[string]*udpRelay{}, caps: newUpstreamCapsStore(), auditHits: newAuditHitCollector()}
	if sbSup != nil {
		sbSup.auditHits = a.auditHits
	}
	return a
}

// auditCollector returns the audit-hit collector (0.1.22), or nil
// for an applier built without one (struct-literal tests).
func (a *configApplier) auditCollector() *auditHitCollector {
	if a == nil {
		return nil
	}
	return a.auditHits
}

// capsStore returns the shared probe-result store (0.1.18).
func (a *configApplier) capsStore() *upstreamCapsStore {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.caps == nil {
		a.caps = newUpstreamCapsStore()
	}
	return a.caps
}

// capsSnapshot returns the stored probe results sorted by
// host:port (0.1.18), for the report-top-level upstream_caps list
// (0.1.19: 0.1.18 nested it in health, which the panel rejects).
// An empty store returns nil (the report field stays absent).
func (a *configApplier) capsSnapshot() []upstreamCap {
	snap := a.capsStore().Snapshot()
	if len(snap) == 0 {
		return nil
	}
	return snap
}

// distinctUpstreams returns the distinct upstream proxies of the
// last applied config (0.1.18), sorted by host:port — the probe
// list. Node-level plus every custom per-inbound upstream; a
// proxy shared by several inbounds is probed once.
func (a *configApplier) distinctUpstreams() []*configUpstream {
	a.mu.Lock()
	doc := a.lastDoc
	a.mu.Unlock()
	if doc == nil {
		return nil
	}
	byKey := map[string]*configUpstream{}
	if doc.Upstream != nil {
		byKey[upstreamIdentityKey(doc.Upstream)] = doc.Upstream
	}
	for i := range doc.Inbounds {
		in := &doc.Inbounds[i]
		if !in.Enabled || in.UpstreamMode != "custom" {
			continue
		}
		u := &configUpstream{Host: in.UpstreamHost, Port: in.UpstreamPort, Username: in.UpstreamUsername, Password: in.UpstreamPassword}
		byKey[upstreamIdentityKey(u)] = u
	}
	out := make([]*configUpstream, 0, len(byKey))
	for _, u := range byKey {
		out = append(out, u)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Host != out[j].Host {
			return out[i].Host < out[j].Host
		}
		return out[i].Port < out[j].Port
	})
	return out
}

// nodeHasIPv6Value reports whether this node has a global IPv6
// (0.1.18, for the auto egress mode).
func (a *configApplier) nodeHasIPv6Value() bool {
	if a.nodeHasIPv6 != nil {
		return a.nodeHasIPv6()
	}
	return detectGlobalIPv6() != ""
}

// syncRelays reconciles the local UDP relays (0.1.18) with nc:
// one relay per distinct upstream identity in the doc
// (node-level + every custom per-inbound upstream), kept across
// applies so the rendered port stays stable; relays whose
// upstream is gone are stopped. It returns the identity ->
// 127.0.0.1 port map for the render. A relay that fails to
// start aborts the apply (fail closed: the cores must never be
// rendered with a UDP leg pointing at a dead relay).
func (a *configApplier) syncRelays(nc *nodeConfig) (map[string]int, error) {
	wanted := map[string]*configUpstream{}
	if nc.Upstream != nil {
		wanted[upstreamIdentityKey(nc.Upstream)] = nc.Upstream
	}
	for i := range nc.Inbounds {
		in := &nc.Inbounds[i]
		if !in.Enabled || in.UpstreamMode != "custom" {
			continue
		}
		u := &configUpstream{Host: in.UpstreamHost, Port: in.UpstreamPort, Username: in.UpstreamUsername, Password: in.UpstreamPassword}
		wanted[upstreamIdentityKey(u)] = u
	}
	a.mu.Lock()
	keep := map[string]*udpRelay{}
	var stop []*udpRelay
	for key, r := range a.relays {
		if _, ok := wanted[key]; ok {
			keep[key] = r
		} else {
			stop = append(stop, r)
		}
	}
	a.mu.Unlock()
	ports := map[string]int{}
	for key, u := range wanted {
		if r, ok := keep[key]; ok {
			ports[key] = r.Port()
			continue
		}
		r, err := newUDPRelay(u)
		if err != nil {
			// Fail closed, but leave the old relays alone:
			// the apply aborts and the next pull retries the
			// start; nothing is rendered against a dead relay.
			return nil, fmt.Errorf("start udp relay for %s:%d: %w", u.Host, u.Port, err)
		}
		keep[key] = r
		ports[key] = r.Port()
	}
	a.mu.Lock()
	a.relays = keep
	a.mu.Unlock()
	for _, r := range stop {
		_ = r.Close()
	}
	return ports, nil
}

// egressCtxFor builds the render-time egress ctx (0.1.18) from
// the current probe results, the node's IPv6, and the relay
// ports syncRelays just reconciled.
func (a *configApplier) egressCtxFor(relayPorts map[string]int) egressCtx {
	caps := map[string]upstreamCap{}
	for _, c := range a.capsStore().Snapshot() {
		caps[upstreamCapKey(c.Host, c.Port)] = c
	}
	return egressCtx{NodeHasIPv6: a.nodeHasIPv6Value(), Caps: caps, RelayPorts: relayPorts}
}

// applyIfCapsChanged re-applies the last config when a probe
// round changed a capability since the last render (0.1.18):
// the auto egress mode may have flipped (an upstream proved
// IPv6, or stopped proving it), and only a re-render moves the
// version rules. When the rendered config is unchanged the
// apply early-returns, so a stable probe costs nothing; when
// it changed, the cores restart with the new rules. It never
// fails the run loop: the error is returned for logging and
// the next cycle retries.
func (a *configApplier) applyIfCapsChanged() error {
	rev := a.capsStore().Rev()
	a.mu.Lock()
	lastRev := a.lastCapsRev
	doc := a.lastDoc
	a.mu.Unlock()
	if doc == nil || rev == lastRev {
		return nil
	}
	if err := a.apply(doc); err != nil {
		return fmt.Errorf("re-apply after upstream capability change: %w", err)
	}
	return nil
}

// inboundProtocols returns tag -> protocol (lowercase) from the
// last config handed to apply (0.1.20): Xray access lines carry
// only the inbound tag, so connection rows resolve their
// protocol here. A tag missing from the map resolves to "",
// which the panel accepts.
func (a *configApplier) inboundProtocols() map[string]string {
	a.mu.Lock()
	doc := a.lastDoc
	a.mu.Unlock()
	if doc == nil {
		return nil
	}
	out := make(map[string]string, len(doc.Inbounds))
	for _, in := range doc.Inbounds {
		if in.InboundTag != "" {
			out[in.InboundTag] = strings.ToLower(in.Protocol)
		}
	}
	return out
}

// watchdogSettings returns the effective watchdog tuning from the
// last applied panel config (defaults before the first apply).
func (a *configApplier) watchdogSettings() watchdogSettings {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.wdSettings
}

// applyWatchdogSettings records the effective watchdog tuning from
// a pulled config. It runs on every pull, even when the config
// render fails — tuning is independent of the rendered cores.
func (a *configApplier) applyWatchdogSettings(nc *nodeConfig) {
	s := effectiveWatchdogSettings(nc)
	a.mu.Lock()
	a.wdSettings = s
	a.mu.Unlock()
}

// appliedVersion is the panel config version currently applied to Xray
// (0 before the first successful apply).
func (a *configApplier) appliedVersion() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.version
}

// setApplied records a successful apply (full or hot) under the lock.
func (a *configApplier) setApplied(version int, users map[string]configUser, byInbound map[string]map[string]configUser, targets []vlessTarget, structure string) {
	a.mu.Lock()
	a.version = version
	a.appliedUsers = users
	a.appliedByInbound = byInbound
	a.appliedTargets = targets
	a.appliedStructure = structure
	a.seeded = true
	a.mu.Unlock()
}

// lastError returns the last apply failure, or "" when the last
// apply succeeded (slice 4 health block).
func (a *configApplier) lastError() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.lastErr
}

// noteError records an apply failure (truncated: the health block
// carries one line, not a log dump).
func (a *configApplier) noteError(err error) {
	a.mu.Lock()
	msg := err.Error()
	if len(msg) > 500 {
		msg = msg[:500]
	}
	a.lastErr = msg
	a.mu.Unlock()
}

// clearError clears the recorded apply failure after a success.
func (a *configApplier) clearError() {
	a.mu.Lock()
	a.lastErr = ""
	a.mu.Unlock()
}

// snapshot returns copies of the last applied user set and VLESS
// targets for traffic attribution (slice 4). The copies are safe
// to read without holding the lock.
func (a *configApplier) snapshot() (map[string]configUser, []vlessTarget, int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	users := make(map[string]configUser, len(a.appliedUsers))
	for email, u := range a.appliedUsers {
		users[email] = u
	}
	targets := append([]vlessTarget{}, a.appliedTargets...)
	return users, targets, a.version
}

// seedFromDisk loads the applied user set and structure from the
// xray.json on disk (the last full apply, which survives an agent
// restart). A missing or unparseable file is not an error: the next
// apply simply takes the full path.
func (a *configApplier) seedFromDisk() {
	data, err := os.ReadFile(a.cfg.XrayConfigPath)
	if err != nil {
		return
	}
	users, byInbound, structure, err := usersAndStructureFromRendered(data)
	if err != nil {
		log.Printf("seed applied users from %s: %v; will full-apply on next change", a.cfg.XrayConfigPath, err)
		return
	}
	a.mu.Lock()
	a.appliedUsers = users
	a.appliedByInbound = byInbound
	a.appliedStructure = structure
	a.seeded = true
	a.mu.Unlock()
}

// ensureXrayRunning starts Xray when it is not running (the 0.1.1 /
// 0.1.2 startup bug: a SHA-identical config or a 304 returned early
// without ever starting Xray, so an agent or server restart left the
// node down until the panel changed the config). It seeds the applied
// user set from disk first so a later user-only diff has a baseline.
// It reports whether it actually started Xray: the 304 caller uses
// that to decide whether a full re-sync is needed (the on-disk
// config predates hot-applied user changes). When Xray is already
// running this is a no-op returning false.
func (a *configApplier) ensureXrayRunning() (bool, error) {
	a.mu.Lock()
	seeded := a.seeded
	a.mu.Unlock()
	if !seeded {
		a.seedFromDisk()
	}
	if a.sup.IsRunning() {
		return false, nil
	}
	if err := a.sup.Start(); err != nil {
		return false, fmt.Errorf("start xray: %w", err)
	}
	log.Printf("xray started (pid %d)", a.sup.Status().PID)
	return true, nil
}

// certsDir is where panel-issued certificates land
// (<config-dir>/certs, slice 7 delivers them; slice 5 reads them).
func (a *configApplier) certsDir() string {
	return filepath.Join(filepath.Dir(a.cfg.XrayConfigPath), "certs")
}

// singboxTagsFromRendered extracts the inbound tags of a rendered
// sing-box config document.
func singboxTagsFromRendered(data []byte) []string {
	var doc struct {
		Inbounds []struct {
			Tag string `json:"tag"`
		} `json:"inbounds"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil
	}
	tags := make([]string, 0, len(doc.Inbounds))
	for _, in := range doc.Inbounds {
		tags = append(tags, in.Tag)
	}
	return tags
}

// setSingboxApplied records a successful sing-box apply under the lock.
func (a *configApplier) setSingboxApplied(sha string, tags []string) {
	a.mu.Lock()
	a.appliedSingboxSHA = sha
	a.appliedSingboxTags = tags
	a.sbSeeded = true
	a.mu.Unlock()
}

// singboxTags returns the enabled sing-box inbound tags of the last
// applied config, for traffic attribution (slice 5).
func (a *configApplier) singboxTags() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string{}, a.appliedSingboxTags...)
}

// seedSingboxFromDisk loads the applied sing-box SHA and tags from
// the sing-box.json on disk (the last full apply, which survives an
// agent restart). A missing or unparseable file is not an error.
func (a *configApplier) seedSingboxFromDisk() {
	data, err := os.ReadFile(a.cfg.SingboxConfigPath)
	if err != nil {
		return
	}
	sum := sha256.Sum256(data)
	a.setSingboxApplied(hex.EncodeToString(sum[:]), singboxTagsFromRendered(data))
}

// ensureSingboxRunning starts sing-box when it is not running (same
// startup rule as ensureXrayRunning: an agent or server restart must
// not leave the core down until the panel changes the config). It
// seeds the applied sing-box SHA from disk first. When sing-box has
// no inbounds this is a no-op returning false — a core with nothing
// to serve does not run.
func (a *configApplier) ensureSingboxRunning() (bool, error) {
	if a.sbSup == nil {
		return false, nil
	}
	a.mu.Lock()
	sbSeeded := a.sbSeeded
	tags := a.appliedSingboxTags
	a.mu.Unlock()
	if !sbSeeded {
		a.seedSingboxFromDisk()
		a.mu.Lock()
		tags = a.appliedSingboxTags
		a.mu.Unlock()
	}
	if len(tags) == 0 || a.sbSup.IsRunning() {
		return false, nil
	}
	if err := a.sbSup.Start(); err != nil {
		return false, fmt.Errorf("start sing-box: %w", err)
	}
	log.Printf("sing-box started (pid %d)", a.sbSup.Status().PID)
	return true, nil
}

// checkCrossCoreTCPPorts is the agent's last line against a TCP port
// collision between the two cores (the panel guards 443, but it does
// not check other ports: an Xray inbound and an AnyTLS inbound on
// the same non-443 TCP port would otherwise crash-loop the second
// core at bind time). Loopback inbounds (the Xray API door) never
// collide with public ones. HY2/TUIC are UDP and cannot collide
// with Xray's TCP inbounds.
func checkCrossCoreTCPPorts(xrayJSON, singboxJSON []byte) error {
	var x struct {
		Inbounds []struct {
			Tag    string `json:"tag"`
			Listen string `json:"listen"`
			Port   int    `json:"port"`
		} `json:"inbounds"`
	}
	if err := json.Unmarshal(xrayJSON, &x); err != nil {
		return fmt.Errorf("parse rendered xray config: %w", err)
	}
	var s struct {
		Inbounds []struct {
			Tag    string `json:"tag"`
			Listen string `json:"listen"`
			Port   int    `json:"listen_port"`
			Type   string `json:"type"`
		} `json:"inbounds"`
	}
	if err := json.Unmarshal(singboxJSON, &s); err != nil {
		return fmt.Errorf("parse rendered sing-box config: %w", err)
	}
	for _, sb := range s.Inbounds {
		if sb.Type != "anytls" {
			continue
		}
		for _, xb := range x.Inbounds {
			if xb.Port != sb.Port {
				continue
			}
			if ip := net.ParseIP(xb.Listen); ip != nil && ip.IsLoopback() {
				continue
			}
			a, b := xb.Listen, sb.Listen
			if a == "" {
				a = "0.0.0.0"
			}
			if b == "" {
				b = "0.0.0.0"
			}
			if a == "0.0.0.0" || b == "0.0.0.0" || a == b {
				return fmt.Errorf("TCP port %d is used by both xray %s and sing-box %s", xb.Port, xb.Tag, sb.Tag)
			}
		}
	}
	return nil
}

// applySingbox renders nc for sing-box and applies it: write, test,
// then start or restart the sing-box supervisor. A nil sbSup means
// no sing-box management (Xray-only node or test). xrayData is the
// freshly rendered Xray config, used for the cross-core TCP port
// check. certChanged reports that a certificate used by a sing-box
// inbound changed on disk in this apply (slice 7 renewal): the
// rendered config is byte-identical (it references certificate files
// by path, not by content), so without this flag the SHA-equal
// shortcut would leave the old certificate loaded. Any failure
// leaves the running sing-box untouched and the next pull retries.
func (a *configApplier) applySingbox(nc *nodeConfig, xrayData []byte, certChanged bool, egress ...egressCtx) error {
	if a.sbSup == nil {
		return nil
	}
	data, sha, skipped, needsCert, err := renderSingboxConfig(nc, a.certsDir(), egress...)
	if err != nil {
		return fmt.Errorf("render sing-box config: %w", err)
	}
	for _, tag := range skipped {
		log.Printf("inbound %s skipped: not a sing-box inbound in this slice", tag)
	}
	for _, tag := range needsCert {
		log.Printf("inbound %s skipped: certificate not on disk yet (slice 7 delivers certificates)", tag)
	}
	if err := checkCrossCoreTCPPorts(xrayData, data); err != nil {
		return err
	}
	tags := singboxTagsFromRendered(data)
	a.mu.Lock()
	sbSeeded := a.sbSeeded
	appliedSHA := a.appliedSingboxSHA
	a.mu.Unlock()
	if !sbSeeded {
		a.seedSingboxFromDisk()
		a.mu.Lock()
		sbSeeded = a.sbSeeded
		appliedSHA = a.appliedSingboxSHA
		a.mu.Unlock()
	}
	if sbSeeded && appliedSHA == sha {
		// Nothing changed: make sure the core state matches the config.
		if len(tags) == 0 {
			if a.sbSup.IsRunning() {
				a.sbSup.Stop()
				log.Printf("sing-box stopped (no sing-box inbounds left)")
			}
		} else if certChanged {
			// The rendered config is byte-identical, but a
			// certificate file it references changed on disk
			// (slice 7 renewal): restart so the core re-reads it.
			if a.sbSup.IsRunning() {
				if err := a.sbSup.Restart(); err != nil {
					return fmt.Errorf("restart sing-box: %w", err)
				}
				log.Printf("sing-box restarted (certificate renewed)")
			} else if _, err := a.ensureSingboxRunning(); err != nil {
				return err
			}
		} else if _, err := a.ensureSingboxRunning(); err != nil {
			return err
		}
		return nil
	}
	// Write to a temp file in the same directory, validate, then rename
	// into place so sing-box never sees a half-written config.
	tmpFile, err := os.CreateTemp(filepath.Dir(a.cfg.SingboxConfigPath), ".sing-box-*.json")
	if err != nil {
		return fmt.Errorf("create sing-box config temp file: %w", err)
	}
	tmpPath := tmpFile.Name()
	if _, err := tmpFile.Write(data); err != nil {
		tmpFile.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("write sing-box config temp file: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("close sing-box config temp file: %w", err)
	}
	if err := validateSingboxConfig(a.cfg.SingboxPath, tmpPath); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, a.cfg.SingboxConfigPath); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("install sing-box config: %w", err)
	}
	log.Printf("sing-box config written: version=%d sha=%s inbounds=%d",
		nc.ConfigVersion, sha[:12], len(tags))
	if len(tags) == 0 {
		if a.sbSup.IsRunning() {
			a.sbSup.Stop()
			log.Printf("sing-box stopped (no sing-box inbounds left)")
		}
	} else if !a.sbSup.IsRunning() {
		if err := a.sbSup.Start(); err != nil {
			return fmt.Errorf("start sing-box: %w", err)
		}
		log.Printf("sing-box started (pid %d)", a.sbSup.Status().PID)
	} else if err := a.sbSup.Restart(); err != nil {
		return fmt.Errorf("restart sing-box: %w", err)
	}
	a.setSingboxApplied(sha, tags)
	return nil
}

// resyncAfterRestart forces one full config pull (no If-None-Match)
// and applies it. It runs after a 304 that (re)started Xray from the
// on-disk config: the disk config is normally current (slice 4
// writes it after every hot apply), but a failed or interrupted
// disk write can still leave it behind the last user-only changes,
// and a 304 alone would leave removed users able to reconnect until
// the panel next changes the config. The apply diffs against the
// disk-seeded user set, so a user-only drift is fixed by
// AlterInbound, not a restart.
func (a *configApplier) resyncAfterRestart(client *http.Client, cfg *Config, stateDir string) (runAction, error) {
	log.Printf("a core restarted from disk config; forcing a full config re-sync")
	// Self-upgrade (1.4.53): the re-sync below saves a fresh State,
	// so load the current one first to carry the pending upgrade
	// over (same as pullOnceWithApplier).
	st, err := loadState(stateDir)
	if err != nil {
		return actionContinue, err
	}
	status, nc, err := pullConfig(client, cfg.PanelURL, "")
	if err != nil {
		return actionContinue, err
	}
	switch status {
	case pullDeleted:
		return actionDeleted, nil
	case pullOK:
		newState := &State{
			ConfigVersion: nc.ConfigVersion,
			ETag:          nc.ETag,
			LastPull:      time.Now().UTC().Format(time.RFC3339),
		}
		// Self-upgrade (1.4.53): a fresh State would drop the
		// pending upgrade, so carry it over from the loaded state
		// and reconcile it with the target the panel just sent
		// (a new/changed target resets attempts and cooldown; a
		// cleared target drops the pending record).
		newState.PendingTargetVersion = st.PendingTargetVersion
		newState.PendingAssets = st.PendingAssets
		newState.PendingAttempts = st.PendingAttempts
		newState.PendingNextRetryUnix = st.PendingNextRetryUnix
		newState.PendingPreviousVersion = st.PendingPreviousVersion
		newState.PendingSinceUnix = st.PendingSinceUnix
		newState.FailedVersion = st.FailedVersion
		newState.FailedAt = st.FailedAt
		reconcilePendingUpgrade(newState, nc.AgentUpgrade)
		if err := saveState(stateDir, newState); err != nil {
			return actionContinue, fmt.Errorf("save state: %w", err)
		}
		log.Printf("config re-synced: version=%d etag=%s inbounds=%d users=%d certs=%d",
			nc.ConfigVersion, nc.ETag, len(nc.Inbounds), len(nc.Users), len(nc.Certs))
		if err := a.apply(nc); err != nil {
			return actionContinue, fmt.Errorf("apply config: %w", err)
		}
		return actionContinue, nil
	default:
		return actionContinue, fmt.Errorf("unexpected pull status %q", status)
	}
}

// alterClientFor returns the AlterInbound client, defaulting to the
// xray binary's own `api` subcommand.
func (a *configApplier) alterClientFor() alterClient {
	if a.alter != nil {
		return a.alter
	}
	return &cliAlterClient{xrayPath: a.cfg.XrayPath}
}

// apply renders nc and applies it to Xray. A nil nc (304) is a no-op.
// It records the outcome for the health block: a failure is kept
// as lastErr until an apply succeeds.
func (a *configApplier) apply(nc *nodeConfig) error {
	if nc == nil {
		return nil
	}
	// Watchdog tuning first: it applies even when the render
	// below fails, and takes effect on the next 60 s tick.
	a.applyWatchdogSettings(nc)
	if err := a.applyInner(nc); err != nil {
		a.noteError(err)
		return err
	}
	a.clearError()
	// Audit hits (0.1.22): the matcher follows the rules only
	// once they are actually applied to the cores. A failed
	// apply keeps the previous matcher, mirroring the cores
	// still running the previous config; an unchanged rule list
	// is a fingerprint no-op inside setRules.
	if a.auditHits != nil {
		a.auditHits.setRules(nc.AuditRules)
	}
	// 0.1.18: record the caps revision this apply rendered
	// with, so applyIfCapsChanged only re-applies on a real
	// probe change.
	rev := a.capsStore().Rev()
	a.mu.Lock()
	a.lastCapsRev = rev
	a.mu.Unlock()
	// Port hopping (0.1.16, goal-9 item ②): rebuild the DNAT
	// rules for the new config, idempotently. A firewall failure
	// is logged and surfaced in health.last_error, but never
	// fails the apply: the main ports keep working, only the
	// fallback range is missing.
	if err := a.applyHopRules(nc); err != nil {
		a.noteError(err)
	}
	return nil
}

// applyHopRules derives the wanted DNAT rules from nc and rebuilds
// the firewall state for them. With no rules it clears any stale
// state (e.g. hop_ports removed from the panel). Refused inbounds
// (bad range, conflict, overlap) are logged and skipped; the rest
// still apply.
func (a *configApplier) applyHopRules(nc *nodeConfig) error {
	rules, errs := desiredHopRules(nc)
	for _, err := range errs {
		log.Printf("port hopping: %v (rule skipped)", err)
	}
	if a.hopRun == nil {
		return nil
	}
	if err := applyHopRules(a.hopRun, rules); err != nil {
		return fmt.Errorf("apply hop rules: %w", err)
	}
	if len(rules) > 0 {
		log.Printf("port hopping: %d rule(s) applied", len(rules))
	}
	return nil
}

// applyInner is the apply decision tree. The decision is made from
// the in-memory applied set, never from the disk file (slice 4 bug
// fix — see the type comment above):
//   - structure same as applied, and the per-inbound user sets all
//     match: ensure Xray is running, record the version, return
//     (no restart, no AlterInbound call — nothing changed);
//   - structure same, user sets differ (add/remove/rotate, a
//     per-inbound flow change (0.1.17), or a user moved between
//     inbounds): hot-apply the per-inbound delta via AlterInbound,
//     then write the rendered config to disk so disk and running
//     state agree; on AlterInbound failure (or when Xray is not
//     running) fall back to the full path;
//   - anything else changed — or a certificate used by an Xray TLS
//     inbound changed on disk (slice 7 renewal, invisible to the
//     structure SHA because the rendered config references the
//     certificate file by path): validate, write, start or restart Xray.
func (a *configApplier) applyInner(nc *nodeConfig) error {
	// Slice 7: certificates arrive with the config; write them to
	// disk before rendering either core, so a newly delivered
	// certificate is usable in this same apply. A sync failure
	// aborts the apply (cores keep serving the old certificate).
	changedCerts, err := a.syncCerts(nc)
	if err != nil {
		return fmt.Errorf("sync certificates: %w", err)
	}
	// A certificate content change does not change any rendered
	// config (cores reference certificate files by path, not by
	// content), so the SHA/structure comparisons below would miss
	// it: a change to a ref used by a core's TLS inbounds forces
	// that core's reload path instead.
	xrayCertChanged := certChangeAffects(changedCerts, xrayTLSRefs(nc))
	sbCertChanged := certChangeAffects(changedCerts, singboxTLSRefs(nc))
	// 0.1.18: remember the doc (probe list + caps-change
	// re-apply) and reconcile the UDP relays before either core
	// renders — both renders reference the relay ports.
	a.mu.Lock()
	a.lastDoc = nc
	a.mu.Unlock()
	relayPorts, err := a.syncRelays(nc)
	if err != nil {
		return fmt.Errorf("sync udp relays: %w", err)
	}
	egress := a.egressCtxFor(relayPorts)
	// 0.1.20: pre-create the Xray access log so rendering it
	// into the config can never stop the core from starting.
	// When creation fails, render without the access key —
	// Xray runs exactly as before and connection collection
	// degrades to the sing-box part.
	accessLogPath := a.cfg.xrayAccessLogPath()
	if accessLogPath != "" {
		if err := ensureAccessLogFile(accessLogPath); err != nil {
			log.Printf("xray access log %s unavailable (%v); connection collection continues without xray rows", accessLogPath, err)
			accessLogPath = ""
		}
	}
	data, sha, skipped, needsCert, err := renderXrayConfig(nc, a.cfg.APIPort, a.certsDir(), accessLogPath, egress)
	if err != nil {
		return fmt.Errorf("render xray config: %w", err)
	}
	for _, tag := range skipped {
		log.Printf("inbound %s skipped: not an Xray inbound in this slice", tag)
	}
	for _, tag := range needsCert {
		log.Printf("inbound %s skipped: certificate not on disk yet (slice 7 delivers certificates)", tag)
	}
	// Slice 5: sing-box applies first — a sing-box failure leaves
	// Xray untouched and the next pull retries both cores together.
	if err := a.applySingbox(nc, data, sbCertChanged, egress); err != nil {
		return err
	}
	newUsers := effectiveUsers(nc.Users)
	structure, err := structureSHA(data)
	if err != nil {
		return fmt.Errorf("structure sha: %w", err)
	}
	targets, err := vlessTargets(nc, a.certsDir())
	if err != nil {
		return fmt.Errorf("vless targets: %w", err)
	}
	newByInbound := byInboundSets(newUsers, targets)
	a.mu.Lock()
	seeded := a.seeded
	a.mu.Unlock()
	if !seeded {
		a.seedFromDisk()
	}
	a.mu.Lock()
	appliedStructure := a.appliedStructure
	appliedByInbound := a.appliedByInbound
	seeded = a.seeded
	a.mu.Unlock()
	if seeded && appliedStructure == structure && !xrayCertChanged {
		tags := byInboundTags(appliedByInbound, newByInbound)
		if byInboundSetsEqual(appliedByInbound, newByInbound, tags) {
			if _, err := a.ensureXrayRunning(); err != nil {
				return err
			}
			a.setApplied(nc.ConfigVersion, newUsers, newByInbound, targets, structure)
			return nil
		}
		if a.sup.IsRunning() {
			serverAddr := fmt.Sprintf("127.0.0.1:%d", a.cfg.APIPort)
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			if err := applyUserDiff(ctx, a.alterClientFor(), serverAddr, targets, appliedByInbound, newByInbound); err != nil {
				log.Printf("AlterInbound failed (%v); falling back to full rewrite+restart", err)
			} else {
				// Hot apply succeeded: the running Xray now has
				// the new users, so the disk file must too. A
				// write failure is only logged — the running
				// state is already correct, and the next pull
				// (or a restart re-sync) closes the gap.
				if err := writeFileAtomic(a.cfg.XrayConfigPath, data, 0o600); err != nil {
					log.Printf("hot-applied users but could not write %s (%v); running state is correct, next pull re-syncs", a.cfg.XrayConfigPath, err)
				} else {
					log.Printf("xray config written after hot apply: version=%d sha=%s inbounds=%d users=%d",
						nc.ConfigVersion, sha[:12], len(nc.Inbounds), len(nc.Users))
				}
				a.setApplied(nc.ConfigVersion, newUsers, newByInbound, targets, structure)
				return nil
			}
		}
	}
	// Write to a temp file in the same directory, validate, then rename
	// into place so Xray never sees a half-written config. The temp
	// file keeps a .json suffix: Xray picks the config format from the
	// file extension, and a bare .tmp fails with "failed to get format".
	tmpFile, err := os.CreateTemp(filepath.Dir(a.cfg.XrayConfigPath), ".xray-*.json")
	if err != nil {
		return fmt.Errorf("create xray config temp file: %w", err)
	}
	tmpPath := tmpFile.Name()
	if _, err := tmpFile.Write(data); err != nil {
		tmpFile.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("write xray config temp file: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("close xray config temp file: %w", err)
	}
	if err := validateXrayConfig(a.cfg.XrayPath, tmpPath); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, a.cfg.XrayConfigPath); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("install xray config: %w", err)
	}
	log.Printf("xray config written: version=%d sha=%s inbounds=%d users=%d",
		nc.ConfigVersion, sha[:12], len(nc.Inbounds), len(nc.Users))
	if !a.sup.IsRunning() {
		if err := a.sup.Start(); err != nil {
			return fmt.Errorf("start xray: %w", err)
		}
		log.Printf("xray started (pid %d)", a.sup.Status().PID)
	} else if err := a.sup.Restart(); err != nil {
		return fmt.Errorf("restart xray: %w", err)
	}
	a.setApplied(nc.ConfigVersion, newUsers, newByInbound, targets, structure)
	return nil
}

// runAction is what pullOnce tells the run loop to do next.
type runAction int

const (
	// actionContinue: keep polling.
	actionContinue runAction = iota
	// actionDeleted: the panel deleted this node; stop cleanly (exit 0,
	// systemd must not restart the agent).
	actionDeleted
)

// loadState reads <state-dir>/state.json. A missing file is not an error:
// it just means no successful pull has happened yet.
func loadState(stateDir string) (*State, error) {
	data, err := os.ReadFile(filepath.Join(stateDir, "state.json"))
	if err != nil {
		if os.IsNotExist(err) {
			return &State{}, nil
		}
		return nil, fmt.Errorf("read state %s: %w", filepath.Join(stateDir, "state.json"), err)
	}
	var st State
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, fmt.Errorf("parse state: %w", err)
	}
	return &st, nil
}

// saveState writes <state-dir>/state.json (mode 0600, atomic rename).
func saveState(stateDir string, st *State) error {
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return fmt.Errorf("encode state: %w", err)
	}
	data = append(data, '\n')
	return writeFileAtomic(filepath.Join(stateDir, "state.json"), data, 0o600)
}

// runAgent parses flags, loads the config, starts the Xray supervisor
// and the loopback control API, pulls once immediately and then every
// PollInterval. Pull errors are logged and retried next cycle; the
// agent never exits on a transient failure. A deleted node stops Xray
// and exits 0. SIGINT/SIGTERM stop Xray and exit 0.
func runAgent(args []string) error {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	configDir := fs.String("config-dir", DefaultConfigDir, "config directory")
	stateDir := fs.String("state-dir", DefaultStateDir, "state directory")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, err := loadConfig(*configDir)
	if err != nil {
		return err
	}
	client, err := newHTTPClient(cfg, nil)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(*stateDir, 0o700); err != nil {
		return fmt.Errorf("create state directory %s: %w", *stateDir, err)
	}

	sup := newSupervisor(cfg.XrayPath, cfg.XrayConfigPath)
	sbSup := newCoreSupervisor("sing-box", cfg.SingboxPath, cfg.SingboxConfigPath, "run", "-c", cfg.SingboxConfigPath)
	applier := newConfigApplier(cfg, sup, sbSup)
	reporter := newTrafficReporter(cfg, client, sup, sbSup, applier, nil)
	// Self-upgrade (panel 1.4.53, agent 0.1.14): one check per pull
	// cycle, reusing the 60 s cadence. No new timers, no new
	// polling.
	upg := newSelfUpgrader(*stateDir, func() { sup.Stop(); sbSup.Stop() })
	pull := func() error {
		_, err := pullOnceWithApplier(client, cfg, *stateDir, applier)
		return err
	}
	ctrl, err := newControlServer(cfg.ControlAddr, sup, sbSup, pull, applier.appliedVersion, newRelayApplier(cfg.RealmConfigPath, cfg.RealmBin).apply)
	if err != nil {
		return err
	}
	if _, err := ctrl.Start(); err != nil {
		return err
	}
	defer ctrl.Stop()

	// SIGINT/SIGTERM: stop both cores cleanly, then exit 0 (systemd stop).
	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		log.Printf("node-backend %s stopping: node_id=%d", Version, cfg.NodeID)
		sup.Stop()
		sbSup.Stop()
		os.Exit(0)
	}()

	log.Printf("node-backend %s starting: node_id=%d panel=%s xray=%s sing-box=%s control=%s",
		Version, cfg.NodeID, cfg.PanelURL, cfg.XrayPath, cfg.SingboxPath, cfg.ControlAddr)
	for {
		action, err := pullOnceWithApplier(client, cfg, *stateDir, applier)
		if err != nil {
			log.Printf("config pull failed: %v; retrying in %s", err, PollInterval)
		}
		if action == actionDeleted {
			log.Printf("node %d was deleted on the panel; stopping cores and exiting (exit 0)", cfg.NodeID)
			sup.Stop()
			sbSup.Stop()
			os.Exit(0)
		}
		// Slice 4: one traffic window per pull cycle, piggybacked
		// on the same 60 s cadence. A failed report is spooled
		// for replay; it never stops the pull loop.
		if err := reporter.tick(time.Now()); err != nil {
			log.Printf("traffic report failed: %v; window spooled for replay", err)
		}
		// 0.1.18: the tick's probe round may have changed an
		// upstream capability; re-render when it did (the auto
		// egress mode may have flipped). A failure is logged
		// and retried next cycle; it never stops the pull loop.
		if err := applier.applyIfCapsChanged(); err != nil {
			log.Printf("upstream capability re-apply failed: %v; retrying next cycle", err)
		}
		// Self-upgrade (1.4.53): one check per cycle, after the
		// pull and the traffic report. A check error is logged
		// and retried next cycle; it never stops the pull loop.
		if err := upg.checkCycle(err == nil); err != nil {
			log.Printf("self-upgrade check failed: %v", err)
		}
		time.Sleep(PollInterval)
	}
}

// pullOnce performs a single pull cycle: read the stored etag, pull,
// persist the new state on a 200, and report the action to take.
// applier may be nil (no Xray apply, used by tests).
func pullOnce(client *http.Client, cfg *Config, stateDir string) (runAction, error) {
	return pullOnceWithApplier(client, cfg, stateDir, nil)
}

// pullOnceWithApplier is pullOnce with an Xray applier. On a 200 the
// config is applied first (render/test/write/start-or-restart Xray);
// an apply error is returned after the state is saved, so the run loop
// logs it once and retries on the next config change.
func pullOnceWithApplier(client *http.Client, cfg *Config, stateDir string, applier *configApplier) (runAction, error) {
	st, err := loadState(stateDir)
	if err != nil {
		return actionContinue, err
	}
	status, nc, err := pullConfig(client, cfg.PanelURL, st.ETag)
	if err != nil {
		return actionContinue, err
	}
	switch status {
	case pullNotModified:
		log.Printf("config unchanged (etag %s)", st.ETag)
		// 304 means the panel config is unchanged, not that the
		// cores are up: an agent or server restart lands exactly
		// here, so ensure both cores are running (and seed the
		// applied sets from disk for later diffs). When the ensure
		// actually (re)started a core, the on-disk config it
		// started from may predate hot-applied user changes, so
		// force one full re-sync to close that gap.
		if applier != nil {
			started, err := applier.ensureXrayRunning()
			if err != nil {
				return actionContinue, fmt.Errorf("ensure xray running: %w", err)
			}
			sbStarted, err := applier.ensureSingboxRunning()
			if err != nil {
				return actionContinue, fmt.Errorf("ensure sing-box running: %w", err)
			}
			if started || sbStarted {
				return applier.resyncAfterRestart(client, cfg, stateDir)
			}
		}
		return actionContinue, nil
	case pullDeleted:
		return actionDeleted, nil
	case pullOK:
		newState := &State{
			ConfigVersion: nc.ConfigVersion,
			ETag:          nc.ETag,
			LastPull:      time.Now().UTC().Format(time.RFC3339),
		}
		// Self-upgrade (1.4.53): a fresh State would drop the
		// pending upgrade, so carry it over from the loaded state
		// and reconcile it with the target the panel just sent
		// (a new/changed target resets attempts and cooldown; a
		// cleared target drops the pending record).
		newState.PendingTargetVersion = st.PendingTargetVersion
		newState.PendingAssets = st.PendingAssets
		newState.PendingAttempts = st.PendingAttempts
		newState.PendingNextRetryUnix = st.PendingNextRetryUnix
		newState.PendingPreviousVersion = st.PendingPreviousVersion
		newState.PendingSinceUnix = st.PendingSinceUnix
		newState.FailedVersion = st.FailedVersion
		newState.FailedAt = st.FailedAt
		reconcilePendingUpgrade(newState, nc.AgentUpgrade)
		if err := saveState(stateDir, newState); err != nil {
			return actionContinue, fmt.Errorf("save state: %w", err)
		}
		log.Printf("config pulled: version=%d etag=%s inbounds=%d users=%d certs=%d",
			nc.ConfigVersion, nc.ETag, len(nc.Inbounds), len(nc.Users), len(nc.Certs))
		if applier != nil {
			if err := applier.apply(nc); err != nil {
				return actionContinue, fmt.Errorf("apply config: %w", err)
			}
		}
		return actionContinue, nil
	default:
		return actionContinue, fmt.Errorf("unexpected pull status %q", status)
	}
}

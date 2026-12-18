package main

import (
	"log"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Connection-source collection (agent 0.1.20, panel 1.4.108): the
// traffic report carries an optional top-level `connections` list —
// which source IPs each user connected from in this window, per
// protocol and inbound. It is a connection-SOURCE list, not a
// device count: one device can appear under several sources
// (network switches, relay hops) and several devices can share one
// source (NAT). The panel must be >= 1.4.108 before this agent
// ships: the panel's strict decoder rejects unknown fields, so an
// older panel would 400 every report that carries the field.
//
// Collection is log-based on both cores (verified against the real
// binaries; sing-box's clash_api /connections carries no user
// field, so it cannot attribute a connection to a user):
//
//   - sing-box runs at log level info. Two INFO lines share one
//     connection id: "inbound connection from <ip:port>" (source,
//     protocol, inbound tag) and "[<user name>] inbound connection
//     to <target>" (the metering identity, base#tag). The
//     supervisor's log writer pairs them by id and feeds the
//     aggregator; INFO lines are NOT forwarded to the agent log /
//     journald (volume, and source IPs must not land in the
//     journal). WARN/ERROR lines forward as before, and the error
//     ring buffer (health.logs) keeps its old rule: connection
//     sources only ever ride the `connections` field, never
//     health.logs.
//   - Xray writes an access log file (log.access in the rendered
//     config, path derived from Config). The reporter reads it
//     incrementally each tick and parses "accepted ... email:"
//     lines; the email is the stats identity (base#tag). Lines
//     without an email (shadowsocks shared password, SOCKS single
//     account) cannot be attributed to a user and are skipped —
//     those protocols are not counted here.
//
// Every failure degrades to fewer (or no) connection rows: traffic
// and health reporting never depend on this collection.

// trafficConnectionRow is one deduplicated connection source in a
// report window (panel 1.4.108 contract).
type trafficConnectionRow struct {
	UserKey    string `json:"user_key"`
	SourceIP   string `json:"source_ip"`
	Protocol   string `json:"protocol"`
	InboundTag string `json:"inbound_tag"`
}

const (
	// connectionsMaxRows caps one report's connections list; the
	// panel truncates at the same bound.
	connectionsMaxRows = 1000
	// connPendingMax bounds the sing-box half-paired table.
	connPendingMax = 4096
	// connPendingTTL drops half-paired sing-box entries whose mate
	// never arrived (rejected handshakes log only one side).
	connPendingTTL = 30 * time.Second
	// connAggMax bounds the raw aggregation set between ticks, so
	// a connection flood cannot grow agent memory without limit
	// on a small node. Rows past the cap are dropped; the report
	// truncates to connectionsMaxRows anyway.
	connAggMax = 4096
	// xrayAccessReadMax bounds one tick's incremental read; a
	// larger backlog is read from the tail only (older lines are
	// skipped and the skip is logged).
	xrayAccessReadMax = 4 << 20 // 4 MiB
	// xrayAccessTruncateAt is the access-file size past which the
	// agent truncates it in place (same inode, Xray keeps
	// writing; a few lines racing the truncate can be lost,
	// which is acceptable for a source list).
	xrayAccessTruncateAt = 8 << 20 // 8 MiB
)

// rawConnection is one collected connection before user_key
// mapping. Identity is the metering identity as logged: the
// sing-box user name or the Xray email, both base#tag.
type rawConnection struct {
	identity string
	sourceIP string
	protocol string // sing-box only; Xray resolves by tag at tick
	tag      string
	singbox  bool
}

// connAggregator collects raw connections between ticks,
// deduplicated as a set. The sing-box log writer adds from the
// core's output goroutines; the reporter drains once per tick.
type connAggregator struct {
	mu  sync.Mutex
	set map[rawConnection]struct{}
}

func newConnAggregator() *connAggregator {
	return &connAggregator{set: map[rawConnection]struct{}{}}
}

// add records one raw connection. Past connAggMax distinct rows
// new rows are dropped (memory bound, see the constant).
func (a *connAggregator) add(rc rawConnection) {
	if rc.identity == "" || rc.sourceIP == "" {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, ok := a.set[rc]; ok {
		return
	}
	if len(a.set) >= connAggMax {
		return
	}
	a.set[rc] = struct{}{}
}

// drain returns everything collected since the last drain and
// clears the set (one report window).
func (a *connAggregator) drain() []rawConnection {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.set) == 0 {
		return nil
	}
	out := make([]rawConnection, 0, len(a.set))
	for rc := range a.set {
		out = append(out, rc)
	}
	a.set = map[rawConnection]struct{}{}
	return out
}

// --- sing-box INFO line pairing ---

// singboxPending is one half-paired sing-box connection: whichever
// of the from/to lines arrived first.
type singboxPending struct {
	sourceIP string
	protocol string
	tag      string
	identity string
	at       time.Time
}

// singboxConnParser pairs sing-box inbound INFO lines by
// connection id. Feed it every log line (ANSI already stripped);
// it returns a rawConnection when a pair completes.
type singboxConnParser struct {
	mu      sync.Mutex
	pending map[string]*singboxPending
	now     func() time.Time // tests override
}

func newSingboxConnParser() *singboxConnParser {
	return &singboxConnParser{pending: map[string]*singboxPending{}, now: time.Now}
}

// reset drops all half-paired entries (core restart: ids from the
// old process must not pair with the new process's lines).
func (p *singboxConnParser) reset() {
	p.mu.Lock()
	p.pending = map[string]*singboxPending{}
	p.mu.Unlock()
}

// pendingLen is the half-paired table size (tests).
func (p *singboxConnParser) pendingLen() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.pending)
}

// feed parses one sing-box log line. Non-connection lines return
// ok=false. Parsing is O(line length) with no regex: the writer
// runs on the core's output path and must never slow it down.
func (p *singboxConnParser) feed(line string) (rawConnection, bool) {
	ev, ok := parseSingboxConnLine(line)
	if !ok {
		return rawConnection{}, false
	}
	if !ev.from && ev.identity == "" {
		// A to-line without a user (no-auth inbound) cannot be
		// attributed to a connection source and never pairs; it
		// still parsed above so the audit-hit observer can see
		// its target as an unattributed hit (0.1.22). Drop any
		// pending half so it does not linger to the TTL.
		p.mu.Lock()
		delete(p.pending, ev.id)
		p.mu.Unlock()
		return rawConnection{}, false
	}
	now := p.now()
	p.mu.Lock()
	defer p.mu.Unlock()
	p.sweepLocked(now)
	pend, exists := p.pending[ev.id]
	if !exists {
		if len(p.pending) >= connPendingMax {
			// Table full of half-pairs (flood or many rejected
			// handshakes): drop the new half rather than grow.
			return rawConnection{}, false
		}
		pend = &singboxPending{at: now}
		p.pending[ev.id] = pend
	}
	if ev.from {
		pend.sourceIP = ev.sourceIP
		pend.protocol = ev.protocol
		pend.tag = ev.tag
	} else {
		pend.identity = ev.identity
		if pend.tag == "" {
			pend.tag = ev.tag
		}
		if pend.protocol == "" {
			pend.protocol = ev.protocol
		}
	}
	if pend.sourceIP == "" || pend.identity == "" {
		return rawConnection{}, false
	}
	delete(p.pending, ev.id)
	return rawConnection{
		identity: pend.identity,
		sourceIP: pend.sourceIP,
		protocol: pend.protocol,
		tag:      pend.tag,
		singbox:  true,
	}, true
}

// sweepLocked drops half-pairs older than connPendingTTL. It runs
// on each connection line; the table is bounded, so the scan is
// bounded too.
func (p *singboxConnParser) sweepLocked(now time.Time) {
	if len(p.pending) == 0 {
		return
	}
	cutoff := now.Add(-connPendingTTL)
	for id, pend := range p.pending {
		if pend.at.Before(cutoff) {
			delete(p.pending, id)
		}
	}
}

// singboxConnEvent is one parsed from/to line.
type singboxConnEvent struct {
	id       string
	from     bool
	sourceIP string
	protocol string
	tag      string
	identity string
	// target is the to-line's destination ("host:port"), the
	// audit-hit observer's input (0.1.22); "" on from-lines.
	target string
}

// parseSingboxConnLine parses the two sing-box inbound INFO shapes
// (ANSI stripped by the caller):
//
//	INFO[0001] [2634438628 0ms] inbound/socks[socks-in]: inbound connection from 127.0.0.1:35140
//	INFO[0001] [2634438628 0ms] inbound/socks[socks-in]: [u-sub-su-test@node#socks-in] inbound connection to example.com:443
//
// UDP uses "inbound packet connection from/to". Anything else
// (outbound lines, router lines, other levels) is not a
// connection event.
func parseSingboxConnLine(line string) (singboxConnEvent, bool) {
	var ev singboxConnEvent
	// "[<id> <dur>] inbound/<protocol>[<tag>]: ..."
	i := strings.Index(line, "] inbound/")
	if i < 0 {
		return ev, false
	}
	// Connection id: the token after the last '[' before "] inbound/".
	head := line[:i]
	j := strings.LastIndex(head, "[")
	if j < 0 {
		return ev, false
	}
	idField := strings.Fields(head[j+1:])
	if len(idField) == 0 {
		return ev, false
	}
	ev.id = idField[0]
	if _, err := strconv.ParseUint(ev.id, 10, 64); err != nil {
		return ev, false
	}
	rest := line[i+len("] inbound/"):]
	// "<protocol>[<tag>]: <body>"
	k := strings.Index(rest, "[")
	if k <= 0 {
		return ev, false
	}
	ev.protocol = strings.ToLower(rest[:k])
	rest = rest[k+1:]
	k = strings.Index(rest, "]: ")
	if k < 0 {
		return ev, false
	}
	ev.tag = rest[:k]
	body := rest[k+len("]: "):]
	// Optional "[<identity>] " prefix on the to-line.
	if strings.HasPrefix(body, "[") {
		end := strings.Index(body, "] ")
		if end < 0 {
			return ev, false
		}
		ev.identity = body[1:end]
		body = body[end+len("] "):]
	}
	switch {
	case strings.HasPrefix(body, "inbound connection from "):
		ev.from = true
		return ev.withSource(body[len("inbound connection from "):])
	case strings.HasPrefix(body, "inbound packet connection from "):
		ev.from = true
		return ev.withSource(body[len("inbound packet connection from "):])
	case strings.HasPrefix(body, "inbound connection to "):
		return ev.withTarget(body[len("inbound connection to "):])
	case strings.HasPrefix(body, "inbound packet connection to "):
		return ev.withTarget(body[len("inbound packet connection to "):])
	}
	return ev, false
}

// withSource fills sourceIP from an "ip:port" token (the rest of
// the line; only the first field counts).
func (ev singboxConnEvent) withSource(addr string) (singboxConnEvent, bool) {
	fields := strings.Fields(addr)
	if len(fields) == 0 {
		return ev, false
	}
	host, _, err := net.SplitHostPort(fields[0])
	if err != nil {
		return ev, false
	}
	if net.ParseIP(host) == nil {
		return ev, false
	}
	ev.sourceIP = host
	return ev, true
}

// withTarget fills target from a to-line's "host:port" token (the
// rest of the line; only the first field counts). A to-line
// without an identity still parses: connection pairing rejects it
// in feed, but the audit-hit observer records its target as an
// unattributed hit when it matches a rule (0.1.22).
func (ev singboxConnEvent) withTarget(addr string) (singboxConnEvent, bool) {
	fields := strings.Fields(addr)
	if len(fields) == 0 {
		return ev, false
	}
	ev.target = fields[0]
	return ev, true
}

// stripANSI removes CSI escape sequences (sing-box colours its
// level tag when stderr is a pipe in some builds). O(line length).
func stripANSI(s string) string {
	if !strings.Contains(s, "\x1b[") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == 0x1b && i+1 < len(s) && s[i+1] == '[' {
			j := i + 2
			for j < len(s) && !(s[j] >= '@' && s[j] <= '~') {
				j++
			}
			i = j // loop's i++ moves past the final byte
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// isSingboxInfoLine reports whether a (ANSI-stripped) sing-box log
// line is INFO level. INFO lines are consumed by the connection
// parser and never forwarded to the agent log / journald.
func isSingboxInfoLine(line string) bool {
	return strings.HasPrefix(line, "INFO[") || strings.Contains(line, " INFO[")
}

// --- Xray access log ---

// parseXrayAccessLine parses one Xray access-log line:
//
//	2026/12/14 09:10:06.731758 from 127.0.0.1:55762 accepted tcp:example.com:443 [reality-443 >> direct] email: u-sub-su-test@node#reality-443
//
// Only accepted lines with an email attribute to a user; rejected
// lines and email-less lines (shadowsocks shared password, SOCKS
// single account) return ok=false.
func parseXrayAccessLine(line string) (rawConnection, bool) {
	var rc rawConnection
	i := strings.Index(line, " from ")
	if i < 0 {
		return rc, false
	}
	rest := line[i+len(" from "):]
	fields := strings.Fields(rest)
	if len(fields) < 2 || fields[1] != "accepted" {
		return rc, false
	}
	src := fields[0]
	// Some builds prefix the source with its network ("tcp:1.2.3.4:5"
	// / "udp:[::1]:5"); strip it when present.
	for _, p := range []string{"tcp:", "udp:"} {
		if strings.HasPrefix(src, p) {
			// Only strip when what follows still parses as
			// host:port — a bare IPv6 source starts with '['
			// or a hex digit, never with these prefixes.
			src = src[len(p):]
			break
		}
	}
	host, _, err := net.SplitHostPort(src)
	if err != nil || net.ParseIP(host) == nil {
		return rc, false
	}
	rc.sourceIP = host
	j := strings.Index(line, " email: ")
	if j < 0 {
		return rc, false
	}
	emailFields := strings.Fields(line[j+len(" email: "):])
	if len(emailFields) == 0 {
		return rc, false
	}
	rc.identity = emailFields[0]
	// The inbound tag rides the identity suffix (base#tag, exact);
	// fall back to the "[<tag> >> <outbound>]" bracket — searched
	// after "accepted", since an IPv6 source carries its own
	// brackets earlier in the line.
	if _, tag, ok := splitStatsEmail(rc.identity); ok && tag != "" {
		rc.tag = tag
	} else if a := strings.Index(line, " accepted "); a >= 0 {
		bracket := ""
		if k := strings.Index(line[a:], " ["); k >= 0 {
			bracket = line[a+k+2:]
		}
		if end := strings.Index(bracket, " >>"); end > 0 {
			rc.tag = bracket[:end]
		}
	}
	return rc, true
}

// xrayAccessReader incrementally reads the Xray access log, one
// window per tick. It never errors the tick: any failure returns
// no rows (the sing-box part still reports).
type xrayAccessReader struct {
	path   string
	offset int64
	// audit, when set, observes every accepted line's target for
	// audit hits (0.1.22), including email-less lines the
	// connection collection skips. The reporter wires it from
	// the applier's collector each tick.
	audit *auditHitCollector
}

// newXrayAccessReader starts at the file's current end: lines
// from before this agent process started are history, not this
// window's connections. A missing file starts at 0.
func newXrayAccessReader(path string) *xrayAccessReader {
	r := &xrayAccessReader{path: path}
	if path == "" {
		return r
	}
	if fi, err := os.Stat(path); err == nil {
		r.offset = fi.Size()
	}
	return r
}

// readWindow returns the raw connections logged since the last
// call and advances the offset. A truncated/rotated file
// (size < offset) restarts from 0; a backlog past
// xrayAccessReadMax is read from the tail only. A trailing
// partial line is left for the next tick. Past
// xrayAccessTruncateAt the file is truncated in place (same
// inode; Xray keeps writing, a few racing lines may be lost —
// acceptable for a source list).
func (r *xrayAccessReader) readWindow() []rawConnection {
	if r.path == "" {
		return nil
	}
	fi, err := os.Stat(r.path)
	if err != nil {
		// Missing/unreadable access file: connections degrade to
		// the sing-box part; core and reporting are unaffected.
		return nil
	}
	size := fi.Size()
	if size < r.offset {
		r.offset = 0 // truncated or rotated under us
	}
	var out []rawConnection
	if size > r.offset {
		start := r.offset
		if size-start > xrayAccessReadMax {
			start = size - xrayAccessReadMax
			log.Printf("xray access log backlog %d bytes exceeds %d; reading tail only, older connection lines skipped", size-r.offset, int64(xrayAccessReadMax))
		}
		data, err := readFileRange(r.path, start, size-start)
		if err != nil {
			log.Printf("read xray access log %s: %v; no xray connection rows this window", r.path, err)
			return nil
		}
		// Consume only complete lines; a partial tail line is
		// re-read next tick. When the read started mid-file
		// (tail-only), the first line is partial too: drop it.
		consumed := int64(len(data))
		if last := lastIndexByte(data, '\n'); last >= 0 {
			consumed = int64(last) + 1
		} else if start == r.offset {
			consumed = 0 // one partial line, wait for its newline
		}
		text := string(data[:consumed])
		if start > r.offset {
			if nl := strings.IndexByte(text, '\n'); nl >= 0 {
				text = text[nl+1:]
			} else {
				text = ""
			}
		}
		for _, line := range strings.Split(text, "\n") {
			if line == "" {
				continue
			}
			if r.audit != nil {
				if identity, target, at, ok := parseXrayAccessTarget(line); ok {
					r.audit.observe(identity, false, target, at)
				}
			}
			// Past connAggMax the connection list stops growing
			// but the scan continues: audit hits later in the
			// window still count (their own table is bounded).
			if len(out) < connAggMax {
				if rc, ok := parseXrayAccessLine(line); ok {
					out = append(out, rc)
				}
			}
		}
		r.offset = start + consumed
	}
	if size > xrayAccessTruncateAt {
		// Same-inode truncate: Xray's open fd keeps writing at
		// its own offset... in append mode that is the new end
		// (0); lines racing the truncate can be lost, which is
		// acceptable here. Failure only leaves a bigger file.
		if err := os.Truncate(r.path, 0); err != nil {
			log.Printf("truncate xray access log %s: %v", r.path, err)
		} else {
			r.offset = 0
		}
	}
	return out
}

// readFileRange reads length bytes of path starting at start.
func readFileRange(path string, start, length int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	buf := make([]byte, length)
	n, err := f.ReadAt(buf, start)
	if err != nil && n == 0 {
		return nil, err
	}
	return buf[:n], nil
}

func lastIndexByte(b []byte, c byte) int {
	for i := len(b) - 1; i >= 0; i-- {
		if b[i] == c {
			return i
		}
	}
	return -1
}

// ensureAccessLogFile creates the access log (0600) and its
// directory ahead of rendering it into the Xray config, so Xray
// never fails to start over a missing/unwritable access path. On
// failure the caller renders without the access key: the core
// runs exactly as before and connections degrade to sing-box only.
func ensureAccessLogFile(path string) error {
	if path == "" {
		return os.ErrInvalid
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	return f.Close()
}

// --- aggregation into report rows ---

// buildConnectionRows maps raw connections to report rows:
// user_key via the same mapping as traffic rows, protocol from
// the sing-box line or (Xray) the tag->protocol map, deduplicated
// on the four-tuple, stably sorted, truncated to
// connectionsMaxRows. An unknown Xray tag yields an empty
// protocol, which the panel accepts.
func buildConnectionRows(raw []rawConnection, users map[string]configUser, targets []vlessTarget, protoByTag map[string]string) []trafficConnectionRow {
	if len(raw) == 0 {
		return nil
	}
	seen := map[trafficConnectionRow]struct{}{}
	rows := make([]trafficConnectionRow, 0, len(raw))
	for _, rc := range raw {
		if net.ParseIP(rc.sourceIP) == nil {
			continue
		}
		var key, tag, protocol string
		if rc.singbox {
			k, nameTag := userKeyForSingboxName(rc.identity, users, targets)
			key, tag, protocol = k, rc.tag, strings.ToLower(rc.protocol)
			if tag == "" {
				tag = nameTag
			}
		} else {
			base, _, _ := splitStatsEmail(rc.identity)
			if u, known := users[base]; known {
				key = userKey(u)
			} else {
				key = userKeyForEmail(base)
			}
			tag = rc.tag
			protocol = strings.ToLower(protoByTag[tag])
		}
		if key == "" {
			continue
		}
		row := trafficConnectionRow{UserKey: key, SourceIP: rc.sourceIP, Protocol: protocol, InboundTag: tag}
		if _, dup := seen[row]; dup {
			continue
		}
		seen[row] = struct{}{}
		rows = append(rows, row)
	}
	if len(rows) == 0 {
		return nil
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].UserKey != rows[j].UserKey {
			return rows[i].UserKey < rows[j].UserKey
		}
		if rows[i].SourceIP != rows[j].SourceIP {
			return rows[i].SourceIP < rows[j].SourceIP
		}
		if rows[i].Protocol != rows[j].Protocol {
			return rows[i].Protocol < rows[j].Protocol
		}
		return rows[i].InboundTag < rows[j].InboundTag
	})
	if len(rows) > connectionsMaxRows {
		rows = rows[:connectionsMaxRows]
	}
	return rows
}

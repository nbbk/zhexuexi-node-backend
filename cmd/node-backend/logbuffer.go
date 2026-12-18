package main

import (
	"bytes"
	"io"
	"strings"
	"sync"
)

// Node logs (agent 0.1.15, goal-9 item ⑥): each core's stdout/stderr
// is tee'd into its own ring buffer of the last 200 error lines. The
// buffer feeds two readers: GET /logs on the loopback control API
// (full 200 lines, local debugging) and the 60 s traffic report
// (capped at logPiggybackMaxLines per core, panel 1.4.75 stores it
// for the node-page log viewer).
//
// Only error-level lines ever enter the buffer. Xray's access log
// goes to a file the agent reads itself (0.1.20, log.access),
// never to stdout, and sing-box's INFO connection lines are
// consumed by the connection collector without being forwarded
// (see connections.go) — but the filter is the backstop: an
// access-log line carries user IPs and UUIDs and must never reach
// the panel through this channel. Connection sources ride only
// the report's `connections` field, never health.logs.
const (
	// logBufferMaxLines is the ring buffer size per core.
	logBufferMaxLines = 200
	// logPiggybackMaxLines caps the error lines per core that ride
	// one 60 s traffic report (volume control).
	logPiggybackMaxLines = 50
)

// ringLog is a mutex-guarded ring buffer of the last
// logBufferMaxLines lines, oldest first.
type ringLog struct {
	mu    sync.Mutex
	lines []string
}

func newRingLog() *ringLog { return &ringLog{} }

// Add appends one line, dropping the oldest when the buffer is full.
func (r *ringLog) Add(line string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.lines = append(r.lines, line)
	if len(r.lines) > logBufferMaxLines {
		r.lines = append([]string{}, r.lines[len(r.lines)-logBufferMaxLines:]...)
	}
}

// Lines returns the last n lines, oldest first. n <= 0 returns all
// buffered lines.
func (r *ringLog) Lines(n int) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if n <= 0 || n > len(r.lines) {
		n = len(r.lines)
	}
	return append([]string{}, r.lines[len(r.lines)-n:]...)
}

// Len returns the buffered line count.
func (r *ringLog) Len() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.lines)
}

// isErrorLogLine reports whether a core log line is error-level and
// belongs in the buffer. Xray prints "[Error]"; sing-box prints
// logrus text ("level=error") or JSON ("level":"error"); a panic or
// fatal line counts too. Warning/info lines are dropped — the panel
// must never receive access logs through this channel.
func isErrorLogLine(line string) bool {
	if strings.Contains(line, "[Error]") ||
		strings.Contains(line, "level=error") ||
		strings.Contains(line, `"level":"error"`) ||
		strings.Contains(line, `"level": "error"`) ||
		strings.Contains(line, " ERROR ") {
		return true
	}
	lower := strings.ToLower(line)
	return strings.Contains(lower, "panic:") || strings.Contains(lower, "fatal")
}

// coreLogWriter tees a core's stdout/stderr to the agent log (the
// existing journald behaviour) and keeps only error-level lines in
// the core's ring buffer. Writes from exec pipes can split a line
// across calls, so partial lines are held until the newline arrives.
// stdout and stderr share one writer and exec copies them from two
// goroutines, so Write is mutex-guarded.
//
// For sing-box (0.1.20) suppressInfo is set: the core runs at log
// level info for connection-source collection, and INFO lines are
// fed to onLine (the connection parser) instead of being forwarded
// to the agent log / journald — forwarding them would flood the
// journal and land source IPs in it. WARN/ERROR lines forward as
// before (line-buffered in this mode). The Xray writer keeps the
// original byte-for-byte tee.
type coreLogWriter struct {
	out     io.Writer
	buf     *ringLog
	pending []byte

	suppressInfo bool
	onLine       func(line string) // ANSI-stripped line, sing-box only
	// suppressLine, when set, drops a non-INFO line entirely
	// (no forwarding, no ring buffer): the sing-box blocked-
	// connection ERROR line naming an audit-hit domain (0.1.22).
	suppressLine func(line string) bool

	mu sync.Mutex
}

func newCoreLogWriter(out io.Writer, buf *ringLog) *coreLogWriter {
	return &coreLogWriter{out: out, buf: buf}
}

func (w *coreLogWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.suppressInfo {
		n, err := w.out.Write(p)
		w.pending = append(w.pending, p...)
		for {
			i := bytes.IndexByte(w.pending, '\n')
			if i < 0 {
				break
			}
			line := strings.TrimRight(string(w.pending[:i]), "\r")
			w.pending = append([]byte{}, w.pending[i+1:]...)
			if isErrorLogLine(line) {
				w.buf.Add(line)
			}
		}
		return n, err
	}
	w.pending = append(w.pending, p...)
	for {
		i := bytes.IndexByte(w.pending, '\n')
		if i < 0 {
			break
		}
		raw := strings.TrimRight(string(w.pending[:i]), "\r")
		w.pending = append([]byte{}, w.pending[i+1:]...)
		line := stripANSI(raw)
		if isSingboxInfoLine(line) {
			if w.onLine != nil {
				w.onLine(line)
			}
			continue // never forwarded, never buffered
		}
		if w.suppressLine != nil && w.suppressLine(line) {
			continue // audit-hit domain: never forwarded, never buffered
		}
		if isErrorLogLine(line) {
			w.buf.Add(line)
		}
		// Forward the original line (colour codes included, as
		// before) for WARN/ERROR and anything else.
		_, _ = io.WriteString(w.out, raw+"\n")
	}
	return len(p), nil
}

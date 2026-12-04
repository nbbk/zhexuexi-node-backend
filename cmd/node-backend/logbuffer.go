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
// Only error-level lines ever enter the buffer. Xray's access log is
// not rendered to stdout at all (the rendered config sets only
// "loglevel": "warning"), and sing-box writes no access log — but
// the filter is the backstop: an access-log line carries user IPs
// and UUIDs and must never reach the panel through this channel.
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
type coreLogWriter struct {
	out     io.Writer
	buf     *ringLog
	pending []byte
}

func newCoreLogWriter(out io.Writer, buf *ringLog) *coreLogWriter {
	return &coreLogWriter{out: out, buf: buf}
}

func (w *coreLogWriter) Write(p []byte) (int, error) {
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

package main

import (
	"bytes"
	"fmt"
	"testing"
)

// TestRingLogCap200: the buffer keeps the last 200 lines, oldest
// first, dropping the oldest as new lines arrive.
func TestRingLogCap200(t *testing.T) {
	buf := newRingLog()
	for i := 0; i < 250; i++ {
		buf.Add(fmt.Sprintf("line-%d", i))
	}
	if got := buf.Len(); got != 200 {
		t.Fatalf("Len = %d, want 200", got)
	}
	lines := buf.Lines(0)
	if len(lines) != 200 || lines[0] != "line-50" || lines[199] != "line-249" {
		t.Fatalf("Lines(0) wrong head/tail: %q ... %q", lines[0], lines[199])
	}
	last := buf.Lines(3)
	if len(last) != 3 || last[0] != "line-247" || last[2] != "line-249" {
		t.Fatalf("Lines(3) = %v, want last 3 lines", last)
	}
	// Lines(n) larger than the buffer returns everything.
	if got := buf.Lines(500); len(got) != 200 {
		t.Fatalf("Lines(500) = %d lines, want 200", len(got))
	}
}

// TestIsErrorLogLine: only error-level lines are kept — Xray
// "[Error]", sing-box "level=error" (text and JSON), panics and
// fatals. Warnings, info and plain failure text are dropped, so no
// access-log line can ever reach the panel through this channel.
func TestIsErrorLogLine(t *testing.T) {
	keep := []string{
		"2026/12/04 12:00:00 [Error] failed to dial",
		`time="2026-12-04T12:00:00+08:00" level=error msg="inbound failed"`,
		`{"time":"2026-12-04T12:00:00Z","level":"error","msg":"boom"}`,
		`{"time":"2026-12-04T12:00:00Z", "level": "error", "msg":"boom"}`,
		"panic: runtime error: invalid memory address",
		"2026/12/04 12:00:00 FATAL: cannot bind port",
	}
	for _, line := range keep {
		if !isErrorLogLine(line) {
			t.Errorf("isErrorLogLine(%q) = false, want true", line)
		}
	}
	drop := []string{
		"2026/12/04 12:00:00 [Warning] failed to dial, retrying",
		"2026/12/04 12:00:00 [Info] accepted connection from 1.2.3.4",
		`time="2026-12-04T12:00:00+08:00" level=warning msg="slow dial"`,
		`time="2026-12-04T12:00:00+08:00" level=info msg="started"`,
		`{"level":"info","msg":"started"}`,
		"2026/12/04 12:00:00 [Warning] 1.2.3.4:5678 accepted tcp:example.com:443",
		"connection reset by peer",
		"",
	}
	for _, line := range drop {
		if isErrorLogLine(line) {
			t.Errorf("isErrorLogLine(%q) = true, want false", line)
		}
	}
}

// TestCoreLogWriter: the writer passes everything through to the
// agent log, keeps only error lines in the buffer, and reassembles
// lines split across Write calls.
func TestCoreLogWriter(t *testing.T) {
	var out bytes.Buffer
	buf := newRingLog()
	w := newCoreLogWriter(&out, buf)
	input := "2026/12/04 [Error] boom\n2026/12/04 [Warning] meh\npartial"
	if _, err := w.Write([]byte(input)); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if got := out.String(); got != input {
		t.Fatalf("passthrough = %q, want %q", got, input)
	}
	if got := buf.Lines(0); len(got) != 1 || got[0] != "2026/12/04 [Error] boom" {
		t.Fatalf("buffer after split write = %v, want only the error line", got)
	}
	// The partial line completes only when its newline arrives.
	if _, err := w.Write([]byte(" [Error] done\n")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if got := buf.Lines(0); len(got) != 2 || got[1] != "partial [Error] done" {
		t.Fatalf("buffer after completing the split line = %v", got)
	}
	// CRLF line endings are stripped.
	if _, err := w.Write([]byte("x [Error] crlf\r\n")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if got := buf.Lines(0); len(got) != 3 || got[2] != "x [Error] crlf" {
		t.Fatalf("buffer after CRLF line = %v", got)
	}
}

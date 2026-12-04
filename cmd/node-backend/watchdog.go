package main

import (
	"fmt"
	"log"
	"strings"
	"sync"
	"time"
)

// Memory watchdog (agent 0.1.15, goal-9 item ⑧): every 60 s, on the
// same cadence as the config pull / traffic report, read the Xray and
// sing-box cores' resident memory and restart a core that stays over
// its threshold. A restart drops that core's live connections for
// 1-2 s (same as a config restart); an OOM-killed core drops them
// for much longer, so a controlled restart wins.
//
// Tuning (user 2026-12-04 23:35 / 23:38): the switch, the threshold
// percent and the consecutive count come from the panel with the
// node config (nodeConfig watchdog_* fields, panel 1.4.75 sends
// them); all three are pointers so "not sent" (an old panel, or
// never configured) falls back to the defaults below, and a change
// takes effect on the next 60 s pull — the agent never restarts
// for a tuning change. Out-of-range values are clamped to the
// panel UI ranges, so a bad value can neither switch the watchdog
// off by stealth (0%) nor make it hair-trigger.
//
// The 10-minute cooldown and the "3 restarts in an hour, then stop
// and alert" rule are fixed in this version and never
// panel-configurable. The stop alert rides the traffic health block
// (trafficHealth.watchdog_alert) to the panel, which sends the
// Telegram — the agent never talks to Telegram directly.
const (
	// Defaults when the panel sends nothing.
	defaultWatchdogThresholdPercent = 35
	defaultWatchdogConsecutive      = 3

	// Fixed safety rails (not panel-configurable this version).
	watchdogCooldown           = 10 * time.Minute
	watchdogStopWindow         = time.Hour
	watchdogMaxRestartsPerHour = 3

	// Clamps for panel-sent values (the panel 1.4.75 UI ranges).
	watchdogMinThresholdPercent = 10
	watchdogMaxThresholdPercent = 90
	watchdogMinConsecutive      = 1
	watchdogMaxConsecutive      = 10
)

// watchdogSettings is the effective tuning the watchdog runs with.
type watchdogSettings struct {
	Enabled          bool
	ThresholdPercent int
	Consecutive      int
}

// defaultWatchdogSettings is the tuning when the panel sends
// nothing: on, 35% of total memory, 3 consecutive samples.
func defaultWatchdogSettings() watchdogSettings {
	return watchdogSettings{
		Enabled:          true,
		ThresholdPercent: defaultWatchdogThresholdPercent,
		Consecutive:      defaultWatchdogConsecutive,
	}
}

// effectiveWatchdogSettings resolves the panel-sent tuning in nc to
// the values the watchdog runs with. A nil doc (or nil fields, i.e.
// an old panel) falls back to the defaults; explicit values are
// clamped to the panel UI ranges.
func effectiveWatchdogSettings(nc *nodeConfig) watchdogSettings {
	s := defaultWatchdogSettings()
	if nc == nil {
		return s
	}
	if nc.WatchdogEnabled != nil {
		s.Enabled = *nc.WatchdogEnabled
	}
	if nc.WatchdogThresholdPercent != nil {
		s.ThresholdPercent = clampInt(*nc.WatchdogThresholdPercent, watchdogMinThresholdPercent, watchdogMaxThresholdPercent)
	}
	if nc.WatchdogConsecutive != nil {
		s.Consecutive = clampInt(*nc.WatchdogConsecutive, watchdogMinConsecutive, watchdogMaxConsecutive)
	}
	return s
}

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

// coreWatch is one core's watchdog state.
type coreWatch struct {
	overCount int
	// lastRestart is the last watchdog restart of this core
	// (cooldown); restarts are the watchdog restarts inside the
	// stop window (rolling 1 h).
	lastRestart time.Time
	restarts    []time.Time
	// stoppedLogged remembers that the stop alert was already
	// logged once, so a core stuck over threshold does not log
	// every 60 s while it waits for the window to slide.
	stoppedLogged bool
	// lastMemMB is the last measured RSS (0 when the core is
	// down, unreadable, or the watchdog is switched off).
	lastMemMB float64
	// watchdogRestarts counts watchdog restarts since the agent
	// started (crash/config restarts are the supervisor's own
	// counter, not this one).
	watchdogRestarts int
}

// watchdog watches both cores. All state is guarded by mu; check
// takes the current time so tests can drive the clock.
type watchdog struct {
	mu      sync.Mutex
	enabled bool
	xray    coreWatch
	singbox coreWatch
	// totalMemMB caches /proc/meminfo MemTotal in MiB; 0 means
	// unknown (read failed) and the watchdog stays idle.
	totalMemMB float64
	// readMem / readTotal / restart are injectable for tests.
	readMem   func(pid int) (float64, error)
	readTotal func() (float64, error)
	restart   func(sup *supervisor) error
}

func newWatchdog() *watchdog {
	return &watchdog{
		enabled:   true,
		readMem:   readProcRSSMB,
		readTotal: readTotalMemMB,
		restart:   func(sup *supervisor) error { return sup.Restart() },
	}
}

// check runs one 60 s watchdog cycle for both cores (sbSup may be
// nil: Xray-only node). It never returns an error and never panics
// on a missing core: anything it cannot measure simply does not
// count towards a restart.
func (w *watchdog) check(now time.Time, s watchdogSettings, xraySup, sbSup *supervisor) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.enabled = s.Enabled
	if !s.Enabled {
		// Switched off: the watchdog stops entirely — no memory
		// reads, no restarts, no alerts. Over-counters and the
		// last readings are dropped so re-enabling starts clean;
		// the restart history is kept (the 1 h stop is a safety
		// property of what already happened, not of the switch),
		// so a core that was stopped stays stopped until its
		// window slides even after the switch comes back on.
		w.resetCore(&w.xray)
		w.resetCore(&w.singbox)
		return
	}
	// Total memory, cached after the first successful read.
	if w.totalMemMB <= 0 {
		if total, err := w.readTotal(); err == nil && total > 0 {
			w.totalMemMB = total
		}
	}
	if w.totalMemMB <= 0 {
		// No total to compare against: measure nothing, restart
		// nothing (fail safe — never restart on an unknown
		// threshold).
		return
	}
	thresholdMB := w.totalMemMB * float64(s.ThresholdPercent) / 100
	w.checkCore(now, &w.xray, "xray", xraySup, thresholdMB, s.Consecutive)
	if sbSup != nil {
		w.checkCore(now, &w.singbox, "sing-box", sbSup, thresholdMB, s.Consecutive)
	}
}

// resetCore drops one core's live cycle state (switch-off path).
func (w *watchdog) resetCore(cw *coreWatch) {
	cw.overCount = 0
	cw.lastMemMB = 0
	cw.stoppedLogged = false
}

// checkCore runs one cycle for one core. Caller holds w.mu.
func (w *watchdog) checkCore(now time.Time, cw *coreWatch, name string, sup *supervisor, thresholdMB float64, consecutive int) {
	st := sup.Status()
	if !st.Running || st.PID <= 0 {
		// Core down: nothing to measure, and a dead core must
		// not accumulate over-counts for when it comes back.
		cw.overCount = 0
		cw.lastMemMB = 0
		return
	}
	mem, err := w.readMem(st.PID)
	if err != nil {
		// Unreadable memory: count nothing, restart nothing.
		cw.overCount = 0
		cw.lastMemMB = 0
		return
	}
	cw.lastMemMB = mem
	if mem > thresholdMB {
		cw.overCount++
	} else {
		cw.overCount = 0
	}
	// Prune restart history outside the stop window.
	kept := cw.restarts[:0]
	for _, t := range cw.restarts {
		if now.Sub(t) < watchdogStopWindow {
			kept = append(kept, t)
		}
	}
	cw.restarts = kept
	if cw.overCount < consecutive {
		// Below the consecutive count: a single spike never
		// restarts anything.
		return
	}
	if len(cw.restarts) >= watchdogMaxRestartsPerHour {
		// Stop: no more restarts for this core until the oldest
		// restart ages out of the window. The alert rides the
		// health block to the panel (panel sends the Telegram).
		if !cw.stoppedLogged {
			log.Printf("watchdog: %s restarted %d times in the last hour; auto-restart paused", name, len(cw.restarts))
			cw.stoppedLogged = true
		}
		return
	}
	cw.stoppedLogged = false
	if !cw.lastRestart.IsZero() && now.Sub(cw.lastRestart) < watchdogCooldown {
		// Cooldown: at most one watchdog restart per core per
		// 10 minutes. The counter keeps running, so a core
		// still over threshold restarts again once the cooldown
		// lapses. Log only the tick that first hits the count,
		// not every tick of the cooldown.
		if cw.overCount == consecutive {
			log.Printf("watchdog: %s over threshold but in %s cooldown; restart deferred", name, watchdogCooldown)
		}
		return
	}
	if err := w.restart(sup); err != nil {
		log.Printf("watchdog: restart %s failed: %v", name, err)
		return
	}
	log.Printf("watchdog: %s used %.0fMB (over %.0fMB threshold) %d times in a row; restarted", name, mem, thresholdMB, consecutive)
	cw.lastRestart = now
	cw.restarts = append(cw.restarts, now)
	cw.watchdogRestarts++
	cw.overCount = 0
}

// watchdogSnapshot is the watchdog state for the traffic health
// block: per-core memory and watchdog restart counts, plus the stop
// alert ("" when nothing is stopped).
type watchdogSnapshot struct {
	XrayMemMB       float64
	SingboxMemMB    float64
	XrayRestarts    int
	SingboxRestarts int
	Alert           string
}

// snapshot returns the current watchdog state for the health block.
// now is the same clock check() runs on (time.Now() in production).
// When the watchdog is switched off it reports nothing at all (no
// readings, no counts, no alert).
func (w *watchdog) snapshot(now time.Time) watchdogSnapshot {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.enabled {
		return watchdogSnapshot{}
	}
	snap := watchdogSnapshot{
		XrayMemMB:       w.xray.lastMemMB,
		XrayRestarts:    w.xray.watchdogRestarts,
		SingboxMemMB:    w.singbox.lastMemMB,
		SingboxRestarts: w.singbox.watchdogRestarts,
	}
	var stopped []string
	if w.stoppedLocked(now, &w.xray) {
		stopped = append(stopped, "xray")
	}
	if w.stoppedLocked(now, &w.singbox) {
		stopped = append(stopped, "sing-box")
	}
	if len(stopped) > 0 {
		snap.Alert = fmt.Sprintf("watchdog stopped: %s restarted %d times in the last hour; auto-restart paused until the oldest restart ages out",
			strings.Join(stopped, ", "), watchdogMaxRestartsPerHour)
	}
	return snap
}

// stoppedLocked reports whether a core is currently in the 1 h stop
// (3 restarts inside the window). Caller holds w.mu.
func (w *watchdog) stoppedLocked(now time.Time, cw *coreWatch) bool {
	n := 0
	for _, t := range cw.restarts {
		if now.Sub(t) < watchdogStopWindow {
			n++
		}
	}
	return n >= watchdogMaxRestartsPerHour
}

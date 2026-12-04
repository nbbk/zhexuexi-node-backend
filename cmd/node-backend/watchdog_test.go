package main

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func boolPtr(b bool) *bool { return &b }
func intPtr(i int) *int    { return &i }

// TestEffectiveWatchdogSettings: the panel-sent tuning resolves to
// the defaults when absent, to the sent values when present, and
// out-of-range values clamp to the panel UI ranges (percent 10–90,
// count 1–10). A nil doc (old panel) is all-defaults.
func TestEffectiveWatchdogSettings(t *testing.T) {
	cases := []struct {
		name string
		nc   *nodeConfig
		want watchdogSettings
	}{
		{"nil doc", nil, watchdogSettings{true, 35, 3}},
		{"empty doc", &nodeConfig{}, watchdogSettings{true, 35, 3}},
		{"custom 50/5", &nodeConfig{WatchdogThresholdPercent: intPtr(50), WatchdogConsecutive: intPtr(5)}, watchdogSettings{true, 50, 5}},
		{"switch off", &nodeConfig{WatchdogEnabled: boolPtr(false)}, watchdogSettings{false, 35, 3}},
		{"switch off with custom values", &nodeConfig{WatchdogEnabled: boolPtr(false), WatchdogThresholdPercent: intPtr(50), WatchdogConsecutive: intPtr(5)}, watchdogSettings{false, 50, 5}},
		{"percent clamps low", &nodeConfig{WatchdogThresholdPercent: intPtr(5)}, watchdogSettings{true, 10, 3}},
		{"percent clamps high", &nodeConfig{WatchdogThresholdPercent: intPtr(99)}, watchdogSettings{true, 90, 3}},
		{"count clamps low", &nodeConfig{WatchdogConsecutive: intPtr(0)}, watchdogSettings{true, 35, 1}},
		{"count clamps high", &nodeConfig{WatchdogConsecutive: intPtr(20)}, watchdogSettings{true, 35, 10}},
	}
	for _, c := range cases {
		if got := effectiveWatchdogSettings(c.nc); got != c.want {
			t.Errorf("%s: got %+v, want %+v", c.name, got, c.want)
		}
	}
}

// scriptedWatchdog builds a watchdog whose memory readings come
// from mems (one value per checkCore call) and whose restarts are
// counted, never executed. totalMB is the fake machine size.
func scriptedWatchdog(t *testing.T, totalMB float64, mems []float64) (*watchdog, *int) {
	t.Helper()
	wd := newWatchdog()
	restarts := 0
	wd.restart = func(sup *supervisor) error {
		restarts++
		return nil
	}
	i := 0
	wd.readMem = func(pid int) (float64, error) {
		if i >= len(mems) {
			return mems[len(mems)-1], nil
		}
		v := mems[i]
		i++
		return v, nil
	}
	wd.readTotal = func() (float64, error) { return totalMB, nil }
	return wd, &restarts
}

// runningFakeCore starts a sleep core for watchdog checks.
func runningFakeCore(t *testing.T) *supervisor {
	t.Helper()
	bin := fakeBinary(t, "sleep 300")
	sup := newSupervisor(bin, filepath.Join(t.TempDir(), "xray.json"))
	if err := sup.Start(); err != nil {
		t.Fatalf("supervisor Start: %v", err)
	}
	t.Cleanup(sup.Stop)
	waitFor(t, 5*time.Second, "core to start", sup.IsRunning)
	return sup
}

// TestWatchdogSingleSpike: one over-threshold sample never
// restarts anything, and a below-threshold sample resets the count.
func TestWatchdogSingleSpike(t *testing.T) {
	sup := runningFakeCore(t)
	// Total 1000MB, default threshold 35% = 350MB.
	wd, restarts := scriptedWatchdog(t, 1000, []float64{400, 100, 400, 400, 100})
	now := time.Now()
	for i := 0; i < 5; i++ {
		wd.check(now.Add(time.Duration(i)*time.Minute), defaultWatchdogSettings(), sup, nil)
	}
	if *restarts != 0 {
		t.Fatalf("restarts = %d, want 0 (never 3 in a row)", *restarts)
	}
}

// TestWatchdogThreeConsecutive: 3 consecutive over-threshold
// samples restart the core once and reset the count.
func TestWatchdogThreeConsecutive(t *testing.T) {
	sup := runningFakeCore(t)
	wd, restarts := scriptedWatchdog(t, 1000, []float64{400, 400, 400, 400, 400, 400})
	now := time.Now()
	for i := 0; i < 3; i++ {
		wd.check(now.Add(time.Duration(i)*time.Minute), defaultWatchdogSettings(), sup, nil)
	}
	if *restarts != 1 {
		t.Fatalf("restarts = %d, want 1 after 3 consecutive overs", *restarts)
	}
	// The next 3 overs are a new streak, but the 10-minute
	// cooldown (restart was 2 minutes ago) holds the second one.
	for i := 3; i < 6; i++ {
		wd.check(now.Add(time.Duration(i)*time.Minute), defaultWatchdogSettings(), sup, nil)
	}
	if *restarts != 1 {
		t.Fatalf("restarts = %d, want 1 (cooldown must hold the second)", *restarts)
	}
}

// TestWatchdogCooldown: after a restart, the core restarts again
// only once the 10-minute cooldown has lapsed.
func TestWatchdogCooldown(t *testing.T) {
	sup := runningFakeCore(t)
	wd, restarts := scriptedWatchdog(t, 1000, []float64{400, 400, 400, 400, 400, 400, 400, 400, 400})
	now := time.Now()
	for i := 0; i < 3; i++ {
		wd.check(now.Add(time.Duration(i)*time.Minute), defaultWatchdogSettings(), sup, nil)
	}
	if *restarts != 1 {
		t.Fatalf("restarts = %d, want 1", *restarts)
	}
	// 3 more overs at +9 minutes: still inside the cooldown.
	for i := 3; i < 6; i++ {
		wd.check(now.Add(time.Duration(i+6)*time.Minute), defaultWatchdogSettings(), sup, nil)
	}
	if *restarts != 1 {
		t.Fatalf("restarts = %d, want 1 (inside 10m cooldown)", *restarts)
	}
	// 3 more overs at +13 minutes: cooldown lapsed (last restart
	// was at +2), so the still-over-threshold core restarts again
	// on the first check of the streak (the counter kept running
	// through the cooldown).
	for i := 6; i < 9; i++ {
		wd.check(now.Add(time.Duration(i+7)*time.Minute), defaultWatchdogSettings(), sup, nil)
	}
	if *restarts != 2 {
		t.Fatalf("restarts = %d, want 2 (cooldown lapsed)", *restarts)
	}
}

// TestWatchdogStopsAfterThreeInAnHour: 3 restarts inside one hour
// stop the watchdog for that core (4th trigger: no restart, alert
// set); once the oldest restart ages out of the window, restarts
// resume — and the window refills to 3, so the alert stays set
// while the core is still sick; it clears only when the core drops
// below threshold and the oldest restart ages out.
func TestWatchdogStopsAfterThreeInAnHour(t *testing.T) {
	sup := runningFakeCore(t)
	mems := make([]float64, 18)
	for i := 0; i < 15; i++ {
		mems[i] = 400
	}
	for i := 15; i < 18; i++ {
		mems[i] = 100
	}
	wd, restarts := scriptedWatchdog(t, 1000, mems)
	now := time.Now()
	// Restarts at +2, +13 and +24 minutes (3 overs each, 10-minute
	// cooldown between them).
	minute := 0
	for r := 0; r < 3; r++ {
		for i := 0; i < 3; i++ {
			wd.check(now.Add(time.Duration(minute)*time.Minute), defaultWatchdogSettings(), sup, nil)
			minute++
		}
		// Step past the cooldown before the next streak.
		minute += 8
	}
	if *restarts != 3 {
		t.Fatalf("restarts = %d, want 3", *restarts)
	}
	// 4th streak at +33..35 minutes: inside the hour, must stop.
	for i := 0; i < 3; i++ {
		wd.check(now.Add(time.Duration(minute)*time.Minute), defaultWatchdogSettings(), sup, nil)
		minute++
	}
	if *restarts != 3 {
		t.Fatalf("restarts = %d, want 3 (stopped after 3 in an hour)", *restarts)
	}
	if got := wd.snapshot(now.Add(time.Duration(minute) * time.Minute)).Alert; got == "" {
		t.Fatalf("alert empty, want a stop alert after 3 restarts in an hour")
	}
	// Slide past the first restart (+63 minutes): the window holds
	// only 2 restarts, so the next over-threshold check restarts
	// again — and refills the window to 3, so the alert stays set
	// while the core is still sick.
	for i := 0; i < 3; i++ {
		wd.check(now.Add(time.Duration(63+i)*time.Minute), defaultWatchdogSettings(), sup, nil)
	}
	if *restarts != 4 {
		t.Fatalf("restarts = %d, want 4 (window slid past the oldest)", *restarts)
	}
	if got := wd.snapshot(now.Add(66 * time.Minute)).Alert; got == "" {
		t.Fatalf("alert empty at +66m, want it still set (window refilled: restarts at +13, +24, +63)")
	}
	// The core drops below threshold at +73..75: no new restart,
	// and the +13 restart ages out of the window, so the alert
	// clears and no 5th restart happens.
	for i := 0; i < 3; i++ {
		wd.check(now.Add(time.Duration(73+i)*time.Minute), defaultWatchdogSettings(), sup, nil)
	}
	if *restarts != 4 {
		t.Fatalf("restarts = %d, want 4 (no restart once below threshold)", *restarts)
	}
	if got := wd.snapshot(now.Add(76 * time.Minute)).Alert; got != "" {
		t.Fatalf("alert = %q, want empty once the oldest restart ages out", got)
	}
}

// TestWatchdogSwitchOff: with watchdog_enabled=false the watchdog
// stops entirely — no memory reads, no restarts, no alert — even
// when memory is over threshold; switching it back on resumes
// normal operation with the same values.
func TestWatchdogSwitchOff(t *testing.T) {
	sup := runningFakeCore(t)
	wd, restarts := scriptedWatchdog(t, 1000, []float64{400, 400, 400, 400, 400, 400})
	now := time.Now()
	off := watchdogSettings{Enabled: false, ThresholdPercent: 35, Consecutive: 3}
	for i := 0; i < 3; i++ {
		wd.check(now.Add(time.Duration(i)*time.Minute), off, sup, nil)
	}
	if *restarts != 0 {
		t.Fatalf("restarts = %d, want 0 while switched off", *restarts)
	}
	snap := wd.snapshot(now.Add(3 * time.Minute))
	if snap.Alert != "" || snap.XrayMemMB != 0 || snap.XrayRestarts != 0 {
		t.Fatalf("snapshot while off = %+v, want all zero/empty", snap)
	}
	// Switch back on with the same values: 3 consecutive overs
	// restart again.
	for i := 0; i < 3; i++ {
		wd.check(now.Add(time.Duration(3+i)*time.Minute), defaultWatchdogSettings(), sup, nil)
	}
	if *restarts != 1 {
		t.Fatalf("restarts = %d, want 1 after switching back on", *restarts)
	}
}

// TestWatchdogCustomSettings: a panel-sent 50% / 5 consecutive
// runs on the sent values, not the defaults (400MB over the 35%
// default but under the 50% custom threshold never restarts).
func TestWatchdogCustomSettings(t *testing.T) {
	sup := runningFakeCore(t)
	wd, restarts := scriptedWatchdog(t, 1000, []float64{400, 400, 400, 400, 400, 600, 600, 600, 600, 600})
	now := time.Now()
	custom := watchdogSettings{Enabled: true, ThresholdPercent: 50, Consecutive: 5}
	for i := 0; i < 5; i++ {
		wd.check(now.Add(time.Duration(i)*time.Minute), custom, sup, nil)
	}
	if *restarts != 0 {
		t.Fatalf("restarts = %d, want 0 (400MB < 50%% of 1000MB)", *restarts)
	}
	for i := 5; i < 10; i++ {
		wd.check(now.Add(time.Duration(i)*time.Minute), custom, sup, nil)
	}
	if *restarts != 1 {
		t.Fatalf("restarts = %d, want 1 (5 consecutive overs at 600MB)", *restarts)
	}
}

// TestWatchdogCoreDown: a stopped core is never restarted by the
// watchdog and never accumulates over-counts.
func TestWatchdogCoreDown(t *testing.T) {
	bin := fakeBinary(t, "sleep 300")
	sup := newSupervisor(bin, filepath.Join(t.TempDir(), "xray.json"))
	// Never started: not running.
	wd, restarts := scriptedWatchdog(t, 1000, []float64{400, 400, 400})
	now := time.Now()
	for i := 0; i < 3; i++ {
		wd.check(now.Add(time.Duration(i)*time.Minute), defaultWatchdogSettings(), sup, nil)
	}
	if *restarts != 0 {
		t.Fatalf("restarts = %d, want 0 (core not running)", *restarts)
	}
}

// TestWatchdogUnknownTotal: when total memory cannot be read, the
// watchdog stays idle — never restart on an unknown threshold.
func TestWatchdogUnknownTotal(t *testing.T) {
	sup := runningFakeCore(t)
	wd := newWatchdog()
	restarts := 0
	wd.restart = func(sup *supervisor) error { restarts++; return nil }
	wd.readMem = func(pid int) (float64, error) { return 900, nil }
	wd.readTotal = func() (float64, error) { return 0, errors.New("no meminfo") }
	now := time.Now()
	for i := 0; i < 3; i++ {
		wd.check(now.Add(time.Duration(i)*time.Minute), defaultWatchdogSettings(), sup, nil)
	}
	if restarts != 0 {
		t.Fatalf("restarts = %d, want 0 (unknown total memory)", restarts)
	}
}

// TestWatchdogAtThreshold: memory exactly at the threshold does
// not count as over (strictly greater).
func TestWatchdogAtThreshold(t *testing.T) {
	sup := runningFakeCore(t)
	wd, restarts := scriptedWatchdog(t, 1000, []float64{350, 350, 350})
	now := time.Now()
	for i := 0; i < 3; i++ {
		wd.check(now.Add(time.Duration(i)*time.Minute), defaultWatchdogSettings(), sup, nil)
	}
	if *restarts != 0 {
		t.Fatalf("restarts = %d, want 0 (350MB is not over 35%% of 1000MB)", *restarts)
	}
}

// TestApplierWatchdogSettings: the applier records the effective
// tuning from each pulled config (defaults when the panel sends
// nothing), and apply() records it even when the render fails.
func TestApplierWatchdogSettings(t *testing.T) {
	dir := t.TempDir()
	cfg := &Config{
		PanelURL: "http://example.com:11111", NodeID: 1,
		XrayPath: "/usr/local/bin/xray", XrayConfigPath: filepath.Join(dir, "xray.json"),
		APIPort: 10085, SpoolPath: filepath.Join(dir, "spool.json"),
	}
	sup := newSupervisor(cfg.XrayPath, cfg.XrayConfigPath)
	ap := newConfigApplier(cfg, sup, nil)
	if got := ap.watchdogSettings(); got != (watchdogSettings{true, 35, 3}) {
		t.Fatalf("initial settings = %+v, want defaults", got)
	}
	ap.applyWatchdogSettings(&nodeConfig{WatchdogThresholdPercent: intPtr(50), WatchdogConsecutive: intPtr(5)})
	if got := ap.watchdogSettings(); got != (watchdogSettings{true, 50, 5}) {
		t.Fatalf("after custom doc = %+v, want {true 50 5}", got)
	}
	ap.applyWatchdogSettings(&nodeConfig{WatchdogEnabled: boolPtr(false)})
	if got := ap.watchdogSettings(); got != (watchdogSettings{false, 35, 3}) {
		t.Fatalf("after switch-off doc = %+v, want {false 35 3}", got)
	}
	ap.applyWatchdogSettings(&nodeConfig{})
	if got := ap.watchdogSettings(); got != (watchdogSettings{true, 35, 3}) {
		t.Fatalf("after empty doc = %+v, want defaults back", got)
	}
	// apply() records the tuning before the render: even a doc
	// that fails to render leaves the new tuning in place.
	doc := testRealityDoc()
	doc.WatchdogThresholdPercent = intPtr(60)
	_ = ap.apply(doc)
	if got := ap.watchdogSettings(); got.ThresholdPercent != 60 {
		t.Fatalf("after apply() = %+v, want threshold 60", got)
	}
}

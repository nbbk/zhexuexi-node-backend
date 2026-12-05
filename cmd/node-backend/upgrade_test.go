package main

// Tests for the panel-driven self-upgrade (panel 1.4.53, agent
// 0.1.14): version comparison, pending reconciliation, download +
// SHA verification, binary swap, the full upgrade flow against
// fake binaries, backoff/cooldown, post-restart verification and
// rollback, and pending survival across a 304 pull.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// fakeBinaryScript returns a shell script that behaves like a
// node-backend binary for the version subcommand.
func fakeBinaryScript(version string) string {
	return "#!/bin/sh\nif [ \"$1\" = \"version\" ]; then echo \"node-backend " + version + "\"; exit 0; fi\nexit 0\n"
}

// writeFakeBinary writes a fake node-backend binary printing
// version and returns its path.
func writeFakeBinary(t *testing.T, dir, name, version string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(fakeBinaryScript(version)), 0o755); err != nil {
		t.Fatalf("write fake binary: %v", err)
	}
	return p
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// newTestUpgrader builds an upgrader against a temp state dir and
// fake binary, with a restart recorder and a controllable clock.
func newTestUpgrader(t *testing.T, stateDir, binPath string, now time.Time) (*selfUpgrader, *int, *time.Time) {
	t.Helper()
	restarts := 0
	clock := now
	ug := newSelfUpgrader(stateDir, func() {})
	ug.binaryPath = binPath
	ug.restart = func() error { restarts++; return nil }
	ug.now = func() time.Time { return clock }
	return ug, &restarts, &clock
}

func TestCompareAgentVersions0114(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"0.1.14", "0.1.13", 1},
		{"0.1.13", "0.1.14", -1},
		// Numeric segments: "0.1.9" < "0.1.13" (a plain string
		// comparison gets this backwards).
		{"0.1.9", "0.1.13", -1},
		{"0.1.13", "0.1.9", 1},
		{"v0.1.14", "0.1.14", 0},
		{"0.1.14", "0.1.14", 0},
		{"1.4.53", "1.4.53", 0},
		{"0.2.0", "0.1.14", 1},
		// Missing segments count as 0.
		{"1.0", "1.0.0", 0},
		{"1.0.1", "1.0", 1},
		// Pre-release suffix is cut at "-" (panel semantics).
		{"0.1.14-rc1", "0.1.14", 0},
	}
	for _, c := range cases {
		if got := compareAgentVersions(c.a, c.b); got != c.want {
			t.Errorf("compareAgentVersions(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestReconcilePendingUpgrade0114(t *testing.T) {
	assets := func() map[string]configAgentAsset {
		return map[string]configAgentAsset{"amd64": {URL: "https://example.invalid/a", SHA256: "ab"}}
	}
	// New target sets the pending record.
	st := &State{}
	reconcilePendingUpgrade(st, &configAgentUpgrade{TargetVersion: "0.1.14", Assets: assets()})
	if st.PendingTargetVersion != "0.1.14" || st.PendingAssets["amd64"].URL != "https://example.invalid/a" {
		t.Errorf("new target: state = %+v", st)
	}
	// Same target keeps attempts/backoff, refreshes assets.
	st.PendingAttempts = 2
	st.PendingNextRetryUnix = 12345
	reconcilePendingUpgrade(st, &configAgentUpgrade{TargetVersion: "0.1.14", Assets: map[string]configAgentAsset{"amd64": {URL: "https://example.invalid/b", SHA256: "cd"}}})
	if st.PendingAttempts != 2 || st.PendingNextRetryUnix != 12345 {
		t.Errorf("same target must keep attempts/backoff: %+v", st)
	}
	if st.PendingAssets["amd64"].URL != "https://example.invalid/b" {
		t.Errorf("same target must refresh assets: %+v", st)
	}
	// Changed target resets attempts/backoff/cooldown.
	st.FailedVersion = "0.1.14"
	st.FailedAt = time.Now().UTC().Format(time.RFC3339)
	reconcilePendingUpgrade(st, &configAgentUpgrade{TargetVersion: "0.1.15", Assets: assets()})
	if st.PendingTargetVersion != "0.1.15" || st.PendingAttempts != 0 || st.PendingNextRetryUnix != 0 || st.FailedVersion != "" || st.FailedAt != "" {
		t.Errorf("changed target must reset attempts/backoff/cooldown: %+v", st)
	}
	// Cleared target (nil) drops pending and failed records.
	st.PendingTargetVersion = "0.1.15"
	st.FailedVersion = "0.1.15"
	reconcilePendingUpgrade(st, nil)
	if st.PendingTargetVersion != "" || st.FailedVersion != "" || st.PendingAssets != nil {
		t.Errorf("cleared target must drop pending and failed: %+v", st)
	}
	// Cleared target (empty string) is the same.
	st.PendingTargetVersion = "0.1.15"
	reconcilePendingUpgrade(st, &configAgentUpgrade{TargetVersion: "  "})
	if st.PendingTargetVersion != "" {
		t.Errorf("empty target must clear pending: %+v", st)
	}
}

func TestDownloadAndVerify0114(t *testing.T) {
	body := []byte(fakeBinaryScript("0.1.14"))
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch r.URL.Path {
		case "/good":
			w.Write(body)
		case "/bad":
			w.Write([]byte("not the binary"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	ug := newSelfUpgrader(t.TempDir(), func() {})
	dir := t.TempDir()
	// Good SHA: temp file returned, contents match.
	tmp, err := ug.downloadAndVerify(srv.URL+"/good", sha256Hex(body), dir)
	if err != nil {
		t.Fatalf("downloadAndVerify good: %v", err)
	}
	got, err := os.ReadFile(tmp)
	if err != nil || string(got) != string(body) {
		t.Fatalf("downloaded file = %q err=%v, want script body", got, err)
	}
	// Bad SHA: error, temp file removed, binary untouched.
	if _, err := ug.downloadAndVerify(srv.URL+"/good", sha256Hex([]byte("other")), dir); err == nil {
		t.Errorf("downloadAndVerify bad SHA succeeded, want error")
	}
	if _, err := ug.downloadAndVerify(srv.URL+"/bad", sha256Hex(body), dir); err == nil {
		t.Errorf("downloadAndVerify wrong body succeeded, want error")
	}
	// 404: error.
	if _, err := ug.downloadAndVerify(srv.URL+"/nope", sha256Hex(body), dir); err == nil {
		t.Errorf("downloadAndVerify 404 succeeded, want error")
	}
	// Malformed expected SHA: error without hitting the server.
	before := hits.Load()
	if _, err := ug.downloadAndVerify(srv.URL+"/good", "xyz", dir); err == nil {
		t.Errorf("downloadAndVerify malformed SHA succeeded, want error")
	}
	if hits.Load() != before {
		t.Errorf("malformed SHA hit the server %d times, want 0 new hits", hits.Load()-before)
	}
	// No temp files left behind.
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if e.Name() != filepath.Base(tmp) {
			t.Errorf("leftover temp file %s in %s", e.Name(), dir)
		}
	}
}

func TestSwapBinary0114(t *testing.T) {
	dir := t.TempDir()
	binPath := writeFakeBinary(t, dir, "node-backend", "0.1.13")
	ug := newSelfUpgrader(t.TempDir(), func() {})
	ug.binaryPath = binPath

	// Swap in a verified 0.1.14 binary.
	newBin := writeFakeBinary(t, dir, "new-0.1.14", "0.1.14")
	if err := ug.swapBinary(newBin, "0.1.14"); err != nil {
		t.Fatalf("swapBinary: %v", err)
	}
	if v, err := execBinaryVersion(binPath); err != nil || v != "0.1.14" {
		t.Errorf("after swap binary reports %q err=%v, want 0.1.14", v, err)
	}
	if v, err := execBinaryVersion(binPath + ".bak"); err != nil || v != "0.1.13" {
		t.Errorf(".bak reports %q err=%v, want 0.1.13", v, err)
	}
	// A binary reporting the wrong version is rejected and the
	// current binary is restored.
	wrongBin := writeFakeBinary(t, dir, "new-0.1.15", "0.1.15")
	if err := ug.swapBinary(wrongBin, "0.1.14"); err == nil {
		t.Errorf("swapBinary with version mismatch succeeded, want error")
	}
	if v, err := execBinaryVersion(binPath); err != nil || v != "0.1.14" {
		t.Errorf("after failed swap binary reports %q err=%v, want 0.1.14 (restored)", v, err)
	}
}

func TestCheckCycleUpgradeFlow0114(t *testing.T) {
	now := time.Date(2026, 11, 29, 23, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	binDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	stateDir := filepath.Join(dir, "state")
	binPath := writeFakeBinary(t, binDir, "node-backend", "0.1.15")

	// The "Release" serving the 0.1.17 fake binary. The target is
	// 0.1.17 (newer than this test binary's compiled 0.1.16), so
	// the upgrade path runs; the post-restart verification branch
	// (Version == target) is covered by
	// TestCheckCycleVerifyAndRollback0114 instead.
	newBody := []byte(fakeBinaryScript("0.1.17"))
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Write(newBody)
	}))
	defer srv.Close()

	st := &State{
		PendingTargetVersion: "0.1.17",
		PendingAssets:        map[string]configAgentAsset{runtime.GOARCH: {URL: srv.URL + "/node-backend-amd64", SHA256: sha256Hex(newBody)}},
	}
	if err := saveState(stateDir, st); err != nil {
		t.Fatalf("saveState: %v", err)
	}
	ug, restarts, _ := newTestUpgrader(t, stateDir, binPath, now)

	// Cycle 1: upgrade runs (download + swap + restart requested).
	if err := ug.checkCycle(true); err != nil {
		t.Fatalf("checkCycle #1: %v", err)
	}
	if *restarts != 1 {
		t.Errorf("restarts = %d, want 1", *restarts)
	}
	if hits.Load() != 1 {
		t.Errorf("download hits = %d, want 1", hits.Load())
	}
	if v, err := execBinaryVersion(binPath); err != nil || v != "0.1.17" {
		t.Errorf("binary reports %q err=%v, want 0.1.17", v, err)
	}
	if v, err := execBinaryVersion(binPath + ".bak"); err != nil || v != "0.1.15" {
		t.Errorf(".bak reports %q err=%v, want 0.1.15", v, err)
	}
	st, err := loadState(stateDir)
	if err != nil {
		t.Fatalf("loadState: %v", err)
	}
	if st.PendingTargetVersion != "0.1.17" || st.PendingPreviousVersion != "0.1.15" {
		t.Errorf("pending after swap: %+v", st)
	}
	// Cycle 2 (the restart did not take effect — this process is
	// still the old image): the on-disk binary is already the
	// target, so no re-download, just another restart request.
	if err := ug.checkCycle(true); err != nil {
		t.Fatalf("checkCycle #2: %v", err)
	}
	if *restarts != 2 {
		t.Errorf("restarts = %d after retry, want 2", *restarts)
	}
	if hits.Load() != 1 {
		t.Errorf("download hits = %d after retry, want 1 (no re-download)", hits.Load())
	}
}

func TestCheckCycleSHAMismatchBackoff0114(t *testing.T) {
	now := time.Date(2026, 11, 29, 23, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	binDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	stateDir := filepath.Join(dir, "state")
	binPath := writeFakeBinary(t, binDir, "node-backend", "0.1.15")

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Write([]byte("tampered binary"))
	}))
	defer srv.Close()

	st := &State{
		PendingTargetVersion: "0.1.17",
		PendingAssets:        map[string]configAgentAsset{runtime.GOARCH: {URL: srv.URL, SHA256: sha256Hex([]byte(fakeBinaryScript("0.1.17")))}},
	}
	if err := saveState(stateDir, st); err != nil {
		t.Fatalf("saveState: %v", err)
	}
	ug, restarts, _ := newTestUpgrader(t, stateDir, binPath, now)

	// SHA mismatch: error, binary untouched, attempt recorded with
	// a ~10 min backoff, no restart.
	if err := ug.checkCycle(true); err == nil {
		t.Errorf("checkCycle with SHA mismatch succeeded, want error")
	}
	if *restarts != 0 {
		t.Errorf("restarts = %d, want 0", *restarts)
	}
	if v, err := execBinaryVersion(binPath); err != nil || v != "0.1.15" {
		t.Errorf("binary reports %q err=%v, want 0.1.15 (unchanged)", v, err)
	}
	st, err := loadState(stateDir)
	if err != nil {
		t.Fatalf("loadState: %v", err)
	}
	if st.PendingTargetVersion != "0.1.17" || st.PendingAttempts != 1 {
		t.Errorf("pending after failure: %+v", st)
	}
	if want := now.Add(10 * time.Minute).Unix(); st.PendingNextRetryUnix != want {
		t.Errorf("next retry = %d, want %d (10 min backoff)", st.PendingNextRetryUnix, want)
	}
	// Immediate retry is skipped by the backoff (no new download).
	hitsBefore := hits.Load()
	if err := ug.checkCycle(true); err != nil {
		t.Errorf("checkCycle in backoff returned error: %v", err)
	}
	if hits.Load() != hitsBefore {
		t.Errorf("backoff cycle hit the server, want no download")
	}
}

func TestCheckCycleDowngrade0114(t *testing.T) {
	now := time.Date(2026, 11, 29, 23, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")
	binPath := writeFakeBinary(t, dir, "node-backend", "0.1.13")
	st := &State{
		PendingTargetVersion: "0.1.13", // older than current 0.1.16
		PendingAssets:        map[string]configAgentAsset{runtime.GOARCH: {URL: "https://example.invalid/x", SHA256: "ab"}},
	}
	if err := saveState(stateDir, st); err != nil {
		t.Fatalf("saveState: %v", err)
	}
	ug, restarts, _ := newTestUpgrader(t, stateDir, binPath, now)
	if err := ug.checkCycle(true); err != nil {
		t.Fatalf("checkCycle downgrade: %v", err)
	}
	if *restarts != 0 {
		t.Errorf("restarts = %d, want 0 (no downgrade)", *restarts)
	}
	st, err := loadState(stateDir)
	if err != nil {
		t.Fatalf("loadState: %v", err)
	}
	if st.PendingTargetVersion != "" {
		t.Errorf("downgrade target not dropped: %+v", st)
	}
}

func TestCheckCycleCooldown0114(t *testing.T) {
	now := time.Date(2026, 11, 29, 23, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")
	binPath := writeFakeBinary(t, dir, "node-backend", "0.1.13")
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Write([]byte("x"))
	}))
	defer srv.Close()
	st := &State{
		PendingTargetVersion: "0.1.17",
		PendingAssets:        map[string]configAgentAsset{runtime.GOARCH: {URL: srv.URL, SHA256: sha256Hex([]byte("x"))}},
		FailedVersion:        "0.1.17",
		FailedAt:             now.Add(-time.Hour).UTC().Format(time.RFC3339), // failed 1 h ago
	}
	if err := saveState(stateDir, st); err != nil {
		t.Fatalf("saveState: %v", err)
	}
	ug, restarts, _ := newTestUpgrader(t, stateDir, binPath, now)
	if err := ug.checkCycle(true); err != nil {
		t.Fatalf("checkCycle cooldown: %v", err)
	}
	if hits.Load() != 0 || *restarts != 0 {
		t.Errorf("cooldown cycle downloaded (%d hits) or restarted (%d), want neither", hits.Load(), *restarts)
	}
}

func TestCheckCycleVerifyAndRollback0114(t *testing.T) {
	now := time.Date(2026, 11, 29, 23, 0, 0, 0, time.UTC)
	// Success path: new binary 0.1.16, one good cycle clears pending.
	t.Run("verify", func(t *testing.T) {
		dir := t.TempDir()
		stateDir := filepath.Join(dir, "state")
		binPath := writeFakeBinary(t, dir, "node-backend", "0.1.16")
		st := &State{PendingTargetVersion: "0.1.16", PendingPreviousVersion: "0.1.15"}
		if err := saveState(stateDir, st); err != nil {
			t.Fatalf("saveState: %v", err)
		}
		ug, restarts, _ := newTestUpgrader(t, stateDir, binPath, now)
		if err := ug.checkCycle(true); err != nil {
			t.Fatalf("checkCycle verify: %v", err)
		}
		if *restarts != 0 {
			t.Errorf("restarts = %d, want 0", *restarts)
		}
		st, err := loadState(stateDir)
		if err != nil {
			t.Fatalf("loadState: %v", err)
		}
		if st.PendingTargetVersion != "" {
			t.Errorf("pending not cleared: %+v", st)
		}
	})
	// Rollback path: 180 s of failed cycles after the restart
	// restores the .bak binary and records the failure.
	t.Run("rollback", func(t *testing.T) {
		dir := t.TempDir()
		stateDir := filepath.Join(dir, "state")
		binPath := writeFakeBinary(t, dir, "node-backend", "0.1.16")
		writeFakeBinary(t, dir, "node-backend.bak", "0.1.15")
		st := &State{PendingTargetVersion: "0.1.16", PendingPreviousVersion: "0.1.15"}
		if err := saveState(stateDir, st); err != nil {
			t.Fatalf("saveState: %v", err)
		}
		ug, restarts, clock := newTestUpgrader(t, stateDir, binPath, now)
		// First failed cycle starts the clock, no rollback yet.
		if err := ug.checkCycle(false); err != nil {
			t.Fatalf("checkCycle #1: %v", err)
		}
		if *restarts != 0 {
			t.Errorf("restarts = %d after first failed cycle, want 0", *restarts)
		}
		st, err := loadState(stateDir)
		if err != nil {
			t.Fatalf("loadState: %v", err)
		}
		if st.PendingSinceUnix != now.Unix() {
			t.Errorf("pending_since = %d, want %d", st.PendingSinceUnix, now.Unix())
		}
		// 200 s later, still failing: rollback fires.
		*clock = now.Add(200 * time.Second)
		if err := ug.checkCycle(false); err != nil {
			t.Fatalf("checkCycle #2: %v", err)
		}
		if *restarts != 1 {
			t.Errorf("restarts = %d, want 1 (rollback restart)", *restarts)
		}
		if v, err := execBinaryVersion(binPath); err != nil || v != "0.1.15" {
			t.Errorf("after rollback binary reports %q err=%v, want 0.1.15", v, err)
		}
		st, err = loadState(stateDir)
		if err != nil {
			t.Fatalf("loadState: %v", err)
		}
		if st.PendingTargetVersion != "" || st.FailedVersion != "0.1.16" || st.FailedAt == "" {
			t.Errorf("state after rollback: %+v", st)
		}
		// The rolled-back version does not retry the failed
		// target within the 24 h cooldown.
		if err := ug.checkCycle(true); err != nil {
			t.Fatalf("checkCycle after rollback: %v", err)
		}
		if *restarts != 1 {
			t.Errorf("restarts = %d after cooldown check, want 1", *restarts)
		}
	})
}

// TestDefaultRestartSelf016: the 0.1.16 restart mechanism (goal-9
// item ③ fix). Under systemd the agent exits with code 42 and
// systemd's Restart=on-failure restarts the unit into the swapped
// binary — no detached systemctl child (the 0.1.14/0.1.15 failure:
// the child stayed in the service cgroup and was killed when
// systemd stopped the service, so the restart never ran).
func TestRunningUnderSystemd016(t *testing.T) {
	t.Setenv("INVOCATION_ID", "test-invocation-id")
	if !runningUnderSystemd() {
		t.Errorf("runningUnderSystemd with INVOCATION_ID set = false, want true")
	}
	t.Setenv("INVOCATION_ID", "")
	if runningUnderSystemd() {
		t.Errorf("runningUnderSystemd with INVOCATION_ID unset = true, want false")
	}
}

func TestDefaultRestartSelfExits42016(t *testing.T) {
	oldExit := osExit
	defer func() { osExit = oldExit }()
	var gotCode int
	calls := 0
	osExit = func(code int) { gotCode = code; calls++ }
	t.Setenv("INVOCATION_ID", "test-invocation-id")

	stopped := 0
	restart := defaultRestartSelf(func() { stopped++ })
	if err := restart(); err != nil {
		t.Fatalf("defaultRestartSelf under systemd: %v", err)
	}
	if stopped != 1 {
		t.Errorf("stopCores called %d times, want 1", stopped)
	}
	if calls != 1 || gotCode != upgradeRestartExitCode {
		t.Errorf("osExit called %d times with code %d, want 1 call with %d", calls, gotCode, upgradeRestartExitCode)
	}
}

func TestDefaultRestartSelfNoSystemd016(t *testing.T) {
	oldExit := osExit
	defer func() { osExit = oldExit }()
	osExit = func(code int) {
		t.Errorf("osExit(%d) called outside systemd, want no exit (error return instead)", code)
	}
	t.Setenv("INVOCATION_ID", "")
	// No systemctl on PATH: the detached fallback cannot start
	// and must return an error instead of exiting.
	dir := t.TempDir()
	t.Setenv("PATH", dir)

	stopped := 0
	restart := defaultRestartSelf(func() { stopped++ })
	if err := restart(); err == nil || !strings.Contains(err.Error(), "systemctl restart") {
		t.Errorf("defaultRestartSelf without systemd = %v, want systemctl start error", err)
	}
	if stopped != 1 {
		t.Errorf("stopCores called %d times, want 1", stopped)
	}
}

// TestPullOncePreservesPending0114: a 200 carrying agent_upgrade
// sets the pending record; a later 304 leaves state.json
// byte-identical (the pending record survives); a later 200 with
// the target cleared drops it.
func TestPullOncePreservesPending0114(t *testing.T) {
	etag := `"v7"`
	var phase atomic.Int32 // 0 = with target, 1 = target cleared
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		nc := nodeConfig{OK: true, NodeID: 1, ConfigVersion: 7, ETag: etag}
		if phase.Load() == 0 {
			nc.AgentUpgrade = &configAgentUpgrade{
				TargetVersion: "0.1.14",
				Assets:        map[string]configAgentAsset{"amd64": {URL: "https://example.invalid/a", SHA256: "ab"}},
			}
		}
		_ = json.NewEncoder(w).Encode(nc)
	}))
	defer srv.Close()

	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")
	certPEM, keyPEM := genSelfSignedCert(t, "node-1")
	cfg := writeTestCertFiles(t, dir, certPEM, keyPEM)
	cfg.PanelURL = srv.URL
	client, err := newHTTPClient(cfg, nil)
	if err != nil {
		t.Fatalf("newHTTPClient: %v", err)
	}

	// Pull #1 (200 with target): pending is set.
	if _, err := pullOnce(client, cfg, stateDir); err != nil {
		t.Fatalf("pullOnce #1: %v", err)
	}
	st, err := loadState(stateDir)
	if err != nil {
		t.Fatalf("loadState: %v", err)
	}
	if st.PendingTargetVersion != "0.1.14" || st.PendingAssets["amd64"].URL != "https://example.invalid/a" {
		t.Errorf("pending after 200: %+v", st)
	}
	// Pull #2 (304): state.json byte-identical, pending survives.
	before, _ := os.ReadFile(filepath.Join(stateDir, "state.json"))
	if _, err := pullOnce(client, cfg, stateDir); err != nil {
		t.Fatalf("pullOnce #2: %v", err)
	}
	after, _ := os.ReadFile(filepath.Join(stateDir, "state.json"))
	if string(before) != string(after) {
		t.Errorf("304 pull changed state.json")
	}
	// Pull #3 (200, new etag, target cleared): pending drops.
	etag = `"v8"`
	phase.Store(1)
	if _, err := pullOnce(client, cfg, stateDir); err != nil {
		t.Fatalf("pullOnce #3: %v", err)
	}
	st, err = loadState(stateDir)
	if err != nil {
		t.Fatalf("loadState: %v", err)
	}
	if st.PendingTargetVersion != "" || st.PendingAssets != nil {
		t.Errorf("pending after target cleared: %+v", st)
	}
}

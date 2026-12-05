package main

// Self-upgrade (panel 1.4.53, agent 0.1.14).
//
// The panel carries one global target agent version. The agent
// learns it through the config document it already pulls every
// 60 s (configAgentUpgrade in client.go) — no new timers, no new
// polling, no GitHub API calls from the agent. The download URL
// and expected SHA-256 come from the panel, which verified both
// .sha256 files when the target was set.
//
// One check per pull cycle, after the pull and the traffic report:
//   - no pending target: nothing to do;
//   - target <= current: only upgrade, never downgrade;
//   - target > current: download the binary for this arch, verify
//     its SHA-256 (mismatch = stop, old binary untouched), swap it
//     in (old binary kept as .bak), verify the new file prints
//     "node-backend <target>", then restart into it: under systemd
//     the agent exits with code 42 and systemd's Restart=
//     on-failure restarts the unit (see defaultRestartSelf for
//     why no detached systemctl child is used anymore).
//   - after the restart the new process must complete one
//     successful pull + cores-running cycle within 180 s (3 pull
//     cycles), otherwise it rolls back to the .bak binary.
//   - failures back off (10 min, doubling, capped at 6 h) and a
//     failed version cools down for 24 h; changing the target on
//     the panel lifts the cooldown.
//
// Interruption: download, SHA verification and the file swap do
// not touch the running cores. Only the restart interrupts the
// proxy, for about 10–30 s (the same class of interruption as
// today's manual binary swap). At most one 60 s traffic window
// can be lost (the in-memory window not yet reported).

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	// maxDownloadBytes caps one agent binary download (100 MB; the
	// real binaries are ~10–20 MB).
	maxDownloadBytes = 100 << 20
	// upgradeBackoffBase / upgradeBackoffMax bound the retry delay
	// after a failed attempt (10 min, doubling, 6 h cap).
	upgradeBackoffBase = 10 * time.Minute
	upgradeBackoffMax  = 6 * time.Hour
	// upgradeCooldown is how long a failed version is not retried
	// (lifted by changing the target on the panel).
	upgradeCooldown = 24 * time.Hour
	// verifyWindow is how long the new binary has after a restart
	// to complete one successful pull + cores-running cycle before
	// it is rolled back to the .bak binary.
	verifyWindow = 180 * time.Second
	// downloadTimeout bounds one binary download.
	downloadTimeout = 120 * time.Second
)

// selfUpgrader performs the panel-driven self-upgrade. The fields
// after stopCores are injectable seams: production defaults come
// from newSelfUpgrader, tests override them (fake binary, fake
// restart, fixed clock).
type selfUpgrader struct {
	stateDir  string
	stopCores func()
	// binaryPath is the running binary (os.Executable()).
	binaryPath string
	// client downloads the new binary. It must be a plain client:
	// never the mTLS client (newHTTPClient would present the panel
	// client certificate to GitHub).
	client *http.Client
	// restart restarts the agent service into the swapped binary
	// (production: systemctl restart + exit 0).
	restart func() error
	// runVersion runs "<path> version" and returns the version
	// string ("node-backend <v>" -> "v").
	runVersion func(path string) (string, error)
	now        func() time.Time
}

// newSelfUpgrader builds an upgrader with production defaults.
func newSelfUpgrader(stateDir string, stopCores func()) *selfUpgrader {
	bin, err := os.Executable()
	if err != nil || bin == "" {
		// install-node-backend.sh installs here; only a fallback
		// for the (near-impossible) os.Executable failure.
		bin = "/usr/local/bin/node-backend"
	}
	return &selfUpgrader{
		stateDir:   stateDir,
		stopCores:  stopCores,
		binaryPath: bin,
		client:     &http.Client{Timeout: downloadTimeout},
		restart:    defaultRestartSelf(stopCores),
		runVersion: execBinaryVersion,
		now:        time.Now,
	}
}

// defaultRestartSelf restarts the node-backend systemd service
// into the swapped binary.
//
// Mechanism (agent 0.1.16, goal-9): exit with a distinctive
// non-zero code and let systemd restart the unit. The unit is
// Restart=on-failure (RestartSec 10s), so any non-zero exit
// restarts it — including on nodes whose unit file predates this
// version, because the restart contract lives in the exit code,
// not in a unit-file change. No detached systemctl child is
// needed, and none would survive anyway: a child spawned with
// setsid stays in the service cgroup and is killed when systemd
// stops the service, which is exactly the 0.1.14/0.1.15 failure
// (the restart never ran, the service stayed dead, exit 0 meant
// "do not restart").
//
// Why not the two alternatives:
//   - unit Restart=always: it would restart the agent after a
//     clean exit 0 too, so a node the panel deleted (which exits
//     0 on purpose and must stay down) would come back on its
//     own. It also would not reach the existing fleet at all:
//     the unit file is only written by install-node-backend.sh
//     at install time, and a self-upgrade never re-runs it.
//   - systemd-run to escape the cgroup: it works, but adds a
//     transient unit and a race between the transient restart
//     and the service stop, for no benefit — systemd already
//     restarts the unit on a non-zero exit.
//
// Exit code 42 is chosen to be distinguishable from a crash
// (exit 1) in the journal. The unit also lists it in
// RestartForceExitStatus for fresh installs, so the contract is
// explicit even if Restart= is ever changed. A deleted node
// still exits 0 and stays down (run.go actionDeleted).
//
// When the agent is not running under systemd (manual run, a
// container without systemd), the exit-code path would just kill
// the process, so it falls back to the old detached systemctl
// restart; if that cannot even start, the error is returned and
// the agent keeps running the old image (the upgrade records a
// failure with backoff, same as before).
const upgradeRestartExitCode = 42

// osExit is os.Exit, overrideable in tests.
var osExit = os.Exit

// runningUnderSystemd reports whether this process runs as a
// systemd service. systemd sets INVOCATION_ID for every service
// process; a manual run or a non-systemd container never has it.
func runningUnderSystemd() bool {
	return os.Getenv("INVOCATION_ID") != ""
}

func defaultRestartSelf(stopCores func()) func() error {
	return func() error {
		if stopCores != nil {
			stopCores()
		}
		if runningUnderSystemd() {
			log.Printf("self-upgrade: exiting with code %d so systemd restarts the service into the new binary", upgradeRestartExitCode)
			osExit(upgradeRestartExitCode)
			return nil
		}
		cmd := exec.Command("systemctl", "restart", "node-backend.service")
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		if err := cmd.Start(); err != nil {
			return fmt.Errorf("systemctl restart node-backend.service: %w", err)
		}
		osExit(0)
		return nil
	}
}

// execBinaryVersion runs "<path> version" and returns the version
// string. The version subcommand prints "node-backend <version>".
func execBinaryVersion(path string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, path, "version").Output()
	if err != nil {
		return "", fmt.Errorf("run %s version: %w", path, err)
	}
	s := strings.TrimSpace(string(out))
	v, ok := strings.CutPrefix(s, "node-backend ")
	if !ok {
		return "", fmt.Errorf("unexpected version output %q", s)
	}
	return strings.TrimSpace(v), nil
}

// reconcilePendingUpgrade applies the panel's current upgrade
// instruction to the persisted pending state. Called on every 200
// pull, before the state is saved. A new or changed target replaces
// the pending record and resets attempts, backoff and cooldown (a
// target change lifts the cooldown). A cleared target (nil or
// empty) drops the pending record and the failed-version record —
// clearing is an explicit admin action, and re-setting the same
// version later is a fresh instruction. An unchanged target keeps
// attempts/backoff and refreshes the asset map.
func reconcilePendingUpgrade(st *State, up *configAgentUpgrade) {
	var target string
	if up != nil {
		target = strings.TrimSpace(up.TargetVersion)
	}
	if target == "" {
		st.PendingTargetVersion = ""
		st.PendingAssets = nil
		st.PendingAttempts = 0
		st.PendingNextRetryUnix = 0
		st.PendingPreviousVersion = ""
		st.PendingSinceUnix = 0
		st.FailedVersion = ""
		st.FailedAt = ""
		return
	}
	if target == st.PendingTargetVersion {
		if len(up.Assets) > 0 {
			st.PendingAssets = up.Assets
		}
		return
	}
	st.PendingTargetVersion = target
	st.PendingAssets = up.Assets
	st.PendingAttempts = 0
	st.PendingNextRetryUnix = 0
	st.PendingPreviousVersion = ""
	st.PendingSinceUnix = 0
	st.FailedVersion = ""
	st.FailedAt = ""
}

// checkCycle is the once-per-pull-cycle upgrade check. cycleOK
// reports whether this cycle's pull (+ apply / core ensure)
// succeeded. A check error is logged by the caller and retried
// next cycle; it never stops the pull loop.
func (u *selfUpgrader) checkCycle(cycleOK bool) error {
	st, err := loadState(u.stateDir)
	if err != nil {
		return err
	}
	target := strings.TrimSpace(st.PendingTargetVersion)
	if target == "" {
		return nil
	}
	// Already on the target: this is the post-restart verification
	// window. One successful cycle clears the pending record;
	// 180 s without one rolls back to the .bak binary.
	if compareAgentVersions(Version, target) == 0 {
		if cycleOK {
			u.clearPending(st)
			if err := saveState(u.stateDir, st); err != nil {
				return err
			}
			log.Printf("self-upgrade verified: agent now %s (target %s)", Version, target)
			return nil
		}
		if st.PendingSinceUnix == 0 {
			st.PendingSinceUnix = u.now().Unix()
			return saveState(u.stateDir, st)
		}
		if u.now().Unix()-st.PendingSinceUnix > int64(verifyWindow/time.Second) {
			return u.rollback(st)
		}
		return nil
	}
	// Only upgrade, never downgrade.
	if compareAgentVersions(target, Version) < 0 {
		u.clearPending(st)
		if err := saveState(u.stateDir, st); err != nil {
			return err
		}
		log.Printf("self-upgrade: target %s is older than current %s, dropping it (no downgrade)", target, Version)
		return nil
	}
	// Cooldown after a failed version (24 h).
	if st.FailedVersion == target && st.FailedAt != "" {
		if t, err := time.Parse(time.RFC3339, st.FailedAt); err == nil && u.now().Sub(t) < upgradeCooldown {
			return nil
		}
	}
	// Backoff between attempts.
	if st.PendingNextRetryUnix > 0 && u.now().Unix() < st.PendingNextRetryUnix {
		return nil
	}
	return u.attemptUpgrade(st, target)
}

// clearPending drops the pending upgrade record (keeps the
// failed-version record: clearing pending after a successful
// verification must not resurrect a cooldown, and a downgrade
// drop keeps the record for the admin to see).
func (u *selfUpgrader) clearPending(st *State) {
	st.PendingTargetVersion = ""
	st.PendingAssets = nil
	st.PendingAttempts = 0
	st.PendingNextRetryUnix = 0
	st.PendingPreviousVersion = ""
	st.PendingSinceUnix = 0
}

// attemptUpgrade downloads, verifies and swaps in the target
// binary, then restarts into it.
func (u *selfUpgrader) attemptUpgrade(st *State, target string) error {
	asset, ok := st.PendingAssets[runtime.GOARCH]
	if !ok || asset.URL == "" || asset.SHA256 == "" {
		return u.recordFailure(st, target, fmt.Sprintf("no download asset for arch %s", runtime.GOARCH))
	}
	// If the file on disk is already the target (a previous attempt
	// swapped it but the restart failed), skip download+swap and
	// go straight to restarting.
	curVer, _ := u.runVersion(u.binaryPath)
	if curVer == target {
		log.Printf("self-upgrade: binary on disk is already %s, restarting", target)
		return u.restartAfterSwap(st, target, st.PendingPreviousVersion)
	}
	tmpPath, err := u.downloadAndVerify(asset.URL, asset.SHA256, filepath.Dir(u.binaryPath))
	if err != nil {
		return u.recordFailure(st, target, fmt.Sprintf("download/verify: %v", err))
	}
	if err := u.swapBinary(tmpPath, target); err != nil {
		_ = os.Remove(tmpPath)
		return u.recordFailure(st, target, fmt.Sprintf("swap binary: %v", err))
	}
	return u.restartAfterSwap(st, target, curVer)
}

// restartAfterSwap persists the pending record (so the new process
// can verify itself / roll back) and restarts the service. On a
// restart failure the new binary stays on disk, the process keeps
// running the old image, and the failure is recorded with backoff;
// the next attempt sees the on-disk binary is already the target
// and retries the restart directly.
func (u *selfUpgrader) restartAfterSwap(st *State, target, prevVer string) error {
	st.PendingPreviousVersion = prevVer
	st.PendingSinceUnix = 0
	st.PendingAttempts = 0
	st.PendingNextRetryUnix = 0
	if err := saveState(u.stateDir, st); err != nil {
		return fmt.Errorf("save pending upgrade state: %w", err)
	}
	log.Printf("self-upgrade: restarting into %s (previous %s)", target, prevVer)
	if err := u.restart(); err != nil {
		return u.recordFailure(st, target, fmt.Sprintf("restart: %v", err))
	}
	// restart() normally exits the process and never returns.
	return nil
}

// downloadAndVerify streams the binary to a temp file next to the
// destination (same filesystem, so the swap is an atomic rename),
// hashing as it downloads. A SHA mismatch deletes the temp file
// and leaves the running binary untouched.
func (u *selfUpgrader) downloadAndVerify(url, wantSHA, dir string) (string, error) {
	wantSHA = strings.ToLower(strings.TrimSpace(wantSHA))
	if len(wantSHA) != 64 {
		return "", fmt.Errorf("bad expected sha256 %q (want 64 hex chars)", wantSHA)
	}
	for _, c := range wantSHA {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return "", fmt.Errorf("bad expected sha256 %q (not hex)", wantSHA)
		}
	}
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return "", fmt.Errorf("build download request: %w", err)
	}
	resp, err := u.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("GET %s: %w", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download returned status %d", resp.StatusCode)
	}
	f, err := os.CreateTemp(dir, ".node-backend-upgrade-*")
	if err != nil {
		return "", fmt.Errorf("create temp file: %w", err)
	}
	tmpPath := f.Name()
	h := sha256.New()
	n, err := io.Copy(f, io.TeeReader(io.LimitReader(resp.Body, maxDownloadBytes+1), h))
	if err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("download body: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("close temp file: %w", err)
	}
	if n > maxDownloadBytes {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("download exceeds %d bytes", maxDownloadBytes)
	}
	got := hex.EncodeToString(h.Sum(nil))
	if got != wantSHA {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("sha256 mismatch: got %s want %s", got, wantSHA)
	}
	return tmpPath, nil
}

// swapBinary renames the running binary to .bak and the verified
// temp file into its place (rename, never a truncating write —
// overwriting a running executable reports "text file busy").
// It then verifies the new file prints the target version; any
// failure restores the .bak binary.
func (u *selfUpgrader) swapBinary(tmpPath, target string) error {
	bakPath := u.binaryPath + ".bak"
	if err := os.Rename(u.binaryPath, bakPath); err != nil {
		return fmt.Errorf("rename current binary to .bak: %w", err)
	}
	restore := func() { _ = os.Rename(bakPath, u.binaryPath) }
	if err := os.Rename(tmpPath, u.binaryPath); err != nil {
		restore()
		return fmt.Errorf("rename new binary into place: %w", err)
	}
	if err := os.Chmod(u.binaryPath, 0o755); err != nil {
		restore()
		return fmt.Errorf("chmod new binary: %w", err)
	}
	ver, err := u.runVersion(u.binaryPath)
	if err != nil {
		restore()
		return fmt.Errorf("verify new binary: %w", err)
	}
	if ver != target {
		restore()
		return fmt.Errorf("new binary reports version %q, want %q", ver, target)
	}
	return nil
}

// rollback swaps the .bak binary back in, records the target as
// failed (24 h cooldown), and restarts. If there is no .bak to
// roll back to, it stays on the new binary and lets the admin
// intervene; the failure is still recorded.
func (u *selfUpgrader) rollback(st *State) error {
	target := st.PendingTargetVersion
	bakPath := u.binaryPath + ".bak"
	prevVer := st.PendingPreviousVersion
	log.Printf("self-upgrade: target %s did not verify within %s, rolling back to .bak", target, verifyWindow)
	// Record the failure first, so a rollback that never comes
	// back still does not retry the same target for 24 h.
	st.FailedVersion = target
	st.FailedAt = u.now().UTC().Format(time.RFC3339)
	u.clearPending(st)
	if _, err := os.Stat(bakPath); err != nil {
		log.Printf("self-upgrade rollback: no .bak at %s, staying on %s (admin intervention needed)", bakPath, Version)
		return saveState(u.stateDir, st)
	}
	badPath := u.binaryPath + ".bad"
	if err := os.Rename(u.binaryPath, badPath); err != nil {
		return fmt.Errorf("rollback: move current binary aside: %w", err)
	}
	if err := os.Rename(bakPath, u.binaryPath); err != nil {
		_ = os.Rename(badPath, u.binaryPath)
		return fmt.Errorf("rollback: restore .bak: %w", err)
	}
	ver, err := u.runVersion(u.binaryPath)
	if err != nil || (prevVer != "" && ver != prevVer) {
		_ = os.Rename(u.binaryPath, bakPath)
		_ = os.Rename(badPath, u.binaryPath)
		return fmt.Errorf("rollback: restored binary reports %q (want %q): %v", ver, prevVer, err)
	}
	_ = os.Remove(badPath)
	if err := saveState(u.stateDir, st); err != nil {
		return fmt.Errorf("rollback: save state: %w", err)
	}
	log.Printf("self-upgrade: rolled back to %s, restarting", ver)
	if err := u.restart(); err != nil {
		return fmt.Errorf("rollback restart: %w", err)
	}
	return nil
}

// recordFailure bumps the attempt counter, sets the next retry
// (10 min, doubling, 6 h cap), persists the state and returns the
// failure as an error for the caller to log. The pending target is
// kept: the next attempt retries after the backoff.
func (u *selfUpgrader) recordFailure(st *State, target, reason string) error {
	st.PendingAttempts++
	delay := upgradeBackoffBase << (st.PendingAttempts - 1)
	if delay > upgradeBackoffMax {
		delay = upgradeBackoffMax
	}
	st.PendingNextRetryUnix = u.now().Add(delay).Unix()
	log.Printf("self-upgrade to %s failed (attempt %d): %s; next retry in %s", target, st.PendingAttempts, reason, delay)
	if err := saveState(u.stateDir, st); err != nil {
		return fmt.Errorf("save upgrade failure state: %w", err)
	}
	return fmt.Errorf("self-upgrade to %s failed: %s", target, reason)
}

// compareAgentVersions compares two version strings the same way
// the panel does (handlers2.go isNewerVersion / parseVersionNums):
// strip a leading "v", split on ".", compare segment by segment
// numerically (missing segments count as 0). "0.1.9" < "0.1.13"
// (a plain string comparison gets this backwards). Returns -1, 0
// or 1.
func compareAgentVersions(a, b string) int {
	an, aok := parseVersionNums(a)
	bn, bok := parseVersionNums(b)
	if !aok || !bok {
		// Mirror the panel fallback: unparseable versions compare
		// by plain inequality (never equal unless identical).
		if a == b {
			return 0
		}
		if a < b {
			return -1
		}
		return 1
	}
	n := len(an)
	if len(bn) > n {
		n = len(bn)
	}
	for i := 0; i < n; i++ {
		var x, y int
		if i < len(an) {
			x = an[i]
		}
		if i < len(bn) {
			y = bn[i]
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	return 0
}

// parseVersionNums splits "v1.2.3" (or "1.2.3-rc1", cut at "-" /
// "+") into numeric segments. Copied semantics from the panel
// (handlers2.go parseVersionNums) so both sides agree.
func parseVersionNums(v string) ([]int, bool) {
	v = strings.TrimSpace(v)
	v = strings.TrimPrefix(v, "v")
	if v == "" {
		return nil, false
	}
	parts := strings.Split(v, ".")
	nums := make([]int, 0, len(parts))
	for _, p := range parts {
		if i := strings.IndexAny(p, "-+"); i >= 0 {
			p = p[:i]
		}
		n, err := strconv.Atoi(p)
		if err != nil {
			return nil, false
		}
		nums = append(nums, n)
	}
	return nums, true
}

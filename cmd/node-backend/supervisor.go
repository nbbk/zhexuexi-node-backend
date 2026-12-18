package main

import (
	"fmt"
	"log"
	"os/exec"
	"sync"
	"syscall"
	"time"
)

// supervisor launches one core child process, watches it, and restarts
// it when it dies (build plan §6.2). Crash-loop guard: if the process
// exits within quickExitWindow more than maxQuickExits times in a row,
// the supervisor backs off for backoffDelay and logs the last error
// instead of spinning.
//
// One supervisor watches one core: Xray ("xray", `xray run -c ...`)
// and sing-box ("sing-box", `sing-box run -c ...`, slice 5) each get
// their own instance. The supervisor never exits on its own: only
// Stop ends the watch loop. All methods are safe for concurrent use.
type supervisor struct {
	name       string // "xray" or "sing-box", used in logs and errors
	binaryPath string
	configPath string
	argv       []string // args after the binary; "run -c <config>" for both cores

	// Crash-loop tuning; production defaults in newSupervisor, tests
	// override them with small values.
	quickExitWindow time.Duration
	maxQuickExits   int
	backoffDelay    time.Duration

	mu       sync.Mutex
	cmd      *exec.Cmd
	running  bool
	stopping bool
	// logBuf keeps the core's last 200 error lines (0.1.15, goal-9
	// item ⑥): startLocked tees stdout/stderr through a writer
	// that feeds it, and GET /logs + the traffic report read it.
	logBuf *ringLog
	// connAgg + connParser collect connection sources from
	// sing-box INFO lines (0.1.20, see connections.go). Only the
	// sing-box supervisor has them; Xray collection reads the
	// access-log file instead. They live across core restarts so
	// a restart inside a report window loses nothing already
	// paired; half-pairs are reset on each start.
	connAgg    *connAggregator
	connParser *singboxConnParser
	// auditHits observes sing-box to-line targets for audit
	// hits (0.1.22, see audithits.go). The config applier owns
	// the collector and wires it here; nil (no applier, tests)
	// means no hit observation and no blocked-ERROR suppression.
	auditHits *auditHitCollector
	// watching reports whether a watch loop is alive. Start() must
	// not spawn a second watch loop while one is alive (e.g. while
	// it is backing off after quick exits): the live loop owns
	// restarts, and a second loop would start a second core. Start()
	// after Stop() is not supported: the supervisor is single-use
	// once stopped (runAgent never restarts one).
	watching    bool
	startedAt   time.Time
	pid         int
	restarts    int
	quickExits  int
	lastErr     string
	watchDone   chan struct{} // closed by watch() when the loop exits
	restartDone chan struct{} // closed when a Restart() bounce completes
}

// newSupervisor builds an Xray supervisor with production tuning:
// exit within 10s counts as a quick exit; 3 quick exits in a row
// trigger a 60s backoff.
func newSupervisor(xrayPath, configPath string) *supervisor {
	return newCoreSupervisor("xray", xrayPath, configPath, "run", "-c", configPath)
}

// newCoreSupervisor builds a supervisor for one named core (slice 5):
// the child is launched as <binaryPath> <argv...>. Xray and sing-box
// both take "run -c <config>".
func newCoreSupervisor(name, binaryPath, configPath string, argv ...string) *supervisor {
	s := &supervisor{
		name:            name,
		binaryPath:      binaryPath,
		configPath:      configPath,
		argv:            argv,
		quickExitWindow: 10 * time.Second,
		maxQuickExits:   3,
		backoffDelay:    60 * time.Second,
		logBuf:          newRingLog(),
	}
	if name == "sing-box" {
		s.connAgg = newConnAggregator()
		s.connParser = newSingboxConnParser()
	}
	return s
}

// drainConnections returns the sing-box connection sources
// collected since the last drain (0.1.20). Non-sing-box
// supervisors return nil.
func (s *supervisor) drainConnections() []rawConnection {
	if s == nil || s.connAgg == nil {
		return nil
	}
	return s.connAgg.drain()
}

// Start launches the core once and starts the watch loop. A second call is
// a no-op (use Restart to bounce a running process), as is a call
// while a watch loop is already alive: the live loop owns restarts,
// including after a crash and during backoff.
func (s *supervisor) Start() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.running || s.watching {
		// A live watch loop restarts the child itself; if it was
		// stopped, un-stop it so the loop brings the child back.
		s.stopping = false
		return nil
	}
	s.stopping = false
	if err := s.startLocked(); err != nil {
		return err
	}
	s.watching = true
	s.watchDone = make(chan struct{})
	go s.watch()
	return nil
}

// startLocked launches the child; caller holds s.mu. It records the
// start time and pid and resets the quick-exit counter on a clean start.
// The child runs in its own process group so a stop/restart kills the
// whole tree (a shell wrapper's children included), never leaving an
// orphaned grandchild behind holding the log pipe.
func (s *supervisor) startLocked() error {
	cmd := exec.Command(s.binaryPath, s.argv...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	// Tee stdout/stderr to the agent log and to this core's error
	// ring buffer (0.1.15, goal-9 item ⑥); only error-level lines
	// are kept, access logs never enter the buffer. Sing-box
	// (0.1.20) additionally suppresses INFO forwarding and feeds
	// INFO lines to the connection parser; half-pairs from the
	// previous process are dropped first.
	w := newCoreLogWriter(log.Writer(), s.logBuf)
	if s.connParser != nil {
		s.connParser.reset()
		w.suppressInfo = true
		agg, parser := s.connAgg, s.connParser
		hits := s.auditHits
		w.onLine = func(line string) {
			if hits != nil && hits.hasRules() {
				if ev, ok := parseSingboxConnLine(line); ok && !ev.from {
					hits.observe(ev.identity, true, ev.target, time.Now())
				}
			}
			if rc, ok := parser.feed(line); ok {
				agg.add(rc)
			}
		}
		if hits != nil {
			// A blocked connection's ERROR line names the hit
			// domain; suppress it so the domain never reaches
			// the journal or health.logs (0.1.22).
			w.suppressLine = func(line string) bool {
				return isSingboxBlockedErrorLine(line, hits)
			}
		}
	}
	cmd.Stdout = w
	cmd.Stderr = w
	if err := cmd.Start(); err != nil {
		s.lastErr = err.Error()
		return fmt.Errorf("start %s %s: %w", s.name, s.binaryPath, err)
	}
	s.cmd = cmd
	s.pid = cmd.Process.Pid
	s.startedAt = time.Now()
	s.running = true
	return nil
}

// watch waits for the child to exit and restarts it unless Stop was
// called. It runs until the supervisor is stopped.
func (s *supervisor) watch() {
	defer close(s.watchDone)
	defer func() {
		s.mu.Lock()
		s.watching = false
		s.mu.Unlock()
	}()
	for {
		s.mu.Lock()
		cmd := s.cmd
		s.mu.Unlock()
		if cmd == nil {
			return
		}
		err := cmd.Wait()
		s.mu.Lock()
		uptime := time.Since(s.startedAt)
		s.running = false
		s.cmd = nil
		if s.stopping {
			s.mu.Unlock()
			return
		}
		if err != nil {
			s.lastErr = err.Error()
		} else {
			s.lastErr = s.name + " exited (code 0)"
		}
		log.Printf("%s exited after %s: %v; restarting", s.name, uptime.Round(time.Second), err)
		if uptime < s.quickExitWindow {
			s.quickExits++
		} else {
			s.quickExits = 0
		}
		if s.quickExits > s.maxQuickExits {
			log.Printf("%s crashed %d times within %s; backing off %s",
				s.name, s.quickExits, s.quickExitWindow, s.backoffDelay)
			s.quickExits = 0
			s.mu.Unlock()
			time.Sleep(s.backoffDelay)
			s.mu.Lock()
			if s.stopping {
				s.mu.Unlock()
				return
			}
		}
		if err := s.startLocked(); err != nil {
			log.Printf("%s restart failed: %v; retrying in %s", s.name, err, s.backoffDelay)
			s.mu.Unlock()
			time.Sleep(s.backoffDelay)
			s.mu.Lock()
			if s.stopping {
				s.mu.Unlock()
				return
			}
			continue
		}
		s.restarts++
		done := s.restartDone
		s.restartDone = nil // each bounce closes its own channel once
		s.mu.Unlock()
		if done != nil {
			close(done)
		}
	}
}

// signalGroup sends sig to the child's process group (negative pid);
// it falls back to the single process when the group is gone.
func signalGroup(pid int, sig syscall.Signal) {
	if pid <= 0 {
		return
	}
	if err := syscall.Kill(-pid, sig); err != nil {
		_ = syscall.Kill(pid, sig)
	}
}

// Restart bounces the running core (config change path): the child is
// killed and the watch loop brings it back. It returns an error when
// nothing is running.
func (s *supervisor) Restart() error {
	s.mu.Lock()
	if !s.running || s.cmd == nil || s.cmd.Process == nil {
		s.mu.Unlock()
		return fmt.Errorf("%s is not running", s.name)
	}
	s.restartDone = make(chan struct{})
	done := s.restartDone
	pid := s.pid
	s.mu.Unlock()
	signalGroup(pid, syscall.SIGTERM)
	select {
	case <-done:
		return nil
	case <-time.After(10 * time.Second):
		return fmt.Errorf("%s did not come back within 10s after restart", s.name)
	}
}

// Stop ends the watch loop and kills the child (SIGTERM, then SIGKILL
// after 5s). It is safe to call on a stopped supervisor. Only the watch
// loop calls cmd.Wait, so Stop waits on watchDone instead.
func (s *supervisor) Stop() {
	s.mu.Lock()
	if s.stopping {
		s.mu.Unlock()
		return
	}
	s.stopping = true
	var p *exec.Cmd
	var done chan struct{}
	pid := s.pid
	if s.cmd != nil {
		p = s.cmd
	}
	done = s.watchDone
	s.mu.Unlock()
	if p == nil || p.Process == nil {
		return
	}
	signalGroup(pid, syscall.SIGTERM)
	if done != nil {
		select {
		case <-done:
			return
		case <-time.After(5 * time.Second):
		}
	}
	signalGroup(pid, syscall.SIGKILL)
	if done != nil {
		select {
		case <-done:
		case <-time.After(5 * time.Second):
		}
	}
}

// Status is a snapshot for /health and logs.
type supervisorStatus struct {
	Running   bool
	PID       int
	UptimeSec int64
	Restarts  int
	LastErr   string
}

// Status returns the current supervisor snapshot.
func (s *supervisor) Status() supervisorStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := supervisorStatus{
		Running:  s.running,
		PID:      s.pid,
		Restarts: s.restarts,
		LastErr:  s.lastErr,
	}
	if s.running {
		st.UptimeSec = int64(time.Since(s.startedAt).Seconds())
	}
	return st
}

// IsRunning reports whether the child is up right now.
func (s *supervisor) IsRunning() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.running
}

// LogLines returns the core's last n buffered error lines, oldest
// first (0.1.15, goal-9 item ⑥). n <= 0 returns all buffered lines.
func (s *supervisor) LogLines(n int) []string {
	if s.logBuf == nil {
		return []string{}
	}
	return s.logBuf.Lines(n)
}

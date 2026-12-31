package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/josegonzalez/tidepool/internal/clock"
)

// Where sshd keeps its pid, and the folder its privilege separation
// needs on Debian and its derivatives, which a container's /run lacks
// when nothing made it.
const (
	SSHDPIDFile    = "/run/sshd.pid"
	sshdPrivsepDir = "/run/sshd"
)

// In the agent's state folder: the log sshd writes when the agent starts
// it (-E), as a container has no syslog, and the marker the sshd step
// writes once sshd trusts the SSH CA and was reloaded or started, which
// tells a restarted agent it may start sshd before the control server
// answers.
const (
	sshdLogName    = "sshd.log"
	sshdConfigured = "sshd-configured"
	// sshdUntoldName is there while an sshd runs that the sshd step
	// couldn't tell to read its settings, so the agent goes on trying.
	sshdUntoldName = "sshd-untold"
	// maxSSHDLog is how large sshd's log grows before the supervisor
	// empties it; sshd appends, so it goes on writing at the new end.
	maxSSHDLog = 1 << 20
	// sshdLogTail is how much of the log's end a failure reports.
	sshdLogTail = 2 << 10
)

// sshdPIDFiles are where a running sshd's pid is looked for: the one the
// agent starts sshd with first.
var sshdPIDFiles = []string{SSHDPIDFile, "/var/run/sshd.pid"}

// serviceManagers are the PID 1s (/proc/1/comm) that own sshd, each with
// the files of which one must also exist, when any: systemd (sd_booted),
// OpenRC's own init, an init (sysvinit, busybox's) with OpenRC or with
// sshd's init script, runit, s6 (s6-overlay too) and supervisord. Files
// alone prove nothing, as a container's /run outlives its processes and
// images touch OpenRC's softlevel; any other PID 1, as tini, docker-init,
// dumb-init, catatonit or the agent itself, leaves sshd to the agent.
var serviceManagers = map[string][]string{
	"systemd":     {"/run/systemd/system"},
	"openrc-init": nil,
	"init":        {"/run/openrc/softlevel", "/etc/init.d/ssh", "/etc/init.d/sshd"},
	"runit":       nil,
	"s6-svscan":   nil,
	"supervisord": nil,
}

const (
	// sshdCheckEvery is how often the supervisor checks that sshd still
	// runs.
	sshdCheckEvery = 5 * time.Second
	// sshdStartWait bounds the wait, after starting sshd, for its pid
	// file to name it, polled every sshdStartPoll: sshd writes it once
	// it listens, so an sshd that can't bind never does.
	sshdStartWait = 10 * time.Second
	sshdStartPoll = 100 * time.Millisecond
	// sshdInstallTimeout bounds installing sshd, apart from the sshd
	// step's own limit: a package manager killed halfway leaves its
	// database broken for every retry.
	sshdInstallTimeout = 10 * time.Minute
)

// aptOptions make apt wait for another package manager's lock rather
// than fail at once.
var aptOptions = []string{"-o", "DPkg::Lock::Timeout=60"}

// packageManagers are the package managers the agent installs a
// package with, as sshd when a container's image has none (§7.3.5) or
// the owner's login shell (§7.9.2), in the order it looks for them,
// each with the commands it runs for the package. apt first finishes
// what an earlier, interrupted install left unconfigured.
var packageManagers = []struct {
	name string
	cmds func(pkg string) [][]string
}{
	{"apk", func(pkg string) [][]string { return [][]string{{"apk", "add", "--no-cache", pkg}} }},
	{"apt-get", func(pkg string) [][]string {
		return [][]string{
			{"env", "DEBIAN_FRONTEND=noninteractive", "dpkg", "--configure", "-a"},
			append(append([]string{"env", "DEBIAN_FRONTEND=noninteractive", "apt-get"}, aptOptions...), "update"),
			append(append([]string{"env", "DEBIAN_FRONTEND=noninteractive", "apt-get"}, aptOptions...),
				"install", "-y", "--no-install-recommends", pkg),
		}
	}},
	{"dnf", func(pkg string) [][]string { return [][]string{{"dnf", "install", "-y", pkg}} }},
	{"microdnf", func(pkg string) [][]string { return [][]string{{"microdnf", "install", "-y", pkg}} }},
	{"yum", func(pkg string) [][]string { return [][]string{{"yum", "install", "-y", pkg}} }},
	{"zypper", func(pkg string) [][]string { return [][]string{{"zypper", "--non-interactive", "install", pkg}} }},
}

// errNoPackageManager means the machine has none of packageManagers, and
// errStillMissing that a package manager installed the package without
// what it should provide.
var (
	errNoPackageManager = errors.New("the agent found no package manager it knows (apk, apt-get, dnf, microdnf, yum or zypper)")
	errStillMissing     = errors.New("still no")
)

// dpkgLockWait bounds how long an install waits for dpkg's lock, which
// another package manager, such as apt's daily run or cloud-init at
// boot, may hold: dpkg itself doesn't wait, as apt-get does with its
// DPkg::Lock::Timeout. dpkgLockPoll is how often it tries again.
const (
	dpkgLockWait = 60 * time.Second
	dpkgLockPoll = 2 * time.Second
)

// dpkgLockRE finds dpkg's report that another process holds its lock.
var dpkgLockRE = regexp.MustCompile(`(?i)\block(ed)?\b`)

// isDpkg reports whether a package manager's command runs dpkg.
func isDpkg(c []string) bool {
	return len(c) > 2 && c[0] == "env" && c[2] == "dpkg"
}

// installPackage installs pkg, which provides what, with the first of
// packageManagers the machine has, and names it. installed reports
// whether what is there once the package manager is done.
func (s steps) installPackage(ctx context.Context, what, pkg string, installed func() bool) (string, error) {
	for _, p := range packageManagers {
		if _, err := s.sys.LookPath(p.name); err != nil {
			continue
		}
		out := newTail(maxStepOutput)
		for _, c := range p.cmds(pkg) {
			bin, err := s.sys.LookPath(c[0])
			if err != nil {
				return p.name, fmt.Errorf("installing %s with %s needs %s: %w", what, p.name, c[0], err)
			}
			if err := s.runWaitingForDpkg(ctx, out, bin, c); err != nil {
				return p.name, &outputError{err: fmt.Errorf("installing %s with %s failed: %w", what, p.name, err), output: out.String()}
			}
		}
		if !installed() {
			return p.name, &outputError{err: fmt.Errorf("%s installed %s but there is %w %s", p.name, pkg, errStillMissing, what),
				output: out.String()}
		}
		return p.name, nil
	}
	return "", errNoPackageManager
}

// runWaitingForDpkg runs a package manager's command c, at bin, and when
// it is dpkg and reports its lock held, runs it again every
// dpkgLockPoll for up to dpkgLockWait. out gets the last attempt's
// output, after how long it waited.
func (s steps) runWaitingForDpkg(ctx context.Context, out io.Writer, bin string, c []string) error {
	if !isDpkg(c) {
		return s.sys.Run(ctx, out, bin, c[1:]...)
	}
	clk := s.clock
	if clk == nil {
		clk = clock.New()
	}
	start := clk.Now()
	for tries := 1; ; tries++ {
		attempt := newTail(maxStepOutput)
		err := s.sys.Run(ctx, attempt, bin, c[1:]...)
		if err == nil || !dpkgLockRE.MatchString(attempt.String()) || clk.Since(start) >= dpkgLockWait || ctx.Err() != nil {
			if tries > 1 {
				waited := clk.Since(start)
				_, _ = fmt.Fprintf(out, "waited %ds for dpkg's lock\n", int(waited/time.Second))
			}
			_, _ = io.WriteString(out, attempt.String())
			return err
		}
		t := clk.NewTimer(dpkgLockPoll)
		select {
		case <-ctx.Done():
			t.Stop()
		case <-t.C():
		}
	}
}

// sshdSupervisor runs sshd on a machine where no service manager does,
// as a container whose PID 1 is tini running the agent (§7.3.5). sshd
// is started as a daemon, so it leaves the agent's process: init reaps
// it, and an agent that upgrades or restarts finds it still running by
// its pid file. Once the sshd step has made sshd trust the SSH CA (or
// an earlier agent's step did, as its marker says), the supervisor
// checks every sshdCheckEvery that sshd runs and starts it again when
// it doesn't, waiting longer after each start, as Backoff does, until
// sshd has stayed up for stableAfter.
type sshdSupervisor struct {
	steps   steps
	clock   clock.Clock
	log     *slog.Logger
	backoff Backoff

	// mu keeps the sshd step and the supervisor from both starting sshd
	// or making host keys at once.
	mu sync.Mutex
	// lastStart is when the supervisor or the step last started sshd.
	lastStart time.Time
	// watch says the sshd step ran: sshd is to be kept running.
	watch chan struct{}
	// untold says that an sshd that runs may not have read its settings
	// (sshdUntoldName).
	untold chan struct{}
}

func newSSHDSupervisor(sys System, stateDir string, c clock.Clock, log *slog.Logger, b Backoff) *sshdSupervisor {
	return &sshdSupervisor{steps: steps{sys: sys, stateDir: stateDir}, clock: c, log: log, backoff: b,
		watch: make(chan struct{}, 1), untold: make(chan struct{}, 1)}
}

// managed reports whether a service manager runs on the machine, which
// then starts and restarts sshd itself.
func (w *sshdSupervisor) managed() bool {
	_, ok := w.manager()
	return ok
}

// manager is the service manager that owns sshd, named by PID 1, when one
// does.
func (w *sshdSupervisor) manager() (string, bool) {
	sys := w.steps.sys
	b, err := sys.ReadFile("/proc/1/comm")
	if err != nil {
		return "", false
	}
	comm := strings.TrimSpace(string(b))
	marks, ok := serviceManagers[comm]
	if !ok {
		return "", false
	}
	if len(marks) == 0 {
		return comm, true
	}
	for _, m := range marks {
		if _, err := sys.Stat(m); err == nil {
			return comm, true
		}
	}
	return "", false
}

// pid is the pid of the sshd that runs, from its pid file, or 0.
func (w *sshdSupervisor) pid() int {
	return w.steps.namedSSHD()
}

// procStat reads a process's name and state from /proc/<pid>/stat,
// "pid (comm) state ...", where comm may itself hold spaces and
// parentheses.
func procStat(sys System, pid int) (comm, state string, ok bool) {
	return statOf(sys, "/proc/"+strconv.Itoa(pid)+"/stat")
}

// statOf reads a name and state from a /proc stat file, a process's or
// a thread's.
func statOf(sys System, path string) (comm, state string, ok bool) {
	b, err := sys.ReadFile(path)
	if err != nil {
		return "", "", false
	}
	s := string(b)
	open, end := strings.IndexByte(s, '('), strings.LastIndexByte(s, ')')
	if open < 0 || end < open {
		return "", "", false
	}
	rest := strings.Fields(s[end+1:])
	if len(rest) == 0 {
		return "", "", false
	}
	return s[open+1 : end], rest[0], true
}

// logPath is sshd's log, in the agent's state folder.
func (w *sshdSupervisor) logPath() string { return filepath.Join(w.steps.stateDir, sshdLogName) }

// logTail is the end of sshd's log.
func (w *sshdSupervisor) logTail() string {
	t := newTail(sshdLogTail)
	copyTail(t, w.logPath(), outputKeep)
	return t.String()
}

// ensure starts sshd unless it runs, and reports whether it started it.
// It waits, on the clock and at most sshdStartWait, for the pid file to
// name the new sshd, so a second check doesn't start another, and an
// sshd that exits at once, as one that can't listen, fails with its
// log's end.
func (w *sshdSupervisor) ensure(ctx context.Context) (bool, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.pid() != 0 {
		return false, nil
	}
	// One the image started may have another pid file, or none.
	if _, _, runs := w.steps.seeSSHD(ctx); runs {
		return false, nil
	}
	sshd, err := w.steps.sys.LookPath("sshd")
	if err != nil {
		return false, errors.New("sshd isn't installed")
	}
	// Who listens now, so that this sshd is known to have read them.
	n, err := w.steps.note()
	if err != nil {
		return false, err
	}
	out := newTail(maxStepOutput)
	if err := w.steps.prepareSSHD(ctx, out); err != nil {
		return false, &outputError{err: err, output: out.String()}
	}
	// The log starts empty at each start, which keeps it bounded with
	// the supervisor's checks.
	if err := os.MkdirAll(w.steps.stateDir, 0o700); err != nil {
		return false, err
	}
	if err := os.WriteFile(w.logPath(), nil, 0o600); err != nil {
		return false, err
	}
	w.lastStart = w.clock.Now()
	if err := w.steps.sys.Run(ctx, out, sshd, "-E", w.logPath(), "-o", "PidFile="+SSHDPIDFile); err != nil {
		return false, &outputError{err: fmt.Errorf("starting sshd failed: %w", err), output: out.String() + w.logTail()}
	}
	for waited := time.Duration(0); w.pid() == 0; waited += sshdStartPoll {
		if waited >= sshdStartWait || ctx.Err() != nil {
			return false, &outputError{err: errors.New("sshd started but exited, or didn't write its pid file, within " + sshdStartWait.String()),
				output: w.logTail()}
		}
		t := w.clock.NewTimer(sshdStartPoll)
		select {
		case <-ctx.Done():
		case <-t.C():
		}
		t.Stop()
	}
	w.steps.lowerLimit(ctx)
	return true, w.steps.noteTaken(ctx, sshd, w.pid(), n)
}

// watchSSHD tells the supervisor that the sshd step ran, so sshd is to be
// kept running from now on.
func (w *sshdSupervisor) watchSSHD() {
	select {
	case w.watch <- struct{}{}:
	default:
	}
}

// configured reports whether an earlier sshd step left sshd trusting the
// SSH CA.
func (w *sshdSupervisor) configured() bool {
	_, err := os.Stat(filepath.Join(w.steps.stateDir, sshdConfigured))
	return err == nil
}

// noteUntold keeps whether an sshd that runs may not have read its
// settings, for retryReloads.
func (w *sshdSupervisor) noteUntold(on bool) error {
	if !on {
		if err := os.Remove(filepath.Join(w.steps.stateDir, sshdUntoldName)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	}
	if err := os.MkdirAll(w.steps.stateDir, 0o700); err != nil {
		return err
	}
	if err := writeFile(w.steps.stateDir, sshdUntoldName, nil); err != nil {
		return err
	}
	select {
	case w.untold <- struct{}{}:
	default:
	}
	return nil
}

// retryReloads tries again, every planEvery until ctx ends, to have sshd
// read its settings when the sshd step couldn't tell it to, also when an
// earlier agent's step couldn't. It never starts sshd, which is run's.
func (w *sshdSupervisor) retryReloads(ctx context.Context) {
	s := w.steps
	s.sup, s.clock, s.noStart = w, w.clock, true
	noted := func() bool {
		_, err := os.Stat(filepath.Join(s.stateDir, sshdUntoldName))
		return !errors.Is(err, fs.ErrNotExist)
	}
	for ctx.Err() == nil {
		if !noted() {
			select {
			case <-ctx.Done():
			case <-w.untold:
			}
			continue
		}
		t := w.clock.NewTimer(planEvery)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C():
		}
		if !noted() {
			// The sshd step told it meanwhile.
			continue
		}
		rctx, cancel := context.WithTimeout(ctx, stepTimeout)
		did, state, err := s.reloadSSHD(rctx)
		cancel()
		if err == nil && state != sshdUntold && !s.unanswered() {
			if err = w.noteUntold(false); err == nil {
				w.log.Info("agent: " + did)
			}
		}
		if err != nil && ctx.Err() == nil {
			w.log.Warn("agent: having sshd read its settings failed; trying again", slog.String("error", err.Error()))
		}
	}
}

// run keeps sshd running until ctx ends, on a machine without a service
// manager. It starts watching at once when an earlier sshd step
// succeeded, so sshd runs while the control server can't be reached
// (§7.6.6), and otherwise once the sshd step asks it to. Its first start
// after the agent starts is the normal one after a restart; later starts
// mean sshd stopped.
func (w *sshdSupervisor) run(ctx context.Context) {
	// An agent that was killed or upgraded may have left it raised.
	w.mu.Lock()
	w.steps.lowerLimit(ctx)
	w.mu.Unlock()
	if w.steps.unanswered() {
		// It was told right before that agent ended.
		if err := w.noteUntold(true); err != nil {
			w.log.Warn("agent: noting that sshd may not have read its settings failed", slog.String("error", err.Error()))
		}
	}
	if w.managed() {
		w.retryReloads(ctx)
		return
	}
	var retries sync.WaitGroup
	retries.Go(func() { w.retryReloads(ctx) })
	defer retries.Wait()
	if !w.configured() {
		select {
		case <-ctx.Done():
			return
		case <-w.watch:
		}
	}
	for first := true; ctx.Err() == nil; first = false {
		wait := sshdCheckEvery
		started, err := w.ensure(ctx)
		switch {
		case err != nil && ctx.Err() == nil:
			wait = w.backoff.Next()
			msg, output := details(err)
			w.log.Warn("agent: sshd isn't running and starting it failed; trying again", slog.String("error", msg),
				slog.String("output", keepEnd(output, sshdLogTail)), slog.String("wait", wait.String()))
		case started && w.lost():
			w.log.Warn("agent: started sshd, but another process may have one of its addresses; checking", slog.Int("pid", w.pid()))
			if err := w.noteUntold(true); err != nil {
				w.log.Warn("agent: noting that failed", slog.String("error", err.Error()))
			}
		case started && first:
			w.log.Info("agent: started sshd", slog.Int("pid", w.pid()))
		case started:
			wait = w.backoff.Next()
			w.log.Warn("agent: sshd wasn't running; started it", slog.Int("pid", w.pid()), slog.String("next_check", wait.String()),
				slog.String("log", keepEnd(w.logTail(), sshdLogTail)))
		case w.clock.Since(w.started()) >= stableAfter:
			w.backoff.Reset()
		}
		w.trimLog()
		t := w.clock.NewTimer(wait)
		select {
		case <-ctx.Done():
		case <-t.C():
		}
		t.Stop()
	}
}

// lost reports whether sshd had addresses that the one the agent started
// may lack, which retryReloads looks after.
func (w *sshdSupervisor) lost() bool {
	n, ok := w.steps.told()
	return ok && len(n.Lost) > 0
}

// trimLog empties sshd's log once it is over maxSSHDLog.
func (w *sshdSupervisor) trimLog() {
	if fi, err := os.Stat(w.logPath()); err == nil && fi.Size() > maxSSHDLog {
		_ = os.Truncate(w.logPath(), 0)
	}
}

// started is when sshd was last started.
func (w *sshdSupervisor) started() time.Time {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.lastStart
}

// prepareSSHD makes what sshd needs to start: its host keys, made with
// ssh-keygen -A when there are none, so each container makes its own
// rather than an image carrying them, and its privilege separation
// folder.
func (s steps) prepareSSHD(ctx context.Context, out io.Writer) error {
	if err := s.hostKeys(ctx, out); err != nil {
		return fmt.Errorf("making sshd's host keys failed: %w", err)
	}
	return s.privsepDir()
}

// privsepDir makes sshd's privilege separation folder, which it doesn't
// run without, not to check its settings either.
func (s steps) privsepDir() error {
	if _, err := s.sys.Stat(sshdPrivsepDir); err != nil {
		if err := s.sys.MkdirAll(sshdPrivsepDir, 0o755); err != nil {
			return fmt.Errorf("making sshd's privilege separation folder %s failed: %w", sshdPrivsepDir, err)
		}
	}
	return nil
}

// needsInstall reports whether the sshd step will install sshd: the
// machine has none and no service manager runs.
func (s steps) needsInstall() bool {
	if s.sup == nil || s.sup.managed() {
		return false
	}
	_, err := s.sys.LookPath("sshd")
	return err != nil
}

// installSSHD installs sshd with the machine's package manager, for an
// image without it in a container (§7.3.5), within sshdInstallTimeout,
// and says how.
func (s steps) installSSHD(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, sshdInstallTimeout)
	defer cancel()
	name, err := s.installPackage(ctx, "sshd", "openssh-server", func() bool {
		_, err := s.sys.LookPath("sshd")
		return err == nil
	})
	if errors.Is(err, errNoPackageManager) {
		return "", errors.New("sshd isn't installed and " + errNoPackageManager.Error() + " to install it with; use an image with openssh-server")
	}
	if err != nil {
		return "", err
	}
	return "installed sshd with " + name, nil
}

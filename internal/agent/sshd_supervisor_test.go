package agent

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/agent/agenttest"
	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/clock"
)

// testSSHDBackoff waits half of 2s, 4s, then 8s at most: 1s, 2s, 4s, 4s.
var testSSHDBackoff = Backoff{Min: 2 * time.Second, Max: 8 * time.Second, Rand: func() float64 { return 0 }}

// newContainer returns steps with an sshd supervisor on a fake machine
// like a container's: no service manager and no systemctl.
func newContainer(t *testing.T) (steps, *agenttest.Machine, *clock.Fake) {
	t.Helper()
	s, m := newSteps(t)
	m.RemoveAll("/usr/bin/systemctl")
	c := clock.NewFake(time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC))
	s.sup = newSSHDSupervisor(s.sys, s.stateDir, c, slog.New(slog.DiscardHandler), testSSHDBackoff)
	return s, m, c
}

// starts counts the times sshd was started.
func starts(m *agenttest.Machine) int {
	n := 0
	for _, c := range m.Ran() {
		if strings.HasPrefix(c, "sshd -E ") && strings.HasSuffix(c, " -o PidFile="+SSHDPIDFile) {
			n++
		}
	}
	return n
}

// pidOf is the pid in sshd's pid file.
func pidOf(t *testing.T, m *agenttest.Machine) int {
	t.Helper()
	pid, err := strconv.Atoi(strings.TrimSpace(m.Read(SSHDPIDFile)))
	if err != nil {
		t.Fatalf("pid file: %v", err)
	}
	return pid
}

// TestSSHDStepStartsSSHD: in a container the sshd step starts sshd, with
// its privilege separation folder and host keys, once the settings are in
// place, and reloads it after.
func TestSSHDStepStartsSSHD(t *testing.T) {
	t.Parallel()
	s, m, _ := newContainer(t)
	m.RemoveAll(agenttest.HostKey)
	out, err := s.sshd(t.Context(), []string{testCAKey})
	if err != nil {
		t.Fatal(err)
	}
	if out != "sshd trusts the SSH CA ("+SSHDDropIn+"); started sshd" {
		t.Errorf("out = %q", out)
	}
	if starts(m) != 1 || m.Read(agenttest.HostKey) == "" {
		t.Errorf("ran %q", m.Ran())
	}
	if fi, err := os.Stat(m.Path(sshdPrivsepDir)); err != nil || !fi.IsDir() {
		t.Errorf("privsep folder: %v", err)
	}
	if s.sup.pid() != pidOf(t, m) {
		t.Errorf("pid = %d", s.sup.pid())
	}
	// The step asked the supervisor to keep it running.
	select {
	case <-s.sup.watch:
	default:
		t.Error("the supervisor wasn't told to watch")
	}
	// Run again, it knows that the sshd it started has read the settings,
	// and has it reload once they changed.
	out, err = s.sshd(t.Context(), []string{testCAKey})
	if err != nil || !strings.HasSuffix(out, "; "+knownSSHD) || starts(m) != 1 || len(hungUp(m)) != 0 {
		t.Errorf("again = %q %v, ran %q", out, err, m.Ran())
	}
	m.Write(SSHDDropIn, "PasswordAuthentication yes\n")
	out, err = s.sshd(t.Context(), []string{testCAKey})
	if err != nil || !strings.HasSuffix(out, "; reloaded sshd") || starts(m) != 1 ||
		!slices.Contains(m.Ran(), "kill hangup "+strconv.Itoa(pidOf(t, m))) {
		t.Errorf("again = %q %v, ran %q", out, err, m.Ran())
	}
	// The step left its marker, and sshd logs to the state folder.
	if _, err := os.Stat(filepath.Join(s.stateDir, sshdConfigured)); err != nil {
		t.Errorf("marker: %v", err)
	}
	if !slices.Contains(m.Ran(), "sshd -E "+filepath.Join(s.stateDir, sshdLogName)+" -o PidFile="+SSHDPIDFile) {
		t.Errorf("ran %q", m.Ran())
	}
	// Reloading also has the supervisor watch it.
	select {
	case <-s.sup.watch:
	default:
		t.Error("the supervisor wasn't told to watch after a reload")
	}
	// An sshd that runs but takes no signal fails the step.
	m.Fail("kill", errors.New("operation not permitted"), "")
	m.Write(SSHDDropIn, "")
	if _, err := s.sshd(t.Context(), []string{testCAKey}); err == nil || !strings.Contains(err.Error(), "can't signal it") {
		t.Errorf("unsignalled = %v", err)
	}
}

// TestSSHDStepStartFailures: sshd that doesn't start, or whose host keys
// can't be made, fails the step with its output.
func TestSSHDStepStartFailures(t *testing.T) {
	t.Parallel()
	s, m, _ := newContainer(t)
	// sshd -t passes (it names a file) but starting fails.
	s.sys = failStart{HostSystem: s.sys.(HostSystem)}
	s.sup.steps.sys = s.sys
	_, err := s.sshd(t.Context(), []string{testCAKey})
	if msg, out := details(err); !strings.HasPrefix(msg, "starting sshd failed") || out != "no listen address\n" {
		t.Errorf("details = %q, %q", msg, out)
	}
	_ = m

	s, m, _ = newContainer(t)
	m.RemoveAll(agenttest.HostKey)
	m.Fail("ssh-keygen", errors.New("exit status 1"), "no room\n")
	if _, err := s.sup.ensure(t.Context()); err == nil || !strings.Contains(err.Error(), "host keys") {
		t.Errorf("keygen = %v", err)
	}
	// The step's own check makes them too, under the supervisor's lock.
	if _, err := s.sshd(t.Context(), []string{testCAKey}); err == nil || !strings.Contains(err.Error(), "host keys") {
		t.Errorf("step keygen = %v", err)
	}
	m.Fail("ssh-keygen", nil, "")
	// No privsep folder can be made where a file is in the way.
	m.Write("/run", "a file")
	if _, err := s.sup.ensure(t.Context()); err == nil || !strings.Contains(err.Error(), "privilege separation folder /run/sshd") {
		t.Errorf("privsep = %v", err)
	}
	m.RemoveAll("/run")
	m.RemoveAll("/usr/sbin/sshd")
	if _, err := s.sup.ensure(t.Context()); err == nil || err.Error() != "sshd isn't installed" {
		t.Errorf("no sshd = %v", err)
	}
}

// failStart fails sshd started as a daemon, as one that can't listen.
type failStart struct{ HostSystem }

func (f failStart) Run(ctx context.Context, out io.Writer, name string, args ...string) error {
	if slices.Contains(args, "PidFile="+SSHDPIDFile) {
		_, _ = io.WriteString(out, "no listen address\n")
		return errors.New("exit status 255")
	}
	return f.HostSystem.Run(ctx, out, name, args...)
}

// managers are a PID 1 that owns sshd and a file it needs, for each
// service manager the agent knows.
var managers = map[string]string{
	"systemd": "/run/systemd/system/x", "openrc-init": "", "init": "/run/openrc/softlevel",
	"runit": "", "s6-svscan": "", "supervisord": "",
}

// TestSSHDStepServiceManager: under a service manager, the step neither
// starts nor installs sshd, and says sshd is left to it.
func TestSSHDStepServiceManager(t *testing.T) {
	t.Parallel()
	for pid1, mark := range managers {
		t.Run(pid1, func(t *testing.T) {
			t.Parallel()
			s, m, _ := newContainer(t)
			m.Write("/proc/1/comm", pid1+"\n")
			if mark != "" {
				m.Write(mark, "")
			}
			out, err := s.sshd(t.Context(), []string{testCAKey})
			if err != nil || !strings.HasSuffix(out, "sshd isn't running; it is left to the service manager ("+pid1+") and reads the settings when it starts") || starts(m) != 0 {
				t.Errorf("out = %q %v, ran %q", out, err, m.Ran())
			}
			m.RemoveAll("/usr/sbin/sshd")
			m.Installs("apk", "/usr/sbin/sshd")
			if _, err := s.sshd(t.Context(), []string{testCAKey}); err != nil || slices.Contains(m.Ran(), "apk add --no-cache openssh-server") {
				t.Errorf("installed under a service manager: %v, ran %q", err, m.Ran())
			}
		})
	}
}

// TestSSHDStepLeftoverMarks: files a service manager leaves in a
// container's /run, which outlives its processes, don't stop the agent
// running sshd when PID 1 isn't that manager: a base image server that
// ran supervisord for its apps, and an Alpine image that touches
// OpenRC's softlevel.
func TestSSHDStepLeftoverMarks(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct{ pid1, mark string }{
		"supervisord's socket": {pid1: "tini", mark: "/run/supervisor.sock"},
		"openrc's softlevel":   {pid1: "docker-init", mark: "/run/openrc/softlevel"},
		"systemd's folder":     {pid1: "dumb-init", mark: "/run/systemd/system/x"},
		"init script, no init": {pid1: "catatonit", mark: "/etc/init.d/ssh"},
		"the agent as PID 1":   {pid1: "tidepool", mark: "/run/runit"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, m, c2 := newContainer(t)
			m.Write("/proc/1/comm", c.pid1+"\n")
			m.Write(c.mark, "")
			m.RemoveAll("/usr/sbin/sshd")
			m.Installs("apk", "/usr/sbin/sshd")
			out, err := s.sshd(t.Context(), []string{testCAKey})
			if err != nil || out != "installed sshd with apk; sshd trusts the SSH CA ("+SSHDDropIn+"); started sshd" {
				t.Fatalf("out = %q %v", out, err)
			}
			// After a restart, the supervisor starts it again.
			m.Exit(pidOf(t, m))
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan struct{})
			go func() { s.sup.run(ctx); close(done) }()
			if err := c2.BlockUntil(ctx, 1); err != nil {
				t.Fatal(err)
			}
			cancel()
			<-done
			if starts(m) != 2 {
				t.Errorf("not started again: %q", m.Ran())
			}
		})
	}
}

// TestSSHDStepInstallsSSHD: in a container whose image has no sshd, the
// step installs it with the first package manager it finds, then starts
// it.
func TestSSHDStepInstallsSSHD(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		managers []string
		ran      []string
	}{
		"apk first": {managers: []string{"zypper", "apk", "apt-get"}, ran: []string{"apk add --no-cache openssh-server"}},
		"apt-get": {managers: []string{"apt-get", "dnf"}, ran: []string{"dpkg --configure -a", "apt-get -o DPkg::Lock::Timeout=60 update",
			"apt-get -o DPkg::Lock::Timeout=60 install -y --no-install-recommends openssh-server"}},
		"dnf":        {managers: []string{"dnf", "yum"}, ran: []string{"dnf install -y openssh-server"}},
		"microdnf":   {managers: []string{"microdnf"}, ran: []string{"microdnf install -y openssh-server"}},
		"yum":        {managers: []string{"yum"}, ran: []string{"yum install -y openssh-server"}},
		"zypper":     {managers: []string{"zypper"}, ran: []string{"zypper --non-interactive install openssh-server"}},
		"apt no env": {managers: []string{"apt-get"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, m, _ := newContainer(t)
			m.RemoveAll("/usr/sbin/sshd")
			m.RemoveAll(SSHDConfig)
			if name != "apt no env" {
				m.Exec("/usr/bin/env")
			}
			// Each package manager installs sshd (and, below, its
			// configuration).
			for _, pm := range c.managers {
				m.Installs(pm, "/usr/sbin/sshd")
			}
			s.sys = writesConfig{HostSystem: s.sys.(HostSystem), m: m}
			s.sup.steps.sys = s.sys
			out, err := s.sshd(t.Context(), []string{testCAKey})
			if c.ran == nil {
				if err == nil || !strings.Contains(err.Error(), "needs env") {
					t.Errorf("err = %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if want := "installed sshd with " + strings.Replace(strings.Fields(c.ran[0])[0], "dpkg", "apt-get", 1) + "; sshd trusts the SSH CA (" + SSHDDropIn + "); started sshd"; out != want {
				t.Errorf("out = %q", out)
			}
			for _, r := range c.ran {
				if !slices.Contains(m.Ran(), r) {
					t.Errorf("ran %q, want %q", m.Ran(), r)
				}
			}
		})
	}
}

// writesConfig is a machine whose package installs write sshd_config, as
// openssh-server's do.
type writesConfig struct {
	HostSystem
	m *agenttest.Machine
}

func (w writesConfig) Run(ctx context.Context, out io.Writer, name string, args ...string) error {
	err := w.HostSystem.Run(ctx, out, name, args...)
	if strings.Contains(strings.Join(args, " "), "openssh-server") {
		w.m.Write(SSHDConfig, "Include /etc/ssh/sshd_config.d/*.conf\n")
	}
	return err
}

// TestSSHDStepInstallFailures: no package manager, one that fails, and
// one that installs no sshd fail the step saying why.
func TestSSHDStepInstallFailures(t *testing.T) {
	t.Parallel()
	s, m, _ := newContainer(t)
	m.RemoveAll("/usr/sbin/sshd")
	if _, err := s.sshd(t.Context(), []string{testCAKey}); err == nil || !strings.Contains(err.Error(), "no package manager") {
		t.Errorf("none = %v", err)
	}
	m.Exec("/usr/bin/apk")
	m.Fail("apk", errors.New("exit status 1"), "ERROR: unable to select packages\n")
	_, err := s.sshd(t.Context(), []string{testCAKey})
	if msg, out := details(err); !strings.HasPrefix(msg, "installing sshd with apk failed") || !strings.Contains(out, "unable to select") {
		t.Errorf("failed = %q %q", msg, out)
	}
	m.Fail("apk", nil, "")
	if _, err := s.sshd(t.Context(), []string{testCAKey}); err == nil || !strings.Contains(err.Error(), "still no sshd") {
		t.Errorf("no sshd after = %v", err)
	}
}

// TestSSHDSupervisor keeps sshd running: started at once when an earlier
// sshd step ran, started again after it dies with a growing wait, which
// starts over once sshd stayed up a minute, and retried with backoff
// when starting fails.
func TestSSHDSupervisor(t *testing.T) {
	t.Parallel()
	s, m, c := newContainer(t)
	writeMarker(t, s)
	s.sys = failStartWhen{HostSystem: s.sys.(HostSystem), m: m}
	s.sup.steps.sys = s.sys
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { s.sup.run(ctx); close(done) }()
	defer func() { cancel(); <-done }()

	block := func() {
		t.Helper()
		if err := c.BlockUntil(ctx, 1); err != nil {
			t.Fatal(err)
		}
	}
	// step checks that the supervisor's next check comes d from now and
	// that sshd has been started want times after it.
	step := func(d time.Duration, want int) {
		t.Helper()
		before := starts(m)
		block()
		c.Advance(d - time.Millisecond)
		block()
		if got := starts(m); got != before {
			t.Fatalf("checked before %s: starts = %d", d, got)
		}
		c.Advance(time.Millisecond)
		block()
		if got := starts(m); got != want {
			t.Fatalf("starts = %d, want %d, ran %q", got, want, m.Ran())
		}
	}
	if err := c.BlockUntil(ctx, 1); err != nil {
		t.Fatal(err)
	}
	if starts(m) != 1 {
		t.Fatalf("not started at once: %q", m.Ran())
	}
	// The first start is the normal one: the next check is the usual 5s.
	// It dies: that check starts it again, and the next waits are 1s and
	// 2s.
	m.Exit(pidOf(t, m))
	step(sshdCheckEvery, 2)
	m.Exit(pidOf(t, m))
	step(time.Second, 3)
	// It stays up: checks every 5s, and after a minute the wait starts
	// over. A log grown too large is emptied.
	if err := os.WriteFile(s.sup.logPath(), make([]byte, maxSSHDLog+1), 0o600); err != nil {
		t.Fatal(err)
	}
	step(2*time.Second, 3)
	if fi, err := os.Stat(s.sup.logPath()); err != nil || fi.Size() != 0 {
		t.Errorf("the log wasn't emptied: %v %v", fi, err)
	}
	for range 12 {
		step(sshdCheckEvery, 3)
	}
	m.Exit(pidOf(t, m))
	step(sshdCheckEvery, 4)
	// Starting fails: tried again after 2s, then 4s.
	m.Exit(pidOf(t, m))
	m.Fail("start", errors.New("exit status 255"), "")
	step(time.Second, 4)
	if err := c.BlockUntil(ctx, 1); err != nil {
		t.Fatal(err)
	}
	m.Fail("start", nil, "")
	step(2*time.Second, 5)
}

// failStartWhen fails sshd's start while Fail("start") says so.
type failStartWhen struct {
	HostSystem
	m *agenttest.Machine
}

func (f failStartWhen) Run(ctx context.Context, out io.Writer, name string, args ...string) error {
	if slices.Contains(args, "PidFile="+SSHDPIDFile) {
		if err := f.m.Run(ctx, out, "start"); err != nil {
			return err
		}
	}
	return f.HostSystem.Run(ctx, out, name, args...)
}

// TestSSHDSupervisorWaits: without an earlier sshd step the supervisor
// starts nothing until the step asks it to; under a service manager it
// does nothing; and it stops when its context ends.
func TestSSHDSupervisorWaits(t *testing.T) {
	t.Parallel()
	s, m, c := newContainer(t)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { s.sup.run(ctx); close(done) }()
	s.sup.watchSSHD()
	s.sup.watchSSHD()
	if err := c.BlockUntil(ctx, 1); err != nil {
		t.Fatal(err)
	}
	if starts(m) != 1 {
		t.Errorf("ran %q", m.Ran())
	}
	cancel()
	<-done

	// Canceled while it waits for the step.
	s, _, _ = newContainer(t)
	ctx, cancel = context.WithCancel(t.Context())
	cancel()
	s.sup.run(ctx)

	s, m, _ = newContainer(t)
	m.Write("/proc/1/comm", "systemd\n")
	m.Write("/run/systemd/system/x", "")
	writeMarker(t, s)
	// It only tries again to have an sshd read its settings.
	if err := s.sup.noteUntold(true); err != nil {
		t.Fatal(err)
	}
	c = clock.NewFake(time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC))
	s.sup.clock = c
	ctx, cancel = context.WithCancel(t.Context())
	done = make(chan struct{})
	go func() { s.sup.run(ctx); close(done) }()
	awaitTimer(t, c)
	cancel()
	<-done
	if starts(m) != 0 {
		t.Errorf("started under systemd: %q", m.Ran())
	}
}

func TestProcStat(t *testing.T) {
	t.Parallel()
	s, m, _ := newContainer(t)
	for stat, want := range map[string]string{
		"9 (sshd) S 1": "sshd S",
		"9 (a) b) R 1": "a) b R",
		"9 sshd S":     "",
		"9 (sshd)":     "",
		"9 )sshd( S":   "",
	} {
		m.Write("/proc/9/stat", stat)
		comm, state, ok := procStat(s.sys, 9)
		if got := strings.TrimSpace(comm + " " + state); ok != (want != "") || (ok && got != want) {
			t.Errorf("%q = %q %q %v", stat, comm, state, ok)
		}
	}
}

// writeMarker writes the marker a successful sshd step leaves.
func writeMarker(t *testing.T, s steps) {
	t.Helper()
	if err := os.MkdirAll(s.stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.stateDir, sshdConfigured), nil, 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestSSHDSupervisorNeedsTheStep: a step that failed partway, after
// writing the CA's keys, leaves no marker, so a restarted agent doesn't
// start sshd on its stock configuration.
func TestSSHDSupervisorNeedsTheStep(t *testing.T) {
	t.Parallel()
	s, m, c := newContainer(t)
	m.Fail("sshd", errors.New("exit status 255"), "Bad configuration option\n")
	if _, err := s.sshd(t.Context(), []string{testCAKey}); err == nil {
		t.Fatal("the step succeeded")
	}
	m.Fail("sshd", nil, "")
	if m.Read(SSHCAFile) == "" || s.sup.configured() {
		t.Fatalf("CA %q, configured %v", m.Read(SSHCAFile), s.sup.configured())
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { s.sup.run(ctx); close(done) }()
	c.Advance(time.Minute)
	cancel()
	<-done
	if starts(m) != 0 {
		t.Errorf("started without the step: %q", m.Ran())
	}
	// A failed install leaves no marker either.
	s, m, _ = newContainer(t)
	m.RemoveAll("/usr/sbin/sshd")
	if _, err := s.sshd(t.Context(), []string{testCAKey}); err == nil || s.sup.configured() {
		t.Errorf("install: %v, configured %v", err, s.sup.configured())
	}
}

// TestSSHDStartExits: sshd that starts but never writes its pid file, as
// one that can't listen, fails after the bounded wait with its log.
func TestSSHDStartExits(t *testing.T) {
	t.Parallel()
	s, m, c := newContainer(t)
	s.sys = noPID{HostSystem: s.sys.(HostSystem), log: filepath.Join(s.stateDir, sshdLogName)}
	s.sup.steps.sys = s.sys
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	errc := make(chan error, 1)
	go func() { _, err := s.sup.ensure(ctx); errc <- err }()
	// It polls every sshdStartPoll until sshdStartWait has passed.
	for range sshdStartWait / sshdStartPoll {
		if err := c.BlockUntil(ctx, 1); err != nil {
			t.Fatal(err)
		}
		c.Advance(sshdStartPoll)
	}
	err := <-errc
	msg, out := details(err)
	if !strings.Contains(msg, "exited") || !strings.Contains(out, "Bind to port 22 on 0.0.0.0 failed") {
		t.Errorf("details = %q %q", msg, out)
	}
	if c.Since(s.sup.started()) < sshdStartWait {
		t.Errorf("gave up after %s", c.Since(s.sup.started()))
	}
	_ = m
	// Canceled while it waits, it gives up at once.
	cancel()
	if _, err := s.sup.ensure(ctx); err == nil {
		t.Error("a canceled wait succeeded")
	}
}

// noPID starts an sshd that logs a bind failure and exits.
type noPID struct {
	HostSystem
	log string
}

func (n noPID) Run(ctx context.Context, out io.Writer, name string, args ...string) error {
	if slices.Contains(args, "PidFile="+SSHDPIDFile) {
		return os.WriteFile(n.log, []byte("error: Bind to port 22 on 0.0.0.0 failed: Address in use.\n"), 0o600)
	}
	return n.HostSystem.Run(ctx, out, name, args...)
}

// TestSSHDManaged: the service managers the agent leaves sshd to are
// decided by PID 1, with the file each needs.
func TestSSHDManaged(t *testing.T) {
	t.Parallel()
	s, m, _ := newContainer(t)
	if s.sup.managed() {
		t.Error("a machine without /proc/1 is managed")
	}
	// tini as PID 1 with Debian's init script, as in the base image.
	m.Write("/proc/1/comm", "tini\n")
	m.Write("/etc/init.d/ssh", "")
	if s.sup.managed() {
		t.Error("tini counts as an init system")
	}
	m.Write("/proc/1/comm", "init\n")
	if !s.sup.managed() {
		t.Error("sysvinit with sshd's script isn't managed")
	}
	m.RemoveAll("/etc/init.d/ssh")
	if s.sup.managed() {
		t.Error("init without OpenRC or sshd's script is managed")
	}
	m.Write("/proc/1/comm", "systemd\n")
	if s.sup.managed() {
		t.Error("systemd without /run/systemd/system is managed")
	}
	for pid1, mark := range managers {
		s, m, _ := newContainer(t)
		m.Write("/proc/1/comm", pid1+"\n")
		if mark != "" {
			m.Write(mark, "")
		}
		if got, ok := s.sup.manager(); !ok || got != pid1 {
			t.Errorf("%s: manager = %q %v", pid1, got, ok)
		}
	}
}

// TestSSHDStepVendorConfig: without /etc/ssh/sshd_config, as on openSUSE,
// the settings go with the vendor sshd_config: a drop-in when it
// includes the folder, else an sshd_config of their own; and with no
// sshd_config at all, an sshd_config of the settings.
func TestSSHDStepVendorConfig(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct{ vendor, where, config string }{
		"includes": {vendor: "Include /etc/ssh/sshd_config.d/*.conf\nUsePAM yes\n", where: SSHDDropIn},
		"no include": {vendor: "UsePAM yes\n", where: SSHDConfig,
			config: sshdBlockBegin + "\n" + SSHDDirectives + sshdBlockEnd + "\nUsePAM yes\n"},
		"none": {where: SSHDConfig, config: sshdBlockBegin + "\n" + SSHDDirectives + sshdBlockEnd + "\n"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, m, _ := newContainer(t)
			m.RemoveAll(SSHDConfig)
			if c.vendor != "" {
				m.Write(VendorSSHDConfig, c.vendor)
			}
			out, err := s.sshd(t.Context(), []string{testCAKey})
			if err != nil || out != "sshd trusts the SSH CA ("+c.where+"); started sshd" {
				t.Fatalf("out = %q %v", out, err)
			}
			if got := m.Read(SSHDConfig); got != c.config {
				t.Errorf("sshd_config = %q", got)
			}
			if c.where == SSHDDropIn && m.Read(SSHDDropIn) != SSHDDirectives {
				t.Errorf("drop-in = %q", m.Read(SSHDDropIn))
			}
			if c.vendor != "" && m.Read(VendorSSHDConfig) != c.vendor {
				t.Errorf("vendor config changed: %q", m.Read(VendorSSHDConfig))
			}
		})
	}
	// zypper on Tumbleweed installs sshd with only the vendor config: the
	// step doesn't say sshd isn't installed.
	s, m, _ := newContainer(t)
	m.RemoveAll("/usr/sbin/sshd")
	m.RemoveAll(SSHDConfig)
	m.Installs("zypper", "/usr/sbin/sshd")
	m.Write(VendorSSHDConfig, "Include /etc/ssh/sshd_config.d/*.conf\n")
	out, err := s.sshd(t.Context(), []string{testCAKey})
	if err != nil || out != "installed sshd with zypper; sshd trusts the SSH CA ("+SSHDDropIn+"); started sshd" {
		t.Errorf("zypper = %q %v", out, err)
	}
	// A config that can't be read fails the step.
	for _, p := range []string{SSHDConfig, VendorSSHDConfig} {
		s, m, _ := newContainer(t)
		m.RemoveAll(SSHDConfig)
		if err := os.MkdirAll(m.Path(p+"/x"), 0o755); err != nil {
			t.Fatal(err)
		}
		if p == SSHDConfig {
			m.RemoveAll(SSHDConfig + "/x")
		}
		if _, err := s.sshd(t.Context(), []string{testCAKey}); err == nil {
			t.Errorf("%s as a folder: no error", p)
		}
	}
}

// TestSSHDInstallTimeout: the sshd step gets the install's own limit when
// it will install sshd.
func TestSSHDInstallTimeout(t *testing.T) {
	t.Parallel()
	s, m, _ := newContainer(t)
	b := &booter{steps: s}
	if _, timeout := b.stepFunc(gen.Sshd, gen.AgentBootstrap{}); timeout != stepTimeout {
		t.Errorf("timeout = %s", timeout)
	}
	m.RemoveAll("/usr/sbin/sshd")
	if _, timeout := b.stepFunc(gen.Sshd, gen.AgentBootstrap{}); timeout != stepTimeout+sshdInstallTimeout {
		t.Errorf("install timeout = %s", timeout)
	}
}

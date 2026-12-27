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
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/agent/agenttest"
	"github.com/josegonzalez/tidepool/internal/clock"
)

// hungUp are the pids that got a SIGHUP.
func hungUp(m *agenttest.Machine) []int {
	var out []int
	for _, c := range m.Ran() {
		if pid, ok := strings.CutPrefix(c, "kill hangup "); ok {
			n, _ := strconv.Atoi(pid)
			out = append(out, n)
		}
	}
	return out
}

// TestReloadFindsSSHD: an sshd that no pid file names is told to read its
// settings only when /proc shows it to be root's own listener.
func TestReloadFindsSSHD(t *testing.T) {
	t.Parallel()
	const cgt = "SigCgt:\t0000000000014005\n"
	file := func(name, content string) func(*agenttest.Machine, int) {
		return func(m *agenttest.Machine, pid int) { m.Write(procPath(pid, name), content) }
	}
	link := func(name, to string) func(*agenttest.Machine, int) {
		return func(m *agenttest.Machine, pid int) { m.Link(to, procPath(pid, name)) }
	}
	remove := func(name string) func(*agenttest.Machine, int) {
		return func(m *agenttest.Machine, pid int) { m.RemoveAll(procPath(pid, name)) }
	}
	for name, tc := range map[string]struct {
		change func(m *agenttest.Machine, pid int)
		want   bool
	}{
		"root's sshd":             {want: true},
		"its settings file named": {change: file("cmdline", "sshd: /usr/sbin/sshd -D -f /etc/ssh/sshd_config [listener] 0 of 10-100 startups\x00"), want: true},
		"an old sshd's arguments": {change: file("cmdline", "/usr/sbin/sshd\x00-D\x00-oCiphers=aes256-gcm@openssh.com\x00"), want: true},
		"a replaced program":      {change: link("exe", "/usr/sbin/sshd (deleted)"), want: true},
		"a kernel without user namespaces": {change: func(m *agenttest.Machine, pid int) {
			m.RemoveAll("/proc/" + strconv.Itoa(os.Getpid()) + "/ns/user")
			m.RemoveAll(procPath(pid, "ns/user"))
		}, want: true},
		"a user's process":         {change: file("status", "Uid:\t1000\t1000\t1000\t1000\n"+cgt)},
		"a user's setuid process":  {change: file("status", "Uid:\t1000\t0\t0\t0\n"+cgt)},
		"no status":                {change: remove("status")},
		"no handler for SIGHUP":    {change: file("status", "Uid:\t0\t0\t0\t0\nSigCgt:\t0000000000002000\n")},
		"no word of its handlers":  {change: file("status", "Uid:\t0\t0\t0\t0\n")},
		"another name":             {change: file("stat", "1 (sshd-session) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 5 1 1\n")},
		"a zombie":                 {change: file("stat", "1 (sshd) Z 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 5 1 1\n")},
		"no start time":            {change: file("stat", "1 (sshd) S 1 1\n")},
		"another program":          {change: link("exe", "/usr/bin/sudo")},
		"a program that's gone":    {change: link("exe", "/opt/sshd (deleted)")},
		"no program":               {change: remove("exe")},
		"a connection's process":   {change: file("cmdline", "sshd: root@pts/0\x00")},
		"no command line":          {change: remove("cmdline")},
		"other settings":           {change: file("cmdline", "sshd: /usr/sbin/sshd -f /etc/ssh/other [listener] 0 of 10-100 startups\x00")},
		"other settings in a word": {change: file("cmdline", "/usr/sbin/sshd\x00-Df/etc/ssh/other\x00")},
		"no settings file":         {change: file("cmdline", "/usr/sbin/sshd\x00-f\x00")},
		"CA keys of its own":       {change: file("cmdline", "/usr/sbin/sshd\x00-oTrustedUserCAKeys=/etc/corp\x00")},
		"a container's":            {change: link("ns/pid", "pid:[1]")},
		"no namespaces":            {change: remove("ns")},
		"no sockets":               {change: remove("fd")},
		"nothing listens":          {change: link("fd/3", "socket:[1]")},
		"another port": {change: func(m *agenttest.Machine, _ int) {
			m.Write("/proc/net/tcp", strings.ReplaceAll(m.Read("/proc/net/tcp"), ":0016", ":08AE"))
		}},
		"no ports":      {change: func(m *agenttest.Machine, _ int) { m.RemoveAll("/proc/net") }},
		"another /proc": {change: func(m *agenttest.Machine, _ int) { m.Link("1", "/proc/self") }},
		"unreadable namespaces": {change: func(m *agenttest.Machine, _ int) {
			ns := "/proc/" + strconv.Itoa(os.Getpid()) + "/ns/user"
			m.RemoveAll(ns)
			m.Write(ns, "")
		}},
		"unknown ports": {change: func(m *agenttest.Machine, _ int) {
			m.Handle("sshd", func(_ context.Context, _ io.Writer, args []string) error {
				if args[0] == "-T" {
					return errors.New("exit status 1")
				}
				return nil
			})
		}},
	} {
		s, m := newSteps(t)
		m.Fail("systemctl", errors.New("exit status 5"), "")
		m.Write("/run/own.pid", "")
		pid := m.SSHD(22, "-o", "PidFile=/run/own.pid")
		if tc.change != nil {
			tc.change(m, pid)
		}
		did, state, err := s.reloadSSHD(t.Context())
		if err != nil || (state == sshdTold) != tc.want || (did == "reloaded sshd") != tc.want {
			t.Errorf("%s: %q, %v, %v", name, did, state, err)
		}
		if got := hungUp(m); tc.want != slices.Equal(got, []int{pid}) || !tc.want && len(got) != 0 {
			t.Errorf("%s: signalled %v", name, got)
		}
	}
}

// TestReloadPicksSSHD: with several listeners, the one on the ports of
// the settings is meant, then the one the usual pid file names.
func TestReloadPicksSSHD(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		ports []int
		// named is which the pid file names, and want which is told, -1
		// for none.
		named, want int
	}{
		"another port beside it": {ports: []int{2222, 22}, named: 0, want: 1},
		"only another port":      {ports: []int{2222}, named: -1, want: -1},
		"named on another port":  {ports: []int{200, 222}, named: 1, want: 1},
		"two on the port":        {ports: []int{22, 22}, named: 0, want: -1},
	} {
		s, m := newSteps(t)
		m.RemoveAll("/usr/bin/systemctl")
		var pids, want []int
		for _, p := range tc.ports {
			pids = append(pids, m.SSHD(p))
		}
		if tc.named >= 0 {
			m.Write(SSHDPIDFile, strconv.Itoa(pids[tc.named]))
		}
		if tc.want >= 0 {
			want = []int{pids[tc.want]}
		}
		if _, state, err := s.reloadSSHD(t.Context()); err != nil || (state == sshdTold) != (tc.want >= 0) || !slices.Equal(hungUp(m), want) {
			t.Errorf("%s: %v, %v, signalled %v of %v", name, state, err, hungUp(m), pids)
		}
	}
}

// beforeSignal is a machine on which something happens right before a
// signal is sent.
type beforeSignal struct {
	System
	do func(pid int)
}

func (b beforeSignal) SignalIf(pid int, sig syscall.Signal, ok func() bool) error {
	b.do(pid)
	return b.System.SignalIf(pid, sig, ok)
}

// TestReloadChecksAgain: a process that got sshd's pid meanwhile isn't
// signalled, even another sshd.
func TestReloadChecksAgain(t *testing.T) {
	t.Parallel()
	s, m := newSteps(t)
	m.RemoveAll("/usr/bin/systemctl")
	m.SSHD(22)
	s.sys = beforeSignal{s.sys, func(pid int) {
		f := procPath(pid, "stat")
		m.Write(f, strings.Replace(m.Read(f), strconv.Itoa(5000+pid), "9999", 1))
	}}
	if _, state, err := s.reloadSSHD(t.Context()); state != sshdUntold || err != nil || len(hungUp(m)) != 0 {
		t.Errorf("= %v, %v, signalled %v", state, err, hungUp(m))
	}
}

// awaitTimer waits until something waits on c, and fails when nothing
// does.
func awaitTimer(t *testing.T, c *clock.Fake) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if err := c.BlockUntil(ctx, 1); err != nil {
		t.Fatalf("nothing waits: %v", err)
	}
}

// TestReloadWaitsForSSHD: a reload is done once sshd listens on new
// sockets, in the same process or, as on Alpine, in another.
func TestReloadWaitsForSSHD(t *testing.T) {
	t.Parallel()
	gone := func(m *agenttest.Machine) {
		m.OnKill = func(pid int, _ syscall.Signal) { m.Exit(pid) }
	}
	s, m := newSteps(t)
	m.RemoveAll("/usr/bin/systemctl")
	m.OnKill = func(pid int, _ syscall.Signal) {
		m.Exit(pid)
		m.SSHD(22)
	}
	m.SSHD(22)
	if did, state, err := s.reloadSSHD(t.Context()); did != "reloaded sshd" || state != sshdTold || err != nil {
		t.Errorf("in another process = %q, %v, %v", did, state, err)
	}

	// One that is gone for good is noted, and the setting stays for an
	// sshd that starts later.
	s, m = newSteps(t)
	m.RemoveAll("/usr/bin/systemctl")
	gone(m)
	m.SSHD(22)
	c := clock.NewFake(time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC))
	s.clock = c
	done := make(chan error, 1)
	go func() {
		_, err := s.hostTrust(t.Context(), []string{testCAKey})
		done <- err
	}()
	for range int(sshdStartWait / sshdStartPoll) {
		awaitTimer(t, c)
		c.Advance(sshdStartPoll)
	}
	if err := <-done; !errors.Is(err, errUnseen) || m.Read(SSHDDropIn) == "" || s.pending() || !s.unseen() {
		t.Errorf("gone = %v, drop-in %q", err, m.Read(SSHDDropIn))
	}

	ctx, cancel := context.WithCancel(t.Context())
	s, m = newSteps(t)
	m.RemoveAll("/usr/bin/systemctl")
	s.clock = c
	m.OnKill = func(pid int, _ syscall.Signal) { m.Exit(pid); cancel() }
	m.SSHD(22)
	if _, _, err := s.reloadSSHD(ctx); !errors.Is(err, context.Canceled) {
		t.Errorf("cut short = %v", err)
	}
}

// TestReloadThroughSystemd: systemctl succeeds for a unit that isn't
// active, which says nothing of an sshd that runs without it, and an
// active socket starts sshd for a login.
func TestReloadThroughSystemd(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		active string
		sshd   bool
		did    string
		state  reloadState
		// shown is what systemd says of the socket unit.
		shown string
	}{
		"active":                   {active: "ssh.service", sshd: true, did: "reloaded sshd", state: sshdTold},
		"without its unit":         {sshd: true, did: "reloaded sshd", state: sshdTold},
		"a socket":                 {active: "sshd.socket", did: "systemd starts sshd for a login, and it reads the settings then", state: sshdTold, shown: "Accept=no\nTriggers=sshd.service\n"},
		"a socket for each login":  {active: "sshd.socket", did: "systemd starts sshd for a login, and it reads the settings then", state: sshdTold, shown: "Accept=yes\nTriggers=\n"},
		"another service's socket": {active: "sshd.socket", did: "sshd wasn't seen running; it reads the settings when it starts", shown: "Accept=no\nTriggers=web.service\n"},
		"stopped":                  {did: "sshd wasn't seen running; it reads the settings when it starts"},
	} {
		s, m := newSteps(t)
		m.Handle("systemctl", func(_ context.Context, out io.Writer, args []string) error {
			switch {
			case args[0] == "is-active" && args[2] != tc.active:
				return errors.New("exit status 3")
			case args[0] == "show" && args[2] == "sshd.socket":
				_, _ = io.WriteString(out, tc.shown)
			}
			return agenttest.ErrDefault
		})
		if tc.sshd {
			m.SSHD(22)
		}
		if did, state, err := s.reloadSSHD(t.Context()); did != tc.did || state != tc.state || err != nil {
			t.Errorf("%s = %q, %v, %v", name, did, state, err)
		}
		if got := len(hungUp(m)); (got == 1) != (tc.sshd && tc.active == "") {
			t.Errorf("%s: %d signals", name, got)
		}
	}
}

// startsMeanwhile is a machine on which sshd starts, without the agent's
// drop-in, while the agent looks for one: it is taken away once sshd's files
// were checked, and sshd listens once the agent has listed the listeners.
type startsMeanwhile struct {
	System
	m *agenttest.Machine
	// checks is how many checks of the files come before.
	checks           int
	checked, started bool
}

func (w *startsMeanwhile) Run(ctx context.Context, out io.Writer, name string, args ...string) error {
	err := w.System.Run(ctx, out, name, args...)
	if slices.Equal(args, []string{"-t"}) {
		if w.checks--; w.checks == 0 {
			w.checked = true
			w.m.RemoveAll(SSHDDropIn)
		}
	}
	return err
}

func (w *startsMeanwhile) ReadFile(path string) ([]byte, error) {
	b, err := w.System.ReadFile(path)
	if path == "/proc/net/tcp" && w.checked && !w.started {
		w.started = true
		w.m.SSHD(22)
	}
	return b, err
}

// TestHostTrustMovedMeanwhile: an sshd that started while the setting was
// gone isn't said to trust the SSH CA, and reads it with the next plan.
func TestHostTrustMovedMeanwhile(t *testing.T) {
	t.Parallel()
	keys := []string{testCAKey}
	for name, checks := range map[string]int{"set before": 1, "just set": 2} {
		s, m := newSteps(t)
		m.RemoveAll("/usr/bin/systemctl")
		if checks == 1 {
			if _, err := s.hostTrust(t.Context(), keys); !errors.Is(err, errUnseen) {
				t.Fatalf("%s: without an sshd = %v", name, err)
			}
		}
		own := s
		w := &startsMeanwhile{System: s.sys, m: m, checks: checks}
		s.sys = w
		got, err := s.hostTrust(t.Context(), keys)
		if !w.started {
			t.Fatalf("%s: sshd didn't start", name)
		}
		if err == nil || !own.unseen() {
			t.Errorf("%s: %q, %v, unseen %v", name, got, err, own.unseen())
		}
		// It is put back.
		m.Write(SSHDDropIn, hostDirective)
		if got, err := own.hostTrust(t.Context(), keys); got != "sshd trusts the SSH CA; reloaded sshd" || err != nil || len(hungUp(m)) != 1 {
			t.Errorf("%s: then = %q, %v, %d signals", name, got, err, len(hungUp(m)))
		}
	}
}

// TestHostTrustUnseen: a host whose sshd the agent didn't see keeps the
// setting and doesn't count as trusting the SSH CA, at each plan, until
// the agent found an sshd and had it reload.
func TestHostTrustUnseen(t *testing.T) {
	t.Parallel()
	s, m := newSteps(t)
	m.RemoveAll("/usr/bin/systemctl")
	keys := []string{testCAKey}
	for range 2 {
		if _, err := s.hostTrust(t.Context(), keys); !errors.Is(err, errUnseen) || !s.trustSet() || s.pending() {
			t.Fatalf("without an sshd = %v, set %v, pending %v", err, s.trustSet(), s.pending())
		}
	}
	// One that couldn't start again isn't told to, nor counted.
	if err := s.dropTold(); err != nil {
		t.Fatal(err)
	}
	pid := m.SSHD(22, "-o", "PidFile=none")
	m.Handle("sshd", func(_ context.Context, _ io.Writer, args []string) error {
		if slices.Equal(args, []string{"-t"}) {
			return errors.New("exit status 1")
		}
		return agenttest.ErrDefault
	})
	if _, err := s.hostTrust(t.Context(), keys); err == nil || !strings.Contains(err.Error(), "it wasn't reloaded") || len(hungUp(m)) != 0 {
		t.Errorf("one that can't start again = %v", err)
	}
	m.Handle("sshd", func(context.Context, io.Writer, []string) error { return agenttest.ErrDefault })
	if err := s.noteTold(sshdToldNote{Settings: s.settingsStamp(), Sockets: s.listeningSockets()}); err != nil {
		t.Fatal(err)
	}
	if got, err := s.hostTrust(t.Context(), keys); got != "sshd trusts the SSH CA; reloaded sshd" || err != nil || !slices.Equal(hungUp(m), []int{pid}) {
		t.Errorf("once it runs = %q, %v", got, err)
	}
	if got, err := s.hostTrust(t.Context(), keys); got != "" || err != nil || len(hungUp(m)) != 1 {
		t.Errorf("then = %q, %v", got, err)
	}

	// An interrupted change that someone finished by hand counts no more
	// than the agent's own.
	s, m = newSteps(t)
	m.RemoveAll("/usr/bin/systemctl")
	if err := s.beginEdit(sshdEdit{Path: SSHDDropIn, New: []byte("x\n")}); err != nil {
		t.Fatal(err)
	}
	m.Write(SSHDDropIn, hostDirective+"Banner none\n")
	if _, err := s.hostTrust(t.Context(), keys); !errors.Is(err, errUnseen) || s.pending() {
		t.Errorf("after an interrupted change = %v, pending %v", err, s.pending())
	}

	// What can't be noted, or stays noted, fails the change.
	for name, running := range map[string]bool{"noting it": false, "taking the note back": true} {
		s, m := newSteps(t)
		m.RemoveAll("/usr/bin/systemctl")
		if running {
			m.SSHD(22)
		}
		if err := os.MkdirAll(filepath.Join(s.stateDir, sshdUnseenName, "x"), 0o700); err != nil {
			t.Fatal(err)
		}
		if _, err := s.hostTrust(t.Context(), keys); err == nil || errors.Is(err, errUnseen) || s.trustSet() {
			t.Errorf("%s = %v", name, err)
		}
	}
	s, m = newSteps(t)
	m.RemoveAll("/usr/bin/systemctl")
	if err := os.WriteFile(s.stateDir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.reloadHost(t.Context()); err == nil || errors.Is(err, errUnseen) {
		t.Errorf("without a state directory = %v", err)
	}
}

// TestSupervisorLeavesOthersSSHD: in a container whose image started
// sshd with no pid file, the agent reloads that one and starts none.
func TestSupervisorLeavesOthersSSHD(t *testing.T) {
	t.Parallel()
	s, m, _ := newContainer(t)
	pid := m.SSHD(22, "-o", "PidFile=none")
	out, err := s.sshd(t.Context(), []string{testCAKey})
	if err != nil || !strings.HasSuffix(out, "; reloaded sshd") || !slices.Equal(hungUp(m), []int{pid}) {
		t.Errorf("the step = %q, %v", out, err)
	}
	if started, err := s.sup.ensure(t.Context()); started || err != nil || starts(m) != 0 {
		t.Errorf("ensure = %v, %v", started, err)
	}
}

// TestUntoldSSHD: a server's sshd that runs, but that the agent isn't
// sure of, doesn't fail its step, whose detail doesn't call it a success,
// and the agent tries again until it could tell it, also after a restart
// of its own.
func TestUntoldSSHD(t *testing.T) {
	t.Parallel()
	s, m, c := newContainer(t)
	pid := m.SSHD(22)
	m.Write(SSHDPIDFile, fmt.Sprint(pid))
	holder := m.Process("holder", "S")
	setUIDs(m, holder, 0, 0, 0, 0)
	m.Link(m.Socket(pid), procPath(holder, "fd/9"))
	out, err := s.sshd(t.Context(), []string{testCAKey})
	if err != nil || !strings.HasPrefix(out, "couldn't tell sshd to read its settings") || len(hungUp(m)) != 0 || starts(m) != 0 {
		t.Fatalf("the step = %q, %v", out, err)
	}
	s.sup = newSSHDSupervisor(s.sys, s.stateDir, c, slog.New(slog.DiscardHandler), testSSHDBackoff)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { s.sup.retryReloads(ctx); close(done) }()
	awaitTimer(t, c)
	c.Advance(planEvery)
	awaitTimer(t, c)
	if len(hungUp(m)) != 0 {
		t.Errorf("signalled %v", hungUp(m))
	}
	m.Exit(holder)
	c.Advance(planEvery)
	eventually(t, "the note's end", func() bool {
		_, err := os.Stat(filepath.Join(s.stateDir, sshdUntoldName))
		return errors.Is(err, os.ErrNotExist)
	})
	if got := hungUp(m); !slices.Equal(got, []int{pid}) {
		t.Errorf("signalled %v", got)
	}
	// A later step's note wakes it again, and a failed try stays noted.
	if err := s.dropTold(); err != nil {
		t.Fatal(err)
	}
	m.Fail("kill", errors.New("not permitted"), "")
	if err := s.sup.noteUntold(true); err != nil {
		t.Fatal(err)
	}
	awaitTimer(t, c)
	c.Advance(planEvery)
	awaitTimer(t, c)
	if _, err := os.Stat(filepath.Join(s.stateDir, sshdUntoldName)); err != nil {
		t.Errorf("the note = %v", err)
	}
	cancel()
	<-done
	// What can't be noted, or stays noted, fails the step.
	for _, on := range []bool{true, false} {
		s, _, _ := newContainer(t)
		if err := os.MkdirAll(filepath.Join(s.stateDir, sshdUntoldName, "x"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := s.sup.noteUntold(on); err == nil {
			t.Errorf("noting %v over a folder worked", on)
		}
	}
	if err := os.RemoveAll(s.stateDir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.stateDir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.sup.noteUntold(true); err == nil {
		t.Error("noted without a state directory")
	}
}

// TestSharedSocket: an sshd whose socket systemd holds too, as one
// started by a socket unit, keeps it when it reloads, so the agent isn't
// sure of it and leaves it alone, at every plan.
func TestSharedSocket(t *testing.T) {
	t.Parallel()
	for name, hold := range map[string]func(m *agenttest.Machine, pid int){
		"held": func(m *agenttest.Machine, pid int) { m.Link(m.Socket(pid), "/proc/1/fd/50") },
		// Its files can't be read: it may hold it.
		"unreadable": func(*agenttest.Machine, int) {},
	} {
		s, m := newSteps(t)
		m.RemoveAll("/usr/bin/systemctl")
		m.Write("/proc/1/stat", "1 (systemd) S 0 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 5 1 1\n")
		setUIDs(m, 1, 0, 0, 0, 0)
		hold(m, m.SSHD(22))
		for range 2 {
			if _, err := s.hostTrust(t.Context(), []string{testCAKey}); !errors.Is(err, errUnseen) || !s.trustSet() || len(hungUp(m)) != 0 {
				t.Errorf("%s: %v, set %v, signalled %v", name, err, s.trustSet(), hungUp(m))
			}
		}
	}
}

// TestToldOnce: an sshd that didn't listen again in time isn't told of
// the same setting again. Once it has other sockets, also as another
// process, it has read it.
func TestToldOnce(t *testing.T) {
	t.Parallel()
	keys := []string{testCAKey}
	for name, tc := range map[string]struct {
		later func(m *agenttest.Machine, pid int)
		// hup says it is told again.
		hup bool
	}{
		"new sockets":     {later: func(m *agenttest.Machine, pid int) { m.Listen(pid, 22) }},
		"another process": {later: func(m *agenttest.Machine, pid int) { m.Exit(pid); m.SSHD(22) }},
		"another boot":    {later: func(m *agenttest.Machine, _ int) { m.Write(bootIDFile, "b2\n") }},
		"another setting": {later: func(m *agenttest.Machine, _ int) { m.RemoveAll(SSHDDropIn) }, hup: true},
	} {
		s, m := newSteps(t)
		m.RemoveAll("/usr/bin/systemctl")
		m.Write(bootIDFile, "b1\n")
		m.Write("/proc/1/stat", "1 (init) S 0 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 5 1 1\n")
		if _, err := s.hostTrust(t.Context(), keys); !errors.Is(err, errUnseen) {
			t.Fatalf("%s: without an sshd = %v", name, err)
		}
		pid := m.SSHD(22)
		if err := s.noteTold(sshdToldNote{Settings: s.settingsStamp(), Sockets: s.listeningSockets(), Told: s.listeningSockets()}); err != nil {
			t.Fatal(err)
		}
		for range 2 {
			if _, err := s.hostTrust(t.Context(), keys); !errors.Is(err, errUnseen) || len(hungUp(m)) != 0 {
				t.Errorf("%s: told = %v, signalled %v", name, err, hungUp(m))
			}
		}
		tc.later(m, pid)
		want := knownSSHD
		if tc.hup {
			want = reloadedSSHD
		}
		if got, err := s.hostTrust(t.Context(), keys); err != nil || !strings.HasSuffix(got, want) || (len(hungUp(m)) == 1) != tc.hup {
			t.Errorf("%s = %q, %v, signalled %v", name, got, err, hungUp(m))
		}
		if n, ok := s.told(); !ok || len(n.Told) > 0 {
			t.Errorf("%s: the note is %+v, %v", name, n, ok)
		}
	}

	// A note that can't go keeps the setting from changing, and one that
	// can't be written fails the reload.
	s, m, _ := newContainer(t)
	if err := os.MkdirAll(filepath.Join(s.stateDir, sshdToldName, "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := s.sshd(t.Context(), keys); err == nil || m.Read(SSHDDropIn) != "" {
		t.Errorf("a server's change = %v", err)
	}
	if _, err := s.hostTrust(t.Context(), keys); err == nil || m.Read(SSHDDropIn) != "" || s.pending() {
		t.Errorf("a host's change = %v", err)
	}
	if err := s.undoEdit(sshdEdit{Path: SSHDDropIn}); err == nil {
		t.Error("a change was undone")
	}
	if err := s.noteTold(sshdToldNote{}); err == nil {
		t.Error("noted over a folder")
	}
	if err := os.RemoveAll(s.stateDir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.stateDir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.noteTold(sshdToldNote{}); err == nil {
		t.Error("noted without a state directory")
	}
}

// TestSSHDFromElsewhere: root's sshd that isn't an installed one, named
// by the usual pid file and listening, runs, so the agent starts no
// other, but isn't sure of it.
func TestSSHDFromElsewhere(t *testing.T) {
	t.Parallel()
	s, m, _ := newContainer(t)
	pid := m.SSHD(22)
	m.Exec("/opt/sshd")
	m.Link("/opt/sshd", procPath(pid, "exe"))
	m.Write(SSHDPIDFile, fmt.Sprint(pid))
	out, err := s.sshd(t.Context(), []string{testCAKey})
	if err != nil || !strings.HasPrefix(out, "couldn't tell sshd") || starts(m) != 0 || len(hungUp(m)) != 0 {
		t.Errorf("= %q, %v, ran %q", out, err, m.Ran())
	}
}

// TestUsersProcesses: the agent reads neither the command line nor the
// open files of a user's process that calls itself sshd, which can be
// huge.
func TestUsersProcesses(t *testing.T) {
	t.Parallel()
	s, m, _ := newContainer(t)
	pid := m.SSHD(22)
	theirs := m.SSHD(22)
	setUIDs(m, theirs, 1000, 1000, 1000, 1000)
	m.Link(m.Socket(pid), procPath(theirs, "fd/3"))
	r := &readRecorder{System: s.sys}
	s.sys = r
	if _, state, err := s.reloadSSHD(t.Context()); err != nil || state != sshdTold || !slices.Equal(hungUp(m), []int{pid}) {
		t.Errorf("= %v, %v, signalled %v", state, err, hungUp(m))
	}
	for _, f := range []string{"cmdline", "fd"} {
		if slices.Contains(r.read, procPath(theirs, f)) || !slices.Contains(r.read, procPath(pid, f)) {
			t.Errorf("read %q", r.read)
		}
	}
}

// readRecorder keeps which files and folders are read.
type readRecorder struct {
	System
	read []string
}

func (r *readRecorder) ReadFile(p string) ([]byte, error) {
	r.read = append(r.read, p)
	return r.System.ReadFile(p)
}

func (r *readRecorder) ReadDir(p string) ([]fs.DirEntry, error) {
	r.read = append(r.read, p)
	return r.System.ReadDir(p)
}

// TestReloadOutOfTime: a search that took too long signals nothing.
func TestReloadOutOfTime(t *testing.T) {
	t.Parallel()
	for name, late := range map[string]bool{"while searching": false, "right before the signal": true} {
		s, m := newSteps(t)
		m.SSHD(22)
		ctx, cancel := context.WithCancel(t.Context())
		if late {
			s.sys = beforeSignal{s.sys, func(int) { cancel() }}
		} else {
			cancel()
		}
		if did, _, err := s.hangUpSSHD(ctx); did != "" || !errors.Is(err, context.Canceled) || len(hungUp(m)) != 0 {
			t.Errorf("%s = %v, %v, signalled %v", name, did, err, hungUp(m))
		}
		cancel()
	}
	s, m := newSteps(t)
	pid := m.SSHD(22)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if !s.shared(ctx, sshdListener{pid: pid}) {
		t.Error("sure of an sshd without a look at the others")
	}
}

// TestRetryOnlyTells: the retry neither tells an sshd again that the step
// told meanwhile, nor starts one that doesn't run.
func TestRetryOnlyTells(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct{ runs, noted bool }{
		"told meanwhile": {runs: true}, "stopped": {noted: true},
	} {
		s, m, c := newContainer(t)
		if tc.runs {
			m.SSHD(22)
		}
		if err := s.sup.noteUntold(true); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() { s.sup.retryReloads(ctx); close(done) }()
		awaitTimer(t, c)
		if !tc.noted {
			if err := s.sup.noteUntold(false); err != nil {
				t.Fatal(err)
			}
		}
		c.Advance(planEvery)
		eventually(t, name+": the retry's end", func() bool {
			_, err := os.Stat(filepath.Join(s.stateDir, sshdUntoldName))
			return errors.Is(err, fs.ErrNotExist) && c.Waiters() == 0
		})
		cancel()
		<-done
		if len(hungUp(m)) != 0 || starts(m) != 0 {
			t.Errorf("%s: ran %q", name, m.Ran())
		}
	}
}

// TestCutTitle: an sshd whose title has no room for its arguments counts
// on a server when a usual pid file names it, and never on a registered
// host, which would say it trusts the SSH CA.
func TestCutTitle(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct{ server, named, want bool }{
		"a server's":      {server: true, named: true, want: true},
		"a server's, but": {server: true},
		"a host's":        {named: true},
	} {
		s, m := newSteps(t)
		if tc.server {
			s, m, _ = newContainer(t)
		}
		m.RemoveAll("/usr/bin/systemctl")
		pid := m.SSHD(22)
		m.Write(procPath(pid, "cmdline"), "sshd: /usr/s\x00")
		if tc.named {
			m.Write(SSHDPIDFile, fmt.Sprint(pid))
		}
		_, state, err := s.reloadSSHD(t.Context())
		if want := map[bool]reloadState{true: sshdTold, false: sshdUntold}[tc.want]; err != nil || state != want || (len(hungUp(m)) == 1) != tc.want {
			t.Errorf("%s: %v, %v, signalled %v", name, state, err, hungUp(m))
		}
	}
}

// TestSSHDWrapper: a script earlier in the path that runs the installed
// sshd doesn't hide it.
func TestSSHDWrapper(t *testing.T) {
	t.Parallel()
	s, m, _ := newContainer(t)
	m.Exec("/usr/local/sbin/sshd")
	pid := m.SSHD(22)
	m.Write(SSHDPIDFile, fmt.Sprint(pid))
	if _, state, err := s.reloadSSHD(t.Context()); err != nil || state != sshdTold || !slices.Equal(hungUp(m), []int{pid}) {
		t.Errorf("= %v, %v, signalled %v", state, err, hungUp(m))
	}
}

// TestForkedSSHD: a child that sshd just forked for a connection, still
// with its title, handler and sockets, isn't another listener.
func TestForkedSSHD(t *testing.T) {
	t.Parallel()
	s, m, _ := newContainer(t)
	pid := m.SSHD(22)
	for range 3 {
		child := m.SSHD(22)
		f := procPath(child, "stat")
		m.Write(f, strings.Replace(m.Read(f), "(sshd) S 1 ", fmt.Sprintf("(sshd) S %d ", pid), 1))
		m.Link(m.Socket(pid), procPath(child, "fd/3"))
	}
	if _, state, err := s.reloadSSHD(t.Context()); err != nil || state != sshdTold || !slices.Equal(hungUp(m), []int{pid}) {
		t.Errorf("= %v, %v, signalled %v", state, err, hungUp(m))
	}
}

// TestStalePIDFile: a process with the pid of a stale pid file and sshd's
// name, but not root's, or not sshd and not listening, doesn't keep the
// supervisor from starting sshd.
func TestStalePIDFile(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(m *agenttest.Machine, pid int){
		"a user's": func(m *agenttest.Machine, pid int) { setUIDs(m, pid, 1000, 1000, 1000, 1000) },
		"another program": func(m *agenttest.Machine, pid int) {
			m.Exec("/tmp/sshd")
			m.Link("/tmp/sshd", procPath(pid, "exe"))
			m.RemoveAll(procPath(pid, "fd/3"))
		},
	} {
		s, m, _ := newContainer(t)
		pid := m.SSHD(22)
		change(m, pid)
		m.Write(SSHDPIDFile, fmt.Sprint(pid))
		if started, err := s.sup.ensure(t.Context()); !started || err != nil || starts(m) != 1 {
			t.Errorf("%s: started %v, %v", name, started, err)
		}
	}
}

// TestManagedOtherPort: a server's sshd on a port its settings don't
// name, without a usual pid file, isn't taken for a stopped one.
func TestManagedOtherPort(t *testing.T) {
	t.Parallel()
	s, m, _ := newContainer(t)
	m.Write("/proc/1/comm", "runit\n")
	m.SSHD(2222)
	if _, state, err := s.reloadSSHD(t.Context()); state != sshdUntold || err != nil || len(hungUp(m)) != 0 {
		t.Errorf("= %v, %v", state, err)
	}
}

// TestFindSSHDWithoutProcesses: nothing is found where there is no sshd
// or /proc can't be read.
func TestFindSSHDWithoutProcesses(t *testing.T) {
	t.Parallel()
	s, m := newSteps(t)
	m.SSHD(22)
	if got := (steps{sys: failReadDir{s.sys.(HostSystem)}}).sshdListeners(nil); got != nil {
		t.Errorf("without a list = %v", got)
	}
	m.RemoveAll("/usr/sbin/sshd")
	if _, sure, _ := s.findSSHD(t.Context()); sure {
		t.Error("found an sshd that isn't installed")
	}
}

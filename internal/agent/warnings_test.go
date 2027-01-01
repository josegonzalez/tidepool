package agent

import (
	"context"
	"errors"
	"io"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/agent/agenttest"
)

// preloadWarning is what every program says to standard error on a host
// whose /etc/ld.so.preload names a library that is gone.
const preloadWarning = "ERROR: ld.so: object '/lib/gone.so' from /etc/ld.so.preload cannot be preloaded (cannot open shared object file): ignored.\n"

// warned is the system sys on which each command warns of text first.
func warned(sys System, text string) System {
	h := sys.(HostSystem)
	run := h.Command
	h.Command = func(ctx context.Context, out io.Writer, name string, args ...string) error {
		_, _ = io.WriteString(errorsOf(out), text)
		return run(ctx, out, name, args...)
	}
	return h
}

// readLog is a system that notes the files that are read.
type readLog struct {
	System
	paths []string
}

func (r *readLog) ReadFileMax(path string, limit int64) ([]byte, error) {
	r.paths = append(r.paths, path)
	return r.System.ReadFileMax(path, limit)
}

// TestWarnedAccounts: a warning beside an account, its groups or sudo's
// version isn't a part of them.
func TestWarnedAccounts(t *testing.T) {
	t.Parallel()
	s, m := newHostSteps(t)
	s.sys = warned(s.sys, preloadWarning)
	m.Write(passwdFile, m.Read(passwdFile)+"dee:x:7000:7000::/home/dee:/bin/bash\n")
	m.Write(groupFile, m.Read(groupFile)+"ldap:x:5000:dee,eve\n")
	ctx := t.Context()
	if got, err := s.lookup(ctx, "passwd", "7000"); got != "dee" || err != nil {
		t.Errorf("the account = %q, %v", got, err)
	}
	if got, err := s.lookup(ctx, "passwd", "none"); got != "" || err != nil {
		t.Errorf("no account = %q, %v", got, err)
	}
	if got, err := s.members(ctx, "ldap"); !slices.Equal(got, []string{"dee", "eve"}) || err != nil {
		t.Errorf("the members = %q, %v", got, err)
	}
	if got, err := s.groupsOf(ctx, "dee"); !slices.Equal(got, []string{"dee", "ldap"}) || err != nil {
		t.Errorf("the groups = %q, %v", got, err)
	}
	if r, err := s.hostGuest(ctx, ivy); err != nil || !r.Made {
		t.Errorf("a new account = %+v, %v", r, err)
	}
	// Only sudo-rs, known by its version, has to be read for settings that
	// name the account.
	s, m = newHostSteps(t)
	s.sys = warned(s.sys, preloadWarning)
	m.Write(mainSudoers, "ALL ALL=(ALL) ALL\nDefaults:ivy !targetpw\n")
	m.Handle("sudo", func(_ context.Context, out io.Writer, args []string) error {
		text := "sudo-rs 0.2.13\n"
		if args[0] != "-V" {
			text = "User " + args[len(args)-1] + " may run the following commands on h:\n    (ALL) ALL\n"
		}
		_, err := io.WriteString(out, text)
		return err
	})
	if _, err := s.hostGuest(ctx, ivy); err == nil || !strings.Contains(err.Error(), "has sudo settings that name it") {
		t.Errorf("sudo-rs: %v", err)
	}
}

// TestWarnedFailures: what a command that fails says to standard error is
// in the error, after what it printed before.
func TestWarnedFailures(t *testing.T) {
	t.Parallel()
	s, m := newHostSteps(t)
	s.sys = warned(s.sys, preloadWarning)
	sudo := func(_ context.Context, out io.Writer, args []string) error {
		if args[0] != "-V" {
			_, err := io.WriteString(out, "User x may run the following commands on h:\n    (ALL) ALL\n")
			return err
		}
		_, _ = io.WriteString(out, "printed\n")
		return agenttest.ExitStatus(1)
	}
	for _, c := range []string{"getent", "id"} {
		m.Handle(c, func(_ context.Context, out io.Writer, _ []string) error {
			_, _ = io.WriteString(out, "printed\n")
			return agenttest.ExitStatus(1)
		})
	}
	m.Handle("sudo", sudo)
	ctx := t.Context()
	for name, tc := range map[string]struct {
		ask  func() error
		says string
	}{
		"lookup":   {func() error { _, err := s.lookup(ctx, "passwd", "dee"); return err }, "getent failed: exit status 1"},
		"members":  {func() error { _, err := s.members(ctx, "ldap"); return err }, "getent failed: exit status 1"},
		"groupsOf": {func() error { _, err := s.groupsOf(ctx, "dee"); return err }, "reading the groups of dee: exit status 1"},
		"extraRights": {func() error { _, err := s.extraRights(ctx, ivy); return err },
			"reading the groups of the account: exit status 1"},
		"extraSudo": {func() error { _, err := s.extraSudo(ctx, "/usr/bin/sudo", ivy, false); return err }, "asking sudo which it is: exit status 1"},
	} {
		err := tc.ask()
		oe, ok := errors.AsType[*outputError](err)
		if !ok || err.Error() != tc.says || oe.output != "printed\n"+preloadWarning {
			t.Errorf("%s = %v, %+v", name, err, oe)
		}
	}
}

// TestWarnedSystemd: a warning of systemctl isn't taken for what it shows.
func TestWarnedSystemd(t *testing.T) {
	t.Parallel()
	f := newOwn(t)
	f.Handle("systemctl", func(_ context.Context, out io.Writer, args []string) error {
		text := f.shows
		if args[0] == "--version" {
			text = "systemd 257 (test)\n+PAM\n"
		}
		_, err := io.WriteString(out, text)
		return err
	})
	f.own.steps.sys = warned(f.own.steps.sys, preloadWarning)
	if v := f.own.version(t.Context(), "systemctl"); v != 257 {
		t.Errorf("version %d", v)
	}
	// Neither a file, a unit nor a pid that a warning names counts.
	f.own.steps.sys = warned(f.own.steps.sys, "/etc/systemd/system/a.conf Accept=yes ssh.service 3001\n")
	f.Write("/proc/"+strconv.Itoa(f.pid)+"/cgroup", "0::/system.slice/ssh.service\n")
	f.shows = "/usr/lib/systemd/system/ssh.service\n"
	f.own.from = &sshdListener{pid: f.pid}
	f.own.sayLimits(t.Context(), "systemctl")
	if !slices.Contains(f.Ran(), "systemctl show --property=FragmentPath,DropInPaths --value ssh.service") {
		t.Errorf("ran %q", f.Ran())
	}
	if f.warnings() != 0 {
		t.Errorf("logged %s", f.logs)
	}
	read := &readLog{System: f.own.steps.sys}
	f.own.steps.sys, f.shows = read, "0\n"
	f.own.sweep(t.Context(), "systemctl")
	if len(read.paths) != 0 {
		t.Errorf("read %q", read.paths)
	}
}

// TestWarnedUnits: nor is it taken for the unit's process, or for a socket
// that starts sshd.
func TestWarnedUnits(t *testing.T) {
	t.Parallel()
	s, m := newHostSteps(t)
	s.sys = warned(s.sys, "MainPID=7 Accept=yes ssh.service\n")
	pid := m.SSHD(sshdPort)
	m.Handle("systemctl", func(_ context.Context, out io.Writer, args []string) error {
		text := "Accept=no\nTriggers=other.service\n"
		if slices.Contains(args, "--property=MainPID") {
			text = "MainPID=" + strconv.Itoa(pid) + "\n"
		}
		_, err := io.WriteString(out, text)
		return err
	})
	if l := s.unitSSHD(t.Context(), "systemctl", "ssh.service"); l.pid != pid {
		t.Errorf("the unit's process is %d, not %d", l.pid, pid)
	}
	// Nothing listens, as when systemd holds no socket yet.
	m.Exit(pid)
	m.RemoveAll("/proc/net")
	if s.startsForLogins(t.Context(), "systemctl") {
		t.Error("systemd starts sshd for a login")
	}
}

// TestWarnedDocker: a container that runs again is found beside a warning,
// also when docker says with one that the old one is gone.
func TestWarnedDocker(t *testing.T) {
	t.Parallel()
	e := newFollowEnv(t)
	e.s.sys = warned(e.s.sys, preloadWarning)
	e.f.config = newConfig
	e.write(oldRecord(e.a.Uid))
	e.still("the container is there")
	e.gone, e.ps = true, rebuiltID+"\n"
	if got, err := e.follow(); err != nil || got.Container != rebuiltID {
		t.Errorf("= %+v, %v", got, err)
	}
}

// TestWarnedLogins: an entry of a directory counts beside a warning that
// doesn't end its line, also for a login with root's uid.
func TestWarnedLogins(t *testing.T) {
	t.Parallel()
	const warning = "nss: no server"
	far := directory("passwd", "far", "far:x:0:0::/root:/bin/sh\n", nil)
	s, m := newSteps(t)
	s.sys = warned(s.sys, warning)
	m.Write(SSHDConfig, "PermitRootLogin no\n")
	m.SSHD(sshdPort)
	far(m)
	if refused, err := s.rootRefused(t.Context(), "far"); !refused || err != nil {
		t.Errorf("root's uid: refused %v, %v", refused, err)
	}
	if f := passwdLine(t.Context(), s.sys, "none", 0); f != nil {
		t.Errorf("no account = %q", f)
	}

	e := newDirectEnv(t)
	e.d.sys = warned(e.d.sys, warning)
	far(e.m)
	for login, want := range map[string]int{"far": 0, "ada": 1000, "none": -1} {
		if uid, err := e.d.uidOf(t.Context(), login); uid != want || err != nil {
			t.Errorf("%s is %d, %v", login, uid, err)
		}
	}
	e.m.Fail("getent", agenttest.ExitStatus(1), "")
	_, err := e.d.passwd(t.Context(), "far", 0)
	if oe, ok := errors.AsType[*outputError](err); !ok || oe.output != warning {
		t.Errorf("a failure = %v, %+v", err, oe)
	}
}

// TestWarnedAlone: a warning without an answer says nothing of an account's
// groups, nor which sudo it is.
func TestWarnedAlone(t *testing.T) {
	t.Parallel()
	for _, answer := range []string{"", " \n"} {
		s, m := newHostSteps(t)
		s.sys = warned(s.sys, preloadWarning)
		m.Handle("id", func(_ context.Context, out io.Writer, _ []string) error {
			_, err := io.WriteString(out, answer)
			return err
		})
		m.Handle("sudo", func(_ context.Context, out io.Writer, args []string) error {
			text := answer
			if args[0] != "-V" {
				text = "User x may run the following commands on h:\n    (ALL) ALL\n"
			}
			_, err := io.WriteString(out, text)
			return err
		})
		ctx := t.Context()
		_, groups := s.groupsOf(ctx, "dee")
		_, sudo := s.extraSudo(ctx, "/usr/bin/sudo", ivy, false)
		_, made := s.hostGuest(ctx, ivy)
		for says, err := range map[string]error{
			"reading the groups of dee: it succeeded without an answer":         groups,
			"asking sudo which it is: it succeeded without an answer":           sudo,
			"reading the groups of the account: it succeeded without an answer": made,
		} {
			oe, ok := errors.AsType[*outputError](err)
			if !ok || err.Error() != says || oe.output != answer+preloadWarning {
				t.Errorf("%q: %v, %+v", answer, err, oe)
			}
		}
		if f := strings.Split(shadowOf(m, "ivy"), ":"); f[7] != endedExpiry {
			t.Errorf("%q: the account isn't ended: %q", answer, f)
		}
	}
}

// TestWarnedJobs: only a line that starts with a number is an at job.
func TestWarnedJobs(t *testing.T) {
	t.Parallel()
	s, m := newHostSteps(t)
	m.Exec("/usr/bin/atq")
	s.sys = warned(s.sys, "3 jobs of gus\n")
	m.Handle("atq", func(_ context.Context, out io.Writer, _ []string) error {
		_, err := io.WriteString(out, "no access for gus\n7\tFri Dec 25 10:00:00 2026 a gus\n8\tFri Dec 25 10:00:00 2026 a ada\n")
		return err
	})
	if got := s.atJobs(t.Context(), "gus"); !slices.Equal(got, []string{"7"}) {
		t.Errorf("the jobs = %q", got)
	}
}

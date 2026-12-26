package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/netip"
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

// takesPort has a user's process take sshd's port when sshd closes it to
// read its settings, so that sshd ends.
func takesPort(m *agenttest.Machine) {
	m.OnKill = func(pid int, _ syscall.Signal) { m.Exit(pid) }
}

// planTrust runs hostTrust, advancing the clock whenever it waits.
func planTrust(t *testing.T, s steps) (string, error) {
	t.Helper()
	c := clock.NewFake(time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC))
	s.clock = c
	type result struct {
		did string
		err error
	}
	done := make(chan result, 1)
	go func() {
		did, err := s.hostTrust(t.Context(), []string{testCAKey})
		done <- result{did, err}
	}()
	for {
		select {
		case r := <-done:
			return r.did, r.err
		case <-time.After(time.Millisecond):
			c.Advance(sshdStartPoll)
		}
	}
}

// TestHostKeepsPort: a registered host's sshd on a port that users may
// bind isn't told to read its settings, since one of them could take the
// port meanwhile. Once an admin has reloaded it, the host counts as
// trusting the SSH CA.
func TestHostKeepsPort(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		port  int
		start string
	}{
		"every port":  {22, "0\n"},
		"a high port": {2222, ""},
	} {
		s, m := newSteps(t)
		m.RemoveAll("/usr/bin/systemctl")
		m.Write("/proc/1/stat", "1 (init) S 0 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 5 1 1\n")
		if tc.start != "" {
			m.Write(portStartFile, tc.start)
		}
		pid := m.SSHD(tc.port)
		m.Write(SSHDPIDFile, strconv.Itoa(pid))
		takesPort(m)
		for range 2 {
			if _, err := planTrust(t, s); !errors.Is(err, errUnseen) || !strings.Contains(err.Error(), "reload sshd") || !s.trustSet() || len(hungUp(m)) != 0 {
				t.Fatalf("%s = %v, set %v, signalled %v", name, err, s.trustSet(), hungUp(m))
			}
		}
		m.Listen(pid, tc.port)
		if did, err := planTrust(t, s); err != nil || !strings.HasSuffix(did, knownSSHD) || len(hungUp(m)) != 0 {
			t.Errorf("%s: reloaded by hand = %q, %v, signalled %v", name, did, err, hungUp(m))
		}
	}
}

// TestSettingPutBack: an sshd that started while the agent's setting was
// moved away hasn't read it, though its sockets are new.
func TestSettingPutBack(t *testing.T) {
	t.Parallel()
	s, m := newSteps(t)
	m.RemoveAll("/usr/bin/systemctl")
	m.Write("/proc/1/stat", "1 (init) S 0 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 5 1 1\n")
	pid := m.SSHD(22)
	hang := true
	m.OnKill = func(pid int, _ syscall.Signal) {
		if hang {
			m.Exit(pid)
		}
	}
	if _, err := planTrust(t, s); !errors.Is(err, errUnseen) {
		t.Fatalf("not answered = %v", err)
	}
	hang = false
	aside := m.Path(SSHDDropIn) + ".aside"
	if err := os.Rename(m.Path(SSHDDropIn), aside); err != nil {
		t.Fatal(err)
	}
	next := m.SSHD(22)
	if err := os.Rename(aside, m.Path(SSHDDropIn)); err != nil {
		t.Fatal(err)
	}
	if did, err := planTrust(t, s); err != nil || !strings.HasSuffix(did, "reloaded sshd") {
		t.Errorf("= %q, %v", did, err)
	}
	if got := hungUp(m); len(got) != 2 || got[0] != pid || got[1] != next {
		t.Errorf("signalled %v, want %d and %d", got, pid, next)
	}
}

// TestSecondSSHDTold: when the sshd that was told ends, another that ran
// all along is told too, once.
func TestSecondSSHDTold(t *testing.T) {
	t.Parallel()
	s, m := newSteps(t)
	m.RemoveAll("/usr/bin/systemctl")
	m.Write("/proc/1/stat", "1 (init) S 0 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 5 1 1\n")
	first, second := m.SSHD(22), m.SSHD(222)
	m.Write(SSHDPIDFile, strconv.Itoa(second))
	m.OnKill = func(pid int, _ syscall.Signal) {
		if pid == first {
			m.Exit(pid)
		}
	}
	if _, err := planTrust(t, s); !errors.Is(err, errUnseen) {
		t.Fatalf("not answered = %v", err)
	}
	if did, err := planTrust(t, s); err != nil || !strings.HasSuffix(did, "reloaded sshd") {
		t.Errorf("= %q, %v", did, err)
	}
	if got := hungUp(m); len(got) != 2 || got[0] != first || got[1] != second {
		t.Errorf("signalled %v, want %d and %d", got, first, second)
	}
}

// limits has the machine's shell set the first port users may bind, as
// its kernel does, and says in the result what it was set to.
func limits(m *agenttest.Machine) *[]string {
	var set []string
	m.Handle("sh", func(_ context.Context, _ io.Writer, args []string) error {
		w := strings.Fields(args[1])
		set = append(set, w[1])
		m.Write(w[3], w[1]+"\n")
		return nil
	})
	return &set
}

// TestServerKeepsPort: the sshd of one of Tidepool's servers on a port
// that users may bind is told to read its settings while the agent keeps
// them off it, while none of them runs anything, or during the server's
// first sshd step.
func TestServerKeepsPort(t *testing.T) {
	t.Parallel()
	keys := []string{testCAKey}
	process := func(uid int) func(*agenttest.Machine) {
		return func(m *agenttest.Machine) { setUIDs(m, m.Process("web", "S"), uid, uid, uid, uid) }
	}
	for name, tc := range map[string]struct {
		change func(m *agenttest.Machine)
		limit  bool
		first  bool
		// why the agent doesn't tell it, "" when it does.
		why string
	}{
		"a limit it sets":   {change: process(1000), limit: true},
		"a user's process":  {change: process(1000), why: `"web" (process 102 of uid 1000) runs`},
		"nobody's process":  {change: process(65534), why: `"web" (process 102 of uid 65534) runs`},
		"the first step":    {change: process(1000), first: true},
		"a process's end":   {change: func(m *agenttest.Machine) { m.Process("sh", "S") }},
		"no user's process": {change: process(101)},
		"unreadable": {change: func(m *agenttest.Machine) {
			if err := os.MkdirAll(m.Path(procPath(m.Process("sh", "S"), "status")), 0o700); err != nil {
				t.Fatal(err)
			}
		}, why: "process 102, whose user the agent can't read, runs"},
	} {
		s, m, _ := newContainer(t)
		bootOf(m, 5)
		m.Write(portStartFile, "0\n")
		pid := m.SSHD(22)
		tc.change(m)
		if !tc.first {
			// An account of an earlier step.
			m.Write(PrincipalsDir+"/ada", "p\n")
		}
		var set *[]string
		if tc.limit {
			set = limits(m)
			m.OnKill = func(int, syscall.Signal) {
				if got := m.Read(portStartFile); got != "23\n" {
					t.Errorf("%s: the limit is %q during the reload", name, got)
				}
			}
		}
		did, err := s.sshd(t.Context(), keys)
		told := tc.why == ""
		if err != nil || (len(hungUp(m)) == 1) != told || strings.HasSuffix(did, "reloaded sshd") != told {
			t.Errorf("%s = %q, %v, signalled %v", name, did, err, hungUp(m))
		}
		if !told && (!strings.HasPrefix(did, openPort) || !strings.Contains(did, tc.why) || !strings.Contains(did, "password logins")) {
			t.Errorf("%s = %q", name, did)
		}
		if _, err := os.Stat(filepath.Join(s.stateDir, sshdUntoldName)); (err == nil) == told {
			t.Errorf("%s: noted = %v", name, err)
		}
		if tc.limit && !slices.Equal(*set, []string{"23", "0"}) {
			t.Errorf("%s: set the limit to %v", name, *set)
		}
		if name != "a user's process" {
			continue
		}
		// Once the user's processes have ended, it is told.
		m.RemoveAll("/proc/" + strconv.Itoa(pid+1))
		if did, state, err := s.reloadSSHD(t.Context()); did != "reloaded sshd" || state != sshdTold || err != nil || len(hungUp(m)) != 1 {
			t.Errorf("later = %q, %v, %v, signalled %v", did, state, err, hungUp(m))
		}
	}
}

// TestFirstStep: only a server whose first sshd step is under way counts
// as one nobody was let in to, not one that lost its notes or has some
// that were copied.
func TestFirstStep(t *testing.T) {
	t.Parallel()
	note := func(s steps) {
		if err := os.MkdirAll(s.stateDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := writeFile(s.stateDir, sshdFirstName, nil); err != nil {
			t.Fatal(err)
		}
	}
	for name, tc := range map[string]struct {
		prepare func(s steps, m *agenttest.Machine)
		want    bool
	}{
		"a new server":      {func(steps, *agenttest.Machine) {}, true},
		"interrupted":       {func(s steps, m *agenttest.Machine) { note(s); m.Write(SSHCAFile, "k\n"); m.Write(SSHDDropIn, "x\n") }, true},
		"lost notes":        {func(_ steps, m *agenttest.Machine) { m.Write(SSHCAFile, "k\n") }, false},
		"only the block":    {func(_ steps, m *agenttest.Machine) { m.Write(SSHDConfig, sshdBlockBegin+"\n"+sshdBlockEnd+"\n") }, false},
		"accounts":          {func(_ steps, m *agenttest.Machine) { m.Write(PrincipalsDir+"/ada", "p\n") }, false},
		"a copied note":     {func(s steps, m *agenttest.Machine) { note(s); m.Write(PrincipalsDir+"/ada", "p\n") }, false},
		"a configured sshd": {func(s steps, _ *agenttest.Machine) { note(s); _ = writeFile(s.stateDir, sshdConfigured, nil) }, false},
	} {
		s, m := newSteps(t)
		tc.prepare(s, m)
		if err := s.beginStep(); err != nil || s.firstStep() != tc.want {
			t.Errorf("%s = %v, %v, want %v", name, s.firstStep(), err, tc.want)
		}
	}
	// It ends with the step's success.
	s, m, _ := newContainer(t)
	m.Fail("sshd", errors.New("exit status 255"), "")
	if _, err := s.sshd(t.Context(), []string{testCAKey}); err == nil || !s.firstStep() {
		t.Errorf("a failed step = %v, first %v", err, s.firstStep())
	}
	m.Fail("sshd", nil, "")
	if _, err := s.sshd(t.Context(), []string{testCAKey}); err != nil || s.firstStep() {
		t.Errorf("a step = %v, first %v", err, s.firstStep())
	}
}

// addresses gives the fake sshd pid a new socket on each address of
// /proc/net/tcp's form, and other sockets to nobody.
func addresses(m *agenttest.Machine, pid, inode int, own []string, others ...string) {
	m.RemoveAll(procPath(pid, "fd"))
	m.Link("/dev/null", procPath(pid, "fd/0"))
	tcp := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
	for i, a := range append(slices.Clone(own), others...) {
		tcp += fmt.Sprintf("   0: %s 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 %d 1 0 100 0 0 10 0\n", a, inode+i)
		if i < len(own) {
			m.Link(fmt.Sprintf("socket:[%d]", inode+i), procPath(pid, "fd/"+strconv.Itoa(3+i)))
		}
	}
	m.Write("/proc/net/tcp", tcp)
}

const (
	anyV4 = "00000000:0016"
	anyV6 = "00000000000000000000000000000000:0016"
)

// TestLostAddress: an sshd that starts over without one of its addresses,
// which a user took meanwhile, doesn't count as reloaded: the step fails,
// as does a registered host's, until the agent got the address back.
func TestLostAddress(t *testing.T) {
	t.Parallel()
	for name, host := range map[string]bool{"a server": false, "a host": true} {
		s, m, c := newContainer(t)
		s.clock = c
		bootOf(m, 5)
		if host {
			s.sup = nil
		}
		free := false
		sys := s.sys.(HostSystem)
		sys.Listen = func(addr string) error {
			if addr != "0.0.0.0:22" && addr != "0.0.0.0:0" {
				t.Errorf("%s: tried %s", name, addr)
			}
			if free {
				return nil
			}
			return syscall.EADDRINUSE
		}
		s.sys = sys
		pid := m.SSHD(22)
		addresses(m, pid, 100, []string{anyV4, anyV6})
		inode := 200
		m.OnKill = func(int, syscall.Signal) {
			if inode += 100; free {
				addresses(m, pid, inode, []string{anyV4, anyV6})
			} else {
				addresses(m, pid, inode, []string{anyV6}, anyV4)
			}
		}
		plan := func() (string, error) {
			type result struct {
				did string
				err error
			}
			done := make(chan result, 1)
			go func() {
				var r result
				if host {
					r.did, r.err = s.hostTrust(t.Context(), []string{testCAKey})
				} else {
					r.did, r.err = s.sshd(t.Context(), []string{testCAKey})
				}
				done <- r
			}()
			for {
				select {
				case r := <-done:
					return r.did, r.err
				case <-time.After(time.Millisecond):
					c.Advance(sshdStartPoll)
				}
			}
		}
		// It isn't told again while the address is taken.
		for range 2 {
			if did, err := plan(); !errors.As(err, new(lostAddrsError)) || !strings.Contains(err.Error(), "took 0.0.0.0:22 meanwhile") || len(hungUp(m)) != 1 {
				t.Errorf("%s = %q, %v, signalled %v", name, did, err, hungUp(m))
			}
		}
		if _, err := os.Stat(filepath.Join(s.stateDir, sshdUntoldName)); (err == nil) == host || s.unseen() != host {
			t.Errorf("%s: noted %v, unseen %v", name, err, s.unseen())
		}
		free = true
		if did, err := plan(); err != nil || !strings.HasSuffix(did, "reloaded sshd") || len(hungUp(m)) != 2 {
			t.Errorf("%s, once it is free = %q, %v, signalled %v", name, did, err, hungUp(m))
		}
		if did, err := plan(); err != nil || len(hungUp(m)) != 2 {
			t.Errorf("%s, then = %q, %v, signalled %v", name, did, err, hungUp(m))
		}
	}
}

// advancing runs f while the clock goes on by itself.
func advancing(c *clock.Fake, f func()) {
	done := make(chan struct{})
	go func() { f(); close(done) }()
	for {
		select {
		case <-done:
			return
		case <-time.After(time.Millisecond):
			c.Advance(sshdStartPoll)
		}
	}
}

// TestForgetAddress: an address that is free, and that sshd still doesn't
// take when it starts over, isn't expected of it any more: someone started
// it on another port after the one that was told ended.
func TestForgetAddress(t *testing.T) {
	t.Parallel()
	for name, host := range map[string]bool{"a server": false, "a host": true} {
		s, m, c := newContainer(t)
		s.clock = c
		bootOf(m, 5)
		if host {
			s.sup = nil
		}
		sys := s.sys.(HostSystem)
		sys.Listen = func(string) error { return nil }
		s.sys = sys
		m.Write(SSHDPIDFile, strconv.Itoa(m.SSHD(22)))
		// It was told and didn't listen again.
		pid, _ := strconv.Atoi(m.Read(SSHDPIDFile))
		if err := s.noteTold(sshdToldNote{Settings: s.settingsStamp(), Sockets: s.listeningSockets(), Told: s.listeningSockets(), Lost: []string{"0.0.0.0:22"}}); err != nil {
			t.Fatal(err)
		}
		m.Exit(pid)
		pid = m.SSHD(222, "-p", "222")
		m.Write(SSHDPIDFile, strconv.Itoa(pid))
		m.OnKill = func(int, syscall.Signal) { m.Listen(pid, 222) }
		for i, want := range []string{reloadedSSHD, knownSSHD, knownSSHD} {
			advancing(c, func() {
				if did, state, err := s.reloadSSHD(t.Context()); did != want || state != sshdTold || err != nil || len(hungUp(m)) != 1 {
					t.Errorf("%s: try %d = %q, %v, %v, signalled %v", name, i, did, state, err, hungUp(m))
				}
			})
		}
	}
}

// TestFreeAddressStays: an sshd that has read the settings counts as that
// although it can't start over safely for an address that is free. A host's
// isn't expected to have it any more, and a server's gets it later.
func TestFreeAddressStays(t *testing.T) {
	t.Parallel()
	for name, host := range map[string]bool{"a server": false, "a host": true} {
		s, m, c := newContainer(t)
		s.clock = c
		bootOf(m, 5)
		if host {
			s.sup = nil
		}
		sys := s.sys.(HostSystem)
		sys.Listen = func(string) error { return nil }
		s.sys = sys
		m.Write(portStartFile, "23\n")
		m.Write(PrincipalsDir+"/ada", "p\n")
		user := m.Process("web", "S")
		setUIDs(m, user, 1000, 1000, 1000, 1000)
		pid := m.SSHD(22)
		if err := s.noteTold(sshdToldNote{Settings: s.settingsStamp(), Sockets: s.listeningSockets(), Told: s.listeningSockets(), Lost: []string{"0.0.0.0:22"}}); err != nil {
			t.Fatal(err)
		}
		m.Exit(pid)
		m.Write(SSHDPIDFile, strconv.Itoa(m.SSHD(2222, "-p", "2222")))
		for range 2 {
			did, state, err := s.reloadSSHD(t.Context())
			if len(hungUp(m)) != 0 || s.unanswered() || host && (did != knownSSHD || state != sshdTold || err != nil) ||
				!host && (!errors.As(err, new(lostAddrsError)) || !strings.Contains(err.Error(), "0.0.0.0:22, and nothing else does")) {
				t.Errorf("%s = %q, %v, %v, signalled %v", name, did, state, err, hungUp(m))
			}
		}
		if host {
			continue
		}
		m.Exit(user)
		advancing(c, func() {
			if did, _, err := s.reloadSSHD(t.Context()); did != reloadedSSHD || err != nil || len(hungUp(m)) != 1 {
				t.Errorf("%s, later = %q, %v, signalled %v", name, did, err, hungUp(m))
			}
		})
	}
}

// TestAddressAway: an address the machine doesn't have any more, as a
// VPN's, is said to be that. It doesn't fail a server's step, and sshd
// gets it back once it is there again.
func TestAddressAway(t *testing.T) {
	t.Parallel()
	for name, host := range map[string]bool{"a server": false, "a host": true} {
		s, m, c := newContainer(t)
		s.clock = c
		bootOf(m, 5)
		if host {
			s.sup = nil
		}
		away := true
		sys := s.sys.(HostSystem)
		sys.Listen = func(string) error {
			if away {
				return &net.OpError{Op: "listen", Err: os.NewSyscallError("bind", syscall.EADDRNOTAVAIL)}
			}
			return nil
		}
		s.sys = sys
		pid := m.SSHD(22)
		addresses(m, pid, 100, []string{anyV4, anyV6})
		inode := 200
		m.OnKill = func(int, syscall.Signal) {
			if inode += 100; away {
				addresses(m, pid, inode, []string{anyV6})
			} else {
				addresses(m, pid, inode, []string{anyV4, anyV6})
			}
		}
		plan := s.sshd
		if host {
			plan = s.hostTrust
		}
		for range 2 {
			// It doesn't wait for the address.
			did, err := plan(t.Context(), []string{testCAKey})
			said := did
			if host {
				if err == nil {
					t.Fatalf("%s = %q", name, did)
				}
				said = err.Error()
			}
			if (err != nil) != host || !strings.Contains(said, "no longer listens on 0.0.0.0:22, as the machine doesn't have") ||
				strings.Contains(said, "another process") || len(hungUp(m)) != 1 {
				t.Errorf("%s = %q, %v, signalled %v", name, did, err, hungUp(m))
			}
		}
		if _, err := os.Stat(filepath.Join(s.stateDir, sshdUntoldName)); (err == nil) == host {
			t.Errorf("%s: noted = %v", name, err)
		}
		away = false
		if did, err := plan(t.Context(), []string{testCAKey}); err != nil || !strings.HasSuffix(did, reloadedSSHD) || len(hungUp(m)) != 2 {
			t.Errorf("%s, once it is back = %q, %v, signalled %v", name, did, err, hungUp(m))
		}
	}
}

// TestToldGone: an sshd that was told and ended for good has answered, so
// the limit goes back and the agent stops trying, but not while it is
// starting over.
func TestToldGone(t *testing.T) {
	t.Parallel()
	s, m, c := newContainer(t)
	bootOf(m, 5)
	m.Write(portStartFile, "0\n")
	limits(m)
	m.RemoveAll("/usr/bin/systemctl")
	// A service manager keeps sshd.
	m.Write("/proc/1/comm", "init\n")
	m.Write("/etc/init.d/sshd", "")
	pid := m.SSHD(22)
	if !s.raiseLimit(t.Context(), 0, 23) {
		t.Fatal("not raised")
	}
	if err := s.noteTold(sshdToldNote{Settings: s.settingsStamp(), Sockets: s.listeningSockets(), Told: s.listeningSockets()}); err != nil {
		t.Fatal(err)
	}
	s.lowerLimit(t.Context())
	if !s.unanswered() || m.Read(portStartFile) != "23\n" {
		t.Fatalf("told: unanswered %v, limit %q", s.unanswered(), m.Read(portStartFile))
	}
	// Its sockets are closed, and it runs.
	m.Write("/proc/net/tcp", "  sl  local_address\n")
	if !s.unanswered() {
		t.Error("starting over counts as an answer")
	}
	m.Exit(pid)
	if s.unanswered() {
		t.Error("it is gone, and counts as unanswered")
	}
	if err := s.sup.noteUntold(true); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { s.sup.retryReloads(ctx); close(done) }()
	awaitTimer(t, c)
	c.Advance(planEvery)
	eventually(t, "the end of the tries", func() bool {
		_, err := os.Stat(filepath.Join(s.stateDir, sshdUntoldName))
		return errors.Is(err, os.ErrNotExist)
	})
	cancel()
	<-done
	if got := m.Read(portStartFile); got != "0\n" {
		t.Errorf("the limit is %q", got)
	}
}

// TestTakenAtStart: when another process has one of sshd's addresses as the
// agent starts it, as after a crash, sshd goes on with the others. The
// step says so, and the supervisor gets the address back later.
func TestTakenAtStart(t *testing.T) {
	t.Parallel()
	s, m, c := newContainer(t)
	bootOf(m, 5)
	taken := true
	sys := s.sys.(HostSystem)
	// The fake sshd listens on 0.0.0.0:22, and its settings name [::]:22 too.
	sys.Listen = func(addr string) error {
		if taken && addr == "[::]:22" {
			return &net.OpError{Op: "listen", Err: os.NewSyscallError("bind", syscall.EADDRINUSE)}
		}
		return nil
	}
	s.sys, s.sup.steps.sys = sys, sys
	if started, err := s.sup.ensure(t.Context()); !started || err != nil || !s.sup.lost() {
		t.Fatalf("started %v, %v, lost %v", started, err, s.sup.lost())
	}
	pid := pidOf(t, m)
	m.OnKill = func(int, syscall.Signal) { addresses(m, pid, 500, []string{anyV4, anyV6}) }
	if _, _, err := s.reloadSSHD(t.Context()); !errors.As(err, new(lostAddrsError)) || !strings.Contains(err.Error(), "took [::]:22 meanwhile") || len(hungUp(m)) != 0 {
		t.Errorf("a step = %v, signalled %v", err, hungUp(m))
	}
	taken = false
	advancing(c, func() {
		if did, _, err := s.reloadSSHD(t.Context()); did != reloadedSSHD || err != nil || s.sup.lost() {
			t.Errorf("once it is free = %q, %v, lost %v", did, err, s.sup.lost())
		}
	})
}

// overlapping has the machine's sshd -T name the addresses, and every
// address be in use that a listener keeps others from.
func overlapping(s *steps, m *agenttest.Machine, named ...string) {
	m.Handle("sshd", func(_ context.Context, out io.Writer, args []string) error {
		if !slices.Equal(args, []string{"-T"}) {
			return agenttest.ErrDefault
		}
		_, err := fmt.Fprintf(out, "port 22\nlistenaddress %s\ntrustedusercakeys %s\n", strings.Join(named, "\nlistenaddress "), SSHCAFile)
		return err
	})
	sys := s.sys.(HostSystem)
	bare := *s
	sys.Listen = func(addr string) error {
		a := netip.MustParseAddrPort(addr)
		for _, l := range bare.listeners() {
			if l.Addr().Is4() == a.Addr().Is4() && blocks(l, a) {
				return &net.OpError{Op: "listen", Err: os.NewSyscallError("bind", syscall.EADDRINUSE)}
			}
		}
		return nil
	}
	s.sys = sys
	if s.sup != nil {
		s.sup.steps.sys = sys
	}
}

const (
	loV4 = "0100007F:0016"
	loV6 = "00000000000000000000000001000000:0016"
	v4   = "0.0.0.0:22"
	v6   = "[::]:22"
	lo4  = "127.0.0.1:22"
)

// TestOverlappingAddresses: sshd binds only one of the addresses its
// settings name when they overlap, and has them all then, or the first,
// unless another process listens there.
func TestOverlappingAddresses(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		named, own, others []string
		// taken is what the agent notes after it started sshd.
		taken []string
	}{
		"every address first":       {named: []string{v4, lo4}, own: []string{anyV4}},
		"the loopback first":        {named: []string{lo4, v4}, own: []string{loV4}},
		"both families":             {named: []string{v4, v6, lo4, "[::1]:22"}, own: []string{anyV4, anyV6}},
		"a user has every one":      {named: []string{v4, v6}, own: []string{anyV6}, others: []string{anyV4}, taken: []string{v4}},
		"a user has another":        {named: []string{lo4, v4}, own: []string{loV4}, others: []string{"0500000A:0016"}, taken: []string{v4}},
		"a user on the loopback":    {named: []string{v4, lo4}, own: []string{anyV4}, others: []string{loV4}, taken: []string{lo4}},
		"another on every IPv6 one": {named: []string{v4, lo4}, own: []string{anyV4}, others: []string{anyV6}},
		"that, the loopback first":  {named: []string{lo4, v4}, own: []string{loV4}, others: []string{anyV6}},
		"another on every IPv4 one": {named: []string{"[::1]:22", v6}, own: []string{loV6}, others: []string{anyV4}},
		"a user's other port":       {named: []string{lo4, v4}, own: []string{loV4}, others: []string{"0500000A:0017"}},
	} {
		s, m, _ := newContainer(t)
		bootOf(m, 5)
		overlapping(&s, m, tc.named...)
		pid := m.SSHD(22)
		addresses(m, pid, 100, tc.own, tc.others...)
		if err := s.noteTaken(t.Context(), "/usr/sbin/sshd", pid, sshdToldNote{Settings: s.settingsStamp()}); err != nil {
			t.Fatal(err)
		}
		if n, _ := s.told(); !slices.Equal(n.Lost, tc.taken) {
			t.Errorf("%s: noted %v, want %v", name, n.Lost, tc.taken)
		}
	}
}

// TestOverlapAfterReload: nor does a reload lose an address to sshd's own
// sockets, on a server or a host, also when the order of its settings'
// addresses changed.
func TestOverlapAfterReload(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		named         []string
		before, after string
	}{
		"every address first": {[]string{v4, lo4}, anyV4, anyV4},
		"the loopback first":  {[]string{lo4, v4}, loV4, loV4},
		"now every address":   {[]string{v4, lo4}, loV4, anyV4},
		"now the loopback":    {[]string{lo4, v4}, anyV4, loV4},
	} {
		for _, host := range []bool{false, true} {
			s, m, c := newContainer(t)
			bootOf(m, 5)
			s.clock = c
			if host {
				s.sup = nil
			}
			overlapping(&s, m, tc.named...)
			pid := m.SSHD(22)
			addresses(m, pid, 100, []string{tc.before})
			inode := 200
			m.OnKill = func(int, syscall.Signal) { inode += 100; addresses(m, pid, inode, []string{tc.after}) }
			var err error
			for range 3 {
				// It doesn't wait, so the clock stands still.
				if _, _, err = s.reloadSSHD(t.Context()); err != nil {
					break
				}
			}
			if err != nil || len(hungUp(m)) != 1 {
				t.Errorf("%s, host %v: %v, signalled %v", name, host, err, hungUp(m))
			}
		}
	}
}

// TestOverlapTaken: an address that a user takes during a reload counts as
// lost although another of sshd's overlaps it, and sshd gets it back once
// the user's process has ended.
func TestOverlapTaken(t *testing.T) {
	t.Parallel()
	s, m, c := newContainer(t)
	bootOf(m, 5)
	s.clock = c
	overlapping(&s, m, lo4, v4)
	pid := m.SSHD(22)
	addresses(m, pid, 100, []string{anyV4})
	inode, taken := 200, true
	m.OnKill = func(int, syscall.Signal) {
		if inode += 100; taken {
			addresses(m, pid, inode, []string{loV4}, "0500000A:0016")
		} else {
			addresses(m, pid, inode, []string{anyV4})
		}
	}
	plan := func() (err error) {
		advancing(c, func() { _, _, err = s.reloadSSHD(t.Context()) })
		return err
	}
	for range 2 {
		if err := plan(); err == nil || !strings.Contains(err.Error(), "another process took "+v4) || len(hungUp(m)) != 1 {
			t.Errorf("taken = %v, signalled %v", err, hungUp(m))
		}
	}
	taken = false
	addresses(m, pid, inode, []string{loV4})
	for range 2 {
		if err := plan(); err != nil || len(hungUp(m)) != 2 {
			t.Errorf("free = %v, signalled %v", err, hungUp(m))
		}
	}
}

// TestLostAddrs: which addresses count as lost depends on what sshd's
// settings name.
func TestLostAddrs(t *testing.T) {
	t.Parallel()
	const high = "0.0.0.0:2222"
	for name, tc := range map[string]struct {
		has, had, want []string
	}{
		"all there":                      {[]string{anyV4, anyV6}, []string{v4, v6}, nil},
		"one of them":                    {[]string{anyV6}, []string{v4, v6}, []string{v4}},
		"a port the settings don't name": {[]string{anyV4, anyV6}, []string{v4, v6, high}, nil},
		"that and a lost one":            {[]string{anyV6}, []string{v4, v6, high}, []string{v4}},
		"a port of its command line":     {nil, []string{high}, []string{high}},
	} {
		s, m := newSteps(t)
		pid := m.SSHD(22)
		addresses(m, pid, 100, tc.has)
		held, _ := s.socketsOf(pid, s.listeningSockets())
		if got := s.lostAddrs(t.Context(), held, tc.had); !slices.Equal(got, tc.want) {
			t.Errorf("%s = %v, want %v", name, got, tc.want)
		}
	}
	if _, ok := parseListener("zz:0016"); ok {
		t.Error("read what isn't an address")
	}
}

// TestCanListen: whether an address can be had.
func TestCanListen(t *testing.T) {
	t.Parallel()
	for _, on := range []string{"127.0.0.1:0", "[::1]:0"} {
		l, err := net.Listen("tcp", on)
		if err != nil {
			t.Skip(err)
		}
		addr := l.Addr().String()
		if err := (HostSystem{}).CanListen(addr); !errors.Is(err, syscall.EADDRINUSE) {
			t.Errorf("%s can be had while something listens there", addr)
		}
		_ = l.Close()
		if err := (HostSystem{}).CanListen(addr); err != nil {
			t.Errorf("%s can't be had: %v", addr, err)
		}
	}
}

// TestLimitAfterRestart: an agent that starts after one that was killed
// during a reload puts the limit back, unless sshd was told and hasn't
// started over, or the machine was restarted since.
func TestLimitAfterRestart(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		change func(s steps, m *agenttest.Machine)
		want   string
	}{
		"killed": {func(steps, *agenttest.Machine) {}, "0\n"},
		"sshd hasn't answered": {func(s steps, m *agenttest.Machine) {
			m.SSHD(22)
			if err := s.noteTold(sshdToldNote{Settings: s.settingsStamp(), Told: s.listeningSockets()}); err != nil {
				t.Fatal(err)
			}
		}, "23\n"},
		"another boot": {func(_ steps, m *agenttest.Machine) { bootOf(m, 9) }, "23\n"},
	} {
		s, m, c := newContainer(t)
		bootOf(m, 5)
		m.Write(portStartFile, "0\n")
		limits(m)
		if !s.raiseLimit(t.Context(), 0, 23) {
			t.Fatal("not raised")
		}
		tc.change(s, m)
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		sup := newSSHDSupervisor(s.sys, s.stateDir, c, slog.New(slog.DiscardHandler), testSSHDBackoff)
		cancel()
		go func() { sup.run(ctx); close(done) }()
		<-done
		if got := m.Read(portStartFile); got != tc.want {
			t.Errorf("%s: the limit is %q, want %q", name, got, tc.want)
		}
	}
	// One that can't be kept isn't raised.
	s, m, _ := newContainer(t)
	set := limits(m)
	if err := os.WriteFile(s.stateDir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if s.raiseLimit(t.Context(), 0, 23) || len(*set) != 0 {
		t.Errorf("raised without a note: %v", *set)
	}
}

// TestLimitSetMeanwhile: a limit that someone else sets during the reload
// stays, and one the agent can't read leaves no port safe.
func TestLimitSetMeanwhile(t *testing.T) {
	t.Parallel()
	s, m, _ := newContainer(t)
	bootOf(m, 5)
	m.Write(portStartFile, "80\n")
	limits(m)
	if err := s.keepPorts(t.Context(), []int{2222}); err != nil || m.Read(portStartFile) != "2223\n" {
		t.Fatalf("= %v, limit %q", err, m.Read(portStartFile))
	}
	// A higher one later still goes back to the first.
	if err := s.keepPorts(t.Context(), []int{3333}); err != nil || m.Read(portStartFile) != "3334\n" {
		t.Fatalf("= %v, limit %q", err, m.Read(portStartFile))
	}
	s.lowerLimit(t.Context())
	if got := m.Read(portStartFile); got != "80\n" {
		t.Errorf("the limit is %q, want the first", got)
	}
	if err := s.keepPorts(t.Context(), []int{2222}); err != nil {
		t.Fatal(err)
	}
	m.Write(portStartFile, "4000\n")
	s.lowerLimit(t.Context())
	if got := m.Read(portStartFile); got != "4000\n" {
		t.Errorf("the limit is %q", got)
	}
	if _, ok := s.limit(); ok {
		t.Error("the old limit is still kept")
	}
	m.Write(portStartFile, "x\n")
	s.sup = nil
	if err := s.keepPorts(t.Context(), []int{22}); err == nil {
		t.Error("a limit it can't read counts as safe")
	}
}

// TestUnitKeepsPort: a reload through systemd has the same gap, unless a
// socket unit keeps the port.
func TestUnitKeepsPort(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		socket, server, unnamed bool
		reloads                 int
	}{
		"a host":             {},
		"without a main pid": {unnamed: true},
		"a socket unit":      {socket: true, reloads: 1},
		"a server":           {server: true, reloads: 1},
	} {
		s, m := newSteps(t)
		m.Write(portStartFile, "0\n")
		m.Write("/proc/1/stat", "1 (systemd) S 0 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 5 1 1\n")
		pid := m.SSHD(22)
		if tc.socket {
			m.Link(m.Socket(pid), "/proc/1/fd/50")
		}
		if tc.server {
			s.sup = newSSHDSupervisor(s.sys, s.stateDir, clock.New(), slog.New(slog.DiscardHandler), testSSHDBackoff)
			setUIDs(m, m.Process("sh", "S"), 1000, 1000, 1000, 1000)
			limits(m)
		}
		reloads := 0
		m.Handle("systemctl", func(_ context.Context, out io.Writer, args []string) error {
			switch args[0] {
			case "is-active":
				if args[2] != "ssh.service" {
					return errors.New("exit status 3")
				}
			case "show":
				if !tc.unnamed {
					_, _ = fmt.Fprintf(out, "MainPID=%d\n", pid)
				}
			case "try-reload-or-restart":
				if reloads++; tc.server && m.Read(portStartFile) != "23\n" {
					t.Errorf("%s: the limit is %q", name, m.Read(portStartFile))
				}
				if !tc.socket {
					m.Listen(pid, 22)
				}
			}
			return nil
		})
		told := tc.reloads == 1
		for range 2 {
			did, state, err := s.reloadSSHD(t.Context())
			if err != nil || (state == sshdTold) != told || !told && did != openPort {
				t.Errorf("%s = %q, %v, %v", name, did, state, err)
			}
			if told {
				break
			}
		}
		if reloads != tc.reloads || len(hungUp(m)) != 0 || m.Read(portStartFile) != "0\n" {
			t.Errorf("%s: %d reloads, signalled %v, limit %q", name, reloads, hungUp(m), m.Read(portStartFile))
		}
		if !told {
			m.Listen(pid, 22)
			if did, state, err := s.reloadSSHD(t.Context()); did != knownSSHD || state != sshdTold || err != nil || reloads != 0 {
				t.Errorf("%s: reloaded by hand = %q, %v, %v", name, did, state, err)
			}
		}
	}
}

// TestOpenPortNoteFails: a note that can't be written fails the reload,
// and nothing is signalled.
func TestOpenPortNoteFails(t *testing.T) {
	t.Parallel()
	for _, unit := range []bool{false, true} {
		s, m := newSteps(t)
		if !unit {
			m.RemoveAll("/usr/bin/systemctl")
		}
		m.Handle("systemctl", func(_ context.Context, _ io.Writer, args []string) error {
			if args[0] == "is-active" && args[2] != "sshd.service" {
				return errors.New("exit status 3")
			}
			return nil
		})
		m.Write(portStartFile, "0\n")
		m.SSHD(22)
		if err := os.RemoveAll(s.stateDir); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(s.stateDir, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, state, err := s.reloadSSHD(t.Context()); err == nil || state != sshdUntold || len(hungUp(m)) != 0 {
			t.Errorf("unit %v = %v, %v, signalled %v", unit, state, err, hungUp(m))
		}
	}
}

// bootOf has the machine's first process start at the time, so that notes
// are of this boot.
func bootOf(m *agenttest.Machine, start int) {
	m.Write(bootIDFile, "b1\n")
	m.Write("/proc/1/stat", fmt.Sprintf("1 (init) S 0 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 %d 1 1\n", start))
}

// TestUnitLosesAddress: a unit whose sshd comes back without an address,
// or doesn't come back in time, doesn't count as reloaded either.
func TestUnitLosesAddress(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		reload func(m *agenttest.Machine, pid int) error
		state  reloadState
		did    string
		lost   bool
	}{
		"lost": {reload: func(m *agenttest.Machine, pid int) error {
			addresses(m, pid, 200, []string{anyV6}, anyV4)
			return nil
		}, state: sshdUntold, lost: true},
		"not back": {reload: func(*agenttest.Machine, int) error { return nil }, state: sshdUntold,
			did: "couldn't tell sshd to read its settings: ssh.service didn't listen again after systemd reloaded it"},
		// The signal is tried instead.
		"refused": {reload: func(*agenttest.Machine, int) error { return errors.New("exit status 1") }, state: sshdTold, did: reloadedSSHD},
	} {
		s, m, c := newContainer(t)
		bootOf(m, 5)
		s.clock = c
		m.Exec("/usr/bin/systemctl")
		pid := m.SSHD(22)
		addresses(m, pid, 100, []string{anyV4, anyV6})
		m.OnKill = func(int, syscall.Signal) { addresses(m, pid, 300, []string{anyV4, anyV6}) }
		m.Handle("systemctl", func(_ context.Context, out io.Writer, args []string) error {
			switch {
			case args[0] == "is-active" && args[2] != "ssh.service":
				return errors.New("exit status 3")
			case args[0] == "show":
				_, _ = fmt.Fprintf(out, "MainPID=%d\n", pid)
			case args[0] == "try-reload-or-restart":
				return tc.reload(m, pid)
			}
			return nil
		})
		type result struct {
			did   string
			state reloadState
			err   error
		}
		done := make(chan result, 1)
		go func() {
			did, state, err := s.reloadSSHD(t.Context())
			done <- result{did, state, err}
		}()
		var r result
		for running := true; running; {
			select {
			case r = <-done:
				running = false
			case <-time.After(time.Millisecond):
				c.Advance(sshdStartPoll)
			}
		}
		if r.did != tc.did || r.state != tc.state || errors.As(r.err, new(lostAddrsError)) != tc.lost || !tc.lost && r.err != nil {
			t.Errorf("%s = %+v", name, r)
		}
	}
}

// TestTakenPortAfterStart: when sshd ended as it was told, and the one the
// supervisor starts lacks an address the first had, the agent goes on
// looking after it, and the step fails.
func TestTakenPortAfterStart(t *testing.T) {
	t.Parallel()
	s, m, _ := newContainer(t)
	bootOf(m, 5)
	sys := s.sys.(HostSystem)
	sys.Listen = func(string) error { return syscall.EADDRINUSE }
	s.sys, s.sup.steps.sys = sys, sys
	if err := s.noteTold(sshdToldNote{Settings: s.settingsStamp(), Told: map[string]int{"1": 22}, Lost: []string{"[::]:22"}}); err != nil {
		t.Fatal(err)
	}
	if _, state, err := s.reloadSSHD(t.Context()); !errors.As(err, new(lostAddrsError)) || state != sshdUntold || starts(m) != 1 {
		t.Errorf("= %v, %v, %d starts", state, err, starts(m))
	}
	if !s.sup.lost() {
		t.Error("the supervisor doesn't know")
	}
}

// TestReloadFollowsSSHD: another sshd that starts while the one that was
// told starts over isn't taken for it, whatever addresses either has.
func TestReloadFollowsSSHD(t *testing.T) {
	t.Parallel()
	const altV4, altV6 = "00000000:07E6", "00000000000000000000000000000000:07E6"
	other := []string{"-f", "/tmp/other"}
	type sshd struct {
		args  []string
		addrs []string
	}
	for name, tc := range map[string]struct {
		// stays says that the sshd goes on in its process, with the
		// addresses in own. The others start in the order they are in.
		stays  bool
		own    []string
		others []sshd
		// read is which has read the settings then, -1 for the one that
		// stays and -2 for none, and lost what the agent says it lost.
		read int
		lost string
	}{
		"in its process":               {stays: true, own: []string{anyV4, anyV6}, others: []sshd{{nil, []string{altV4, altV6, loV4}}}, read: -1},
		"in another":                   {others: []sshd{{[]string{"-p", "2022"}, []string{altV4, altV6}}, {nil, []string{anyV4, anyV6}}}, read: 1},
		"with fewer addresses":         {stays: true, own: []string{anyV6}, others: []sshd{{nil, []string{altV4, altV6}}}, read: -1, lost: "no longer listens on " + v4},
		"with fewer in another":        {others: []sshd{{nil, []string{altV4, altV6}}, {nil, []string{anyV6}}}, read: 1, lost: "no longer listens on " + v4},
		"another took one":             {stays: true, own: []string{anyV6}, others: []sshd{{nil, []string{anyV4, altV4, altV6}}}, read: -1, lost: "another process took " + v4},
		"another took one, in another": {others: []sshd{{other, []string{anyV4, altV4, altV6}}, {nil, []string{anyV6}}}, read: 1, lost: "another process took " + v4},
		"not listening yet":            {stays: true, others: []sshd{{nil, []string{anyV4, anyV6}}}, read: -2},
		"gone":                         {others: []sshd{{nil, []string{altV4, altV6}}}, read: -2},
		"gone, with other settings":    {others: []sshd{{other, []string{anyV4, anyV6}}}, read: -2},
	} {
		s, m := newSteps(t)
		m.RemoveAll("/usr/bin/systemctl")
		s.clock = clock.NewFake(time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC))
		overlapping(&s, m, v4, v6)
		pid := m.SSHD(22)
		addresses(m, pid, 100, []string{anyV4, anyV6})
		var inodes [][]string
		m.OnKill = func(int, syscall.Signal) {
			all := []sshd{{nil, tc.own}}
			pids := []int{pid}
			for _, o := range tc.others {
				all, pids = append(all, o), append(pids, m.SSHD(22, o.args...))
			}
			tcp, inode := "  sl  local_address rem_address   st\n", 200
			for i, o := range all {
				m.RemoveAll(procPath(pids[i], "fd"))
				m.Link("/dev/null", procPath(pids[i], "fd/0"))
				var has []string
				for j, a := range o.addrs {
					tcp += fmt.Sprintf("   0: %s 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 %d 1 0 100 0 0 10 0\n", a, inode)
					m.Link(fmt.Sprintf("socket:[%d]", inode), procPath(pids[i], "fd/"+strconv.Itoa(3+j)))
					has = append(has, strconv.Itoa(inode))
					inode++
				}
				inodes = append(inodes, has)
			}
			if !tc.stays {
				m.Exit(pid)
			}
			m.Write("/proc/net/tcp", tcp)
		}
		var state reloadState
		var err error
		asked := 0
		sys := s.sys.(HostSystem)
		run := sys.Command
		sys.Command = func(ctx context.Context, out io.Writer, name string, args ...string) error {
			if slices.Contains(args, "-T") {
				asked++
			}
			return run(ctx, out, name, args...)
		}
		s.sys = sys
		advancing(s.clock.(*clock.Fake), func() { _, state, err = s.reloadSSHD(t.Context()) })
		// However often it looks during the wait, it reads the settings once.
		if asked > 8 {
			t.Errorf("%s: sshd -T ran %d times", name, asked)
		}
		n, _ := s.told()
		if tc.read == -2 {
			if err != nil || state == sshdTold || len(n.Read) != 0 {
				t.Errorf("%s: %v, %v, read %v", name, state, err, n.Read)
			}
			continue
		}
		if tc.lost == "" && (err != nil || state != sshdTold) || tc.lost != "" && (err == nil || !strings.Contains(err.Error(), tc.lost)) {
			t.Errorf("%s: %v, %v", name, state, err)
		}
		if got := slices.Sorted(maps.Keys(n.Read)); !slices.Equal(got, inodes[tc.read+1]) {
			t.Errorf("%s: %v read the settings, want %v", name, got, inodes[tc.read+1])
		}
	}
}

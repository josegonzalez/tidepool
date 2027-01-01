package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/agent/agenttest"
	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/tunnel"
)

const (
	ownEdit   = "/etc/ssh/sshd_config.d/99-new.conf"
	askReload = "reload sshd (pid 101), once more if you already have"
)

// seenPlan is a plan's looks at sshd with its steps in between, whose
// warning has want in it, or is none for "".
func seenPlan(t *testing.T, what, want string, s steps, do ...func()) {
	t.Helper()
	start := s.seeStart()
	for _, f := range do {
		f()
	}
	runs, err := s.seeEnd(start)
	got := ""
	if len(runs) > 0 {
		got = s.unreadWarning(t.Context(), runs)
	}
	if err != nil || (got == "") != (want == "") || !strings.Contains(got, want) {
		t.Errorf("%s: warned %q, %v, want %q", what, got, err, want)
	}
}

// changeSSHD writes a file of sshd's settings until they have another stamp
// than at the last plan: two changes in a tick of the clock can have one.
func changeSSHD(t *testing.T, s steps, m *agenttest.Machine, name, content string) {
	t.Helper()
	var last sshdSeen
	if b, err := os.ReadFile(filepath.Join(s.stateDir, sshdSeenName)); err == nil {
		if err := json.Unmarshal(b, &last); err != nil {
			t.Fatal(err)
		}
	}
	for m.Write(name, content); s.settingsStamp() == last.Stamp; {
		m.Write(name, content)
	}
}

// restack has the fake sshd pid run its program again: it gets another
// stack, and keeps its sockets.
func restack(t *testing.T, m *agenttest.Machine, pid int) {
	t.Helper()
	f := strings.Fields(m.Read(procPath(pid, "stat")))
	for len(f) < 28 {
		f = append(f, "281474857692304")
	}
	n, err := strconv.Atoi(f[27])
	if err != nil {
		t.Fatal(err)
	}
	f[27] = strconv.Itoa(n + 4096)
	m.Write(procPath(pid, "stat"), strings.Join(f, " ")+"\n")
}

// writePID has the fake sshd pid write its pid file, newer than its
// settings.
func writePID(s steps, m *agenttest.Machine, pid int) {
	was := s.wrotePID(pid)
	for at := was; at == was || at <= lastChange(s.settingsStamp()); at = s.wrotePID(pid) {
		m.Write(SSHDPIDFile, strconv.Itoa(pid)+"\n")
	}
}

// holdSocket has systemd hold the socket of the fake sshd pid.
func holdSocket(m *agenttest.Machine, pid int) {
	m.Write(pid1Stat, "1 (systemd) S 0 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 5 1 1\n")
	setUIDs(m, 1, 0, 0, 0, 0)
	m.Link(m.Socket(pid), "/proc/1/fd/50")
}

// reloadsBy has systemctl call f to reload the fake sshd 101.
func reloadsBy(m *agenttest.Machine, f func()) {
	m.Handle("systemctl", func(_ context.Context, out io.Writer, args []string) error {
		switch args[0] {
		case "show":
			_, err := io.WriteString(out, "MainPID=101\n")
			return err
		case "try-reload-or-restart":
			f()
			return nil
		}
		return agenttest.ErrDefault
	})
}

// TestUnreadSSHD: a plan warns about an sshd that hasn't read its settings
// as they are now, until it has, and only then.
func TestUnreadSSHD(t *testing.T) {
	t.Parallel()
	for _, pidFile := range []bool{true, false} {
		t.Run(fmt.Sprint("pid file ", pidFile), func(t *testing.T) {
			t.Parallel()
			s, m := trusting(t, includeDropIns)
			m.Write(pid1Stat, "1 (init) S 0 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 5 1 1\n")
			m.Write(bootIDFile, "b1\n")
			a := newEnv(t, server.AgentLimits{}).newAgentOn(t, s.stateDir, s.sys)
			reload := func() {
				m.Listen(101, sshdPort)
				if pidFile {
					writePID(s, m, 101)
				}
			}
			edit := func(content string) {
				t.Helper()
				changeSSHD(t, s, m, ownEdit, content)
			}
			step := func() {
				if _, err := s.reloadHost(t.Context()); err != nil {
					t.Error(err)
				}
			}
			// What only the pid file tells.
			late := askReload
			if pidFile {
				late = ""
			}
			reload()
			seenPlan(t, "trusted", "", s)
			a.forgetServer()
			seenPlan(t, "agent restarted", "", s)
			edit("Port 22\n")
			seenPlan(t, "edited", askReload, s)
			a.forgetServer()
			seenPlan(t, "edited, agent restarted", askReload, s)
			m.RemoveAll(ownEdit)
			seenPlan(t, "taken back", "", s)
			edit("Port 22\n")
			seenPlan(t, "edited once more", askReload, s)
			seenPlan(t, "taken back during the plan", "", s, func() { m.RemoveAll(ownEdit) })
			edit("Port 22\n")
			seenPlan(t, "edited again", askReload, s)
			reload()
			seenPlan(t, "reloaded", "", s)
			a.forgetServer()
			seenPlan(t, "reloaded, agent restarted", "", s)
			edit("Port 22\n#\n")
			reload()
			seenPlan(t, "edited and reloaded", late, s)
			reload()
			seenPlan(t, "reloaded once more", "", s)
			edit("Port 22\n#\n")
			seenPlan(t, "the same content", "", s)
			seenPlan(t, "edited during the plan", "", s, func() { edit("Port 22\n#2\n") })
			seenPlan(t, "the plan after", askReload, s)
			if reloadsOf(m) != 1 || len(hungUp(m)) != 0 {
				// That of the trust.
				t.Errorf("the looks reloaded sshd: %q", m.Ran())
			}
			seenPlan(t, "a step reloads", "", s, step)
			if reloadsOf(m) != 2 {
				t.Errorf("the step ran %q", m.Ran())
			}

			reload()
			seenPlan(t, "before the issue", "", s)
			dropIn := m.Read(SSHDDropIn)
			m.RemoveAll(SSHDDropIn)
			reload()
			changeSSHD(t, s, m, SSHDDropIn, dropIn)
			seenPlan(t, "the drop-in away, reloaded, back", askReload, s)
			m.Write(portStartFile, "0\n")
			seenPlan(t, "a port for users", askReload+"; users may bind its port, so one of them could take it while sshd starts over: check that it still listens on every address", s)
			m.RemoveAll(portStartFile)

			reload()
			seenPlan(t, "before a reboot", "", s)
			edit("Port 22\n#2b\n")
			seenPlan(t, "edited before a reboot", askReload, s)
			// With the same pid, start time and sockets.
			m.Write(bootIDFile, "b2\n")
			seenPlan(t, "rebooted", "", s)
			edit("Port 22\n#3\n")
			m.Write(bootIDFile, "b3\n")
			reload()
			seenPlan(t, "edited and rebooted", late, s)

			reload()
			seenPlan(t, "before a crash", "", s)
			s.seeStart()
			edit("Port 22\n#4\n")
			step()
			if pidFile {
				writePID(s, m, 101)
			}
			a.forgetServer()
			seenPlan(t, "after a plan without an end", late, s)
			reload()
			seenPlan(t, "reloaded after it", "", s)
			if pidFile {
				edit("Port 22\n#5\n")
				m.Listen(101, sshdPort)
				seenPlan(t, "the pid file comes during the plan", "", s, func() { writePID(s, m, 101) })
			}
		})
	}
}

// TestUnreadSSHDPIDFile: a pid file that is gone or another process's
// proves nothing.
func TestUnreadSSHDPIDFile(t *testing.T) {
	t.Parallel()
	s, m := trusting(t, includeDropIns)
	writePID(s, m, 101)
	seenPlan(t, "read", "", s)
	changeSSHD(t, s, m, ownEdit, "Port 22\n")
	seenPlan(t, "edited", askReload, s)
	m.Write(SSHDPIDFile, "999\n")
	seenPlan(t, "another's", askReload, s)
	m.RemoveAll(SSHDPIDFile)
	seenPlan(t, "gone", askReload, s)
	seenPlan(t, "later", askReload, s)

	// A hard link or another mode changes only the change time.
	m.Listen(101, sshdPort)
	writePID(s, m, 101)
	seenPlan(t, "read again", "", s)
	changeSSHD(t, s, m, ownEdit, "Port 22\n#\n")
	fi, err := os.Stat(m.Path(SSHDPIDFile))
	if err != nil {
		t.Fatal(err)
	}
	for changed := false; !changed; {
		if err := os.Chmod(m.Path(SSHDPIDFile), fi.Mode()); err != nil {
			t.Fatal(err)
		}
		now, err := os.Stat(m.Path(SSHDPIDFile))
		if err != nil {
			t.Fatal(err)
		}
		st, ok := now.Sys().(*syscall.Stat_t)
		changed = !ok || changeTime(st).UnixNano() > lastChange(s.settingsStamp())
	}
	seenPlan(t, "touched", askReload, s)
}

// skipping is a machine whose /proc/net/tcp has no sockets the next left
// times it is read.
type skipping struct {
	System
	left *int
}

func (k skipping) ReadFile(name string) ([]byte, error) {
	if name == "/proc/net/tcp" && *k.left > 0 {
		*k.left--
		return nil, nil
	}
	return k.System.ReadFile(name)
}

// TestUnreadSSHDHidden: /proc/net/tcp leaves sockets out while a user
// closes others, which doesn't pass for an sshd that started over.
func TestUnreadSSHDHidden(t *testing.T) {
	t.Parallel()
	const tcp = "/proc/net/tcp"
	s, m := trusting(t, includeDropIns)
	m.Link("socket:[9001]", procPath(101, "fd/4"))
	all := m.Read(tcp) + "   1: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 9001 1 0 100 0 0 10 0\n"
	lines := strings.SplitAfter(all, "\n")
	hide := map[string]string{"the first": lines[0] + lines[2], "the second": lines[0] + lines[1], "both": lines[0]}
	m.Write(tcp, all)
	seenPlan(t, "read", "", s)
	changeSSHD(t, s, m, ownEdit, "Port 22\n")
	seenPlan(t, "edited", askReload, s)
	for _, what := range []string{"the first", "the second", "both", "the first"} {
		m.Write(tcp, hide[what])
		seenPlan(t, what+" hidden at the start", askReload, s, func() { m.Write(tcp, all) })
		seenPlan(t, what+" hidden at the end", askReload, s, func() { m.Write(tcp, hide[what]) })
		seenPlan(t, what+" hidden at both", askReload, s)
		m.Write(tcp, all)
		seenPlan(t, what+" back", askReload, s)
	}
	m.Listen(101, sshdPort)
	m.RemoveAll(procPath(101, "fd/4"))
	seenPlan(t, "reloaded", "", s)

	// The first look at one that is new.
	left := 0
	s.sys = skipping{s.sys, &left}
	dropIn := m.Read(SSHDDropIn)
	m.RemoveAll(SSHDDropIn)
	m.Listen(101, sshdPort)
	changeSSHD(t, s, m, SSHDDropIn, dropIn)
	left = 1
	seenPlan(t, "the drop-in away, reloaded, back, hidden once", askReload, s)
	if left != 0 {
		t.Error("nothing was hidden")
	}
}

// TestUnreadSSHDSeveral: each sshd on the port has to read them.
func TestUnreadSSHDSeveral(t *testing.T) {
	t.Parallel()
	s, m := trusting(t, includeDropIns)
	second := m.SSHD(sshdPort)
	reload := func(pid int) {
		m.Listen(pid, sshdPort)
		writePID(s, m, pid)
	}
	seenPlan(t, "read", "", s)
	changeSSHD(t, s, m, ownEdit, "Port 22\n")
	seenPlan(t, "edited", fmt.Sprintf("(pid 101, %d)", second), s)
	reload(101)
	seenPlan(t, "one reloaded", fmt.Sprintf("(pid %d)", second), s)
	reload(second)
	seenPlan(t, "both", "", s)
}

// TestUnreadSSHDHeld: a reload shows when systemd holds the socket, which
// stays the same.
func TestUnreadSSHDHeld(t *testing.T) {
	t.Parallel()
	for _, pidFile := range []bool{true, false} {
		s, m := trusting(t, includeDropIns)
		holdSocket(m, 101)
		socket := m.Socket(101)
		reload := func() {
			restack(t, m, 101)
			if pidFile {
				writePID(s, m, 101)
			}
		}
		plan := func(what, want string) {
			t.Helper()
			seenPlan(t, fmt.Sprintf("pid file %v: %s", pidFile, what), want, s)
		}
		reload()
		plan("read", "")
		changeSSHD(t, s, m, ownEdit, "Port 22\n")
		m.Write(portStartFile, "0\n")
		plan("edited", askReload)
		if w := s.unreadWarning(t.Context(), []sshdRun{{PID: 101, Sockets: s.gatewaySSHD()[0].sockets}}); !strings.HasSuffix(w, askReload) {
			t.Errorf("nobody else can bind a port that systemd holds: %q", w)
		}
		reload()
		plan("reloaded", "")
		dropIn := m.Read(SSHDDropIn)
		m.RemoveAll(SSHDDropIn)
		reload()
		changeSSHD(t, s, m, SSHDDropIn, dropIn)
		plan("the drop-in away, reloaded, back", askReload)
		reload()
		plan("reloaded again", "")
		// As after the clock was set back: the pid file stays older.
		changeSSHD(t, s, m, ownEdit, "Port 22\n#\n")
		plan("edited later", askReload)
		restack(t, m, 101)
		plan("reloaded, by an older clock", "")
		// systemctl returns once it has signalled sshd.
		m.RemoveAll(portStartFile)
		reloadsBy(m, func() {})
		changeSSHD(t, s, m, ownEdit, "Port 22\n#2\n")
		seenPlan(t, "a step reloads, sshd starts over later", "", s, func() {
			if _, err := s.reloadHost(t.Context()); err != nil {
				t.Error(err)
			}
		})
		reload()
		plan("started over", "")
		if m.Socket(101) != socket {
			t.Error("another socket")
		}
	}
}

// TestUnreadSSHDUndone: a host where each plan has sshd reload for one step
// and undoes the edit of another warns of nothing.
func TestUnreadSSHDUndone(t *testing.T) {
	t.Parallel()
	keys := []string{testCAKey}
	const conf = "PasswordAuthentication yes\n" + includeDropIns
	// run are the steps of a plan with between among them, and its last one.
	run := func(t *testing.T, s steps, m *agenttest.Machine, n *naming, between func()) (all []func(), only func()) {
		only = func() {
			if _, err := s.hostOnly(t.Context(), keys, readyNow, offers(m)); err == nil {
				t.Error("closed")
			}
		}
		return []func(){
			func() {
				if _, err := s.hostTrust(t.Context(), keys); err != nil {
					t.Error(err)
				}
			},
			func() {
				if _, err := s.hostNames(t.Context(), n.tell); err != nil {
					t.Error(err)
				}
			}, between, only,
		}, only
	}
	plans := func(t *testing.T, s steps, m *agenttest.Machine, all []func(), after func()) {
		for i := range 3 {
			was := reloadsOf(m)
			seenPlan(t, fmt.Sprint("plan ", i), "", s, all...)
			if s.loaded() || reloadsOf(m) == was {
				t.Errorf("plan %d: loaded %v, %d reloads", i, s.loaded(), reloadsOf(m)-was)
			}
			after()
		}
	}
	t.Run("its own sockets", func(t *testing.T) {
		t.Parallel()
		s, m := newSteps(t)
		s.clock = hasty{s.clock}
		m.Write(SSHDConfig, conf)
		m.Write("/etc/passwd", m.Read("/etc/passwd")+nobody)
		m.SSHD(sshdPort)
		s.names = nameCommand(testName)
		all, only := run(t, s, m, &naming{m: m, takes: true}, func() {})
		plans(t, s, m, all, func() {})
		changeSSHD(t, s, m, ownEdit, "Port 22\n")
		seenPlan(t, "edited", askReload, s, only)
		m.Listen(101, sshdPort)
		seenPlan(t, "reloaded", "", s, only)
	})
	for i := range 6 {
		pidFile, ends := i%2 == 0, []string{"at once", "before the edit", "after the plan"}[i/2]
		t.Run(fmt.Sprintf("held, pid file %v, reloaded %s", pidFile, ends), func(t *testing.T) {
			t.Parallel()
			s, m, n := namingHost(t, conf)
			holdSocket(m, 101)
			starting := false
			start := func() {
				starting = false
				restack(t, m, 101)
				if pidFile {
					writePID(s, m, 101)
				}
			}
			finish := func() {
				if starting {
					start()
				}
			}
			start()
			reloadsBy(m, func() {
				if starting = true; ends == "at once" {
					finish()
				}
			})
			all, only := run(t, s, m, n, func() {
				if ends == "before the edit" {
					finish()
				}
			})
			plans(t, s, m, all, finish)
			changeSSHD(t, s, m, ownEdit, "Port 22\n")
			seenPlan(t, "edited", askReload, s, only)
			start()
			seenPlan(t, "reloaded", "", s, only)
		})
	}
}

// TestUnreadSSHDDropped: the agent's exemption goes without a reload, on
// purpose.
func TestUnreadSSHDDropped(t *testing.T) {
	t.Parallel()
	s, m := trustingOlder(t, included)
	seenPlan(t, "exempt", "", s, func() {
		if did, warning := s.hostExempt(t.Context()); did == "" || warning != "" {
			t.Errorf("did %q, warned %q", did, warning)
		}
	})
	m.Knows = ""
	drop := func(want bool) func() {
		return func() {
			if did, err := s.dropUnknown(t.Context()); err != nil || (did != "") != want {
				t.Errorf("dropped %q, %v", did, err)
			}
		}
	}
	seenPlan(t, "dropped", "", s, drop(true))
	seenPlan(t, "the plan after", "", s, drop(false))
	changeSSHD(t, s, m, ownEdit, "Port 22\n")
	seenPlan(t, "edited", askReload, s, drop(false))
}

// TestUnreadSSHDNone: an sshd that isn't the way in, or isn't root's, says
// nothing.
func TestUnreadSSHDNone(t *testing.T) {
	t.Parallel()
	s, m := newSteps(t)
	m.Write(SSHDConfig, "Port 2222\n"+includeDropIns)
	m.SSHD(2222)
	seenPlan(t, "another port", "", s)
	changeSSHD(t, s, m, ownEdit, "Port 2222\n")
	seenPlan(t, "another port, edited", "", s)

	s, m = trusting(t, includeDropIns)
	setUIDs(m, 101, 1000, 1000, 1000, 1000)
	seenPlan(t, "a user's", "", s)
	changeSSHD(t, s, m, ownEdit, "Port 22\n")
	seenPlan(t, "a user's, edited", "", s)
}

// TestUnreadSSHDFirst: without a last plan there is nothing to compare
// with, so an update warns of nothing.
func TestUnreadSSHDFirst(t *testing.T) {
	t.Parallel()
	for _, edited := range []bool{false, true} {
		s, m := trusting(t, includeDropIns)
		if edited {
			m.Write(ownEdit, "Port 22\n")
		}
		seenPlan(t, fmt.Sprint("the first, edited ", edited), "", s)
		seenPlan(t, fmt.Sprint("the second, edited ", edited), "", s)
	}
}

// warnEnv is a host's agent with its plans applied one by one.
type warnEnv struct {
	*env
	t *testing.T
	s steps
	m *agenttest.Machine
	a *Agent
	w *wire
	p gen.AgentHostPlan
	// said is how many host_trust messages were checked.
	said int
}

func newWarnEnv(t *testing.T, m *agenttest.Machine, conf string) *warnEnv {
	t.Helper()
	e := &warnEnv{env: newEnv(t, server.AgentLimits{}), t: t, m: m, w: newWire(), p: gen.AgentHostPlan{SshCaKeys: []string{testCAKey}}}
	m.Write(SSHDConfig, conf)
	e.a = e.newAgentOn(t, filepath.Join(t.TempDir(), "s"), HostSystem{Root: m.Root, Command: m.Run, Kill: m.Kill})
	e.a.host.Store(true)
	e.a.out.use(e.w)
	e.s = steps{sys: e.a.boot.steps.sys, stateDir: e.a.dir, clock: hasty{e.clock}}
	return e
}

func (e *warnEnv) plan(ctx context.Context) { e.a.applyHostPlan(ctx, Identity{}, e.p) }

// trust checks the warnings of the host_trust messages since the last
// check, without an error.
func (e *warnEnv) trust(what string, want ...string) {
	e.t.Helper()
	var got []string
	all := e.w.of(tunnel.MessageHostTrust)
	for _, b := range all[e.said:] {
		var m gen.AgentHostTrustMessage
		if err := json.Unmarshal([]byte(b), &m); err != nil || m.Error != "" {
			e.t.Errorf("%s: message %s, %v", what, b, err)
		}
		got = append(got, m.Warning)
	}
	if e.said = len(all); !slices.Equal(got, want) {
		e.t.Errorf("%s: warned %q, want %q", what, got, want)
	}
}

// logged checks how often text is in the agent's log.
func (e *warnEnv) logged(what, text string, want int) {
	e.t.Helper()
	if n := strings.Count(e.agentLg.String(), text); n != want {
		e.t.Errorf("%s: %q is %d times in the log, want %d: %s", what, text, n, want, e.agentLg)
	}
}

// inNames has the plans' context end once the names step calls the control
// server.
func (e *warnEnv) inNames() context.Context {
	name := testName
	e.p.CertificateName = &name
	e.m.Write("/etc/passwd", e.m.Read("/etc/passwd")+nobody)
	ctx, cancel := context.WithCancel(e.t.Context())
	e.a.dial = func(context.Context, string, string) (net.Conn, error) {
		cancel()
		return nil, context.Canceled
	}
	return ctx
}

// TestHostWarnsUnread: admins and the log are told of an sshd that may not
// have read its settings, except where something else says so or it doesn't
// matter.
func TestHostWarnsUnread(t *testing.T) {
	t.Parallel()
	const text = "sshd may not have read its settings"
	full := steps{sys: HostSystem{Root: t.TempDir()}}.unreadWarning(t.Context(), []sshdRun{{PID: 101}})
	host := func(t *testing.T, conf string) *warnEnv {
		m := agenttest.New(t)
		m.SSHD(sshdPort)
		return newWarnEnv(t, m, conf)
	}
	t.Run("until it reloads", func(t *testing.T) {
		t.Parallel()
		e := host(t, includeDropIns)
		e.plan(t.Context())
		e.trust("the first plan", "")
		changeSSHD(t, e.s, e.m, ownEdit, "Port 22\n")
		e.plan(t.Context())
		e.trust("edited", full)
		e.plan(t.Context())
		e.trust("the plan after")
		e.logged("the plan after", full, 1)
		e.m.Listen(101, sshdPort)
		e.plan(t.Context())
		e.trust("reloaded", "")
	})
	t.Run("gateway_sshd", func(t *testing.T) {
		t.Parallel()
		f := newOwn(t)
		f.systemd(t)
		e := newWarnEnv(t, f.Machine, includeDropIns)
		own := e.a.direct.gateway.own
		own.host, own.connect = f.host, f.own.connect
		e.p.GatewaySshd = true
		e.plan(t.Context())
		e.trust("the first plan", "")
		changeSSHD(t, e.s, e.m, ownEdit, "Port 22\n")
		e.plan(t.Context())
		e.trust("in effect")
		e.logged("in effect", text, 0)
		own.connect = func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New(strings.Repeat("x", maxWhy))
		}
		e.plan(t.Context())
		why := "gateway_sshd has no effect, so users of the host can keep the gateway out by filling its sshd with connections, and it gets in only where that sshd listens on 127.0.0.1:22: " + strings.Repeat("x", maxWhy)
		e.trust("refused", why, strings.Replace(full, "pid 101", fmt.Sprint("pid ", f.pid), 1)+"; "+why)
		e.logged("refused", text, 1)
	})
	t.Run("with the penalties' warning", func(t *testing.T) {
		t.Parallel()
		e := host(t, included+ownList+"10.0.0.0/8\n")
		e.m.Knows = knowsList
		e.plan(t.Context())
		e.said = len(e.w.of(tunnel.MessageHostTrust))
		changeSSHD(t, e.s, e.m, SSHDConfig, included+ownList+"127.0.0.1\n")
		e.m.Write(portStartFile, "0\n")
		e.plan(t.Context())
		penalties := "failed logins on this machine can keep the gateway out for a while, and with it everyone who uses it, by sshd's PerSourcePenalties: " + exemptUnread
		e.trust("edited", penalties+exemptReload, full+"; users may bind its port, so one of them could take it while sshd starts over: check that it still listens on every address; "+penalties)
		e.logged("edited", text, 1)
	})
	t.Run("the exemption goes", func(t *testing.T) {
		t.Parallel()
		e := host(t, included)
		e.m.Knows = knowsList
		e.plan(t.Context())
		// An older sshd was installed and started.
		e.m.Knows = ""
		e.m.Listen(101, sshdPort)
		e.plan(t.Context())
		e.trust("dropped", "")
		e.logged("dropped", "took PerSourcePenaltyExemptList out", 1)
	})
	t.Run("the enforcement reloads", func(t *testing.T) {
		t.Parallel()
		e := host(t, includeDropIns)
		e.plan(t.Context())
		changeSSHD(t, e.s, e.m, ownEdit, "Port 22\n")
		if err := e.s.setWay(wayOpening); err != nil {
			t.Fatal(err)
		}
		e.p.Enforcement = planDirect
		was := reloadsOf(e.m)
		e.plan(t.Context())
		if reloadsOf(e.m) != was+1 {
			t.Errorf("ran %q", e.m.Ran())
		}
		e.trust("edited", "")
		e.logged("edited", text, 0)
	})
	t.Run("the trust fails meanwhile", func(t *testing.T) {
		t.Parallel()
		e := host(t, includeDropIns)
		e.plan(t.Context())
		changeSSHD(t, e.s, e.m, ownEdit, "Port 22\n")
		e.plan(t.Context())
		e.trust("edited", "", full)
		reload := func(conf string) {
			changeSSHD(t, e.s, e.m, SSHDConfig, conf)
			e.m.Listen(101, sshdPort)
			writePID(e.s, e.m, 101)
		}
		reload("TrustedUserCAKeys /etc/ssh/corp.pub\n" + includeDropIns)
		e.plan(t.Context())
		if got := e.w.of(tunnel.MessageHostTrust); len(got) != 3 || !strings.Contains(got[2], "corp.pub") {
			t.Fatalf("messages %q", got)
		}
		e.said = 3
		reload(includeDropIns)
		e.plan(t.Context())
		e.trust("follows it again", "")
	})
	t.Run("a closed host", func(t *testing.T) {
		t.Parallel()
		e := host(t, includeDropIns)
		e.plan(t.Context())
		e.trust("the first plan", "")
		if _, err := e.s.hostOnly(t.Context(), e.p.SshCaKeys, readyNow, offers(e.m)); err != nil {
			t.Fatal(err)
		}
		e.p.Enforcement = gen.AgentHostPlanEnforcementKeep
		changeSSHD(t, e.s, e.m, ownEdit, "Port 22\n")
		e.m.Write(portStartFile, "0\n")
		e.plan(t.Context())
		e.trust("edited")
		e.logged("edited", text, 0)
		got := e.w.of(tunnel.MessageHostEnforcement)
		var last gen.AgentHostEnforcementMessage
		if err := json.Unmarshal([]byte(got[len(got)-1]), &last); err != nil || !last.Closed || !strings.Contains(last.Error, "reload sshd") {
			t.Errorf("enforcement = %+v, %v", last, err)
		}
	})
	t.Run("cut short", func(t *testing.T) {
		t.Parallel()
		e := host(t, includeDropIns)
		e.plan(t.Context())
		e.trust("the first plan", "")
		changeSSHD(t, e.s, e.m, ownEdit, "Port 22\n")
		ctx := e.inNames()
		e.plan(ctx)
		if ctx.Err() == nil {
			t.Fatal("the names step didn't run")
		}
		e.trust("edited")
		e.logged("edited", text, 0)
	})
	t.Run("cut short after a reload", func(t *testing.T) {
		t.Parallel()
		e := host(t, includeDropIns)
		e.plan(t.Context())
		changeSSHD(t, e.s, e.m, ownEdit, "Port 22\n")
		e.plan(t.Context())
		e.trust("edited", "", full)
		e.m.Listen(101, sshdPort)
		ctx := e.inNames()
		e.plan(ctx)
		if ctx.Err() == nil {
			t.Fatal("the names step didn't run")
		}
		e.trust("cut short")
		e.p.CertificateName = nil
		e.plan(t.Context())
		e.trust("a full plan", "")
	})
	t.Run("nowhere to keep it", func(t *testing.T) {
		t.Parallel()
		e := host(t, includeDropIns)
		if err := os.MkdirAll(filepath.Join(e.a.dir, sshdSeenName, "x"), 0o700); err != nil {
			t.Fatal(err)
		}
		e.plan(t.Context())
		e.m.Write(ownEdit, "Port 22\n")
		e.plan(t.Context())
		e.trust("two plans", "")
		e.logged("two plans", "couldn't note which settings sshd has read", 1)
	})
}

// TestEnforceUndoneWarnsNothing: a host with its names in force that can't
// be closed has sshd reload at each plan, and warns of nothing.
func TestEnforceUndoneWarnsNothing(t *testing.T) {
	t.Parallel()
	for _, held := range []bool{false, true} {
		t.Run(fmt.Sprint("held ", held), func(t *testing.T) {
			t.Parallel()
			e := newEnforceEnv(t)
			e.listens.Store(true)
			e.report("the first plan", false, false, "")
			e.m.Write("/etc/passwd", e.m.Read("/etc/passwd")+nobody)
			if held {
				holdSocket(e.m, 101)
				reloadsBy(e.m, func() { restack(t, e.m, 101) })
			}
			e.names = func(b gen.AgentHostNames) (bool, error) { return b.Login != nil, nil }
			name := testName
			e.m.Write(SSHDConfig, "PasswordAuthentication yes\n"+e.m.Read(SSHDConfig))
			b, _ := json.Marshal(gen.AgentHostPlan{SshCaKeys: []string{testCAKey}, CaBundle: string(e.pki.TLSCAPEM()), Enforcement: planOnly, HostKeys: []string{e.pub},
				CertificateName: &name, Heartbeat: gen.AgentHeartbeatPlan{IntervalSeconds: 60, Signals: []gen.AgentHeartbeatPlanSignals{}, Processes: []string{}}})
			e.setPlan(200, string(b))
			e.refresh()
			e.report("undone", false, false, "passwordauthentication")
			for range 3 {
				n := reloadsOf(e.m)
				e.advanceUntil(t, "another plan", 10*time.Second, func() bool { return reloadsOf(e.m) > n })
			}
			if got := e.sent(tunnel.MessageHostTrust); !strings.Contains(e.m.Read(SSHDDropIn), namesLine) || len(got) != 1 || !strings.Contains(got[0], `"warning":""`) {
				t.Errorf("drop-in %q, messages %q", e.m.Read(SSHDDropIn), got)
			}
			if strings.Contains(e.agentLg.String(), "may not have read") {
				t.Errorf("logged %s", e.agentLg)
			}
		})
	}
}

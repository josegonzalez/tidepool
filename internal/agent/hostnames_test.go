package agent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/agent/agenttest"
	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/enroll"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/server"
)

const (
	testName  = "tidepool:host:h1:"
	namesLine = "AuthorizedPrincipalsCommand /bin/echo tidepool:host:h1:%u\nAuthorizedPrincipalsCommandUser nobody\n"
	nobody    = "nobody:x:65534:65534::/nonexistent:/usr/sbin/nologin\n"
)

// naming is the control server that a host's agent tells what sshd takes.
type naming struct {
	m *agenttest.Machine
	// takes answers a login, and err any call.
	takes bool
	err   error
	// said are the calls, each with whether sshd's settings had the names.
	said []string
}

func (n *naming) tell(_ context.Context, login, problem string) (bool, error) {
	have := "without"
	if strings.Contains(n.m.Read(SSHDConfig)+n.m.Read(SSHDDropIn), namesLine) {
		have = "with"
	}
	n.said = append(n.said, login+"|"+problem+"|"+have)
	return n.takes && login != "", n.err
}

// heard returns the calls since the last time.
func (n *naming) heard() []string {
	out := n.said
	n.said = nil
	return out
}

// naming is a trusting host whose agent was given a name.
func namingHost(t *testing.T, conf string, args ...string) (steps, *agenttest.Machine, *naming) {
	t.Helper()
	s, m := trusting(t, conf, args...)
	m.Write("/etc/passwd", m.Read("/etc/passwd")+nobody)
	s.names = nameCommand(testName)
	return s, m, &naming{m: m, takes: true}
}

func reloadsOf(m *agenttest.Machine) (n int) {
	for _, c := range m.Ran() {
		if strings.HasPrefix(c, "systemctl try-reload-or-restart") {
			n++
		}
	}
	return n
}

func TestNameCommand(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]string{testName: "/bin/echo tidepool:host:h1:%u", "": "", "tidepool:host:a b:": "", "tidepool:host:h1:\nPermitRootLogin yes": "",
		"tidepool:v1:": ""} {
		if got := nameCommand(name); got != want {
			t.Errorf("nameCommand(%q) = %q", name, got)
		}
	}
}

func TestHostNames(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct{ conf, file, before, with string }{
		"a drop-in":   {"", SSHDDropIn, hostDirective, hostDirective + namesLine},
		"sshd_config": {"Port 22\n", SSHDConfig, trustBlock + "Port 22\n", sshdBlockBegin + "\n" + hostDirective + namesLine + sshdBlockEnd + "\nPort 22\n"},
	} {
		s, m, n := namingHost(t, tc.conf)
		did, err := s.hostNames(t.Context(), n.tell)
		if err != nil || !strings.HasPrefix(did, "sshd takes only certificates that name this host ("+tc.file+")") || m.Read(tc.file) != tc.with || s.pending() {
			t.Errorf("%s: %q, %v, left %q", name, did, err, m.Read(tc.file))
		}
		// Before it, certificates have the login too; it is tried after.
		if got := n.heard(); len(got) != 2 || got[0] != "|the agent is setting it up|without" || got[1] != "root||with" {
			t.Errorf("%s: said %q", name, got)
		}
		// Each plan tries it again, without a reload.
		was := reloadsOf(m)
		if did, err := s.hostNames(t.Context(), n.tell); did != "" || err != nil || !slices.Equal(n.heard(), []string{"root||with"}) || reloadsOf(m) != was {
			t.Errorf("%s: again = %q, %v", name, did, err)
		}
		// An answer that isn't one leaves it.
		n.err = errors.New("no answer")
		if _, err := s.hostNames(t.Context(), n.tell); err == nil || m.Read(tc.file) != tc.with {
			t.Errorf("%s: unasked = %v, left %q", name, err, m.Read(tc.file))
		} else if _, ok := errors.AsType[*unaskedError](err); !ok || !errors.Is(err, n.err) {
			t.Errorf("%s: unasked = %v", name, err)
		}
		n.err = nil
		// The rest of the agent's settings come and go around it.
		if _, err := s.hostOnly(t.Context(), []string{testCAKey}, readyNow, offers(m)); err != nil {
			t.Errorf("%s: closing = %v", name, err)
		}
		if w, err := s.onlyInForce(t.Context(), []string{testCAKey}, offers(m)); !w.only || err != nil {
			t.Errorf("%s: closed = %+v, %v", name, w, err)
		}
		if did, err := s.hostNames(t.Context(), n.tell); did != "" || err != nil {
			t.Errorf("%s: closed again = %q, %v", name, did, err)
		}
		if _, err := s.hostOpen(t.Context()); err != nil || m.Read(tc.file) != tc.with {
			t.Errorf("%s: opened = %v, left %q", name, err, m.Read(tc.file))
		}
		// A host enrolled anew has another id.
		o := s
		o.names = nameCommand("tidepool:host:h2:")
		if _, err := o.hostNames(t.Context(), n.tell); err != nil || m.Read(tc.file) != strings.ReplaceAll(tc.with, ":h1:", ":h2:") {
			t.Errorf("%s: another id = %v, left %q", name, err, m.Read(tc.file))
		}
		if _, err := s.hostNames(t.Context(), n.tell); err != nil {
			t.Errorf("%s: back = %v", name, err)
		}
		n.heard()
		// sshd that comes to refuse it has it taken out.
		n.takes = false
		if did, err := s.hostNames(t.Context(), n.tell); !errors.Is(err, errNameRefused) || !strings.Contains(did, "again") || m.Read(tc.file) != tc.before {
			t.Errorf("%s: refused = %q, %v, left %q", name, did, err, m.Read(tc.file))
		}
		// And so does one that never takes it.
		if _, err := s.hostNames(t.Context(), n.tell); !errors.Is(err, errNameRefused) || m.Read(tc.file) != tc.before || s.pending() {
			t.Errorf("%s: never taken = %v, left %q", name, err, m.Read(tc.file))
		}
		// Without a name, as from an older control server, it goes unasked.
		n.takes = true
		if _, err := s.hostNames(t.Context(), n.tell); err != nil {
			t.Errorf("%s: once more = %v", name, err)
		}
		n.heard()
		s.names = ""
		if did, err := s.hostNames(t.Context(), n.tell); did == "" || err != nil || m.Read(tc.file) != tc.before || len(n.heard()) != 0 {
			t.Errorf("%s: no name = %q, %v, left %q", name, did, err, m.Read(tc.file))
		}
		if did, err := s.hostNames(t.Context(), n.tell); did != "" || err != nil {
			t.Errorf("%s: nothing left = %q, %v", name, did, err)
		}
	}
}

// The first try's answer may be lost after the control server counted on
// the setting, so it stays.
func TestHostNamesAnswerLost(t *testing.T) {
	t.Parallel()
	s, m, n := namingHost(t, "")
	lost := errors.New("connection reset")
	did, err := s.hostNames(t.Context(), func(ctx context.Context, login, problem string) (bool, error) {
		if login != "" {
			n.err = lost
		}
		return n.tell(ctx, login, problem)
	})
	if !errors.Is(err, lost) || did == "" || m.Read(SSHDDropIn) != hostDirective+namesLine || s.pending() {
		t.Errorf("= %q, %v, left %q", did, err, m.Read(SSHDDropIn))
	}
	// Untold, nothing is set up or taken out.
	s, m, n = namingHost(t, "")
	n.err = lost
	if _, err := s.hostNames(t.Context(), n.tell); !errors.Is(err, lost) || m.Read(SSHDDropIn) != hostDirective {
		t.Errorf("untold = %v, left %q", err, m.Read(SSHDDropIn))
	}
	n.err = nil
	if _, err := s.hostNames(t.Context(), n.tell); err != nil {
		t.Fatal(err)
	}
	m.Write(SSHDConfig, m.Read(SSHDConfig)+"Match User x\nAuthorizedPrincipalsFile /etc/p\n")
	n.err = lost
	if _, err := s.hostNames(t.Context(), n.tell); !errors.Is(err, lost) || m.Read(SSHDDropIn) != hostDirective+namesLine {
		t.Errorf("an obstacle untold = %v, left %q", err, m.Read(SSHDDropIn))
	}
	n.err = nil
	n.heard()
	if did, err := s.hostNames(t.Context(), n.tell); err == nil || did == "" || m.Read(SSHDDropIn) != hostDirective {
		t.Errorf("an obstacle = %q, %v, left %q", did, err, m.Read(SSHDDropIn))
	}
	if got := n.heard(); len(got) != 1 || !strings.HasSuffix(got[0], "|with") || !strings.HasPrefix(got[0], "|sshd's settings have AuthorizedPrincipalsFile /etc/p") {
		t.Errorf("said %q", got)
	}
}

// What a host has of its own is left alone, and said.
func TestHostNamesLeavesTheHost(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		conf  string
		args  []string
		setup func(s *steps, m *agenttest.Machine)
		want  string
	}{
		"a principals file":    {conf: includeDropIns + "AuthorizedPrincipalsFile /etc/p/%u\n", want: "AuthorizedPrincipalsFile /etc/p/%u (in " + SSHDConfig + ")"},
		"a principals command": {conf: includeDropIns + "AuthorizedPrincipalsCommand /bin/p %u\n", want: "AuthorizedPrincipalsCommand /bin/p %u"},
		"one in a Match":       {conf: includeDropIns + "Match User x\nAuthorizedPrincipalsCommand none\n", want: "AuthorizedPrincipalsCommand none"},
		"another CA in a Match": {setup: func(_ *steps, m *agenttest.Machine) {
			m.Write(SSHDConfig, includeDropIns+"Match User x\nTrustedUserCAKeys /etc/corp.pub\n")
		}, want: "/etc/corp.pub"},
		"one by an option": {args: []string{"-D", "-oAuthorizedPrincipalsFile=/etc/p"}, want: "authorizedprincipalsfile /etc/p"},
		"no echo":          {setup: func(_ *steps, m *agenttest.Machine) { m.RemoveAll("/bin/echo") }, want: "no /bin/echo"},
		"no nobody": {setup: func(_ *steps, m *agenttest.Machine) {
			m.Write("/etc/passwd", strings.ReplaceAll(m.Read("/etc/passwd"), nobody, ""))
		}, want: "no user nobody"},
		"a port of anybody's":   {setup: func(_ *steps, m *agenttest.Machine) { m.Write(portStartFile, "0\n") }, want: "reload safely"},
		"no running sshd":       {setup: func(_ *steps, m *agenttest.Machine) { m.RemoveAll("/proc/net/tcp") }, want: "sees no sshd"},
		"nobody who may log in": {conf: includeDropIns + "AllowUsers ada\n", want: "no account yet"},
	} {
		s, m, n := namingHost(t, tc.conf, tc.args...)
		if tc.setup != nil {
			tc.setup(&s, m)
		}
		conf, drop, was := m.Read(SSHDConfig), m.Read(SSHDDropIn), reloadsOf(m)
		did, err := s.hostNames(t.Context(), n.tell)
		if _, ok := errors.AsType[namesBlockedError](err); !ok || did != "" || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %q, %v", name, did, err)
		}
		if got := n.heard(); len(got) != 1 || !strings.Contains(got[0], tc.want) {
			t.Errorf("%s: said %q", name, got)
		}
		if m.Read(SSHDConfig) != conf || m.Read(SSHDDropIn) != drop || reloadsOf(m) != was {
			t.Errorf("%s: changed the host", name)
		}
	}

	// An own account that isn't there yet is no login to try, and one that
	// is, is.
	s, m, n := namingHost(t, includeDropIns+"AllowUsers ada\n")
	s.logins = hostLogins{own: []string{"ada"}}
	if _, err := s.hostNames(t.Context(), n.tell); err == nil || !strings.Contains(err.Error(), "no account yet") {
		t.Errorf("an account to come = %v", err)
	}
	m.Write("/etc/passwd", m.Read("/etc/passwd")+"ada:x:1000:1000::/home/ada:/bin/bash\n")
	n.heard()
	if _, err := s.hostNames(t.Context(), n.tell); err != nil || n.heard()[1] != "ada||with" {
		t.Errorf("an account that came = %v", err)
	}

	// A line that is there already counts, whoever wrote it.
	s, m, n = namingHost(t, includeDropIns+namesLine)
	if did, err := s.hostNames(t.Context(), n.tell); did != "" || err != nil || !slices.Equal(n.heard(), []string{"root||with"}) || m.Read(SSHDDropIn) != hostDirective {
		t.Errorf("the operator's = %q, %v", did, err)
	}
	// One that comes before the agent's and says none makes it useless.
	s, m, n = namingHost(t, "AuthorizedPrincipalsCommand none\n"+includeDropIns)
	if _, err := s.hostNames(t.Context(), n.tell); err == nil || !strings.Contains(err.Error(), "says none") || m.Read(SSHDDropIn) != hostDirective {
		t.Errorf("none before = %v, left %q", err, m.Read(SSHDDropIn))
	}
}

// The setting and the other ones of the agent's stay as they are while each
// comes and goes, and sshd reads what changed before it is tried.
func TestHostNamesWithTheRest(t *testing.T) {
	t.Parallel()
	for _, conf := range []string{included, "Port 22\n"} {
		s, m, n := namingHost(t, conf)
		m.Knows = knowsList
		path := SSHDDropIn
		if conf != included {
			path = SSHDConfig
		}
		holds := func(what, want string) {
			t.Helper()
			if got := string(ownSettings(path, []byte(m.Read(path)))); strings.TrimSuffix(strings.TrimPrefix(got, sshdBlockBegin+"\n"), sshdBlockEnd+"\n") != want {
				t.Errorf("%s: %q", what, got)
			}
		}
		step := func(what string, err error, want string) {
			t.Helper()
			if err != nil {
				t.Errorf("%s: %v", what, err)
			}
			holds(what, want)
		}
		names := func() error { _, err := s.hostNames(t.Context(), n.tell); return err }
		step("named", names(), hostDirective+namesLine)
		if did, warning := s.hostExempt(t.Context()); did == "" || warning != "" {
			t.Errorf("exempted = %q, %q", did, warning)
		}
		holds("exempted", hostDirective+namesLine+exemption(""))
		_, err := s.hostOnly(t.Context(), []string{testCAKey}, readyNow, offers(m))
		step("closed", err, hostDirective+onlyDirectives+namesLine+exemption(""))
		_, err = s.hostTrust(t.Context(), []string{testCAKey})
		step("trusted again", err, hostDirective+onlyDirectives+namesLine+exemption(""))
		if closed, err := s.closed(); !closed || err != nil {
			t.Errorf("closed = %v, %v", closed, err)
		}

		// While sshd hasn't read what is there, a closed host is left alone.
		m.Write("/etc/ssh/sshd_config.d/99-new.conf", "Port 22\n")
		read := m.Read(path)
		m.Write(path, read+"\n")
		n.heard()
		if err := names(); !errors.Is(err, errUnread) || len(n.heard()) != 1 {
			t.Errorf("unread = %v", err)
		}
		o := s
		o.names = nameCommand("tidepool:host:h2:")
		// But one with the names of another host never would read that.
		if _, err := o.hostNames(t.Context(), n.tell); err != nil || !strings.Contains(m.Read(path), nameDirectives(o.names)) || strings.Contains(m.Read(path), namesLine) {
			t.Errorf("another id, unread = %v, left %q", err, m.Read(path))
		}
		m.Write(path, read+"\n")
		o.names = ""
		// Taking the lines out is checked by itself.
		if _, err := o.hostNames(t.Context(), n.tell); err != nil || strings.Contains(m.Read(path), namesLine) || !strings.Contains(m.Read(path), onlyDirectives) {
			t.Errorf("no name, unread = %v, left %q", err, m.Read(path))
		}
		m.Write(path, read)
		if _, err := s.reloadHost(t.Context()); err != nil {
			t.Fatal(err)
		}
		n.takes = false
		if err := names(); !errors.Is(err, errNameRefused) {
			t.Errorf("refused = %v", err)
		}
		holds("refused while closed", hostDirective+onlyDirectives+exemption(""))
		n.takes = true
		step("named while closed", names(), hostDirective+onlyDirectives+namesLine+exemption(""))
		_, err = s.hostOpen(t.Context())
		step("opened", err, hostDirective+namesLine+exemption(""))
		// An open one has sshd read it.
		m.Write(path, m.Read(path)+"\n")
		was := reloadsOf(m)
		if err := names(); err != nil || reloadsOf(m) != was+1 {
			t.Errorf("read = %v, %d reloads", err, reloadsOf(m)-was)
		}
	}
}

// What fails leaves the settings as they were.
func TestHostNamesFailures(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		setup func(s *steps, m *agenttest.Machine)
		want  string
	}{
		"no sshd": {func(_ *steps, m *agenttest.Machine) { m.RemoveAll("/usr/sbin/sshd") }, "file does not exist"},
		"a candidate refused": {func(_ *steps, m *agenttest.Machine) {
			m.Handle("sshd", func(_ context.Context, _ io.Writer, args []string) error {
				if slices.Contains(args, "-t") {
					return errors.New("exit status 255")
				}
				return agenttest.ErrDefault
			})
		}, "wasn't put in place"},
		"a full disk":      {func(s *steps, _ *agenttest.Machine) { s.sys = failing{System: s.sys, write: SSHDDropIn} }, "disk full"},
		"a silent sshd":    {func(_ *steps, m *agenttest.Machine) { m.Fail("sshd", errors.New("exit status 1"), "") }, "can't show"},
		"an unread file":   {func(_ *steps, m *agenttest.Machine) { m.RemoveAll(SSHDDropIn); m.Write(SSHDDropIn+"/x", "") }, "is a directory"},
		"an unread passwd": {func(_ *steps, m *agenttest.Machine) { m.RemoveAll("/etc/passwd"); m.Write("/etc/passwd/x", "") }, "passwd"},
	} {
		s, m, n := namingHost(t, "")
		tc.setup(&s, m)
		drop := m.Read(SSHDDropIn)
		if _, err := s.hostNames(t.Context(), n.tell); err == nil || !strings.Contains(err.Error(), tc.want) || m.Read(SSHDDropIn) != drop {
			t.Errorf("%s: %v, left %q", name, err, m.Read(SSHDDropIn))
		}
	}
	// A block that someone cut has the agent keep off.
	s, m, n := namingHost(t, "Port 22\n")
	m.Write(SSHDConfig, strings.Replace(m.Read(SSHDConfig), sshdBlockEnd+"\n", "", 1))
	if _, err := s.hostNames(t.Context(), n.tell); err == nil {
		t.Error("a cut block was edited")
	}
}

// namesPlan is a host's plan with the name for its certificates.
func (e *env) namesPlan(name *string) {
	b, _ := json.Marshal(gen.AgentHostPlan{SshCaKeys: []string{testCAKey}, CaBundle: string(e.pki.TLSCAPEM()), Enforcement: gen.AgentHostPlanEnforcementKeep,
		CertificateName: name, Heartbeat: gen.AgentHeartbeatPlan{IntervalSeconds: 60, Signals: []gen.AgentHeartbeatPlanSignals{}, Processes: []string{}}})
	e.setPlan(http.StatusOK, string(b))
}

func namedMachine(t *testing.T) *agenttest.Machine {
	t.Helper()
	m := agenttest.New(t)
	m.Write("/etc/passwd", m.Read("/etc/passwd")+nobody)
	m.SSHD(sshdPort)
	return m
}

// The agent leaves a host whose sshd refused the name alone for a while,
// and asks again soon when the control server had no answer.
func TestHostAgentNames(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	m := namedMachine(t)
	name := testName
	e.namesPlan(&name)
	asked, takes, noAnswer := 0, false, error(nil)
	e.names = func(b gen.AgentHostNames) (bool, error) {
		e.mu.Lock()
		defer e.mu.Unlock()
		if b.Login == nil {
			return false, nil
		}
		asked++
		return takes, noAnswer
	}
	tries := func() int {
		e.mu.Lock()
		defer e.mu.Unlock()
		return asked
	}
	set := func(ok bool, err error) {
		e.mu.Lock()
		defer e.mu.Unlock()
		takes, noAnswer = ok, err
	}
	run(t, e.newHostAgent(t, t.TempDir(), "h1", HostSystem{Root: m.Root, Command: m.Run, Kill: m.Kill}))
	eventually(t, "a refusal", func() bool { return strings.Contains(e.agentLg.String(), "name the login too") })
	if m.Read(SSHDDropIn) != hostDirective {
		t.Errorf("refused, and left %q", m.Read(SSHDDropIn))
	}
	set(true, errors.New("turned away"))
	was, start := tries(), e.clock.Now()
	e.advanceUntil(t, "another try", time.Minute, func() bool { return tries() > was })
	if d := e.clock.Now().Sub(start); d < namesRetry-time.Minute {
		t.Errorf("tried again after %s", d)
	}
	eventually(t, "the setting", func() bool { return m.Read(SSHDDropIn) == hostDirective+namesLine })
	set(true, nil)
	was = tries()
	e.advanceUntil(t, "a try soon", 10*time.Second, func() bool { return tries() > was })
}

// An agent that a control server without such names has replaced takes the
// setting out first, and isn't replaced until it could.
func TestUpgradeLeavesNames(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	e.serveBinaries(t, "2.0.0", nil, map[string]string{"amd64": bin("2.0.0")})
	m := namedMachine(t)
	m.Write(SSHDDropIn, hostDirective+namesLine)
	m.Write(SSHCAFile, testCAKey+"\n")
	e.setPlan(http.StatusInternalServerError, `{"error":{"code":"internal_error","message":"boom"}}`)
	u := e.newUpgrading(t, "1.0.0", t.TempDir())
	v, _, err := e.svc.CreateToken(audit.WithActor(t.Context(), audit.System), enroll.NewToken{Kind: pki.KindHost, ProfileID: "p1"})
	if err != nil {
		t.Fatal(err)
	}
	e.setToken(v)
	u.enroll = &EnrollOptions{Name: "h1", Hostname: "h1", OS: "linux", Arch: "amd64", Root: func() bool { return true }}
	u.boot.steps.sys = HostSystem{Root: m.Root, Command: m.Run, Kill: m.Kill}
	run(t, u.Agent)
	eventually(t, "the wait", func() bool { return strings.Contains(u.logs.String(), "isn't ready for another release") })
	if len(u.calls()) != 0 || m.Read(SSHDDropIn) != hostDirective+namesLine {
		t.Errorf("%d execs, left %q", len(u.calls()), m.Read(SSHDDropIn))
	}
	e.namesPlan(nil)
	e.advanceUntil(t, "the upgrade", 10*time.Second, func() bool { return len(u.calls()) == 1 })
	if m.Read(SSHDDropIn) != hostDirective {
		t.Errorf("replaced with %q", m.Read(SSHDDropIn))
	}
}

// A rollback has the agent it puts back take the setting out, which may be
// a release that only knows to undo a change that was cut short.
func TestHandOverNames(t *testing.T) {
	t.Parallel()
	block := func(own string) string { return sshdBlockBegin + "\n" + own + sshdBlockEnd + "\n" }
	for name, tc := range map[string]struct {
		conf, drop         string
		note               *sshdEdit
		wantConf, wantDrop string
	}{
		"a drop-in":     {drop: hostDirective + namesLine, wantDrop: hostDirective},
		"a closed host": {drop: hostDirective + onlyDirectives + namesLine, wantDrop: hostDirective + onlyDirectives},
		"sshd_config":   {conf: block(hostDirective+namesLine) + "Port 22\n", wantConf: block(hostDirective) + "Port 22\n"},
		"both": {conf: block(hostDirective+namesLine) + "Port 22\n", drop: hostDirective + namesLine,
			wantConf: block(hostDirective) + "Port 22\n", wantDrop: hostDirective},
		"cut short while it set them": {drop: hostDirective + namesLine,
			note:     &sshdEdit{Path: SSHDDropIn, Existed: true, Old: []byte(hostDirective), New: []byte(hostDirective + namesLine), Mode: 0o644},
			wantDrop: hostDirective},
		"cut short while it took them out": {drop: hostDirective,
			note:     &sshdEdit{Path: SSHDDropIn, Existed: true, Old: []byte(hostDirective + namesLine), New: []byte(hostDirective), Mode: 0o644},
			wantDrop: hostDirective},
		"cut short in another file": {conf: "Port 2222\n", drop: hostDirective + namesLine,
			note:     &sshdEdit{Path: SSHDConfig, Existed: true, Old: []byte("Port 22\n"), New: []byte("Port 2222\n"), Mode: 0o644},
			wantConf: "Port 22\n", wantDrop: hostDirective},
		"none": {drop: hostDirective, wantDrop: hostDirective},
	} {
		s, m := newSteps(t)
		m.SSHD(sshdPort)
		if tc.conf == "" {
			tc.conf = m.Read(SSHDConfig)
			tc.wantConf = tc.conf
		}
		m.Write(SSHDConfig, tc.conf)
		if tc.drop != "" {
			m.Write(SSHDDropIn, tc.drop)
		}
		if tc.note != nil {
			if err := s.beginEdit(*tc.note); err != nil {
				t.Fatal(err)
			}
		}
		was := reloadsOf(m)
		// Twice, as when the power goes before the binary is back.
		for range 2 {
			if err := s.handOverNames(); err != nil {
				t.Errorf("%s: %v", name, err)
			}
		}
		if reloadsOf(m) != was || s.pending() != (name != "none") {
			t.Errorf("%s: %d reloads, noted %v", name, reloadsOf(m)-was, s.pending())
		}
		if err := s.finishEdit(t.Context()); err != nil || m.Read(SSHDConfig) != tc.wantConf || m.Read(SSHDDropIn) != tc.wantDrop {
			t.Errorf("%s: %v, left %q and %q", name, err, m.Read(SSHDConfig), m.Read(SSHDDropIn))
		}
	}

	// What can't be told apart, or read, is said.
	s, m := newSteps(t)
	m.Write(SSHDConfig, sshdBlockBegin+"\n"+hostDirective+namesLine+"Port 22\n")
	if err := s.handOverNames(); err == nil || s.pending() {
		t.Errorf("a cut block = %v", err)
	}
	m.Write(SSHDConfig, block(hostDirective+namesLine))
	if err := os.MkdirAll(filepath.Join(s.stateDir, sshdEditName, "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := s.handOverNames(); err == nil {
		t.Error("an unreadable note was replaced")
	}
	m.RemoveAll(SSHDDropIn)
	m.Write(SSHDDropIn+"/x", "")
	if err := s.handOverNames(); err == nil {
		t.Error("an unreadable drop-in passed")
	}
}

// A binary on trial that set the names and died is rolled back, and the
// agent put back takes them out with its first plan. It is rolled back also
// when they can't be noted.
func TestRollbackHandsOverNames(t *testing.T) {
	t.Parallel()
	for name, cut := range map[string]bool{"noted": false, "a cut block": true} {
		e := newEnv(t, server.AgentLimits{})
		m := namedMachine(t)
		m.Write(SSHDDropIn, hostDirective+namesLine)
		if cut {
			m.Write(SSHDConfig, sshdBlockBegin+"\n"+hostDirective+namesLine+"Port 22\n")
		}
		dir := t.TempDir()
		u := e.newUpgrading(t, "2.0.0", dir)
		u.boot.steps.sys = HostSystem{Root: m.Root, Command: m.Run, Kill: m.Kill}
		if err := os.WriteFile(u.exe+".old", []byte(bin("1.0.0")), 0o600); err != nil {
			t.Fatal(err)
		}
		saveState(t, dir, upgradeState{Pending: &pendingUpgrade{From: "1.0.0", To: "2.0.0", SHA256: "ab", Started: true}})
		u.resumeUpgrade()
		if c := u.calls(); len(c) != 1 || c[0].data != bin("1.0.0") {
			t.Fatalf("%s: execs = %+v", name, c)
		}
		s := steps{sys: u.boot.steps.sys, stateDir: dir}
		if s.pending() == cut || strings.Contains(u.logs.String(), "couldn't have the old binary") != cut {
			t.Errorf("%s: noted %v, logged %s", name, s.pending(), u.logs.String())
		}
		if cut {
			continue
		}
		if err := s.finishEdit(t.Context()); err != nil || m.Read(SSHDDropIn) != hostDirective {
			t.Errorf("%s: %v, left %q", name, err, m.Read(SSHDDropIn))
		}
	}
}

// The control server hears why the names couldn't be set, and only an
// account whose name sshd reads as the certificate has it is tried.
func TestHostNamesSaysWhy(t *testing.T) {
	t.Parallel()
	full, _, told := namingHost(t, "")
	full.sys = failing{System: full.sys, write: SSHDDropIn}
	if _, err := full.hostNames(t.Context(), told.tell); err == nil {
		t.Error("a full disk passed")
	}
	if got := told.heard(); len(got) != 2 || !strings.Contains(got[1], "disk full") || strings.HasPrefix(got[1], "root") {
		t.Errorf("said %q", got)
	}

	s, m, n := namingHost(t, "")
	m.Write("/etc/passwd", "a b:x:0:0::/root:/bin/bash\n"+m.Read("/etc/passwd"))
	if _, err := s.hostNames(t.Context(), n.tell); err != nil || n.heard()[1] != "root||with" {
		t.Errorf("an odd name first = %v", err)
	}
	m.Write("/etc/passwd", "a#b:x:0:0::/root:/bin/bash\n"+nobody)
	if _, err := s.hostNames(t.Context(), n.tell); err == nil || !strings.Contains(err.Error(), "no account yet") {
		t.Errorf("odd names alone = %v", err)
	}
}

// When sshd doesn't follow the SSH CA's keys any more, certificates name
// the login again, and names that would keep another CA's users out go.
func TestHostAgentUntrustedNames(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	m := namedMachine(t)
	name := testName
	e.namesPlan(&name)
	var said []string
	var fail error
	tried := false
	e.names = func(b gen.AgentHostNames) (bool, error) {
		e.mu.Lock()
		defer e.mu.Unlock()
		if b.Login != nil {
			tried = true
			return true, nil
		}
		said = append(said, *b.Problem)
		return false, fail
	}
	heardTwice := func(what string) func() bool {
		return func() bool {
			e.mu.Lock()
			defer e.mu.Unlock()
			n := len(said)
			return n > 1 && strings.Contains(said[n-2], what) && strings.Contains(said[n-1], what)
		}
	}
	a := e.newHostAgent(t, t.TempDir(), "h1", HostSystem{Root: m.Root, Command: m.Run, Kill: m.Kill})
	run(t, a)
	// The names are in the drop-in before this, but an edit while the agent
	// still checks that sshd has read them has it take them out again.
	eventually(t, "a login tried with the names", func() bool {
		e.mu.Lock()
		defer e.mu.Unlock()
		return tried
	})
	if got := m.Read(SSHDDropIn); got != hostDirective+namesLine {
		t.Fatalf("tried a login with %q", got)
	}
	// Another CA's setting comes first; untold, the names stay.
	e.mu.Lock()
	fail = errors.New("boom")
	e.mu.Unlock()
	m.Write("/etc/ssh/own_ca.pub", "ssh-ed25519 AAAA own\n")
	m.Write(SSHDConfig, "TrustedUserCAKeys /etc/ssh/own_ca.pub\n"+m.Read(SSHDConfig))
	// The second plan says it once the first, which could take them out, is over.
	e.advanceUntil(t, "the other CA told twice", time.Minute, heardTwice("sshd already trusts the CA keys in /etc/ssh/own_ca.pub"))
	if m.Read(SSHDDropIn) != hostDirective+namesLine {
		t.Errorf("untold, left %q", m.Read(SSHDDropIn))
	}
	e.mu.Lock()
	fail = nil
	e.mu.Unlock()
	e.advanceUntil(t, "the names gone", 10*time.Second, func() bool { return m.Read(SSHDDropIn) == hostDirective })
}

package agent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"os"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/agent/agenttest"
	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/tunnel"
)

const (
	leaseA = "aaaaaaaaaaaaaaaaaaaaaaaaaa"
	leaseB = "bbbbbbbbbbbbbbbbbbbbbbbbbb"
)

// directHost is a host whose sshd takes only its own names already.
func directHost(t *testing.T, conf string) (steps, *agenttest.Machine, *naming) {
	t.Helper()
	s, m, n := namingHost(t, conf)
	if _, err := s.hostNames(t.Context(), n.tell); err != nil {
		t.Fatal(err)
	}
	n.heard()
	return s, m, n
}

// alone reports whether sshd's settings have directLine without the command
// for the host's names, which keeps the gateway out.
func alone(m *agenttest.Machine) bool {
	all := m.Read(SSHDConfig) + m.Read(SSHDDropIn)
	return strings.Contains(all, directLine) && !strings.Contains(all, namesLine)
}

func TestHostDirect(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct{ conf, file, before, with string }{
		"a drop-in":   {"", SSHDDropIn, hostDirective + namesLine, hostDirective + namesLine + directLine},
		"sshd_config": {"Port 22\n", SSHDConfig, sshdBlockBegin + "\n" + hostDirective + namesLine + sshdBlockEnd + "\nPort 22\n", sshdBlockBegin + "\n" + hostDirective + namesLine + directLine + sshdBlockEnd + "\nPort 22\n"},
	} {
		s, m, n := directHost(t, tc.conf)
		if did, err := s.hostDirect(t.Context(), false); did != "" || err != nil {
			t.Errorf("%s: off at first = %q, %v", name, did, err)
		}
		did, err := s.hostDirect(t.Context(), true)
		if err != nil || !strings.Contains(did, tc.file) || m.Read(tc.file) != tc.with || s.pending() {
			t.Errorf("%s: %q, %v, left %q", name, did, err, m.Read(tc.file))
		}
		// It stays with the next plans, which leave sshd alone.
		was := reloadsOf(m)
		if did, err := s.hostDirect(t.Context(), true); did != "" || err != nil {
			t.Errorf("%s: again = %q, %v", name, did, err)
		}
		if did, err := s.hostNames(t.Context(), n.tell); did != "" || err != nil || m.Read(tc.file) != tc.with || reloadsOf(m) != was {
			t.Errorf("%s: names again = %q, %v, left %q", name, did, err, m.Read(tc.file))
		}
		if did, err := s.hostDirect(t.Context(), false); err != nil || !strings.Contains(did, "any more") || m.Read(tc.file) != tc.before {
			t.Errorf("%s: off = %q, %v, left %q", name, did, err, m.Read(tc.file))
		}
		// When the names go, for whatever reason, it goes too.
		if _, err := s.hostDirect(t.Context(), true); err != nil {
			t.Errorf("%s: on = %v", name, err)
		}
		n.takes = false
		if _, err := s.hostNames(t.Context(), n.tell); !errors.Is(err, errNameRefused) || strings.Contains(m.Read(tc.file), directSetting) {
			t.Errorf("%s: names refused = %v, left %q", name, err, m.Read(tc.file))
		}
		// And it doesn't come without them.
		if _, err := s.hostDirect(t.Context(), true); err == nil || !strings.Contains(err.Error(), "name this host") || alone(m) {
			t.Errorf("%s: without names = %v, left %q", name, err, m.Read(tc.file))
		}
	}
}

// TestHostDirectBlocked: a setting of the host's that keeps the recorder from
// running keeps direct logins out, also one that comes later.
func TestHostDirectBlocked(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct{ add, want string }{
		"a command for all":     {"ForceCommand /bin/menu\n", "ForceCommand /bin/menu"},
		"a command for some":    {"Match User deploy\nForceCommand internal-sftp\n", "ForceCommand internal-sftp"},
		"a command of none":     {"Match User deploy\nForceCommand none\n", ""},
		"files turned off here": {"AuthorizedPrincipalsFile none\n", "says none"},
	} {
		s, m, _ := directHost(t, "")
		conf := m.Read(SSHDConfig)
		m.Write(SSHDConfig, tc.add+conf)
		if strings.HasPrefix(tc.add, "Match") {
			m.Write(SSHDConfig, conf+tc.add)
		}
		_, err := s.hostDirect(t.Context(), true)
		if tc.want == "" {
			if err != nil || !strings.Contains(m.Read(SSHDDropIn), directLine) {
				t.Errorf("%s: %v", name, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), tc.want) || m.Read(SSHDDropIn) != hostDirective+namesLine {
			t.Errorf("%s: %v, left %q", name, err, m.Read(SSHDDropIn))
		}
	}
	s, m, _ := directHost(t, "")
	if _, err := s.hostDirect(t.Context(), true); err != nil {
		t.Fatal(err)
	}
	m.Write(SSHDConfig, "ForceCommand /bin/menu\n"+m.Read(SSHDConfig))
	if _, err := s.hostDirect(t.Context(), true); err == nil || m.Read(SSHDDropIn) != hostDirective+namesLine {
		t.Errorf("a later command = %v, left %q", err, m.Read(SSHDDropIn))
	}
}

func TestWriteDirect(t *testing.T) {
	t.Parallel()
	s, m := newSteps(t)
	s.self = "/opt/tidepool"
	line := func(login, lease, opts string) string {
		return opts + `,command="/opt/tidepool session-record --direct ` + lease + `" tidepool:direct:h1:` + login + ":" + lease + "\n"
	}
	write := func(list ...directLogin) error { _, err := s.writeDirect(t.Context(), "h1", list); return err }
	if err := write(directLogin{Lease: leaseA, Login: "deploy", Agent: true}, directLogin{Lease: leaseB, Login: "deploy"}, directLogin{Lease: leaseB, Login: "ada"}); err != nil {
		t.Fatal(err)
	}
	if got, want := m.Read(DirectDir+"/deploy"), line("deploy", leaseA, "restrict,pty,agent-forwarding")+line("deploy", leaseB, "restrict,pty"); got != want {
		t.Errorf("deploy = %q, want %q", got, want)
	}
	for path, mode := range map[string]fs.FileMode{DirectDir: 0o755 | fs.ModeDir, DirectDir + "/deploy": 0o644} {
		if info, err := os.Stat(m.Path(path)); err != nil || info.Mode() != mode {
			t.Errorf("%s: %v, %v", path, info, err)
		}
	}
	// A file that others could write, which sshd wouldn't read, is made anew.
	if err := os.Chmod(m.Path(DirectDir+"/ada"), 0o666); err != nil { //nolint:gosec // G302: what is mended
		t.Fatal(err)
	}
	if err := write(directLogin{Lease: leaseB, Login: "ada"}); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(m.Path(DirectDir + "/ada")); err != nil || info.Mode() != 0o644 || m.Read(DirectDir+"/deploy") != "" {
		t.Errorf("ada %v, %v, deploy %q", info, err, m.Read(DirectDir+"/deploy"))
	}
	// Nothing leaves the folder or its line, and the others still count.
	for _, l := range []directLogin{{Lease: leaseA, Login: "../sshd_config"}, {Lease: leaseA, Login: "a/b"}, {Lease: leaseA, Login: ""}, {Lease: leaseA, Login: "."},
		{Lease: leaseA, Login: "a\nb"}, {Lease: leaseA, Login: "Deploy"}, {Lease: leaseA + "\" x", Login: "deploy"}, {Lease: "", Login: "deploy"}, {Lease: "a b", Login: "deploy"}} {
		if err := write(l, directLogin{Lease: leaseB, Login: "ada"}); err == nil {
			t.Errorf("%+v passed", l)
		}
		des, err := os.ReadDir(m.Path(DirectDir))
		if err != nil || len(des) != 1 || m.Read(DirectDir+"/ada") != line("ada", leaseB, "restrict,pty") {
			t.Errorf("%+v left %v, %v", l, des, err)
		}
	}
	if _, err := s.writeDirect(t.Context(), "h1:x", []directLogin{{Lease: leaseA, Login: "ada"}}); err == nil {
		t.Error("a host that can't be one passed")
	}
	if err := write(); err != nil {
		t.Error(err)
	}
	if _, err := os.Stat(m.Path(DirectDir)); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the folder stayed: %v", err)
	}
	if err := write(); err != nil {
		t.Errorf("none again = %v", err)
	}
	s.self = ""
	if err := write(directLogin{Lease: leaseA, Login: "ada"}); err != nil || !strings.Contains(m.Read(DirectDir+"/ada"), DefaultExecutable+" session-record") {
		t.Errorf("no path of its own: %v, %q", err, m.Read(DirectDir+"/ada"))
	}
}

// TestDirectLoginsInOrder: a set read before another changes nothing when it
// comes later, and a new tunnel starts over.
func TestDirectLoginsInOrder(t *testing.T) {
	t.Parallel()
	s, m := newSteps(t)
	var l hostDirectLogins
	put := func(rev int64, logins ...string) error {
		var list []directLogin
		for _, login := range logins {
			list = append(list, directLogin{Lease: leaseA, Login: login})
		}
		_, err := l.put(t.Context(), s, "h1", rev, list, nil)
		return err
	}
	has := func() (out []string) {
		des, _ := os.ReadDir(m.Path(DirectDir))
		for _, de := range des {
			out = append(out, de.Name())
		}
		return out
	}
	if err := put(1, "ada"); !errors.Is(err, errDirectOff) || len(has()) != 0 {
		t.Errorf("not ready = %v, %v", err, has())
	}
	l.set(true)
	if err := errors.Join(put(3, "ada", "bob"), put(2), put(3, "ada")); err != nil || !slices.Equal(has(), []string{"ada"}) {
		t.Errorf("%v, has %v", err, has())
	}
	l.opened()
	l.set(true)
	if err := put(1, "eve"); err != nil || !slices.Equal(has(), []string{"eve"}) {
		t.Errorf("a new tunnel: %v, has %v", err, has())
	}
	l.set(false)
	if err := put(4, "ada"); err == nil || len(has()) != 0 {
		t.Errorf("no longer ready = %v, has %v", err, has())
	}
}

// before303 takes out of sshd's settings what the agent of before direct
// logins does when it no longer has sshd take the host's names: the two lines
// it knows.
func before303(own string) string {
	var out strings.Builder
	for line := range strings.Lines(own) {
		if w := strings.Fields(line); len(w) == 0 || w[0] != nameSetting && w[0] != nameUserSetting {
			out.WriteString(line)
		}
	}
	return out.String()
}

// TestRollbackFromDirect: an agent of before direct logins never finds their
// setting, which it would leave behind alone and so keep the gateway out.
func TestRollbackFromDirect(t *testing.T) {
	t.Parallel()
	if left := before303(hostDirective + namesLine + directLine); left != hostDirective+directLine {
		t.Fatalf("the older agent leaves %q, so this tests nothing", left)
	}
	with := hostDirective + namesLine + directLine
	for name, note := range map[string]*sshdEdit{
		"in place":                       nil,
		"cut short while it set it":      {Path: SSHDDropIn, Existed: true, Old: []byte(hostDirective + namesLine), New: []byte(with), Mode: 0o644},
		"cut short while it took it out": {Path: SSHDDropIn, Existed: true, Old: []byte(with), New: []byte(hostDirective + namesLine), Mode: 0o644},
	} {
		s, m := newSteps(t)
		m.SSHD(sshdPort)
		m.Write(SSHDDropIn, with)
		if note != nil {
			m.Write(SSHDDropIn, string(note.New))
			if err := s.beginEdit(*note); err != nil {
				t.Fatal(err)
			}
		}
		if err := s.handOverNames(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		// The older agent undoes the change it finds unfinished first.
		if err := s.finishEdit(t.Context()); err != nil || m.Read(SSHDDropIn) != hostDirective {
			t.Errorf("%s: %v, left %q", name, err, m.Read(SSHDDropIn))
		}
	}
}

// directPlan is a host's plan with direct logins, nil for none in it.
func (e *env) directPlan(name string, d *gen.AgentHostDirectPlan) {
	b, _ := json.Marshal(gen.AgentHostPlan{SshCaKeys: []string{testCAKey}, CaBundle: string(e.pki.TLSCAPEM()), Enforcement: gen.AgentHostPlanEnforcementDirectAllowed,
		CertificateName: &name, Direct: d, Heartbeat: gen.AgentHeartbeatPlan{IntervalSeconds: 60, Signals: []gen.AgentHeartbeatPlanSignals{}, Processes: []string{}}})
	e.setPlan(http.StatusOK, string(b))
}

// TestLeaveNamesTakesDirect: before an agent is replaced by the release of a
// control server that knows the host's names but no direct logins, their
// setting goes and the names stay.
func TestLeaveNamesTakesDirect(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	m := namedMachine(t)
	m.Write(SSHCAFile, testCAKey+"\n")
	m.Write(SSHDDropIn, hostDirective+namesLine+directLine)
	m.Write(DirectDir+"/ada", "a line\n")
	a := e.newHostAgent(t, t.TempDir(), "h1", HostSystem{Root: m.Root, Command: m.Run, Kill: m.Kill})
	id, err := loadIdentity(a.dir)
	if errors.Is(err, errNoIdentity) {
		// It stops before the plans below, which it would work on too.
		stop := run(t, a)
		eventually(t, "the identity", func() bool { id, err = loadIdentity(a.dir); return err == nil })
		stop()
	}
	e.directPlan(testName, &gen.AgentHostDirectPlan{Enabled: true, Logins: []gen.AgentHostDirectLogin{}})
	if err := a.leaveNames(t.Context(), id); err != nil {
		t.Errorf("a control server with direct logins: %v", err)
	}
	e.directPlan(testName, nil)
	if err := a.leaveNames(t.Context(), id); err != nil || strings.Contains(m.Read(SSHDDropIn), directSetting) {
		t.Errorf("one without: %v, left %q", err, m.Read(SSHDDropIn))
	}
	if alone(m) {
		t.Error("the files' setting is there alone")
	}
	if m.Read(DirectDir+"/ada") != "" {
		t.Error("the lines are still there")
	}
}

// fullSystem is a disk where nothing more can be written.
type fullSystem struct{ System }

func (fullSystem) WriteFile(string, []byte, fs.FileMode) error { return syscall.ENOSPC }

// TestWriteDirectFull: an ended lease lets nobody in, also when the disk is
// too full to write the login's other ones again.
func TestWriteDirectFull(t *testing.T) {
	t.Parallel()
	s, m := newSteps(t)
	a, b := directLogin{Lease: leaseA, Login: "deploy"}, directLogin{Lease: leaseB, Login: "deploy"}
	for name, tc := range map[string]struct {
		before, now []directLogin
		stays       bool
	}{
		"one ended": {[]directLogin{a, b}, []directLogin{b}, false},
		"one more":  {[]directLogin{a}, []directLogin{a, b}, true},
		"the first": {nil, []directLogin{a}, false},
	} {
		if _, err := s.writeDirect(t.Context(), "h1", tc.before); err != nil {
			t.Fatal(err)
		}
		full := s
		full.sys = fullSystem{s.sys}
		if len(tc.before) == 0 {
			if err := os.MkdirAll(m.Path(DirectDir), 0o755); err != nil { //nolint:gosec // G301: as sshd needs it
				t.Fatal(err)
			}
		}
		if _, err := full.writeDirect(t.Context(), "h1", tc.now); !errors.Is(err, syscall.ENOSPC) {
			t.Errorf("%s: %v", name, err)
		}
		if got := m.Read(DirectDir + "/deploy"); (got != "") != tc.stays {
			t.Errorf("%s: left %q", name, got)
		}
	}
}

// brokenFile is a system where the file at path can't be written.
type brokenFile struct {
	System
	path string
}

func (b brokenFile) WriteFile(path string, data []byte, mode fs.FileMode) error {
	if path == b.path {
		return syscall.EIO
	}
	return b.System.WriteFile(path, data, mode)
}

// TestApplyDirectFails: a host that says it takes no direct logins takes
// none, also not those whose lines could be written, as it is told of none
// that end.
func TestApplyDirectFails(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	said := make(chan gen.AgentHostDirect, 1)
	e.direct = func(b gen.AgentHostDirect) { said <- b }
	s, m, _ := directHost(t, "")
	a := e.newHostAgent(t, t.TempDir(), "h1", HostSystem{Root: m.Root, Command: m.Run, Kill: m.Kill})
	stop := run(t, a)
	var id Identity
	eventually(t, "the identity", func() (ok bool) { var err error; id, err = loadIdentity(a.dir); return err == nil })
	stop()
	s.sys = brokenFile{s.sys, DirectDir + "/bo"}
	a.applyDirect(t.Context(), s, id, &gen.AgentHostDirectPlan{Enabled: true, Revision: 1, Logins: []gen.AgentHostDirectLogin{
		{Lease: leaseA, Login: "ada"}, {Lease: leaseB, Login: "bo"}}})
	select {
	case b := <-said:
		if b.Ready || b.Problem == nil || !strings.Contains(*b.Problem, "input/output error") {
			t.Errorf("said %+v", b)
		}
	default:
		t.Error("said nothing: " + e.agentLg.String())
	}
	if got := m.Read(DirectDir + "/ada"); got != "" {
		t.Errorf("ada = %q", got)
	}
}

// TestDropStale: lines left from before are gone when sshd is about to read
// them, and stay while it does already.
func TestDropStale(t *testing.T) {
	t.Parallel()
	for conf, stays := range map[string]bool{hostDirective + namesLine: false, hostDirective + namesLine + directLine: true} {
		s, m := newSteps(t)
		m.Write(SSHDDropIn, conf)
		m.Write(DirectDir+"/ada", "a line\n")
		if err := s.dropStale(t.Context()); err != nil || (m.Read(DirectDir+"/ada") != "") != stays {
			t.Errorf("%q: %v, left %q", conf, err, m.Read(DirectDir+"/ada"))
		}
	}
}

// TestPutOlder: a set older than the last one has that put back, as its lines
// may be gone.
func TestPutOlder(t *testing.T) {
	t.Parallel()
	s, m := newSteps(t)
	l := &hostDirectLogins{ready: true}
	if _, err := l.put(t.Context(), s, "h1", 2, []directLogin{{Lease: leaseA, Login: "ada"}}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.writeDirect(t.Context(), "", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := l.put(t.Context(), s, "h1", 1, []directLogin{{Lease: leaseB, Login: "bo"}}, nil); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(m.Read(DirectDir+"/ada"), leaseA) || m.Read(DirectDir+"/bo") != "" || l.revision != 2 {
		t.Errorf("ada = %q, bo = %q, revision %d", m.Read(DirectDir+"/ada"), m.Read(DirectDir+"/bo"), l.revision)
	}
}

// TestDirectRoot: an account with root's uid gets no line where sshd lets it
// in for set commands alone, since the recorder would pass for one.
func TestDirectRoot(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		conf    string
		refused []string
		fails   bool
		// says is what sshd answers for a login from this host, and arg what
		// it was started with.
		says, arg string
	}{
		"by default":                 {"", nil, false, "", ""},
		"with a key":                 {"PermitRootLogin prohibit-password\n", nil, false, "", ""},
		"for set commands":           {"PermitRootLogin forced-commands-only\n", []string{"root", "toor"}, false, "", ""},
		"not at all":                 {"PermitRootLogin no\n", []string{"root", "toor"}, false, "", ""},
		"in a Match block":           {"Match Address 10.0.0.0/8\nPermitRootLogin Forced-Commands-Only\n", []string{"root", "toor"}, false, "", ""},
		"opened for this host alone": {"PermitRootLogin forced-commands-only\nMatch Address 127.0.0.1\nPermitRootLogin yes\n", []string{"root", "toor"}, false, "yes", ""},
		"by an option, opened for this host alone": {"Match Address 127.0.0.1\nPermitRootLogin yes\n", []string{"root", "toor"}, false, "yes", "-oPermitRootLogin=forced-commands-only"},
		"a Match that opens":                       {"Match Address 10.0.0.0/8\nPermitRootLogin yes\n", nil, false, "", ""},
		"no sshd to ask":                           {"", []string{"root", "toor"}, true, "", ""},
	} {
		s, m := newSteps(t)
		m.Write(passwdFile, "root:x:0:0::/root:/bin/sh\ntoor:x:0:0::/root:/bin/sh\ndeploy:x:1000:1000::/home/deploy:/bin/sh\n")
		m.Write(SSHDConfig, tc.conf)
		if !tc.fails {
			m.SSHD(sshdPort, strings.Fields(tc.arg)...)
		}
		if tc.says != "" {
			m.Handle("sshd", func(_ context.Context, out io.Writer, _ []string) error {
				_, err := io.WriteString(out, "permitrootlogin "+tc.says+"\n")
				return err
			})
		}
		refused, err := s.writeDirect(t.Context(), "h1", []directLogin{{Lease: leaseA, Login: "root"}, {Lease: leaseB, Login: "root"}, {Lease: leaseA, Login: "toor"}, {Lease: leaseA, Login: "deploy"}})
		if (err != nil) != tc.fails || !slices.Equal(refused, tc.refused) {
			t.Errorf("%s: refused %q, %v", name, refused, err)
		}
		if got := m.Read(DirectDir + "/root"); (got == "") != (len(tc.refused) > 0) || m.Read(DirectDir+"/deploy") == "" {
			t.Errorf("%s: root = %q, deploy = %q", name, got, m.Read(DirectDir+"/deploy"))
		}
	}
}

// TestHostAgentDirect: the agent lets in the plan's direct logins and those
// that come between plans, and takes them away as the plan says.
func TestHostAgentDirect(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	m := namedMachine(t)
	e.names = func(b gen.AgentHostNames) (bool, error) { return b.Login != nil, nil }
	said := make(chan gen.AgentHostDirect, 8)
	e.direct = func(b gen.AgentHostDirect) { said <- b }
	plan := &gen.AgentHostDirectPlan{Enabled: true, Revision: 1, Logins: []gen.AgentHostDirectLogin{{Lease: leaseA, Login: "root"}}}
	e.directPlan(testName, plan)
	a := e.newHostAgent(t, t.TempDir(), "h1", HostSystem{Root: m.Root, Command: m.Run, Kill: m.Kill})
	run(t, a)
	hear := func() gen.AgentHostDirect {
		t.Helper()
		select {
		case b := <-said:
			return b
		case <-time.After(20 * time.Second):
			t.Fatal("the agent said nothing of direct logins: " + e.agentLg.String())
		}
		return gen.AgentHostDirect{}
	}
	if got := hear(); !got.Ready || got.Problem != nil {
		t.Fatalf("said %+v", got)
	}
	id, err := loadIdentity(a.dir)
	if err != nil {
		t.Fatal(err)
	}
	host := hostID(id)
	if got := m.Read(DirectDir + "/root"); !strings.HasSuffix(got, " tidepool:direct:"+host+":root:"+leaseA+"\n") {
		t.Errorf("root = %q", got)
	}
	send := func(d tunnel.DirectSet) error {
		_, err := tunnel.DirectAgent(t.Context(), e.hub, pki.Identity{Kind: pki.KindHost, ID: host}, d)
		return err
	}
	if err := send(tunnel.DirectSet{Revision: 2, Logins: []tunnel.DirectLogin{{Lease: leaseB, Login: "deploy"}}}); err != nil {
		t.Fatal(err)
	}
	if m.Read(DirectDir+"/root") != "" || !strings.Contains(m.Read(DirectDir+"/deploy"), leaseB) {
		t.Errorf("root = %q, deploy = %q", m.Read(DirectDir+"/root"), m.Read(DirectDir+"/deploy"))
	}
	if err := send(tunnel.DirectSet{Revision: 3, Logins: []tunnel.DirectLogin{{Lease: leaseB, Login: "../x"}}}); !errors.Is(err, tunnel.ErrDirectFailed) {
		t.Errorf("a bad login = %v", err)
	}
	// Turned off, the lines and the setting go, and the names stay.
	e.directPlan(testName, &gen.AgentHostDirectPlan{Revision: 4, Logins: []gen.AgentHostDirectLogin{}})
	a.refresh <- struct{}{}
	if got := hear(); got.Ready || got.Problem != nil {
		t.Errorf("said %+v", got)
	}
	if got := m.Read(SSHDDropIn); got != hostDirective+namesLine || m.Read(DirectDir+"/deploy") != "" {
		t.Errorf("left %q", got)
	}
	if err := send(tunnel.DirectSet{Revision: 5}); !errors.Is(err, tunnel.ErrDirectFailed) || !strings.Contains(err.Error(), "doesn't take") {
		t.Errorf("turned off = %v", err)
	}
}

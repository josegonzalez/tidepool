package agent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/agent/agenttest"
	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/tunnel"
)

// TestPenaltyExemption: the loopback is exempt from the penalties of an
// sshd that knows them, whatever the case it writes its options in, and
// the settings of one that doesn't are without the option, also when it
// can't say.
func TestPenaltyExemption(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		knows  string
		broken bool
		want   bool
	}{
		"9.8":          {knows: "persourcepenaltyexemptlist none\n", want: true},
		"10.6":         {knows: "PerSourcePenaltyExemptList none\n", want: true},
		"older":        {},
		"another name": {knows: "persourcepenaltyexemptlistx none\n"},
		"it can't say": {knows: "persourcepenaltyexemptlist none\n", broken: true},
	} {
		for _, own := range []bool{false, true} {
			s, m, _ := newContainer(t)
			m.Knows = tc.knows
			where := SSHDDropIn
			if own {
				where = SSHDConfig
				m.Write(SSHDConfig, "Port 22\n")
			}
			if tc.broken {
				m.Handle("sshd", func(_ context.Context, _ io.Writer, args []string) error {
					if slices.Contains(args, "/dev/null") {
						return errors.New("exit status 255")
					}
					return agenttest.ErrDefault
				})
			}
			// Again, with the option in the settings.
			for range 2 {
				if _, err := s.sshd(t.Context(), []string{testCAKey}); err != nil {
					t.Fatalf("%s: %v", name, err)
				}
				if got := m.Read(where); strings.Contains(got, exemption("")) != tc.want || !strings.Contains(got, SSHDDirectives) {
					t.Errorf("%s: %s = %q", name, where, got)
				}
			}
		}
	}
}

// TestPenaltyExemptionOfTwo: the option is only set when each installed
// sshd knows it, since the one that runs may be another than the first.
func TestPenaltyExemptionOfTwo(t *testing.T) {
	t.Parallel()
	for name, older := range map[string]string{"none": "", "the first": "/usr/local/sbin/sshd", "the second": "/usr/sbin/sshd"} {
		s, m, _ := newContainer(t)
		m.Knows = "persourcepenaltyexemptlist none\n"
		m.Exec("/usr/local/sbin/sshd")
		// The same one, by another name.
		if err := os.Link(m.Path("/usr/sbin/sshd"), m.Path("/usr/bin/sshd")); err != nil {
			t.Fatal(err)
		}
		asked := 0
		s.sys = HostSystem{Root: m.Root, Kill: m.Kill, Command: func(ctx context.Context, out io.Writer, name string, args ...string) error {
			if slices.Contains(args, "/dev/null") {
				asked++
			}
			if name == older && args[0] == "-T" {
				_, err := io.WriteString(out, "port 22\n")
				return err
			}
			return m.Run(ctx, out, name, args...)
		}}
		s.sup.steps.sys = s.sys
		did, err := s.sshd(t.Context(), []string{testCAKey})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		// The fake machine always runs the second.
		if warns := strings.HasSuffix(did, "remove it, and the agent sets it"); warns != (name == "the first") {
			t.Errorf("%s: did %q", name, did)
		}
		if got := m.Read(SSHDDropIn); strings.Contains(got, exemptOption) != (older == "") {
			t.Errorf("%s: %q", name, got)
		}
		if asked > 2 {
			t.Errorf("%s: asked %d sshds", name, asked)
		}
	}
}

// TestOwnExemptions: the machine's own exemption list stays in force
// beside the agent's, and the step says when it keeps the agent's from
// counting.
func TestOwnExemptions(t *testing.T) {
	t.Parallel()
	const include, list = "Include /etc/ssh/sshd_config.d/*.conf\n", "PerSourcePenaltyExemptList "
	for name, tc := range map[string]struct {
		conf, early, late string
		want              string
		warns             string
	}{
		"none":              {conf: include, want: loopbackExempt},
		"after the include": {conf: include + list + "10.0.0.0/8\n", want: loopbackExempt + ",10.0.0.0/8"},
		"a later drop-in":   {conf: include, late: list + "10.0.0.0/8,127.0.0.1/32", want: loopbackExempt + ",10.0.0.0/8"},
		"no include":        {conf: list + "10.0.0.0/8\n", want: loopbackExempt + ",10.0.0.0/8"},
		"its own none":      {conf: include + list + "none\n", want: loopbackExempt},
		"before":            {conf: list + "10.0.0.0/8\n" + include, want: loopbackExempt + ",10.0.0.0/8", warns: "127.0.0.1/32,::1/128,10.0.0.0/8"},
		"an early drop-in":  {conf: include, early: list + "10.0.0.0/8", want: loopbackExempt + ",10.0.0.0/8", warns: "127.0.0.1/32,::1/128,10.0.0.0/8"},
		"before, with it":   {conf: list + "127.0.0.0/8\n" + include, want: loopbackExempt + ",127.0.0.0/8"},
	} {
		s, m, _ := newContainer(t)
		m.Knows = "persourcepenaltyexemptlist none\n"
		m.Write(SSHDConfig, tc.conf)
		if tc.early != "" {
			m.Write("/etc/ssh/sshd_config.d/00-image.conf", tc.early+"\n")
		}
		if tc.late != "" {
			m.Write("/etc/ssh/sshd_config.d/50-image.conf", tc.late+"\n")
		}
		// Again, with the agent's own in place.
		for range 2 {
			did, err := s.sshd(t.Context(), []string{testCAKey})
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			got := m.Read(SSHDDropIn)
			if !strings.Contains(tc.conf, include) {
				got = m.Read(SSHDConfig)
			}
			if !strings.Contains(got, list+tc.want+"\n") {
				t.Errorf("%s: %q", name, got)
			}
			if tc.warns == "" && strings.Contains(did, exemptOption) || !strings.Contains(did, tc.warns) {
				t.Errorf("%s: did %q", name, did)
			}
		}
	}
}

// TestExemptionUnread: settings the agent can't read back don't fail the
// step.
func TestExemptionUnread(t *testing.T) {
	t.Parallel()
	s, m, _ := newContainer(t)
	m.Knows = "persourcepenaltyexemptlist none\n"
	// A folder can't be read.
	m.Write(SSHDConfig, "Include /etc/ssh/sshd_config.d/*.conf\nInclude /etc/ssh/folder\n")
	m.Write("/etc/ssh/folder/x", "")
	m.Handle("sshd", func(_ context.Context, _ io.Writer, args []string) error {
		if args[0] == "-T" && !slices.Contains(args, "/dev/null") {
			return errors.New("exit status 255")
		}
		return agenttest.ErrDefault
	})
	did, err := s.sshd(t.Context(), []string{testCAKey})
	if err != nil || strings.Contains(did, exemptOption) {
		t.Errorf("did %q, %v", did, err)
	}
	if got := m.Read(SSHDDropIn); !strings.Contains(got, exemption("")) {
		t.Errorf("settings %q", got)
	}
}

func TestExempts(t *testing.T) {
	t.Parallel()
	for list, want := range map[string]bool{
		"none": false, "": false, "::1/128": false, "10.0.0.0/8": false, "127.0.0.1": true, "127.0.0.0/8": true, "10.0.0.0/8,127.0.0.1/32": true,
		"127.*": true, "127.0.0.?": true, "127.0.0.1/32,!127.0.0.0/8": false, "!127.0.0.1,127.0.0.1/32": false, "127.0.0.1/32,!10.0.0.0/8": true,
	} {
		if got := exempts(list, agentAddr); got != want {
			t.Errorf("%q: %v", list, got)
		}
	}
}

const (
	knowsList = "persourcepenaltyexemptlist none\n"
	included  = "Include /etc/ssh/sshd_config.d/*.conf\n"
	ownList   = "PerSourcePenaltyExemptList "
)

// trustingOlder is a host that followed the SSH CA before the agent knew
// of the exemption.
func trustingOlder(t *testing.T, conf string) (steps, *agenttest.Machine) {
	t.Helper()
	s, m := trusting(t, conf)
	m.Knows = knowsList
	return s, m
}

// TestHostExempt: a registered host's agent exempts the gateway from its
// sshd's penalties, once, and leaves a list of the host's own alone.
func TestHostExempt(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		conf, late, want, warns string
	}{
		"a drop-in":            {conf: included, want: exemption("")},
		"no include":           {conf: "Port 22\n", want: exemption("")},
		"its own, enough":      {conf: included + ownList + "127.0.0.0/8\n"},
		"its own, not enough":  {conf: included + ownList + "10.0.0.0/8\n", warns: "reload sshd: " + ownList + loopbackExempt + ",10.0.0.0/8"},
		"its own, long":        {conf: included + ownList + strings.Repeat("10.0.0.0/8,", 40) + "10.0.0.0/8\n", warns: "add " + loopbackExempt + " to it and " + byHandFirst + "reload sshd"},
		"its own none":         {conf: included + ownList + "none\n", warns: "to none"},
		"its own, no include":  {conf: "Port 22\n" + ownList + "10.0.0.0/8\n", warns: ownList + loopbackExempt + ",10.0.0.0/8"},
		"its own in a drop-in": {conf: included, late: ownList + "127.0.0.1\n"},
	} {
		s, m := trustingOlder(t, tc.conf)
		if tc.late != "" {
			m.Write("/etc/ssh/sshd_config.d/50-own.conf", tc.late)
		}
		before := m.Read(SSHDConfig)
		did, warning := s.hostExempt(t.Context())
		if (did != "") != (tc.want != "") || (warning != "") != (tc.warns != "") || !strings.Contains(warning, tc.warns) {
			t.Errorf("%s: did %q, warned %q", name, did, warning)
		}
		path := SSHDDropIn
		if !strings.Contains(tc.conf, included) {
			path = SSHDConfig
		}
		own := string(ownSettings(path, []byte(m.Read(path))))
		if !strings.Contains(own, hostDirective+tc.want) || tc.want == "" && strings.Contains(own, exemptOption) {
			t.Errorf("%s: %s = %q", name, path, m.Read(path))
		}
		if path == SSHDDropIn && m.Read(SSHDConfig) != before {
			t.Errorf("%s: sshd_config = %q", name, m.Read(SSHDConfig))
		}
		if tc.want != "" && !s.loaded() {
			t.Errorf("%s: sshd wasn't reloaded", name)
		}
		ran := len(m.Ran())
		if did, again := s.hostExempt(t.Context()); did != "" || again != warning {
			t.Errorf("%s: again did %q, warned %q", name, did, again)
		}
		for _, c := range m.Ran()[ran:] {
			if c != "sshd -T" {
				t.Errorf("%s: again ran %q", name, c)
			}
		}
		if did, err := s.hostTrust(t.Context(), []string{testCAKey}); did != "" || err != nil {
			t.Errorf("%s: the trust after = %q, %v", name, did, err)
		}
	}
}

// TestHostExemptWithTrust: a new host gets both settings at once, and one
// whose sshd is too old gets no word of it.
func TestHostExemptWithTrust(t *testing.T) {
	t.Parallel()
	for _, knows := range []string{knowsList, ""} {
		s, m := newSteps(t)
		m.Knows = knows
		m.SSHD(sshdPort)
		if _, err := s.hostTrust(t.Context(), []string{testCAKey}); err != nil {
			t.Fatal(err)
		}
		want := hostDirective
		if knows != "" {
			want += exemption("")
		}
		if got := m.Read(SSHDDropIn); got != want {
			t.Errorf("settings %q", got)
		}
		if did, warning := s.hostExempt(t.Context()); did != "" || warning != "" {
			t.Errorf("did %q, warned %q", did, warning)
		}
	}
	// One with a list of its own keeps it from the start.
	s, m := newSteps(t)
	m.Knows = knowsList
	m.Write(SSHDConfig, included+ownList+"10.0.0.0/8\n")
	m.SSHD(sshdPort)
	if _, err := s.hostTrust(t.Context(), []string{testCAKey}); err != nil || m.Read(SSHDDropIn) != hostDirective {
		t.Errorf("its own list: %v, %q", err, m.Read(SSHDDropIn))
	}
}

// TestHostExemptClosed: the exemption stays when the host is closed and
// opened again, and comes to one that is closed already.
func TestHostExemptClosed(t *testing.T) {
	t.Parallel()
	keys := []string{testCAKey}
	for _, conf := range []string{included, "Port 22\n"} {
		path := SSHDDropIn
		if conf != included {
			path = SSHDConfig
		}
		s, m := closedHost(t, conf)
		m.Knows = knowsList
		holds := func(what, want string) {
			t.Helper()
			own := ownSettings(path, []byte(m.Read(path)))
			if got := strings.TrimSuffix(strings.TrimPrefix(string(own), sshdBlockBegin+"\n"), sshdBlockEnd+"\n"); got != want {
				t.Errorf("%s: %q", what, got)
			}
		}
		// Not while sshd hasn't read what is there.
		m.Write("/etc/ssh/sshd_config.d/99-new.conf", "Port 22\n")
		m.Write(path, m.Read(path)+"\n")
		if did, warning := s.hostExempt(t.Context()); did != "" || !strings.Contains(warning, errUnread.Error()) {
			t.Errorf("unread: did %q, warned %q", did, warning)
		}
		if _, err := s.reloadHost(t.Context()); err != nil {
			t.Fatal(err)
		}
		if did, warning := s.hostExempt(t.Context()); did == "" || warning != "" {
			t.Fatalf("closed: did %q, warned %q", did, warning)
		}
		if closed, err := s.closed(); !closed || err != nil {
			t.Errorf("closed = %v, %v", closed, err)
		}
		if did, err := s.hostOnly(t.Context(), keys, readyNow, offers(m)); err != nil {
			t.Errorf("closing again = %q, %v", did, err)
		}
		holds("closed", hostDirective+onlyDirectives+exemption(""))
		if _, err := s.hostOpen(t.Context()); err != nil {
			t.Fatal(err)
		}
		holds("opened", hostDirective+exemption(""))
		if _, err := s.hostOnly(t.Context(), keys, readyNow, offers(m)); err != nil {
			t.Fatal(err)
		}
		holds("closed later", hostDirective+onlyDirectives+exemption(""))
		// The host gets a list of its own.
		m.Write("/etc/ssh/sshd_config.d/99-new.conf", ownList+"127.0.0.1/32\n")
		if conf != included {
			m.Write(SSHDConfig, m.Read(SSHDConfig)+ownList+"127.0.0.1/32\n")
		}
		if _, err := s.reloadHost(t.Context()); err != nil {
			t.Fatal(err)
		}
		if did, warning := s.hostExempt(t.Context()); did == "" || warning != "" {
			t.Errorf("a list of its own: did %q, warned %q", did, warning)
		}
		holds("a list of its own", hostDirective+onlyDirectives)
	}
}

// TestHostExemptUnsafe: what keeps the agent from setting it is a warning
// with the line to add, and the host's trust stays as it was.
func TestHostExemptUnsafe(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		conf  string
		spoil func(t *testing.T, s *steps, m *agenttest.Machine)
		warns string
	}{
		"users may bind its port": {included, func(_ *testing.T, _ *steps, m *agenttest.Machine) { m.Write(portStartFile, "0\n") }, "users may bind its port"},
		"two sshds run": {included, func(_ *testing.T, _ *steps, m *agenttest.Machine) {
			m.RemoveAll("/usr/bin/systemctl")
			m.SSHD(sshdPort)
		}, "isn't sure which sshd runs"},
		"an older one": {included, func(_ *testing.T, s *steps, m *agenttest.Machine) {
			m.Exec("/bin/sshd")
			s.sys = HostSystem{Root: m.Root, Kill: m.Kill, Command: func(ctx context.Context, out io.Writer, name string, args ...string) error {
				if name == "/bin/sshd" {
					_, err := io.WriteString(out, "port 22\n")
					return err
				}
				return m.Run(ctx, out, name, args...)
			}}
		}, "/bin/sshd doesn't know it"},
		"a link": {"Port 22\n", func(t *testing.T, _ *steps, m *agenttest.Machine) {
			m.Write("/etc/ssh/real", m.Read(SSHDConfig))
			m.RemoveAll(SSHDConfig)
			if err := os.Symlink(m.Path("/etc/ssh/real"), m.Path(SSHDConfig)); err != nil {
				t.Fatal(err)
			}
		}, "symbolic link"},
		"half a block": {"Port 22\n", func(_ *testing.T, _ *steps, m *agenttest.Machine) {
			m.Write(SSHDConfig, strings.Replace(m.Read(SSHDConfig), sshdBlockEnd+"\n", "", 1))
		}, "but not the line"},
		"a refused candidate": {included, func(_ *testing.T, _ *steps, m *agenttest.Machine) {
			m.Handle("sshd", func(_ context.Context, _ io.Writer, args []string) error {
				if slices.Contains(args, sshdCandidate) {
					return errors.New("exit status 255")
				}
				return agenttest.ErrDefault
			})
		}, "sshd refuses the new configuration"},
	} {
		s, m := trustingOlder(t, tc.conf)
		tc.spoil(t, &s, m)
		before := m.Read(SSHDDropIn) + m.Read(SSHDConfig)
		did, warning := s.hostExempt(t.Context())
		if did != "" || !strings.Contains(warning, tc.warns) ||
			strings.HasSuffix(warning, "reload sshd: "+strings.TrimSpace(exemption(""))) != (name != "an older one") {
			t.Errorf("%s: did %q, warned %q", name, did, warning)
		}
		if got := m.Read(SSHDDropIn) + m.Read(SSHDConfig); got != before {
			t.Errorf("%s: settings %q", name, got)
		}
		if s.unseen() {
			t.Errorf("%s: noted as unread", name)
		}
	}
}

// TestHostExemptNothing: no word of an sshd that can't be asked, doesn't
// know the option, or has its penalties turned off.
func TestHostExemptNothing(t *testing.T) {
	t.Parallel()
	for name, says := range map[string]string{"it can't say": "", "older": "port 22\n",
		"no penalties": "port 22\npersourcepenaltyexemptlist 10.0.0.0/8\npersourcepenalties no\n"} {
		s, m := trusting(t, included+ownList+"10.0.0.0/8\n")
		m.Handle("sshd", func(_ context.Context, out io.Writer, args []string) error {
			if args[0] != "-T" {
				return agenttest.ErrDefault
			}
			if says == "" {
				return errors.New("exit status 255")
			}
			_, err := io.WriteString(out, says)
			return err
		})
		if did, warning := s.hostExempt(t.Context()); did != "" || warning != "" {
			t.Errorf("%s: did %q, warned %q", name, did, warning)
		}
	}
	s, m := newSteps(t)
	m.RemoveAll("/usr/sbin/sshd")
	if did, warning := s.hostExempt(t.Context()); did != "" || warning != "" {
		t.Errorf("no sshd: did %q, warned %q", did, warning)
	}
}

// TestHostWarningReported: the control server is told of the warning with
// the host's trust, and that it is gone.
func TestHostWarningReported(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	m := agenttest.New(t)
	m.Knows = knowsList
	m.Write(SSHDConfig, included+ownList+"10.0.0.0/8\n")
	m.SSHD(sshdPort)
	e.setHostPlan(testCAKey)
	run(t, e.newHostAgent(t, t.TempDir(), "web1", HostSystem{Root: m.Root, Command: m.Run, Kill: m.Kill}))
	// Enrolled before the clock moves, which could take the token past its TTL.
	eventually(t, "the tunnel", func() bool { return e.hub.Len() > 0 })
	last := func(n int) gen.AgentHostTrustMessage {
		t.Helper()
		e.advanceUntil(t, "the report", time.Second, func() bool { return len(e.sent(tunnel.MessageHostTrust)) >= n })
		var got gen.AgentHostTrustMessage
		if err := json.Unmarshal([]byte(e.sent(tunnel.MessageHostTrust)[n-1]), &got); err != nil {
			t.Fatal(err)
		}
		return got
	}
	if got := last(1); got.Error != "" || !strings.Contains(got.Warning, ownList+loopbackExempt+",10.0.0.0/8") {
		t.Errorf("reported %+v", got)
	}
	m.Write(SSHDConfig, included+ownList+"10.0.0.0/8,127.0.0.1\n")
	if got := last(2); got != (gen.AgentHostTrustMessage{}) {
		t.Errorf("then reported %+v", got)
	}
	if n := strings.Count(e.agentLg.String(), "can keep the gateway out"); n != 1 {
		t.Errorf("logged %d times", n)
	}
}

// TestHostExemptOtherSSHDs: it is also set for an sshd that no systemd unit
// runs, and one that systemd starts for a login.
func TestHostExemptOtherSSHDs(t *testing.T) {
	t.Parallel()
	for name, spoil := range map[string]func(m *agenttest.Machine){
		"without systemd": func(m *agenttest.Machine) { m.RemoveAll("/usr/bin/systemctl") },
		"a socket unit": func(m *agenttest.Machine) {
			m.RemoveAll("/proc")
			m.Handle("systemctl", func(_ context.Context, out io.Writer, args []string) error {
				if slices.Contains(args, "ssh.service") || slices.Contains(args, "sshd.service") {
					return errors.New("exit status 3")
				}
				_, err := io.WriteString(out, "Accept=yes\n")
				return err
			})
		},
	} {
		s, m := trustingOlder(t, included)
		spoil(m)
		if did, warning := s.hostExempt(t.Context()); did == "" || warning != "" {
			t.Errorf("%s: did %q, warned %q", name, did, warning)
		}
	}
}

// TestHostExemptMoved: the agent's exemption goes wherever it is when the
// host gets a list of its own: it is in sshd_config, and the drop-in is
// included only later.
func TestHostExemptMoved(t *testing.T) {
	t.Parallel()
	s, m := trustingOlder(t, "Port 22\n")
	if did, warning := s.hostExempt(t.Context()); did == "" || warning != "" {
		t.Fatalf("did %q, warned %q", did, warning)
	}
	block := sshdBlockBegin + "\n" + hostDirective + exemption("") + sshdBlockEnd + "\n"
	if got := m.Read(SSHDConfig); got != block+"Port 22\n" {
		t.Fatalf("sshd_config = %q", got)
	}
	// Including the drop-in alone moves nothing.
	m.Write(SSHDConfig, block+included)
	if did, warning := s.hostExempt(t.Context()); did != "" || warning != "" {
		t.Errorf("included: did %q, warned %q", did, warning)
	}
	// In both, with a list of the host's own in a file of theirs.
	m.Write(SSHDDropIn, hostDirective+exemption(""))
	m.Write("/etc/ssh/sshd_config.d/50-own.conf", ownList+"10.0.0.0/8\n")
	if did, warning := s.hostExempt(t.Context()); !strings.Contains(did, SSHDConfig) || !strings.Contains(did, SSHDDropIn) ||
		!strings.Contains(warning, ownList+loopbackExempt+",10.0.0.0/8") {
		t.Errorf("its own: did %q, warned %q", did, warning)
	}
	if got := m.Read(SSHDConfig); got != strings.Replace(block, exemption(""), "", 1)+included {
		t.Errorf("sshd_config = %q", got)
	}
	if got := m.Read(SSHDDropIn); got != hostDirective {
		t.Errorf("drop-in = %q", got)
	}
	// Once theirs is gone, the agent sets one again.
	m.RemoveAll("/etc/ssh/sshd_config.d/50-own.conf")
	if did, warning := s.hostExempt(t.Context()); did == "" || warning != "" || m.Read(SSHDDropIn) != hostDirective+exemption("") {
		t.Errorf("theirs gone: did %q, warned %q, %q", did, warning, m.Read(SSHDDropIn))
	}
	// Half a block stays, as nobody can tell what is the agent's.
	m.Write("/etc/ssh/sshd_config.d/50-own.conf", ownList+"10.0.0.0/8\n")
	half := strings.Replace(block, sshdBlockEnd+"\n", "", 1) + included
	m.Write(SSHDConfig, half)
	if did, warning := s.hostExempt(t.Context()); did != "" || m.Read(SSHDConfig) != half {
		t.Errorf("half a block: did %q, warned %q", did, warning)
	}
}

// TestHostExemptUnread: the warning stays until the sshd that runs has read
// the settings that end it.
func TestHostExemptUnread(t *testing.T) {
	t.Parallel()
	const fixed = included + ownList + "127.0.0.1\n"
	warned := func(t *testing.T) (steps, *agenttest.Machine) {
		t.Helper()
		s, m := trustingOlder(t, included+ownList+"10.0.0.0/8\n")
		if did, warning := s.hostExempt(t.Context()); did != "" || !strings.Contains(warning, "leaves out") {
			t.Fatalf("did %q, warned %q", did, warning)
		}
		m.Write(SSHDConfig, fixed)
		return s, m
	}
	gone := func(t *testing.T, s steps) {
		t.Helper()
		if did, warning := s.hostExempt(t.Context()); did != "" || warning != "" {
			t.Errorf("after: did %q, warned %q", did, warning)
		}
	}
	t.Run("the agent reloads", func(t *testing.T) {
		t.Parallel()
		s, _ := warned(t)
		if did, warning := s.hostExempt(t.Context()); did == "" || warning != "" || !s.loaded() {
			t.Errorf("did %q, warned %q", did, warning)
		}
		gone(t, s)
	})
	t.Run("an admin has to", func(t *testing.T) {
		t.Parallel()
		s, m := warned(t)
		m.Write(portStartFile, "0\n")
		for range 2 {
			if did, warning := s.hostExempt(t.Context()); did != "" || !strings.HasSuffix(warning, "hasn't read them; "+byHandFirst+"reload sshd") {
				t.Errorf("did %q, warned %q", did, warning)
			}
		}
		if s.unseen() {
			t.Error("noted as a problem of the trust")
		}
		m.Reread()
		gone(t, s)
		gone(t, s)
	})
	t.Run("an admin did before", func(t *testing.T) {
		t.Parallel()
		s, m := warned(t)
		m.Write(portStartFile, "0\n")
		m.Reread()
		gone(t, s)
	})
	t.Run("the reload fails", func(t *testing.T) {
		t.Parallel()
		s, m := warned(t)
		m.Handle("sshd", func(_ context.Context, _ io.Writer, args []string) error {
			if args[0] == "-t" {
				return errors.New("exit status 255")
			}
			return agenttest.ErrDefault
		})
		m.Handle("systemctl", func(_ context.Context, _ io.Writer, args []string) error {
			if args[0] == "try-reload-or-restart" {
				m.Write("/etc/ssh/sshd_config.d/99-new.conf", "Port 22\n")
				return nil
			}
			return agenttest.ErrDefault
		})
		if did, warning := s.hostExempt(t.Context()); did != "" || !strings.HasSuffix(warning, "reload sshd") {
			t.Errorf("did %q, warned %q", did, warning)
		}
	})
	t.Run("a closed host", func(t *testing.T) {
		t.Parallel()
		s, m := closedHost(t, included+ownList+"10.0.0.0/8\n")
		m.Knows = knowsList
		if _, warning := s.hostExempt(t.Context()); warning == "" {
			t.Fatal("no warning")
		}
		m.Write(SSHDConfig, fixed)
		if did, warning := s.hostExempt(t.Context()); did != "" || !strings.HasSuffix(warning, "reload sshd") || s.loaded() {
			t.Errorf("did %q, warned %q", did, warning)
		}
		// Enforcement has it read them.
		if w, err := s.onlyInForce(t.Context(), []string{testCAKey}, offers(m)); !w.only || err != nil {
			t.Fatalf("in force = %v, %v", w, err)
		}
		gone(t, s)
	})
	t.Run("a note that can't be read", func(t *testing.T) {
		t.Parallel()
		s, m := warned(t)
		m.Write(portStartFile, "0\n")
		if err := writeFile(s.stateDir, sshdWarnedName, []byte("{")); err != nil {
			t.Fatal(err)
		}
		if _, warning := s.hostExempt(t.Context()); !strings.HasSuffix(warning, "reload sshd") {
			t.Errorf("warned %q", warning)
		}
	})
}

// TestDropUnknown: an installed sshd that doesn't know the exemption would
// refuse to start with it, so the agent takes it out, wherever it is, and
// before it asks that sshd anything.
func TestDropUnknown(t *testing.T) {
	t.Parallel()
	downgraded := func(m *agenttest.Machine) {
		m.Knows = ""
		m.Handle("sshd", func(_ context.Context, out io.Writer, args []string) error {
			if !slices.Contains(args, "/dev/null") && strings.Contains(m.Read(SSHDConfig)+m.Read(SSHDDropIn), exemptOption) {
				_, _ = io.WriteString(out, "Bad configuration option: "+exemptOption+"\n")
				return errors.New("exit status 255")
			}
			return agenttest.ErrDefault
		})
	}
	for _, conf := range []string{included, "Port 22\n"} {
		s, m := trustingOlder(t, conf)
		if did, err := s.dropUnknown(t.Context()); did != "" || err != nil {
			t.Errorf("nothing there: %q, %v", did, err)
		}
		if did, _ := s.hostExempt(t.Context()); did == "" {
			t.Fatal("not exempt")
		}
		if _, err := s.hostOnly(t.Context(), []string{testCAKey}, readyNow, offers(m)); err != nil {
			t.Fatal(err)
		}
		both := m.Read(SSHDConfig) + m.Read(SSHDDropIn)
		if did, err := s.dropUnknown(t.Context()); did != "" || err != nil || m.Read(SSHDConfig)+m.Read(SSHDDropIn) != both {
			t.Errorf("known: %q, %v", did, err)
		}
		downgraded(m)
		if _, err := s.hostTrust(t.Context(), []string{testCAKey}); err == nil {
			t.Error("the older sshd takes the setting")
		}
		if did, err := s.dropUnknown(t.Context()); !strings.Contains(did, "sshd doesn't know it") || err != nil {
			t.Errorf("%q, %v", did, err)
		}
		if got := m.Read(SSHDConfig) + m.Read(SSHDDropIn); got != strings.Replace(both, exemption(""), "", 1) {
			t.Errorf("settings %q", got)
		}
		if _, err := s.hostTrust(t.Context(), []string{testCAKey}); err != nil {
			t.Errorf("the trust after: %v", err)
		}
		if did, warning := s.hostExempt(t.Context()); did != "" || warning != "" {
			t.Errorf("after: did %q, warned %q", did, warning)
		}
		if w, err := s.onlyInForce(t.Context(), []string{testCAKey}, offers(m)); !w.only || err != nil {
			t.Errorf("in force after = %v, %v", w, err)
		}
	}

	// Setting it was interrupted before the downgrade.
	s, m := trustingOlder(t, included)
	e := sshdEdit{Path: SSHDDropIn, Existed: true, Old: []byte(m.Read(SSHDDropIn)), New: []byte(hostDirective + exemption("")), Mode: 0o644}
	if err := s.beginEdit(e); err != nil {
		t.Fatal(err)
	}
	m.Write(SSHDDropIn, string(e.New))
	downgraded(m)
	if _, err := s.dropUnknown(t.Context()); err != nil || m.Read(SSHDDropIn) != hostDirective || s.pending() {
		t.Errorf("interrupted: %v, %q, pending %v", err, m.Read(SSHDDropIn), s.pending())
	}

	for name, spoil := range map[string]func(s *steps, m *agenttest.Machine){
		"half a block": func(_ *steps, m *agenttest.Machine) {
			m.Write(SSHDConfig, sshdBlockBegin+"\n"+hostDirective+exemption("")+included)
		},
		"a link": func(_ *steps, m *agenttest.Machine) {
			m.Write("/etc/ssh/real", hostDirective+exemption(""))
			m.RemoveAll(SSHDDropIn)
			if err := os.Symlink(m.Path("/etc/ssh/real"), m.Path(SSHDDropIn)); err != nil {
				t.Fatal(err)
			}
		},
		"a broken note": func(s *steps, m *agenttest.Machine) {
			m.Write(SSHDDropIn, hostDirective+exemption(""))
			if err := writeFile(s.stateDir, sshdEditName, []byte("{")); err != nil {
				t.Fatal(err)
			}
		},
		"no writing": func(s *steps, m *agenttest.Machine) {
			m.Write(SSHDDropIn, hostDirective+exemption(""))
			s.sys = failing{System: s.sys, write: SSHDDropIn}
		},
	} {
		s, m := trusting(t, included)
		spoil(&s, m)
		before := m.Read(SSHDConfig) + m.Read(SSHDDropIn)
		if did, err := s.dropUnknown(t.Context()); did != "" || err == nil || m.Read(SSHDConfig)+m.Read(SSHDDropIn) != before {
			t.Errorf("%s: %q, %v", name, did, err)
		}
	}
}

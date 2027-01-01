package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/agent/agenttest"
	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/tunnel"
)

func readyNow(context.Context) error { return nil }

// hasty is a clock whose timers go off at once.
type hasty struct{ clock.Clock }

func (h hasty) NewTimer(time.Duration) clock.Timer { return h.Clock.NewTimer(0) }

// madeHost is a host that likeHost made once.
type madeHost struct {
	mu  sync.Mutex
	put func(m *agenttest.Machine, folders ...string)
}

// madeHosts are those by how they were made.
var madeHosts sync.Map

// likeHost is a host as change leaves one with an sshd run with args and conf,
// "" for the usual sshd_config. The first is made so, and others with the same
// what, conf and args are copies: most tests start with one, and making it
// writes a dozen files to the disk.
func likeHost(t *testing.T, what, conf string, args []string, change func(s steps, m *agenttest.Machine) error) (steps, *agenttest.Machine) {
	t.Helper()
	s, m := newSteps(t)
	s.clock = hasty{clock.New()}
	v, _ := madeHosts.LoadOrStore(fmt.Sprintf("%s %q %q", what, conf, args), &madeHost{})
	made := v.(*madeHost)
	made.mu.Lock()
	put := made.put
	if put == nil {
		defer made.mu.Unlock()
	} else {
		made.mu.Unlock()
		if err := os.MkdirAll(s.stateDir, 0o700); err != nil {
			t.Fatal(err)
		}
		put(m, s.stateDir)
		if toldNow(t, s); !s.loaded() {
			t.Fatal("a copy of a host whose sshd hasn't read its settings")
		}
		return s, m
	}
	if conf != "" {
		m.Write(SSHDConfig, conf)
	}
	m.SSHD(sshdPort, args...)
	if err := change(s, m); err != nil {
		t.Fatal(err)
	}
	if s.loaded() {
		made.put = m.Keep(s.stateDir)
	}
	return s, m
}

// toldNow has the note of what sshd was told be of the files as they are: a
// copy of a file has another change time.
func toldNow(t *testing.T, s steps) {
	t.Helper()
	path := filepath.Join(s.stateDir, sshdToldName)
	b, err := os.ReadFile(path)
	var n sshdToldNote
	if err == nil {
		err = json.Unmarshal(b, &n)
	}
	if n.Settings = s.settingsStamp(); err == nil {
		b, err = json.Marshal(n)
	}
	if err == nil {
		err = os.WriteFile(path, b, 0o600)
	}
	if err != nil {
		t.Fatal(err)
	}
}

// trusting is a host with a running sshd that follows the SSH CA.
func trusting(t *testing.T, conf string, args ...string) (steps, *agenttest.Machine) {
	t.Helper()
	return likeHost(t, "trusting", conf, args, func(s steps, _ *agenttest.Machine) error {
		_, err := s.hostTrust(t.Context(), []string{testCAKey})
		return err
	})
}

// offers is what the agent finds of the running sshd: an error when it
// offers more than keys.
func offers(m *agenttest.Machine) func(context.Context) error {
	return func(context.Context) error {
		if got := m.Offers(sshdPort); !slices.Equal(got, []string{"publickey"}) {
			return &openError{"the running sshd offers " + strings.Join(got, ",")}
		}
		return nil
	}
}

// closedHost is a trusting one whose other ways in are closed.
func closedHost(t *testing.T, conf string, args ...string) (steps, *agenttest.Machine) {
	t.Helper()
	return likeHost(t, "closed", conf, args, func(s steps, m *agenttest.Machine) error {
		_, err := s.hostTrust(t.Context(), []string{testCAKey})
		if err == nil {
			_, err = s.hostOnly(t.Context(), []string{testCAKey}, readyNow, offers(m))
		}
		return err
	})
}

const closedBlock = sshdBlockBegin + "\n" + hostDirective + onlyDirectives + sshdBlockEnd + "\n"

func TestHostOnly(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct{ conf, file, open, only string }{
		"a drop-in":   {"", SSHDDropIn, hostDirective, hostDirective + onlyDirectives},
		"sshd_config": {"Port 22\n", SSHDConfig, trustBlock + "Port 22\n", closedBlock + "Port 22\n"},
		// The setting is the operator's, as docs/registered-hosts.md has it,
		// and the line stays as it is.
		"the operator's line": {hostDirective + "Port 22\n", SSHDConfig, trustBlock + hostDirective + "Port 22\n", closedBlock + hostDirective + "Port 22\n"},
	} {
		s, m := trusting(t, tc.conf)
		if w, err := s.onlyInForce(t.Context(), []string{testCAKey}, offers(m)); w != (ways{}) || err != nil {
			t.Errorf("%s: in force before = %v, %v", name, w, err)
		}
		if did, err := s.hostOpen(t.Context()); did != "" || err != nil {
			t.Errorf("%s: opening an open host = %q, %v", name, did, err)
		}
		asked := 0
		ready := func(context.Context) error { asked++; return nil }
		did, err := s.hostOnly(t.Context(), []string{testCAKey}, ready, offers(m))
		if err != nil || did != "only certificates of the SSH CA log in ("+tc.file+"); reloaded sshd" || m.Read(tc.file) != tc.only || s.pending() || asked != 1 || s.way() != "" {
			t.Fatalf("%s: %q, %v, asked %d: %q", name, did, err, asked, m.Read(tc.file))
		}
		if w, err := s.onlyInForce(t.Context(), []string{testCAKey}, offers(m)); w != (ways{only: true, closed: true}) || err != nil {
			t.Errorf("%s: in force = %v, %v", name, w, err)
		}
		// Again nothing changes, whatever ready would say, and the trust
		// keeps what is there.
		if did, err := s.hostOnly(t.Context(), []string{testCAKey}, ready, offers(m)); did != "" || err != nil || asked != 1 {
			t.Errorf("%s: again = %q, %v, asked %d", name, did, err, asked)
		}
		if did, err := s.hostTrust(t.Context(), []string{testCAKey}); did != "" || err != nil || !s.trustSet() || m.Read(tc.file) != tc.only {
			t.Errorf("%s: the trust again = %q, %v: %q", name, did, err, m.Read(tc.file))
		}
		did, err = s.hostOpen(t.Context())
		if err != nil || did != "the host's own ways in are its operator's again ("+tc.file+"); reloaded sshd" || m.Read(tc.file) != tc.open || s.pending() || s.way() != "" {
			t.Errorf("%s: opened = %q, %v: %q", name, did, err, m.Read(tc.file))
		}
		if got := m.Offers(sshdPort); len(got) < 2 {
			t.Errorf("%s: the running sshd offers %q once opened", name, got)
		}
	}
}

// The trust that is set again doesn't open what hostOnly closed.
func TestHostTrustKeepsHostOnly(t *testing.T) {
	t.Parallel()
	s, m := trusting(t, "")
	m.Write(SSHDDropIn, "Port 22\n"+onlyDirectives)
	if _, err := s.hostTrust(t.Context(), []string{testCAKey}); err != nil || m.Read(SSHDDropIn) != hostDirective+onlyDirectives {
		t.Errorf("%v: %q", err, m.Read(SSHDDropIn))
	}
}

// Whenever the gateway may not get in, or sshd doesn't take the settings,
// the host is as it was.
func TestHostOnlyLeavesHostsAlone(t *testing.T) {
	t.Parallel()
	first := func(line string) string { return line + "\n" + includeDropIns }
	match := func(line string) string { return includeDropIns + "Match User x\n  " + line + "\n" }
	for name, tc := range map[string]struct {
		conf  string
		args  []string
		setup func(s *steps, m *agenttest.Machine)
		ready error
		want  string
	}{
		"not ready":                   {ready: errors.New("no pinned key"), want: "no pinned key"},
		"no public keys":              {conf: first("PubkeyAuthentication no"), want: "PubkeyAuthentication"},
		"a principals file":           {conf: first("AuthorizedPrincipalsFile /etc/p/%u"), want: "AuthorizedPrincipalsFile"},
		"a principals command":        {conf: first("AuthorizedPrincipalsCommand /bin/p"), want: "AuthorizedPrincipalsCommand"},
		"two factors":                 {conf: first("AuthenticationMethods publickey,password"), want: "AuthenticationMethods"},
		"no certificates":             {conf: first("PubkeyAcceptedAlgorithms ssh-ed25519"), want: "PubkeyAcceptedAlgorithms"},
		"no such CA key":              {conf: first("CASignatureAlgorithms rsa-sha2-512"), want: "CASignatureAlgorithms has no ssh-ed25519"},
		"passwords in a Match":        {conf: match("PasswordAuthentication yes"), want: "a Match block of sshd's settings has PasswordAuthentication yes"},
		"keys in a Match":             {conf: match("AuthorizedKeysFile /etc/keys/%u"), want: "a Match block"},
		"no certificates in a Match":  {conf: match("AuthorizedPrincipalsFile none"), want: "a Match block"},
		"another old name in a Match": {conf: match("DSAAuthentication yes"), want: "DSAAuthentication yes"},
		"an old name in a Match":      {conf: match("SkeyAuthentication yes"), want: "SkeyAuthentication yes (in " + SSHDConfig + ")"},
		"a second file in a Match":    {conf: match("AuthorizedKeysFile none .ssh/authorized_keys"), want: "AuthorizedKeysFile none .ssh/authorized_keys"},
		"an unknown one in a Match":   {conf: match("NewWayIn yes"), want: "a Match block of sshd's settings has NewWayIn yes"},
		"a file with its own Match": {conf: match("Include /etc/ssh/more.conf"), setup: func(_ *steps, m *agenttest.Machine) {
			m.Write("/etc/ssh/more.conf", "Match all\nPasswordAuthentication yes\n")
		}, want: "PasswordAuthentication yes (in /etc/ssh/more.conf)"},
		"nobody that is there": {conf: first("AllowUsers admin"), want: "sshd has allowusers admin, which leaves no login"},
		"nobody the profile lets in": {conf: first("AllowUsers root"), setup: func(s *steps, _ *agenttest.Machine) {
			s.logins = hostLogins{mode: "created", own: []string{"ivy"}}
		}, want: "login_mode created"},
		"nobody local in a Match":    {conf: match("AllowUsers ada@10.0.0.0/8"), want: "a Match block of sshd's settings has AllowUsers"},
		"passwords before":           {conf: first("PasswordAuthentication yes"), want: "sshd still has passwordauthentication yes"},
		"keys before":                {conf: first("AuthorizedKeysFile /etc/keys/%u"), want: "sshd still has authorizedkeysfile /etc/keys/%u"},
		"nobody local":               {conf: first("AllowUsers ada@10.0.0.0/8"), want: "leaves no login that works from 127.0.0.1"},
		"nobody":                     {conf: first("DenyUsers *"), want: "denyusers *"},
		"no group":                   {conf: first("AllowGroups nosuch"), want: "sshd has allowgroups nosuch, which leaves no login"},
		"no local group":             {conf: first("DenyGroups *"), want: "denygroups *"},
		"passwords by an option":     {args: []string{"-D", "-o", "PasswordAuthentication=yes"}, want: "or from the options it was started with"},
		"keys by a command given it": {args: []string{"-D", "-oAuthorizedKeysCommand=/bin/keys %u"}, want: "sshd still has authorizedkeyscommand /bin/keys %u"},
		"other settings":             {args: []string{"-f", "/etc/other"}, want: "may have been started with other settings"},
		"an option that isn't one":   {args: []string{"extra"}, want: "can't tell which options"},
		"another port": {setup: func(_ *steps, m *agenttest.Machine) {
			m.Handle("sshd", func(_ context.Context, out io.Writer, args []string) error {
				if slices.Contains(args, "-T") {
					_, err := io.WriteString(out, "listenaddress [::]:2222\nlistenaddress 0.0.0.0:2222\n")
					return err
				}
				return agenttest.ErrDefault
			})
		}, want: "listen on [::]:2222, 0.0.0.0:2222, which leaves out 127.0.0.1:22"},
		"no running sshd": {setup: func(_ *steps, m *agenttest.Machine) {
			m.RemoveAll("/proc/net/tcp")
		}, want: "sees no sshd"},
		"a candidate refused": {setup: func(_ *steps, m *agenttest.Machine) {
			m.Handle("sshd", func(_ context.Context, _ io.Writer, args []string) error {
				if slices.Contains(args, "-f") {
					return errors.New("exit status 255")
				}
				return agenttest.ErrDefault
			})
		}, want: "wasn't put in place"},
		"no sshd":        {setup: func(_ *steps, m *agenttest.Machine) { m.RemoveAll("/usr/sbin/sshd") }, want: "finding sshd"},
		"sshd is silent": {setup: func(_ *steps, m *agenttest.Machine) { m.Fail("sshd", errors.New("exit status 1"), "") }, want: "can't show"},
		"a symbolic link": {conf: hostDirective, setup: func(_ *steps, m *agenttest.Machine) {
			if err := os.Rename(m.Path(SSHDConfig), m.Path("/etc/ssh/real")); err != nil {
				t.Error(err)
			}
			if err := os.Symlink(m.Path("/etc/ssh/real"), m.Path(SSHDConfig)); err != nil {
				t.Error(err)
			}
		}, want: "is a symbolic link"},
		"the drop-in can't be written": {setup: func(s *steps, _ *agenttest.Machine) {
			s.sys = failing{System: s.sys, write: SSHDDropIn}
		}, want: "disk full"},
	} {
		s, m := trusting(t, tc.conf, tc.args...)
		if tc.setup != nil {
			tc.setup(&s, m)
		}
		conf, drop, ran := m.Read(SSHDConfig), m.Read(SSHDDropIn), len(m.Ran())
		_, err := s.hostOnly(t.Context(), []string{testCAKey}, func(context.Context) error { return tc.ready }, offers(m))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", name, err)
		}
		if m.Read(SSHDConfig) != conf || m.Read(SSHDDropIn) != drop || s.pending() || s.way() != "" {
			t.Errorf("%s: left %q, %q, %q", name, m.Read(SSHDConfig), m.Read(SSHDDropIn), s.way())
		}
		if slices.ContainsFunc(m.Ran()[ran:], func(c string) bool { return strings.HasPrefix(c, "systemctl") || strings.HasPrefix(c, "kill") }) {
			t.Errorf("%s: sshd was reloaded: %q", name, m.Ran()[ran:])
		}
	}
	s, m := trusting(t, "")
	m.RemoveAll(SSHDDropIn)
	m.Write(SSHDDropIn+"/x", "")
	for what, err := range map[string]error{
		"hostOpen": func() error { _, err := s.hostOpen(t.Context()); return err }(),
		"hostOnly": func() error {
			_, err := s.hostOnly(t.Context(), []string{testCAKey}, readyNow, readyNow)
			return err
		}(),
		"in force": func() error { _, err := s.onlyInForce(t.Context(), nil, readyNow); return err }(),
	} {
		if err == nil {
			t.Errorf("%s with an unreadable file", what)
		}
	}
}

// When the sshd that has read the settings no longer lets the gateway in,
// it reads the old ones again.
func TestHostOnlyGoesBack(t *testing.T) {
	t.Parallel()
	s, m := trusting(t, "")
	tries := 0
	_, err := s.hostOnly(t.Context(), []string{testCAKey}, readyNow, func(context.Context) error {
		tries++
		return &keyError{errors.New("another key")}
	})
	if err == nil || !strings.Contains(err.Error(), "another key; the old ones were put back") || tries != int(liveWait/livePoll)+1 {
		t.Errorf("= %v after %d tries", err, tries)
	}
	if m.Read(SSHDDropIn) != hostDirective || s.pending() || s.way() != "" || len(m.Offers(sshdPort)) < 2 {
		t.Errorf("left %q, %q; sshd offers %q", m.Read(SSHDDropIn), s.way(), m.Offers(sshdPort))
	}
	// Once is enough when sshd is slow to listen.
	tries = 0
	if _, err := s.hostOnly(t.Context(), []string{testCAKey}, readyNow, func(context.Context) error {
		if tries++; tries == 1 {
			return errors.New("connection refused")
		}
		return nil
	}); err != nil || tries != 2 {
		t.Errorf("a slow sshd = %v after %d tries", err, tries)
	}
}

// What happens to the settings later is said, and undone only when the
// policy says so.
func TestOnlyInForce(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		conf  string
		read  bool
		setup func(m *agenttest.Machine)
		live  error
		only  bool
		want  string
	}{
		"in a Match":       {conf: includeDropIns + "Match User x\n  PasswordAuthentication yes\n", want: "a Match block"},
		"passwords before": {conf: "PasswordAuthentication yes\n" + includeDropIns, want: "sshd still has"},
		"the gateway out":  {conf: "AuthorizedPrincipalsFile /etc/p\n" + includeDropIns, want: "so it wasn't reloaded"},
		"nobody local":     {conf: "AllowUsers ada@10.0.0.1\n" + includeDropIns, read: true, only: true, want: "the gateway can't log in"},
		"another key":      {live: &keyError{errors.New("another key")}, only: true, want: "the gateway can't log in: another key"},
		"no connection":    {live: errors.New("connection refused"), want: "connection refused"},
		"no running sshd":  {setup: func(m *agenttest.Machine) { m.RemoveAll("/proc/net/tcp") }, want: "sees no sshd"},
		"no sshd":          {setup: func(m *agenttest.Machine) { m.RemoveAll("/usr/sbin/sshd") }, want: "finding sshd"},
		"no answer":        {setup: func(m *agenttest.Machine) { m.Fail("sshd", errors.New("exit status 1"), "") }, want: "can't show"},
		"a loop": {conf: includeDropIns + "Match User x\nInclude /etc/ssh/loop\n",
			setup: func(m *agenttest.Machine) { m.Write("/etc/ssh/loop", "Include /etc/ssh/loop\n") }, want: "too deep"},
	} {
		s, m := closedHost(t, "")
		if tc.conf != "" {
			m.Write(SSHDConfig, tc.conf)
		}
		if tc.read {
			// As an admin would.
			admin := s
			admin.unchecked = true
			if _, err := admin.reloadHost(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
		if tc.setup != nil {
			tc.setup(m)
		}
		w, err := s.onlyInForce(t.Context(), []string{testCAKey}, func(context.Context) error { return tc.live })
		if w != (ways{only: tc.only, closed: true}) || err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, %v", name, w, err)
		}
		if m.Read(SSHDDropIn) != hostDirective+onlyDirectives {
			t.Errorf("%s: %q", name, m.Read(SSHDDropIn))
		}
	}
}

// An open setting that is taken out again, or an sshd that started with
// it, isn't in force until sshd has read the settings as they are.
func TestOnlyInForceReloads(t *testing.T) {
	t.Parallel()
	keys := []string{testCAKey}
	s, m := closedHost(t, "")
	conf := m.Read(SSHDConfig)
	m.Write(SSHDConfig, "PasswordAuthentication yes\n"+conf)
	m.Reread()
	if w, err := s.onlyInForce(t.Context(), keys, offers(m)); w.only || err == nil {
		t.Errorf("open = %v, %v", w, err)
	}
	m.Write(SSHDConfig, conf)
	if len(m.Offers(sshdPort)) < 2 {
		t.Fatal("sshd read the settings by itself")
	}
	if w, err := s.onlyInForce(t.Context(), keys, offers(m)); !w.only || err != nil || slices.Contains(m.Offers(sshdPort), "password") {
		t.Errorf("closed again = %v, %v; sshd offers %q", w, err, m.Offers(sshdPort))
	}
	// One that turns the agent away for a moment is asked again.
	tries := 0
	if w, err := s.onlyInForce(t.Context(), keys, func(context.Context) error {
		if tries++; tries < 3 {
			return errors.New("connection reset by peer")
		}
		return nil
	}); !w.only || err != nil {
		t.Errorf("turned away twice = %v, %v", w, err)
	}
	// Nothing is reloaded that needn't be.
	ran := len(m.Ran())
	if w, err := s.onlyInForce(t.Context(), keys, offers(m)); !w.only || err != nil ||
		slices.ContainsFunc(m.Ran()[ran:], func(c string) bool { return strings.Contains(c, "reload") || strings.HasPrefix(c, "kill") }) {
		t.Errorf("again = %v, %v, ran %q", w, err, m.Ran()[ran:])
	}
	// One that can't be reloaded isn't in force, whatever it offers: its
	// users' keys log in by the same method as certificates.
	m.Write(SSHDConfig, "# x\n"+conf)
	m.RemoveAll("/usr/bin/systemctl")
	m.Fail("kill", syscall.EPERM, "")
	if w, err := s.onlyInForce(t.Context(), keys, offers(m)); w.only || !w.closed || err == nil {
		t.Errorf("not reloaded = %v, %v", w, err)
	}
	// A note that can't be read is none.
	if err := writeFile(s.stateDir, sshdToldName, []byte("nonsense")); err != nil {
		t.Fatal(err)
	}
	if s.loaded() {
		t.Error("a broken note counts")
	}
}

// sshd that read a file which is gone since still has its settings, so
// the agent has it read them again, though every file is as it was.
func TestOnlyInForceSeesFilesThatWent(t *testing.T) {
	t.Parallel()
	const more = "Include /etc/ssh/extra/*/x.conf /etc/ssh/one.conf /etc/ssh/gone/two.conf\n"
	for _, file := range []string{"/etc/ssh/sshd_config.d/00-mine.conf", "/etc/ssh/extra/a/x.conf", "/etc/ssh/one.conf", "/etc/ssh/gone/two.conf"} {
		s, m := closedHost(t, more+includeDropIns)
		if w, err := s.onlyInForce(t.Context(), []string{testCAKey}, offers(m)); !w.only || err != nil {
			t.Fatalf("%s: closed = %v, %v", file, w, err)
		}
		was := s.settingsStamp()
		// The change time of a file has the resolution of the kernel's
		// clock, so within one tick the file could come and go unseen.
		for i := 0; s.settingsStamp() == was; i++ {
			if i == 1000 {
				t.Fatalf("%s: a file that came and went leaves no trace", file)
			}
			m.Write(file, "PasswordAuthentication yes\n")
			m.Reread()
			m.RemoveAll(file)
		}
		if len(m.Offers(sshdPort)) < 2 {
			t.Fatalf("%s: sshd didn't read it", file)
		}
		w, err := s.onlyInForce(t.Context(), []string{testCAKey}, offers(m))
		if !w.only || err != nil || len(m.Offers(sshdPort)) != 1 {
			t.Errorf("%s: %v, %v, and sshd offers %q", file, w, err, m.Offers(sshdPort))
		}
	}
}

// Each plan has sshd reload once at most for what changed since the last,
// also when a file that isn't sshd's comes and goes in the folder, and never
// for the agent's own change, nor on a host that isn't closed.
func TestReloadsOncePerChange(t *testing.T) {
	t.Parallel()
	keys := []string{testCAKey}
	s, m := trusting(t, includeDropIns)
	reloads := func() (n int) {
		for _, c := range m.Ran() {
			if strings.HasPrefix(c, "systemctl try-reload-or-restart") {
				n++
			}
		}
		return n
	}
	was := reloads()
	step := func(what string, want int, do func() error) {
		t.Helper()
		err := do()
		if got := reloads() - was; got != want || err != nil {
			t.Errorf("%s: %d reloads, want %d, %v", what, got, want, err)
		}
		was = reloads()
	}
	plan := func() error {
		_, terr := s.hostTrust(t.Context(), keys)
		_, oerr := s.hostOnly(t.Context(), keys, readyNow, offers(m))
		_, ferr := s.onlyInForce(t.Context(), keys, offers(m))
		return errors.Join(terr, oerr, ferr)
	}
	touch := func() {
		for i, stamp := 0, s.settingsStamp(); s.settingsStamp() == stamp; i++ {
			if i == 1000 {
				t.Fatal("the folder's change leaves no trace")
			}
			m.Write("/etc/ssh/sshd_config.d/.mine.conf.swp", "x")
			m.RemoveAll("/etc/ssh/sshd_config.d/.mine.conf.swp")
		}
	}
	touch()
	step("a host that isn't closed", 0, func() error { _, err := s.hostTrust(t.Context(), keys); return err })
	step("closing", 1, plan)
	step("the next plan", 0, plan)
	for range 3 {
		touch()
		touch()
		step("a temporary file", 1, plan)
		step("the plan after it", 0, plan)
	}
}

// sshd may have read what a symbolic link led to for a while, in any part
// of the path of a settings file.
func TestStampSeesLinks(t *testing.T) {
	t.Parallel()
	s, m := trusting(t, "Include /srv/current/*.conf /etc/ssh/one.conf\n"+includeDropIns)
	m.Write("/srv/a/x.conf", "Port 22\n")
	m.Write("/srv/b/x.conf", "Port 22\n")
	m.Link("a", "/srv/current")
	m.Link("../../srv/current/x.conf", "/etc/ssh/one.conf")
	m.Write("/etc/ssh/c2", m.Read(SSHDConfig))
	m.Write("/etc/ssh/c1", m.Read(SSHDConfig))
	m.Link("c1", SSHDConfig)
	if got := s.linksTo("/etc/ssh/one.conf"); !slices.Equal(got, []string{"/etc/ssh/one.conf", "/srv/current"}) {
		t.Errorf("links = %q", got)
	}
	for link, to := range map[string][2]string{SSHDConfig: {"c2", "c1"}, "/srv/current": {"b", "a"}, "/etc/ssh/one.conf": {"c2", "../../srv/current/x.conf"}} {
		was := s.settingsStamp()
		if s.settingsStamp() != was {
			t.Fatalf("%s: the stamp changes by itself", link)
		}
		for i := 0; s.settingsStamp() == was; i++ {
			if i == 1000 {
				t.Fatalf("%s: a link that led elsewhere leaves no trace", link)
			}
			m.Link(to[0], link)
			m.Link(to[1], link)
		}
	}
	m.Link("loop", "/etc/ssh/loop")
	if got := s.linksTo("/etc/ssh/loop"); len(got) != maxLinks {
		t.Errorf("a loop = %d links", len(got))
	}
}

// The agent's own files beside sshd_config aren't a change of a file that
// it includes from there.
func TestStampLeavesOutCandidates(t *testing.T) {
	t.Parallel()
	s, m := trusting(t, "Include /etc/ssh/one.conf\n"+includeDropIns)
	stamp := func() string {
		for i := range 1000 {
			m.Write("/etc/ssh/candidate", fmt.Sprint(i))
			m.RemoveAll("/etc/ssh/candidate")
		}
		return s.settingsStamp()
	}
	if was := s.settingsStamp(); stamp() == was {
		t.Error("the folder of a file that isn't there isn't looked at")
	}
	m.Write("/etc/ssh/one.conf", "Port 22\n")
	if was := s.settingsStamp(); stamp() != was {
		t.Error("a candidate changes the settings")
	}
}

// The agent's settings are put back when somebody edited them, and in
// sshd_config when sshd no longer reads the drop-in.
func TestHostOnlyMendsItsSettings(t *testing.T) {
	t.Parallel()
	keys := []string{testCAKey}
	s, m := closedHost(t, "")
	m.Write(SSHDDropIn, "# mine\n"+hostDirective+"PasswordAuthentication no\nMatch User x\n  PasswordAuthentication yes\n")
	if did, err := s.hostOnly(t.Context(), keys, readyNow, offers(m)); did == "" || err != nil || m.Read(SSHDDropIn) != hostDirective+onlyDirectives {
		t.Errorf("edited = %q, %v: %q", did, err, m.Read(SSHDDropIn))
	}
	// One that was closed and works stays closed when a check fails.
	m.Write(SSHDDropIn, "# mine\n"+hostDirective+onlyDirectives)
	if _, err := s.hostOnly(t.Context(), keys, readyNow, func(context.Context) error { return errors.New("no") }); err == nil ||
		m.Read(SSHDDropIn) != "# mine\n"+hostDirective+onlyDirectives || s.way() != "" {
		t.Errorf("a failed check = %v: %q, %q", err, m.Read(SSHDDropIn), s.way())
	}
	m.Write(SSHDConfig, "Port 22\n")
	if _, err := s.hostTrust(t.Context(), keys); err != nil {
		t.Fatal(err)
	}
	if did, err := s.hostOnly(t.Context(), keys, readyNow, offers(m)); err != nil || m.Read(SSHDConfig) != closedBlock+"Port 22\n" {
		t.Errorf("without its Include = %q, %v: %q", did, err, m.Read(SSHDConfig))
	}
	if w, err := s.onlyInForce(t.Context(), keys, offers(m)); !w.only || err != nil {
		t.Errorf("in force = %v, %v", w, err)
	}
	// Opening clears both.
	if _, err := s.hostOpen(t.Context()); err != nil || m.Read(SSHDConfig) != trustBlock+"Port 22\n" || closes([]byte(m.Read(SSHDDropIn))) {
		t.Errorf("opened: %v: %q, %q", err, m.Read(SSHDConfig), m.Read(SSHDDropIn))
	}
}

// Opening doesn't need the trust, leaves the operator's lines alone, and
// isn't done before sshd has read it.
func TestHostOpen(t *testing.T) {
	t.Parallel()
	s, m := closedHost(t, "")
	m.Write(SSHDConfig, "TrustedUserCAKeys /etc/ssh/corp.pub\n"+includeDropIns)
	if _, err := s.hostOpen(t.Context()); err != nil || m.Read(SSHDDropIn) != hostDirective {
		t.Errorf("without the trust: %v: %q", err, m.Read(SSHDDropIn))
	}
	// Another release's lines, edited ones, and the operator's around them.
	for _, own := range []string{"PasswordAuthentication no\nAuthorizedKeysFile none\n", "#x\n  passwordauthentication   no # y\n" + onlyDirectives} {
		s, m = closedHost(t, "Port 22\n")
		m.Write(SSHDConfig, "AllowUsers ada\n"+sshdBlockBegin+"\n"+hostDirective+own+sshdBlockEnd+"\nPort 22\n")
		if _, err := s.hostOpen(t.Context()); err != nil || m.Read(SSHDConfig) != "AllowUsers ada\n"+trustBlock+"Port 22\n" {
			t.Errorf("other lines: %v: %q", err, m.Read(SSHDConfig))
		}
	}
	// Without the last marker the agent can't tell its own lines.
	broken := strings.Replace(closedBlock, sshdBlockEnd+"\n", "AllowUsers ada\n", 1)
	m.Write(SSHDConfig, broken)
	if _, err := s.hostOpen(t.Context()); err == nil || !strings.Contains(err.Error(), "can't tell which are its own") || m.Read(SSHDConfig) != broken {
		t.Errorf("a broken block: %v: %q", err, m.Read(SSHDConfig))
	}

	// Lines that were moved out of the block keep the host closed, and that
	// is an error at each plan until they are gone.
	s, m = closedHost(t, "Port 22\n")
	m.Write(SSHDConfig, closedBlock+onlyDirectives+"Port 22\n")
	for range 2 {
		if _, err := s.hostOpen(t.Context()); err == nil || !strings.Contains(err.Error(), "aren't the agent's") || s.way() != wayOpening {
			t.Errorf("moved lines: %v, %q", err, s.way())
		}
	}
	m.Write(SSHDConfig, trustBlock+"Port 22\n")
	if did, err := s.hostOpen(t.Context()); err != nil || did != "the host's own ways in are its operator's again; reloaded sshd" || s.way() != "" || len(m.Offers(sshdPort)) < 2 {
		t.Errorf("without them: %q, %v, %q; sshd offers %q", did, err, s.way(), m.Offers(sshdPort))
	}
}

func TestHostOpenFailures(t *testing.T) {
	t.Parallel()
	s, m := closedHost(t, "")
	m.Handle("sshd", func(context.Context, io.Writer, []string) error { return errors.New("exit status 255") })
	if _, err := s.hostOpen(t.Context()); err == nil || m.Read(SSHDDropIn) != hostDirective+onlyDirectives || s.pending() {
		t.Errorf("sshd refuses: %v: %q", err, m.Read(SSHDDropIn))
	}
	s, m = closedHost(t, "")
	m.RemoveAll("/usr/sbin/sshd")
	if _, err := s.hostOpen(t.Context()); err == nil || !strings.Contains(err.Error(), "finding sshd") {
		t.Errorf("no sshd: %v", err)
	}
	s, _ = closedHost(t, "")
	if err := writeFile(s.stateDir, sshdEditName, []byte("nonsense")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.hostOpen(t.Context()); err == nil || !strings.Contains(err.Error(), "interrupted") {
		t.Errorf("a change that isn't: %v", err)
	}
}

// A host is closed only when a login the gateway may use is left, going by
// the accounts there are, sshd's lists and the profile's login_mode.
func TestBarred(t *testing.T) {
	t.Parallel()
	host := func() (steps, *agenttest.Machine) {
		s, m := newHostSteps(t)
		if _, err := s.hostGuest(t.Context(), ivy); err != nil {
			t.Fatal(err)
		}
		m.Write(passwdFile, "ada:x:1000:1000::/home/ada:/bin/bash\nbob:x:1001:1001::/home/bob:/bin/zsh\nwww:x:33:33::/:/usr/sbin/nologin\n"+
			"short\n"+m.Read(passwdFile))
		m.Write(groupFile, m.Read(groupFile)+"ada:x:1000:\nbob:x:1001:\nops:x:10:ada\nwww:x:33:\nstaff:x:50:\n")
		m.Write(shadowFile, "ada:*:19000:0:99999:7:::\nbob:!:19000:0:99999:7:::\n"+m.Read(shadowFile))
		m.Write(useraddDefaults, "GROUPS=staff\n")
		m.Handle("getent", func(_ context.Context, out io.Writer, args []string) error {
			line := map[string]string{"group ldap": "ldap:*:5000:dee,eve\n", "group empty": "empty:*:5001:\n", "passwd dee": "dee:*:7000:7000::/home/dee:/bin/bash\n"}[args[0]+" "+args[1]]
			if line == "" {
				return agenttest.ErrDefault
			}
			_, err := io.WriteString(out, line)
			return err
		})
		m.Handle("id", func(_ context.Context, out io.Writer, args []string) error {
			if args[1] != "dee" {
				return agenttest.ErrDefault
			}
			_, err := io.WriteString(out, "users ldap\n")
			return err
		})
		return s, m
	}
	own := []string{"ivy", "joe"}
	for _, tc := range []struct {
		mode, conf string
		barred     bool
	}{
		{"", "", false},
		{"", "allowusers ada", false},
		{"", "allowusers admin", true},
		{"", "allowusers www", true},
		{"", "allowusers root", false},
		{"", "allowusers root;permitrootlogin no", true},
		{"", "allowusers root;permitrootlogin forced-commands-only", true},
		{"", "allowusers bob", true},
		{"", "allowusers bob;usepam yes", false},
		{"", "allowusers dee", false},
		{"", "allowusers -x", true},
		{"", "allowusers ada@10.0.0.0/8 bob@192.168.1.5", true},
		{"", "allowusers a?a@127.0.0.0/8", false},
		{"", "allowusers *@127.*", false},
		{"", "allowusers *@localhost", true},
		{"", "allowusers *@localhost;usedns yes", true},
		{"", "allowusers *@127.0.0.1,!localhost;usedns yes", true},
		{"", "allowusers *@127.0.0.1,!localhost;usedns no", false},
		{"", "denyusers *@localhost;usedns yes", true},
		{"", "denyusers *@localhost;usedns no", false},
		{"", "denyusers *@fe80::1;usedns yes", false},
		{"", "denyusers *@*,!10.0.0.0/8", true},
		{"", "denyusers *@!10.0.0.0/8,*", true},
		{"", "denyusers *@*,!127.0.0.0/8", false},
		{"", "denyusers ?*@127.0.0.1", true},
		{"", "denyusers *@10.0.0.1/33", true},
		{"", "denyusers *@127.0.0.1/8", true},
		{"", "allowusers *@127.0.0.1/8", true},
		{"", "allowusers *@127.0.0.1,!10.0.0.1/33", true},
		{"", "allowusers !ada", true},
		{"", "allowusers ada@10.0.0.0/8,127.0.0.1", false},
		{"", "allowusers ada@127.0.0.0/8,!127.0.0.1", true},
		{"", "allowusers ada;denyusers a*", true},
		{"", "denyusers ada", false},
		{"", "denyusers ada *", true},
		{"", "denyusers *@127.0.0.1", true},
		{"", "denyusers *@10.0.0.0/8", false},
		{"", "denygroups ops", false},
		{"", "denygroups *", true},
		{"", "allowusers ada;denygroups ops", true},
		{"", "allowgroups nosuch op?", false},
		{"", "allowgroups ldap", false},
		{"", "allowgroups empty", true},
		{"", "allowgroups nosuch", true},
		{"mapped", "allowusers ivy", true},
		{"mapped", "allowusers ada", false},
		{"both", "allowusers ivy", false},
		{"both", "allowusers ada", false},
		{"created", "", false},
		{"created", "allowusers ada", true},
		{"created", "allowusers ivy", false},
		{"created", "allowusers joe", false},
		{"created", "allowgroups ops", true},
		{"created", "allowgroups staff", false},
		{"created", "allowgroups joe", false},
		{"created", "allowgroups ivy", false},
	} {
		s, _ := host()
		s.logins = hostLogins{mode: tc.mode, own: own}
		conf := map[string]string{}
		for part := range strings.SplitSeq(tc.conf, ";") {
			k, v, _ := strings.Cut(part, " ")
			conf[k] = v
		}
		got, err := s.barred(t.Context(), conf)
		if (got != "") != tc.barred || err != nil || tc.barred && (strings.Contains(got, "login_mode created") != (tc.mode == "created") ||
			strings.Contains(got, "host names") != strings.Contains(tc.conf, "localhost")) {
			t.Errorf("%s, %s = %q, %v", tc.mode, tc.conf, got, err)
		}
	}
	// Nobody has an account of their own, one's admin locked it, or the
	// host's own account has the name.
	s, m := host()
	s.logins = hostLogins{mode: "created"}
	if got, err := s.barred(t.Context(), nil); !strings.HasPrefix(got, "no account for the gateway") || err != nil {
		t.Errorf("without accounts = %q, %v", got, err)
	}
	s.logins.own = []string{"ada", "ivy"}
	setShadow(m, "ivy", "ivy:*:19000:0:99999:7::1:")
	if got, err := s.barred(t.Context(), nil); got == "" || err != nil {
		t.Errorf("a locked one = %q, %v", got, err)
	}

	exit := errors.New("exit status 1")
	for name, tc := range map[string]struct {
		conf map[string]string
		set  func(m *agenttest.Machine)
	}{
		"no accounts":         {nil, func(m *agenttest.Machine) { m.RemoveAll(passwdFile) }},
		"no shadow":           {nil, func(m *agenttest.Machine) { m.RemoveAll(shadowFile); m.Write(shadowFile+"/x", "") }},
		"no notes":            {nil, func(m *agenttest.Machine) { m.RemoveAll(GuestsDir + "/ivy"); m.Write(GuestsDir+"/ivy/x", "") }},
		"no id":               {map[string]string{"allowgroups": "ops"}, func(m *agenttest.Machine) { m.RemoveAll("/usr/bin/id") }},
		"id fails":            {map[string]string{"allowgroups": "ops"}, func(m *agenttest.Machine) { m.Fail("id", exit, "") }},
		"a directory's group": {map[string]string{"allowgroups": "far"}, func(m *agenttest.Machine) { m.Fail("getent", exit, "") }},
		"a directory's user":  {map[string]string{"allowusers": "far"}, func(m *agenttest.Machine) { m.Fail("getent", exit, "") }},
		"useradd's defaults": {map[string]string{"allowgroups": "nosuch"}, func(m *agenttest.Machine) {
			m.RemoveAll(useraddDefaults)
			m.Write(useraddDefaults+"/x", "")
		}},
	} {
		s, m := host()
		s.logins = hostLogins{mode: "both", own: own}
		tc.set(m)
		if got, err := s.barred(t.Context(), tc.conf); err == nil {
			t.Errorf("%s: %q", name, got)
		}
	}
}

// A block that lost its last line goes with the agent's lines in it, and
// what follows stays.
func TestWithoutOwn(t *testing.T) {
	t.Parallel()
	cut := strings.TrimSuffix(closedBlock, sshdBlockEnd+"\n")
	for in, want := range map[string]string{
		"":                                  "",
		"Port 22\n":                         "Port 22\n",
		"# x\n" + closedBlock + "Port 22\n": "# x\nPort 22\n",
		"# x\n" + cut + "Port 22\n" + hostDirective: "# x\nPort 22\n" + hostDirective,
		cut:            "",
		sshdBlockBegin: "",
		// The same lines after them are the operator's.
		cut + onlyDirectives + "Port 22\n":                                             onlyDirectives + "Port 22\n",
		sshdBlockBegin + "\n" + hostDirective + "PasswordAuthentication no\n":          "PasswordAuthentication no\n",
		sshdBlockBegin + "\n" + "PasswordAuthentication no\n" + hostDirective:          "PasswordAuthentication no\n" + hostDirective,
		sshdBlockBegin + "\n" + strings.TrimSuffix(hostDirective+onlyDirectives, "\n"): strings.TrimSuffix(onlyDirectives, "\n"),
	} {
		if got := string(withoutOwn([]byte(in))); got != want {
			t.Errorf("%q = %q, want %q", in, got, want)
		}
	}
}

func TestSSHDOptions(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		line string
		want []string
		ok   bool
	}{
		"none":           {"sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups\x00\x00", nil, true},
		"a title":        {"sshd: /usr/sbin/sshd -D -o PidFile=none -oBanner=a b -p 22 [listener] 0 of 10-100 startups", []string{"-o", "PidFile=none", "-o", "Banner=a b", "-p", "22"}, true},
		"arguments":      {"/usr/sbin/sshd\x00-De\x00-o\x00AuthorizedKeysCommand /bin/k -x\x00-p\x0022\x00", []string{"-o", "AuthorizedKeysCommand /bin/k -x", "-p", "22"}, true},
		"behind a flag":  {"/usr/sbin/sshd\x00-DoPort=22\x00", []string{"-o", "Port=22"}, true},
		"a cut title":    {"sshd: /usr/sbin/sshd -D -o Passw", nil, false},
		"no value":       {"/usr/sbin/sshd\x00-o\x00", nil, false},
		"a stray word":   {"/usr/sbin/sshd\x00x\x00", nil, false},
		"one in a title": {"sshd: /usr/sbin/sshd -D x [listener] 0 of 10-100 startups", nil, false},
		"families":       {"/usr/sbin/sshd\x00-D4e\x00-6\x00-p22\x00", []string{"-4", "-6", "-p", "22"}, true},
		"one in a value": {"sshd: /usr/sbin/sshd -46D -h /k-4 [listener] 0 of 10-100 startups", []string{"-4", "-6"}, true},
	} {
		if got, ok := sshdOptions(tc.line, "op46"); ok != tc.ok || ok && !slices.Equal(got, tc.want) {
			t.Errorf("%s = %q, %v", name, got, ok)
		}
	}
}

func TestOpenSetting(t *testing.T) {
	t.Parallel()
	if got := open(map[string]string{}); !strings.Contains(got, "doesn't say") {
		t.Errorf("no settings = %q", got)
	}
	if got := open(map[string]string{"passwordauthentication": "no", "challengeresponseauthentication": "yes"}); got != "challengeresponseauthentication yes" {
		t.Errorf("an old sshd's = %q", got)
	}
}

// offeringSSHD serves one handshake with the host key on each connection, and
// offers the ways to log in that offers says; none lets anyone in.
func offeringSSHD(key ssh.Signer, offers func() []string) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, _, _ string) (net.Conn, error) {
		// Both ends write first, which a net.Pipe can't.
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return nil, err
		}
		no := errors.New("no")
		conf := &ssh.ServerConfig{}
		ways := offers()
		conf.NoClientAuth = len(ways) == 0
		if slices.Contains(ways, "publickey") {
			conf.PublicKeyCallback = func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) { return nil, no }
		}
		if slices.Contains(ways, "password") {
			conf.PasswordCallback = func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) { return nil, no }
		}
		conf.AddHostKey(key)
		go func() {
			srv, err := ln.Accept()
			_ = ln.Close()
			if err == nil {
				_, _, _, _ = ssh.NewServerConn(srv, conf)
				_ = srv.Close()
			}
		}()
		return (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
	}
}

func hostKeyPair(t *testing.T, key any) (ssh.Signer, string) {
	t.Helper()
	s, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return s, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.PublicKey())))
}

func TestProbeSSHD(t *testing.T) {
	t.Parallel()
	_, k1, _ := ed25519.GenerateKey(rand.Reader)
	_, k2, _ := ed25519.GenerateKey(rand.Reader)
	k3, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ed, edPub := hostKeyPair(t, k1)
	_, otherPub := hostKeyPair(t, k2)
	rs, rsPub := hostKeyPair(t, k3)
	keyOnly := []string{"publickey"}
	for name, tc := range map[string]struct {
		key       ssh.Signer
		pinned    []string
		offers    []string
		only      bool
		want      string
		key2, way bool // the kind of error: keyError, openError
	}{
		"the pinned key":     {key: ed, pinned: []string{otherPub, edPub}, offers: keyOnly, only: true},
		"an RSA key":         {key: rs, pinned: []string{rsPub}, offers: keyOnly, only: true},
		"passwords, unasked": {key: ed, pinned: []string{edPub}, offers: []string{"publickey", "password"}},
		"passwords":          {key: ed, pinned: []string{edPub}, offers: []string{"publickey", "password"}, only: true, want: "still offers password", way: true},
		"anyone":             {key: ed, pinned: []string{edPub}, only: true, want: "lets anyone in", way: true},
		"another key":        {key: ed, pinned: []string{otherPub}, offers: keyOnly, only: true, want: "isn't the one Tidepool pinned", key2: true},
		"a key of its other": {key: ed, pinned: []string{rsPub}, offers: keyOnly, want: "checking the host key", key2: true},
		"not a key":          {key: ed, pinned: []string{"nope"}, offers: keyOnly, want: "isn't valid", key2: true},
		"no key":             {key: ed, offers: keyOnly, want: "no host key is pinned", key2: true},
	} {
		nc, err := offeringSSHD(tc.key, func() []string { return tc.offers })(t.Context(), "", "")
		if err != nil {
			t.Fatal(err)
		}
		err = probeSSHD(nc, tc.pinned, tc.only)
		_ = nc.Close()
		if (err == nil) != (tc.want == "") || err != nil && !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", name, err)
		}
		_, isKey := errors.AsType[*keyError](err)
		if _, isOpen := errors.AsType[*openError](err); isKey != tc.key2 || isOpen != tc.way {
			t.Errorf("%s: %T", name, err)
		}
	}
	// A connection that ends says nothing about the key.
	nc, other := net.Pipe()
	_ = other.Close()
	err = probeSSHD(nc, []string{edPub}, true)
	if _, isKey := errors.AsType[*keyError](err); err == nil || isKey {
		t.Errorf("a closed connection: %v", err)
	}
}

// enforceEnv is a host agent whose sshd is a fake one that offers what it
// has read.
type enforceEnv struct {
	*env
	t       *testing.T
	m       *agenttest.Machine
	pub     string
	listens atomic.Bool
	dials   chan func()
	reports int
	// state is the agent's state directory.
	state string
}

func newEnforceEnv(t *testing.T) *enforceEnv {
	t.Helper()
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	key, pub := hostKeyPair(t, k)
	e := &enforceEnv{env: newEnv(t, server.AgentLimits{}), t: t, m: agenttest.New(t), pub: pub, dials: make(chan func(), 1), state: t.TempDir()}
	e.m.SSHD(sshdPort)
	e.setHostPlan(testCAKey)
	a := e.newHostAgent(t, e.state, "web1", HostSystem{Root: e.m.Root, Command: e.m.Run, Kill: e.m.Kill})
	a.dialSSHD = func(ctx context.Context, n, addr string) (net.Conn, error) {
		if addr != sshdAddr {
			t.Errorf("dialed %s", addr)
		}
		select {
		case f := <-e.dials:
			f()
		default:
		}
		if !e.listens.Load() {
			return nil, errors.New("connection refused")
		}
		return offeringSSHD(key, func() []string { return e.m.Offers(sshdPort) })(ctx, n, addr)
	}
	run(t, a)
	// Enrolled before the clock moves, which could take the token past its TTL.
	eventually(t, "the tunnel", func() bool { return e.hub.Len() > 0 })
	return e
}

// report waits for the next report and checks it.
func (e *enforceEnv) report(what string, only, closed bool, msg string) {
	e.t.Helper()
	e.reports++
	e.advanceUntil(e.t, what, time.Second, func() bool { return len(e.sent(tunnel.MessageHostEnforcement)) >= e.reports })
	got := e.sent(tunnel.MessageHostEnforcement)
	var last gen.AgentHostEnforcementMessage
	if err := json.Unmarshal([]byte(got[len(got)-1]), &last); err != nil {
		e.t.Fatal(err)
	}
	if len(got) != e.reports || last.GatewayOnly != only || last.Closed != closed || !strings.Contains(last.Error, msg) || (msg == "") != (last.Error == "") {
		e.t.Fatalf("%s: reports %q", what, got)
	}
}

func (e *enforceEnv) refresh() {
	e.t.Helper()
	tn, ok := e.hub.Get(pki.Identity{Kind: pki.KindHost, ID: "web1"})
	if !ok {
		e.t.Fatal("no tunnel")
	}
	if err := tn.Refresh(e.t.Context()); err != nil {
		e.t.Fatal(err)
	}
}

func (e *enforceEnv) settings(closed bool) {
	e.t.Helper()
	if strings.Contains(e.m.Read(SSHDDropIn), onlyDirectives) != closed {
		e.t.Fatalf("closed = %v: %q", !closed, e.m.Read(SSHDDropIn))
	}
}

const (
	planOnly   = gen.AgentHostPlanEnforcementGatewayOnly
	planDirect = gen.AgentHostPlanEnforcementDirectAllowed
)

// TestEnforceByPlan: the agent closes the host's ways in only while the
// control server says so and the pinned key is presented, keeps them when
// it says keep, opens them for direct_allowed, and reports each state.
func TestEnforceByPlan(t *testing.T) {
	t.Parallel()
	e := newEnforceEnv(t)
	pinned := []string{e.pub}
	e.report("the first plan", false, false, "")
	e.setEnforcement(planOnly, pinned, testCAKey)
	e.refresh()
	e.report("no sshd to check", false, false, "connection refused")
	e.settings(false)
	// The plan changes while the agent checks.
	e.listens.Store(true)
	e.dials <- func() { e.setEnforcement(planOnly, pinned, testCAKey, otherCAKey) }
	e.refresh()
	// The agent's own next plan may come before the test's, so whichever
	// is next waits, and gets no answer.
	seen := make(chan struct{})
	e.dials <- func() {
		<-seen
		e.setPlan(http.StatusInternalServerError, `{}`)
	}
	e.report("a stale plan", false, false, "changed meanwhile")
	e.settings(false)
	close(seen)
	e.refresh()
	e.report("no answer", false, false, "still applies")
	e.settings(false)
	e.setEnforcement(planOnly, pinned, testCAKey)
	e.refresh()
	e.report("closed", true, true, "")
	e.settings(true)
	// The trust is lost: it stays closed.
	conf := e.m.Read(SSHDConfig)
	e.m.Write(SSHDConfig, "TrustedUserCAKeys /etc/ssh/corp.pub\n"+conf)
	e.refresh()
	e.report("without the trust", false, true, "the gateway can't log in")
	e.settings(true)
	e.m.Write(SSHDConfig, conf)
	e.setEnforcement(gen.AgentHostPlanEnforcementKeep, pinned, testCAKey)
	e.refresh()
	e.report("kept", true, true, "")
	e.settings(true)
	// So it does with another host key, or without an answer.
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	_, otherPub := hostKeyPair(t, other)
	e.setEnforcement(planOnly, []string{otherPub}, testCAKey)
	e.refresh()
	e.report("another key", true, true, "the gateway can't log in")
	e.settings(true)
	e.listens.Store(false)
	e.refresh()
	e.report("no answer from sshd", false, true, "connection refused")
	e.settings(true)
	// The pinned key is back well before sshd answers again, as a plan of
	// the agent's own with the other one may still be under way.
	e.setEnforcement(planOnly, pinned, testCAKey)
	// An opening that was cut short is finished whatever the plan says, once
	// the agent can't close the host.
	if err := writeFile(e.state, wayName, []byte(wayOpening)); err != nil {
		t.Fatal(err)
	}
	e.refresh()
	e.report("the opening finished", false, false, "")
	e.settings(false)
	e.refresh()
	e.report("not closed again", false, false, "connection refused")
	e.listens.Store(true)
	e.refresh()
	e.report("closed again", true, true, "")
	e.setEnforcement(planDirect, []string{}, testCAKey)
	e.refresh()
	e.report("opened", false, false, "")
	e.settings(false)
}

// An opening that sshd didn't read is finished later, but a host that is
// closed as its plan says, and that the gateway gets in to, stays closed.
func TestFinishOpening(t *testing.T) {
	t.Parallel()
	keys := []string{testCAKey}
	s, m := closedHost(t, "")
	// The agent isn't sure which of two to reload.
	m.RemoveAll("/usr/bin/systemctl")
	m.SSHD(sshdPort)
	if _, err := s.hostOpen(t.Context()); !errors.Is(err, errUnseen) || s.way() != wayOpening {
		t.Fatalf("unread = %v, %q", err, s.way())
	}
	if _, err := s.finishOpening(t.Context(), keys, true, offers(m)); err == nil || s.way() != wayOpening {
		t.Errorf("still unread = %v, %q", err, s.way())
	}
	m.Reread()
	if did, err := s.finishOpening(t.Context(), keys, true, offers(m)); err != nil || did == "" || s.way() != "" {
		t.Errorf("read = %q, %v, %q", did, err, s.way())
	}

	for _, tc := range []struct {
		only, in, closed bool
	}{{true, true, true}, {true, false, false}, {false, true, false}} {
		s, m := closedHost(t, "")
		if err := s.setWay(wayOpening); err != nil {
			t.Fatal(err)
		}
		live := offers(m)
		if !tc.in {
			live = func(context.Context) error { return &keyError{errors.New("another key")} }
		}
		_, err := s.finishOpening(t.Context(), keys, tc.only, live)
		if closed, cerr := s.closed(); err != nil || cerr != nil || closed != tc.closed || s.way() != "" {
			t.Errorf("%+v: closed %v, %v, %v, %q", tc, closed, err, cerr, s.way())
		}
	}
}

// TestFirstLook: settings that sshd reads only later count from then, and
// a host the gateway can't log in to by then is opened again.
func TestFirstLook(t *testing.T) {
	t.Parallel()
	keys := []string{testCAKey}
	for _, works := range []bool{true, false} {
		s, m := trusting(t, "")
		// The agent isn't sure which of two to reload.
		m.RemoveAll("/usr/bin/systemctl")
		m.SSHD(sshdPort)
		if _, err := s.hostOnly(t.Context(), keys, readyNow, offers(m)); !errors.Is(err, errUnseen) || s.way() != wayClosing {
			t.Fatalf("closing = %v, %q", err, s.way())
		}
		w, err := s.onlyInForce(t.Context(), keys, offers(m))
		if lerr := s.firstLook(t.Context(), &w, err); w != (ways{closed: true}) || !errors.Is(err, errUnseen) || lerr != nil || s.way() != wayClosing {
			t.Fatalf("not read = %v, %v, %v, %q", w, err, lerr, s.way())
		}
		// The host's admin reloads both.
		m.Reread()
		if works {
			w, err = s.onlyInForce(t.Context(), keys, offers(m))
			if lerr := s.firstLook(t.Context(), &w, err); w != (ways{only: true, closed: true}) || err != nil || lerr != nil || s.way() != "" {
				t.Errorf("read = %v, %v, %v, %q", w, err, lerr, s.way())
			}
			continue
		}
		w, err = s.onlyInForce(t.Context(), keys, func(context.Context) error { return &keyError{errors.New("another key")} })
		if lerr := s.firstLook(t.Context(), &w, err); err == nil || !errors.Is(lerr, errUnseen) || m.Read(SSHDDropIn) != hostDirective || s.way() != wayOpening {
			t.Errorf("the gateway out = %v, %v, %q: %q", err, lerr, s.way(), m.Read(SSHDDropIn))
		}
		m.Reread()
		if _, err := s.hostOpen(t.Context()); err != nil || s.way() != "" {
			t.Errorf("opened = %v, %q", err, s.way())
		}
	}
}

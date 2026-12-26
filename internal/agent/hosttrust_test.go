package agent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/agent/agenttest"
	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/server"
	"golang.org/x/crypto/ssh"
)

const (
	includeDropIns = "Include /etc/ssh/sshd_config.d/*.conf\n"
	trustBlock     = sshdBlockBegin + "\n" + hostDirective + sshdBlockEnd + "\n"
)

// pending is the change of sshd's settings the state directory notes.
func (s steps) pending() bool {
	_, err := os.Stat(filepath.Join(s.stateDir, sshdEditName))
	return err == nil
}

func TestHostTrust(t *testing.T) {
	t.Parallel()
	first := []string{"sshd -T", "sshd -T -f /dev/null", "sshd -t -f " + sshdCandidate, "sshd -t", "sshd -T", "sshd -t",
		"systemctl is-active --quiet ssh.service", "systemctl show --property=MainPID ssh.service", "sshd -T", "sshd -T",
		"systemctl try-reload-or-restart ssh.service", "systemctl is-active --quiet ssh.service", "systemctl is-active --quiet sshd.service",
		"systemctl show --property=MainPID sshd.service", "sshd -T", "sshd -T", "systemctl try-reload-or-restart sshd.service",
		"systemctl is-active --quiet sshd.service"}
	s, m := newSteps(t)
	if got, err := s.hostTrust(t.Context(), []string{testCAKey}); err != nil || got != "sshd trusts the SSH CA ("+SSHDDropIn+"); reloaded sshd" {
		t.Fatalf("drop-in = %q, %v", got, err)
	}
	if got := m.Ran(); !slices.Equal(got, first) {
		t.Errorf("ran %q", got)
	}
	if !strings.HasPrefix(m.Read(SSHDConfig), includeDropIns) || m.Read(sshdCandidate) != "" || s.pending() {
		t.Errorf("sshd_config = %q, pending %v", m.Read(SSHDConfig), s.pending())
	}
	if got, err := s.hostTrust(t.Context(), []string{testCAKey}); got != "" || err != nil || len(m.Ran()) != len(first)+1 {
		t.Errorf("again = %q, %v, ran %q", got, err, m.Ran())
	}
	if got, err := s.hostTrust(t.Context(), []string{otherCAKey}); got != "the SSH CA's keys sshd trusts changed" || err != nil || len(m.Ran()) != len(first)+2 {
		t.Errorf("other keys = %q, %v, ran %q", got, err, m.Ran())
	}

	// Without the include, the setting goes at the top of sshd_config,
	// which keeps its mode.
	s, m = newSteps(t)
	m.Write(SSHDConfig, "Port 22\nMatch User x\n")
	if err := os.Chmod(m.Path(SSHDConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.hostTrust(t.Context(), []string{testCAKey}); err != nil || m.Read(SSHDConfig) != trustBlock+"Port 22\nMatch User x\n" || m.Read(SSHDDropIn) != "" {
		t.Errorf("in sshd_config = %q, %v", m.Read(SSHDConfig), err)
	}
	if fi, err := os.Stat(m.Path(SSHDConfig)); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("mode: %v, %v", fi, err)
	}
	if got, err := s.hostTrust(t.Context(), []string{testCAKey}); got != "" || err != nil {
		t.Errorf("again = %q, %v", got, err)
	}
}

// TestHostTrustPutsBack: whatever fails, the host's settings are as they
// were, and sshd is reloaded only once it accepts them. The CA's keys
// stay, as nothing reads them.
func TestHostTrustPutsBack(t *testing.T) {
	t.Parallel()
	refuse := func(in string) func(m *agenttest.Machine) {
		return func(m *agenttest.Machine) {
			m.Handle("sshd", func(_ context.Context, out io.Writer, args []string) error {
				if strings.Join(args, " ") != in {
					return agenttest.ErrDefault
				}
				_, _ = io.WriteString(out, "bad option\n")
				return errors.New("exit status 255")
			})
		}
	}
	// lateRefusal has sshd -T fail once the setting is there.
	lateRefusal := func(m *agenttest.Machine) {
		m.Handle("sshd", func(_ context.Context, _ io.Writer, args []string) error {
			if args[0] == "-T" && (m.Read(SSHDDropIn) != "" || strings.Contains(m.Read(SSHDConfig), hostDirective)) {
				return errors.New("exit status 1")
			}
			return agenttest.ErrDefault
		})
	}
	for name, tc := range map[string]struct {
		setup   func(m *agenttest.Machine)
		conf    string
		want    string
		reloads bool
	}{
		"candidate refused": {setup: refuse("-t -f " + sshdCandidate), want: "wasn't put in place"},
		"files refused":     {setup: refuse("-t"), want: "the old one was put back"},
		"no answer after":   {setup: lateRefusal, want: "can't show its settings"},
		"no sshd":           {setup: func(m *agenttest.Machine) { m.RemoveAll("/usr/sbin/sshd") }, want: "finding sshd"},
		"no reload": {setup: func(m *agenttest.Machine) {
			m.Fail("systemctl", errors.New("no unit"), "")
			m.Write("/run/sshd.pid", strconv.Itoa(m.SSHD(22)))
			m.Fail("kill", errors.New("not permitted"), "")
		}, want: "can't signal it", reloads: true},
		"none before it": {conf: "TrustedUserCAKeys none\n" + includeDropIns, want: "doesn't use the setting"},
	} {
		confs := []string{"Port 22\n", includeDropIns}
		if tc.conf != "" {
			confs = []string{tc.conf}
		}
		for _, conf := range confs {
			s, m := newSteps(t)
			m.Write(SSHDConfig, conf)
			if tc.setup != nil {
				tc.setup(m)
			}
			_, err := s.hostTrust(t.Context(), []string{testCAKey})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("%s: %v", name, err)
			}
			if m.Read(SSHDConfig) != conf || m.Read(SSHDDropIn) != "" || s.pending() {
				t.Errorf("%s: left sshd_config %q, drop-in %q, pending %v", name, m.Read(SSHDConfig), m.Read(SSHDDropIn), s.pending())
			}
			told := slices.ContainsFunc(m.Ran(), func(c string) bool { return strings.HasPrefix(c, "systemctl") || strings.HasPrefix(c, "kill") })
			if told != tc.reloads {
				t.Errorf("%s: ran %q", name, m.Ran())
			}
		}
	}
}

func TestHostTrustLeavesHostsAlone(t *testing.T) {
	t.Parallel()
	const corp = "TrustedUserCAKeys /etc/ssh/corp.pub\n"
	for name, tc := range map[string]struct {
		setup func(m *agenttest.Machine)
		keys  string
		want  string
	}{
		"a bad key": {keys: "nope", want: "isn't valid"},
		"no sshd":   {setup: func(m *agenttest.Machine) { m.RemoveAll(SSHDConfig); m.RemoveAll("/usr/sbin/sshd") }, want: "has no sshd"},
		"its own CA": {setup: func(m *agenttest.Machine) { m.Write(SSHDConfig, "trustedusercakeys = \"/etc/ssh/corp.pub\"\n") },
			want: "/etc/ssh/corp.pub"},
		"its own CA's drop-in": {setup: func(m *agenttest.Machine) { m.Write("/etc/ssh/sshd_config.d/50-corp.conf", corp) }, want: "/etc/ssh/corp.pub"},
		"a CA in a Match": {setup: func(m *agenttest.Machine) { m.Write(SSHDConfig, includeDropIns+"Match User x\n  "+corp) },
			want: "a Match block has sshd trust the CA keys in /etc/ssh/corp.pub"},
		"a CA in a Match's include": {setup: func(m *agenttest.Machine) {
			m.Write("/etc/ssh/more/a", "Include /etc/corp*/x?\n")
			m.Write("/etc/corp1/x1", corp)
			m.Write("/etc/corp1/.x", "TrustedUserCAKeys /etc/hidden\n")
			m.Write(SSHDConfig, "Match User x\nInclude \"more/a\" missing\n")
		}, want: "/etc/ssh/corp.pub"},
		"includes in a loop": {setup: func(m *agenttest.Machine) {
			m.Write("/etc/ssh/loop", "Include /etc/ssh/loop\n")
			m.Write(SSHDConfig, "Port 22\nMatch User x\nInclude loop\n")
		}, want: "too deep"},
		"a symbolic link": {setup: func(m *agenttest.Machine) {
			m.Write("/etc/ssh/real", "Port 22\n")
			m.RemoveAll(SSHDConfig)
			if err := os.Symlink(m.Path("/etc/ssh/real"), m.Path(SSHDConfig)); err != nil {
				t.Error(err)
			}
		}, want: "is a symbolic link"},
		"an unreadable config":      {setup: func(m *agenttest.Machine) { m.RemoveAll(SSHDConfig); m.Write(SSHDConfig+"/x", "") }, want: "directory"},
		"an unreadable drop-in":     {setup: func(m *agenttest.Machine) { m.Write("/etc/ssh/sshd_config.d/a.conf/x", "") }, want: "directory"},
		"an unreadable own drop-in": {setup: func(m *agenttest.Machine) { m.Write(SSHDDropIn+"/x", "") }, want: "directory"},
		"a CA folder":               {setup: func(m *agenttest.Machine) { m.Write(SSHCAFile+"/x", "") }, want: "writing the SSH CA's keys"},
		"no answer": {setup: func(m *agenttest.Machine) {
			m.Handle("sshd", func(context.Context, io.Writer, []string) error { return nil })
		},
			want: "doesn't say which CA keys"},
		"a refusal to answer": {setup: func(m *agenttest.Machine) { m.Fail("sshd", errors.New("exit status 255"), "bad") },
			want: "can't show its settings"},
		"a CA in a nested include": {setup: func(m *agenttest.Machine) {
			m.Write("/etc/ssh/a", "Include /usr/local/etc/ssh/b\n")
			m.Write("/usr/local/etc/ssh/b", corp)
			m.Write(SSHDConfig, "Include missing a\n"+includeDropIns)
		}, want: "sshd already trusts the CA keys in /etc/ssh/corp.pub"},
	} {
		s, m := newSteps(t)
		if tc.setup != nil {
			tc.setup(m)
		}
		if tc.keys == "" {
			tc.keys = testCAKey
		}
		before := m.Read(SSHDConfig)
		if _, err := s.hostTrust(t.Context(), []string{tc.keys}); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", name, err)
		}
		if m.Read(SSHDDropIn) != "" || m.Read(SSHDConfig) != before || s.pending() ||
			slices.ContainsFunc(m.Ran(), func(c string) bool { return strings.HasPrefix(c, "systemctl") }) {
			t.Errorf("%s: drop-in %q, ran %q", name, m.Read(SSHDDropIn), m.Ran())
		}
	}
	// A commented setting, "none", Tidepool's own file, one after a Match
	// that ends, and files no include matches name no other CA.
	s, m := newSteps(t)
	m.Write("/etc/ssh/sshd_config.d/50-x.conf", "#TrustedUserCAKeys /etc/a\nTrustedUserCAKeys none\nMatch User x\n TrustedUserCAKeys "+
		SSHCAFile+"\n TrustedUserCAKeys none\nMatch all\nBanner\n")
	m.Write("/etc/ssh/sshd_config.d/old.bak", "TrustedUserCAKeys /etc/b\n")
	if _, err := s.hostTrust(t.Context(), []string{testCAKey}); err != nil {
		t.Error(err)
	}
	// With Tidepool's file named above the Match, as the refusal says,
	// the block's own CA is fine.
	s, m = newSteps(t)
	m.Write(SSHDConfig, hostDirective+"Match User x\n  "+corp)
	if got, err := s.hostTrust(t.Context(), []string{testCAKey}); got != "" || err != nil {
		t.Errorf("above a Match = %q, %v", got, err)
	}
	if got, err := s.matchCA(); got != "/etc/ssh/corp.pub" || err != nil {
		t.Errorf("the Match block's CA = %q, %v", got, err)
	}
	m.Write("/etc/ssh/loop", "Include loop\n")
	m.Write(SSHDConfig, hostDirective+"Include loop\n")
	if _, err := s.matchCA(); err == nil {
		t.Error("settings that can't be read name no CA")
	}
	m.RemoveAll(SSHDConfig)
	m.Write(SSHDConfig+"/x", "")
	if _, err := s.matchCA(); err == nil {
		t.Error("an unreadable sshd_config names no CA")
	}
}

// TestHostTrustMakesNoHostKeys: a host without keys in /etc/ssh gets
// none; sshd checks its settings with a key of the agent's, gone after.
func TestHostTrustMakesNoHostKeys(t *testing.T) {
	t.Parallel()
	s, m := newSteps(t)
	m.RemoveAll(agenttest.HostKey)
	key := filepath.Join(s.stateDir, checkKeyName)
	m.Handle("sshd", func(_ context.Context, out io.Writer, args []string) error {
		if n := len(args); n < 2 || args[n-2] != "-h" || args[n-1] != key {
			_, _ = io.WriteString(out, "sshd: no hostkeys available\n")
			return errors.New("no hostkeys available")
		}
		b, err := os.ReadFile(key)
		if err == nil {
			_, err = ssh.ParsePrivateKey(b)
		}
		if fi, serr := os.Stat(key); err != nil || serr != nil || fi.Mode().Perm() != 0o600 {
			return errors.New("a bad key")
		}
		return agenttest.ErrDefault
	})
	// An sshd that runs, but couldn't start again without its keys, isn't
	// reloaded, and the settings go back.
	untouched := func(when string) {
		t.Helper()
		if slices.ContainsFunc(m.Ran(), func(c string) bool {
			return strings.HasPrefix(c, "kill") || strings.HasPrefix(c, "systemctl try-reload")
		}) {
			t.Errorf("%s: reloaded: %q", when, m.Ran())
		}
	}
	refused := func(when string) {
		t.Helper()
		_, err := s.hostTrust(t.Context(), []string{testCAKey})
		if msg, out := details(err); err == nil || !strings.Contains(msg, "it wasn't reloaded") || out != "sshd: no hostkeys available\n" {
			t.Errorf("%s = %v, %q", when, err, out)
		}
		untouched(when)
		if m.Read(SSHDDropIn) != "" {
			t.Errorf("%s: the drop-in stays", when)
		}
	}
	refused("an active unit")
	m.Fail("systemctl", errors.New("exit status 5"), "")
	pid := strconv.Itoa(m.SSHD(22))
	m.Write("/run/sshd.pid", pid)
	refused("a running sshd")
	// Nor is it after an interrupted change, which stays noted.
	if err := s.beginEdit(sshdEdit{Path: SSHDDropIn, New: []byte(hostDirective)}); err != nil {
		t.Fatal(err)
	}
	m.Write(SSHDDropIn, hostDirective)
	refused("an interrupted change")
	if !s.pending() {
		t.Error("the change isn't noted anymore")
	}
	// One that doesn't run reads the settings when it starts.
	m.RemoveAll("/run/sshd.pid")
	stopped, _ := strconv.Atoi(pid)
	m.Exit(stopped)
	if got, err := s.hostTrust(t.Context(), []string{testCAKey}); !errors.Is(err, errUnseen) || !s.trustSet() || s.pending() {
		t.Errorf("= %q, %v", got, err)
	}
	untouched("an sshd that doesn't run")
	if _, err := os.Stat(key); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the key stays: %v", err)
	}
	if m.Read(agenttest.HostKey) != "" || slices.Contains(m.Ran(), "ssh-keygen -A") {
		t.Errorf("made host keys: ran %q", m.Ran())
	}
	// What keeps sshd from running at all is said.
	if err := os.RemoveAll(s.stateDir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.stateDir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.runSSHD(t.Context(), io.Discard, "sshd", "-t"); err == nil || !strings.Contains(err.Error(), "making a key") {
		t.Errorf("without a state directory = %v", err)
	}
	s.sys = failReadDir{s.sys.(HostSystem)}
	if err := s.runSSHD(t.Context(), io.Discard, "sshd", "-t"); err == nil {
		t.Error("ran without knowing the host's keys")
	}
	s, m = newSteps(t)
	m.RemoveAll(filepath.Dir(sshdPrivsepDir))
	m.Write(filepath.Dir(sshdPrivsepDir), "")
	if err := s.runSSHD(t.Context(), io.Discard, "sshd", "-t"); err == nil || !strings.Contains(err.Error(), "privilege separation") {
		t.Errorf("without its folder = %v", err)
	}
}

// TestOperatorEdits: what an operator changes while the agent works
// stays, whenever it comes, and the next plan starts from it.
func TestOperatorEdits(t *testing.T) {
	t.Parallel()
	const edit = "PermitRootLogin no\n"
	for name, tc := range map[string]struct {
		conf, path string
		// at is the command during which the file is edited, on its nth run.
		at  string
		nth int
		// whole edits the file from the copy the operator opened, without
		// what the agent put there.
		whole bool
		// refused has sshd refuse the settings then.
		refused bool
		want    string
	}{
		"sshd_config, first question": {conf: "Port 22\n", path: SSHDConfig, at: "sshd -T", nth: 1, want: "changed while"},
		"sshd_config, the check":      {conf: "Port 22\n", path: SSHDConfig, at: "sshd -t -f " + sshdCandidate, nth: 1, want: "changed while"},
		"the drop-in, the check":      {conf: includeDropIns, path: SSHDDropIn, at: "sshd -t -f " + sshdCandidate, nth: 1, want: "changed while"},
		"sshd_config, the undo":       {conf: "Port 22\n", path: SSHDConfig, at: "sshd -t", nth: 1, refused: true, want: "changed while"},
		"the drop-in, the undo":       {conf: includeDropIns, path: SSHDDropIn, at: "sshd -t", nth: 1, refused: true, want: "changed while"},
		"sshd_config, over ours":      {conf: "Port 22\n", path: SSHDConfig, at: "sshd -t", nth: 1, whole: true, want: "changed while"},
	} {
		s, m := newSteps(t)
		m.Write(SSHDConfig, tc.conf)
		n := 0
		m.Handle("sshd", func(_ context.Context, _ io.Writer, args []string) error {
			if "sshd "+strings.Join(args, " ") != tc.at {
				return agenttest.ErrDefault
			}
			if n++; n != tc.nth {
				return agenttest.ErrDefault
			}
			now := m.Read(tc.path)
			if tc.whole {
				now = tc.conf
			}
			m.Write(tc.path, now+edit)
			if tc.refused {
				return errors.New("exit status 255")
			}
			return agenttest.ErrDefault
		})
		_, err := s.hostTrust(t.Context(), []string{testCAKey})
		if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), tc.path) {
			t.Errorf("%s: %v", name, err)
		}
		edited := m.Read(tc.path)
		if !strings.HasSuffix(edited, edit) {
			t.Errorf("%s: the edit is gone: %q", name, edited)
		}
		// One that stopped before the agent's change leaves nothing to
		// reload; after it, sshd may not have read the file.
		if after := tc.at == "sshd -t"; s.pending() != after {
			t.Errorf("%s: pending %v", name, s.pending())
		}
		ran := len(m.Ran())
		_, err = s.hostTrust(t.Context(), []string{testCAKey})
		if tc.path == SSHDDropIn && !tc.refused {
			// The drop-in is Tidepool's own: the next plan takes it over.
			if err != nil || m.Read(tc.path) != hostDirective {
				t.Errorf("%s: then %v, %q", name, err, m.Read(tc.path))
			}
			continue
		}
		if err != nil || !strings.HasSuffix(m.Read(tc.path), edit) || !s.trustSet() && !strings.Contains(m.Read(tc.path), hostDirective) || s.pending() {
			t.Errorf("%s: then %v, %q, pending %v", name, err, m.Read(tc.path), s.pending())
		}
		if !slices.Contains(m.Ran()[ran:], "systemctl try-reload-or-restart ssh.service") {
			t.Errorf("%s: sshd wasn't reloaded: %q", name, m.Ran()[ran:])
		}
	}

	// An edit right as the old file goes back.
	s, m := newSteps(t)
	m.Write(SSHDConfig, "Port 22\n")
	e := sshdEdit{Path: SSHDConfig, Existed: true, Old: []byte("Port 22\n"), New: []byte("ours\n"), Mode: 0o644}
	m.Write(SSHDConfig, "ours\n")
	s.sys = racing{System: s.sys, edit: func() { m.Write(SSHDConfig, edit) }}
	if err := s.undoEdit(e); !errors.Is(err, errEdited) || m.Read(SSHDConfig) != edit {
		t.Errorf("undo = %v, %q", err, m.Read(SSHDConfig))
	}
	// A file that goes is an edit too, and one that can't be read isn't.
	s, m = newSteps(t)
	m.Write(SSHDConfig, "Port 22\n")
	s.sys = racing{System: s.sys, edit: func() { m.RemoveAll(SSHDConfig) }}
	if _, err := s.hostTrust(t.Context(), []string{testCAKey}); !errors.Is(err, errEdited) || m.Read(SSHDConfig) != "" || s.pending() {
		t.Errorf("a removed file = %v", err)
	}
	s, m = newSteps(t)
	s.sys = racing{System: s.sys, edit: func() { m.Write(SSHDDropIn+"/x", "") }}
	if _, err := s.hostTrust(t.Context(), []string{testCAKey}); err == nil || errors.Is(err, errEdited) || s.pending() {
		t.Errorf("an unreadable file = %v", err)
	}
}

// racing is a system on which edit happens right before a file of sshd's
// settings is put in place.
type racing struct {
	System
	edit func()
}

func (r racing) WriteFileIf(path string, data []byte, mode fs.FileMode, ready func() error) error {
	return r.System.WriteFileIf(path, data, mode, func() error { r.edit(); return ready() })
}

// TestStableWriteErrors: a failure that lasts reads the same at each
// plan, without the random name of a temporary file.
func TestStableWriteErrors(t *testing.T) {
	t.Parallel()
	s, m := newSteps(t)
	m.RemoveAll("/etc/ssh")
	m.Write("/etc/ssh", "")
	errs := []error{s.sys.WriteFile(SSHCAFile, nil, 0o644), s.sys.WriteFile(SSHCAFile, nil, 0o644)}
	m.Write("/etc/folder/x", "")
	errs = append(errs, s.sys.WriteFile("/etc/folder", nil, 0o644), s.sys.WriteFile("/etc/folder", nil, 0o644))
	for i := 0; i < len(errs); i += 2 {
		if errs[i] == nil || errs[i].Error() != errs[i+1].Error() || strings.Contains(errs[i].Error(), "tmp") {
			t.Errorf("%v, then %v", errs[i], errs[i+1])
		}
	}
	if err := writeFile(m.Path("/etc/none"), "x", nil); err == nil || !strings.Contains(err.Error(), "/etc/none/x:") {
		t.Errorf("the state directory's = %v", err)
	}
}

// TestTrustFollowsKeysFirst: once the setting is in place, the keys sshd
// trusts follow the CA's, whatever keeps the rest from being checked.
func TestTrustFollowsKeysFirst(t *testing.T) {
	t.Parallel()
	for name, breakIt := range map[string]func(s steps, m *agenttest.Machine){
		"another CA": func(_ steps, m *agenttest.Machine) {
			m.Write(SSHDConfig, "TrustedUserCAKeys /etc/corp\n"+m.Read(SSHDConfig))
		},
		"no sshd":       func(_ steps, m *agenttest.Machine) { m.RemoveAll("/usr/sbin/sshd") },
		"a broken sshd": func(_ steps, m *agenttest.Machine) { m.Fail("sshd", errors.New("exit status 255"), "") },
		"an edited setting": func(_ steps, m *agenttest.Machine) {
			for _, f := range []string{SSHDDropIn, SSHDConfig} {
				if b := m.Read(f); strings.Contains(b, hostDirective) {
					m.Write(f, strings.Replace(b, hostDirective, "# ours\n  "+hostDirective, 1))
				}
			}
			m.RemoveAll("/usr/sbin/sshd")
		},
		"a damaged note": func(s steps, _ *agenttest.Machine) { _ = writeFile(s.stateDir, sshdEditName, []byte("{")) },
	} {
		for _, conf := range []string{includeDropIns, "Port 22\n"} {
			s, m := newSteps(t)
			m.Write(SSHDConfig, conf)
			if _, err := s.hostTrust(t.Context(), []string{testCAKey, otherCAKey}); err != nil {
				t.Fatal(err)
			}
			breakIt(s, m)
			if _, err := s.hostTrust(t.Context(), []string{otherCAKey}); err == nil {
				t.Errorf("%s: no error", name)
			}
			if got := m.Read(SSHCAFile); got != otherCAKey+"\n" {
				t.Errorf("%s: a retired key is still trusted: %q", name, got)
			}
		}
	}
}

// TestInterruptedEdit: an agent killed between the change and sshd's
// reload undoes it and starts over, so the change is checked and sshd
// reloaded.
func TestInterruptedEdit(t *testing.T) {
	t.Parallel()
	for _, conf := range []string{includeDropIns, "Port 22\n"} {
		s, m := newSteps(t)
		m.Write(SSHDConfig, conf)
		m.Handle("systemctl", func(context.Context, io.Writer, []string) error { panic("killed") })
		func() {
			defer func() {
				if recover() == nil {
					t.Error("the agent wasn't killed")
				}
			}()
			_, _ = s.hostTrust(t.Context(), []string{testCAKey})
		}()
		if !s.pending() || !s.trustSet() {
			t.Fatalf("killed with the change pending %v, made %v", s.pending(), s.trustSet())
		}
		// While sshd can't reload, the note stays.
		m.Handle("systemctl", func(context.Context, io.Writer, []string) error { return agenttest.ErrDefault })
		m.Fail("sshd", errors.New("exit status 255"), "")
		if _, err := s.hostTrust(t.Context(), []string{testCAKey}); err == nil || !strings.Contains(err.Error(), "interrupted change") || !s.pending() {
			t.Errorf("a refused configuration = %v, pending %v", err, s.pending())
		}
		m.Fail("sshd", nil, "")
		n := len(m.Ran())
		if got, err := s.hostTrust(t.Context(), []string{testCAKey}); err != nil || !strings.HasPrefix(got, "sshd trusts the SSH CA") || s.pending() {
			t.Errorf("after the restart = %q, %v, pending %v", got, err, s.pending())
		}
		if ran := m.Ran()[n:]; !slices.Contains(ran, "sshd -t") || !slices.Contains(ran, "systemctl try-reload-or-restart ssh.service") {
			t.Errorf("ran %q", ran)
		}
	}
}

// failing is a system some of whose changes fail.
type failing struct {
	System
	// write is the path whose writes fail from the skip-th on, and
	// remove the one that can't be removed.
	write, remove string
	skip          *int
	mkdir         bool
}

func (f failing) fails(path string) error {
	if path != f.write {
		return nil
	}
	if f.skip == nil || *f.skip == 0 {
		return errors.New("disk full")
	}
	*f.skip--
	return nil
}

func (f failing) WriteFile(path string, data []byte, mode fs.FileMode) error {
	if err := f.fails(path); err != nil {
		return err
	}
	return f.System.WriteFile(path, data, mode)
}

func (f failing) WriteFileIf(path string, data []byte, mode fs.FileMode, ready func() error) error {
	if err := f.fails(path); err != nil {
		return err
	}
	return f.System.WriteFileIf(path, data, mode, ready)
}

func (f failing) Remove(path string) error {
	if path == f.remove {
		return errors.New("read-only")
	}
	return f.System.Remove(path)
}

func (f failing) MkdirAll(path string, mode fs.FileMode) error {
	if f.mkdir && path == filepath.Dir(SSHDDropIn) {
		return errors.New("no folder")
	}
	return f.System.MkdirAll(path, mode)
}

// TestFailedRollback: an old file that can't be put back is put back at
// the next plan, before anything counts as in place.
func TestFailedRollback(t *testing.T) {
	t.Parallel()
	for _, conf := range []string{includeDropIns, "Port 22\n"} {
		s, m := newSteps(t)
		m.Write(SSHDConfig, conf)
		real, one := s.sys, 1
		s.sys = failing{System: real, write: SSHDConfig, skip: &one, remove: SSHDDropIn}
		m.Handle("sshd", func(_ context.Context, _ io.Writer, args []string) error {
			if len(args) == 1 && args[0] == "-t" {
				return errors.New("exit status 255")
			}
			return agenttest.ErrDefault
		})
		_, err := s.hostTrust(t.Context(), []string{testCAKey})
		if err == nil || !strings.Contains(err.Error(), "putting the old settings back failed") || !s.pending() {
			t.Fatalf("a failed rollback = %v, pending %v", err, s.pending())
		}
		if _, err := s.hostTrust(t.Context(), []string{testCAKey}); err == nil || !s.pending() {
			t.Errorf("the next plan = %v, pending %v", err, s.pending())
		}
		m.Handle("sshd", func(context.Context, io.Writer, []string) error { return agenttest.ErrDefault })
		s.sys = real
		if _, err := s.hostTrust(t.Context(), []string{testCAKey}); err != nil || s.pending() || !s.trustSet() {
			t.Errorf("then = %v, pending %v, set %v", err, s.pending(), s.trustSet())
		}
	}
}

func TestFinishEdit(t *testing.T) {
	t.Parallel()
	note := func(s steps, e sshdEdit) {
		t.Helper()
		if err := s.beginEdit(e); err != nil {
			t.Fatal(err)
		}
	}
	// A file changed since is the operator's, and stays.
	s, m := newSteps(t)
	m.Write(SSHDConfig, "Port 2222\n")
	note(s, sshdEdit{Path: SSHDConfig, Existed: true, Old: []byte("old\n"), New: []byte("new\n"), Mode: 0o644})
	if err := s.finishEdit(t.Context()); err != nil || m.Read(SSHDConfig) != "Port 2222\n" || s.pending() {
		t.Errorf("a changed file = %q, %v", m.Read(SSHDConfig), err)
	}
	// Only sshd's own two files are ever put back.
	note(s, sshdEdit{Path: "/etc/passwd", New: []byte("x")})
	if err := s.finishEdit(t.Context()); err == nil || !s.pending() {
		t.Errorf("another path = %v", err)
	}
	note(s, sshdEdit{Path: SSHDDropIn, New: []byte("x")})
	m.Handle("systemctl", func(context.Context, io.Writer, []string) error { return errors.New("no unit") })
	m.Write("/run/sshd.pid", strconv.Itoa(m.SSHD(22)))
	m.Fail("kill", errors.New("not permitted"), "")
	if err := s.finishEdit(t.Context()); err == nil || !s.pending() {
		t.Errorf("no reload = %v", err)
	}
	m.RemoveAll("/usr/sbin/sshd")
	if err := s.finishEdit(t.Context()); err == nil || !s.pending() {
		t.Errorf("no sshd = %v", err)
	}
	if err := os.Remove(filepath.Join(s.stateDir, sshdEditName)); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(s.stateDir, sshdEditName, "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := s.finishEdit(t.Context()); err == nil {
		t.Error("an unreadable note was finished")
	}
	if err := s.endEdit(); err == nil {
		t.Error("a note that can't go went")
	}
}

func TestHostTrustWriteFailures(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		f    failing
		want string
	}{
		"the CA":        {failing{write: SSHCAFile}, "disk full"},
		"the candidate": {failing{write: sshdCandidate}, "disk full"},
		"the drop-in":   {failing{write: SSHDDropIn}, "disk full"},
		"its folder":    {failing{mkdir: true}, "no folder"},
	} {
		s, _ := newSteps(t)
		tc.f.System = s.sys
		s.sys = tc.f
		if _, err := s.hostTrust(t.Context(), []string{testCAKey}); err == nil || !strings.Contains(err.Error(), tc.want) || s.pending() {
			t.Errorf("%s = %v", name, err)
		}
	}
	// No change is made that can't be noted first.
	s, m := newSteps(t)
	if err := os.WriteFile(s.stateDir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.beginEdit(sshdEdit{Path: SSHDDropIn}); err == nil {
		t.Error("a change was noted in a file")
	}
	if _, err := s.hostTrust(t.Context(), []string{testCAKey}); err == nil || m.Read(SSHDDropIn) != "" {
		t.Errorf("without a state directory = %v", err)
	}
	// Keys that can't be written are an error once the setting is there.
	s, _ = newSteps(t)
	if _, err := s.hostTrust(t.Context(), []string{testCAKey}); err != nil {
		t.Fatal(err)
	}
	s.sys = failing{System: s.sys, write: SSHCAFile}
	if _, err := s.hostTrust(t.Context(), []string{otherCAKey}); err == nil {
		t.Error("the keys' failure is no error")
	}
	// The agent says so and goes on.
	e := newEnv(t, server.AgentLimits{})
	a := e.newAgentOn(t, filepath.Join(t.TempDir(), "s"), s.sys)
	a.applyHostPlan(t.Context(), Identity{}, gen.AgentHostPlan{SshCaKeys: []string{otherCAKey}, CaBundle: string(e.pki.TLSCAPEM())})
	if !strings.Contains(e.agentLg.String(), "having sshd trust the SSH CA failed") {
		t.Errorf("logs = %s", e.agentLg.String())
	}
}

func TestSSHDWords(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"":                             `null`,
		"  # Port 22":                  `null`,
		"Port 22 # x\n":                `["Port","22"]`,
		"port=22":                      `["port","22"]`,
		"port = 22":                    `["port","22"]`,
		`Include "/etc/a b" 'c d' e=f`: `["Include","/etc/a b","c d","e=f"]`,
		`Banner "unclosed`:             `["Banner","unclosed"]`,
		"Match\tUser x":                `["Match","User","x"]`,
	} {
		if got, _ := json.Marshal(sshdWords(in)); string(got) != want {
			t.Errorf("sshdWords(%q) = %s, want %s", in, got, want)
		}
	}
}

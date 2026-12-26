package agent

import (
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/agent/agenttest"
)

// TestSSHDStepChecksTheCandidate has sshd refuse the new settings:
// nothing was put in place, sshd's output is the error's output rather
// than its message, and the candidate is gone.
func TestSSHDStepChecksTheCandidate(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct{ conf, dropIn string }{
		"in sshd_config":  {conf: "Port 22\n"},
		"new drop-in":     {conf: "Include /etc/ssh/sshd_config.d/*.conf\n"},
		"changed drop-in": {conf: "Include /etc/ssh/sshd_config.d/*.conf\n", dropIn: "# old\n"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, m := newSteps(t)
			m.Write(SSHDConfig, c.conf)
			if err := os.Chmod(m.Path(SSHDConfig), 0o600); err != nil {
				t.Fatal(err)
			}
			if c.dropIn != "" {
				m.Write(SSHDDropIn, c.dropIn)
			}
			m.Fail("sshd", errors.New("exit status 255"), "line 1: Bad configuration option\n")
			_, err := s.sshd(t.Context(), []string{testCAKey})
			if err == nil || !strings.Contains(err.Error(), "wasn't put in place") || strings.Contains(err.Error(), "Bad configuration") {
				t.Fatalf("err = %v", err)
			}
			if msg, out := details(err); !strings.HasPrefix(msg, "sshd refuses") || out != "line 1: Bad configuration option\n" {
				t.Errorf("details = %q, %q", msg, out)
			}
			if got := m.Read(SSHDConfig); got != c.conf {
				t.Errorf("sshd_config = %q", got)
			}
			if got := m.Read(SSHDDropIn); got != c.dropIn {
				t.Errorf("drop-in = %q", got)
			}
			if _, err := os.Stat(m.Path(sshdCandidate)); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("candidate left: %v", err)
			}
			// Accepted, the new settings stay with sshd_config's mode, and
			// the candidate checked held them.
			m.Fail("sshd", nil, "")
			if _, err := s.sshd(t.Context(), []string{testCAKey}); err != nil {
				t.Fatal(err)
			}
			if fi, _ := os.Stat(m.Path(SSHDConfig)); fi.Mode().Perm() != 0o600 {
				t.Errorf("sshd_config mode = %v", fi.Mode())
			}
			if !slices.Contains(m.Ran(), "sshd -t -f "+sshdCandidate) {
				t.Errorf("ran %q", m.Ran())
			}
		})
	}
	// A candidate that can't be written or removed fails the step.
	s, m := newSteps(t)
	s.sys = failWrite{HostSystem: s.sys.(HostSystem), path: sshdCandidate}
	if _, err := s.sshd(t.Context(), []string{testCAKey}); err == nil {
		t.Error("checked an unwritten candidate")
	}
	s.sys = failRemove{System: s.sys.(failWrite).HostSystem, path: sshdCandidate}
	if _, err := s.sshd(t.Context(), []string{testCAKey}); err == nil || !strings.Contains(err.Error(), "can't remove") {
		t.Errorf("err = %v", err)
	}
	_ = m
}

// TestSSHDStepPutsBackTheDropIn: sshd_config that can't be written puts
// the drop-in back as it was, with its mode.
func TestSSHDStepPutsBackTheDropIn(t *testing.T) {
	t.Parallel()
	for name, old := range map[string]string{"new": "", "changed": "# old\n"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, m := newSteps(t)
			m.Write(SSHDConfig, "Include /etc/ssh/sshd_config.d/*.conf\n"+sshdBlockBegin+"\nx\n"+sshdBlockEnd+"\n")
			if old != "" {
				m.Write(SSHDDropIn, old)
				if err := os.Chmod(m.Path(SSHDDropIn), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			s.sys = failWrite{HostSystem: s.sys.(HostSystem), path: SSHDConfig}
			if _, err := s.sshd(t.Context(), []string{testCAKey}); err == nil {
				t.Error("wrote an unwritable sshd_config")
			}
			if got := m.Read(SSHDDropIn); got != old {
				t.Errorf("drop-in = %q", got)
			}
			if fi, err := os.Stat(m.Path(SSHDDropIn)); old != "" && (err != nil || fi.Mode().Perm() != 0o600) {
				t.Errorf("drop-in mode: %v %v", fi, err)
			}
		})
	}
	// Putting the drop-in back can fail too.
	s, m := newSteps(t)
	m.Write(SSHDConfig, "Include /etc/ssh/sshd_config.d/*.conf\n"+sshdBlockBegin+"\nx\n"+sshdBlockEnd+"\n")
	s.sys = failRemove{System: failWrite{HostSystem: s.sys.(HostSystem), path: SSHDConfig}, path: SSHDDropIn}
	if _, err := s.sshd(t.Context(), []string{testCAKey}); err == nil || !strings.Contains(err.Error(), "putting the old drop-in back failed") {
		t.Errorf("err = %v", err)
	}
}

// TestSSHDStepMakesHostKeys: an image without host keys gets them before
// sshd checks its configuration.
func TestSSHDStepMakesHostKeys(t *testing.T) {
	t.Parallel()
	s, m := newSteps(t)
	m.RemoveAll(agenttest.HostKey)
	if _, err := s.sshd(t.Context(), []string{testCAKey}); err != nil {
		t.Fatal(err)
	}
	if got := m.Ran(); len(got) < 3 || got[0] != "ssh-keygen -A" || got[1] != "sshd -T -f /dev/null" || got[2] != "sshd -t -f "+sshdCandidate {
		t.Errorf("ran %q", got)
	}
	// With keys, none are made.
	m2 := agenttest.New(t)
	s2 := steps{sys: HostSystem{Root: m2.Root, Command: m2.Run, Kill: m2.Kill}, stateDir: t.TempDir()}
	if _, err := s2.sshd(t.Context(), []string{testCAKey}); err != nil || slices.Contains(m2.Ran(), "ssh-keygen -A") {
		t.Errorf("ran %q, %v", m2.Ran(), err)
	}
	// ssh-keygen that fails fails the step, with its output; without
	// ssh-keygen, sshd checks as it is.
	m.RemoveAll(agenttest.HostKey)
	m.Fail("ssh-keygen", errors.New("exit status 1"), "no entropy\n")
	_, err := s.sshd(t.Context(), []string{testCAKey})
	if msg, out := details(err); err == nil || !strings.HasPrefix(msg, "making sshd's host keys failed") || out != "no entropy\n" {
		t.Errorf("err = %v, %q", err, out)
	}
	m.RemoveAll("/usr/sbin/ssh-keygen")
	if _, err := s.sshd(t.Context(), []string{testCAKey}); err != nil {
		t.Error(err)
	}
	// A folder that can't be listed fails the step.
	s.sys = failReadDir{s.sys.(HostSystem)}
	if _, err := s.sshd(t.Context(), []string{testCAKey}); err == nil {
		t.Error("checked keys it couldn't list")
	}
}

type failReadDir struct{ HostSystem }

func (failReadDir) ReadDir(string) ([]os.DirEntry, error) { return nil, errors.New("can't list") }

// failRemove can't remove path.
type failRemove struct {
	System
	path string
}

func (f failRemove) Remove(p string) error {
	if p == f.path {
		return errors.New("can't remove")
	}
	return f.System.Remove(p)
}

type failWrite struct {
	HostSystem
	path string
}

func (f failWrite) WriteFile(p string, data []byte, mode os.FileMode) error {
	if p == f.path {
		return errors.New("can't write")
	}
	return f.HostSystem.WriteFile(p, data, mode)
}

func TestUnlock(t *testing.T) {
	t.Parallel()
	s, m := newSteps(t)
	// No shadow file, and an account without a line, are left.
	m.RemoveAll(shadowFile)
	if err := s.unlock(t.Context(), "ada"); err != nil {
		t.Error(err)
	}
	m.Write(shadowFile, "root:*:1::::::\nbob:$6$hash:1::::::\neve::1::::::\ncal:!$6$hash:1::::::\n")
	// A hash, even one locked with passwd -l, stays.
	for _, login := range []string{"ada", "bob", "cal"} {
		if err := s.unlock(t.Context(), login); err != nil {
			t.Error(err)
		}
	}
	if len(m.Ran()) != 0 {
		t.Errorf("ran %q", m.Ran())
	}
	// An empty password is replaced too.
	if err := s.unlock(t.Context(), "eve"); err != nil || !strings.Contains(m.Read(shadowFile), "eve:*:") {
		t.Errorf("eve: %v %q", err, m.Read(shadowFile))
	}
	for _, locked := range []string{"!", "!!", "!*"} {
		m.Write(shadowFile, "eve:"+locked+":1::::::\n")
		if err := s.unlock(t.Context(), "eve"); err != nil || !strings.Contains(m.Read(shadowFile), "eve:*:") {
			t.Errorf("%s: %v %q", locked, err, m.Read(shadowFile))
		}
	}
	m.Fail("usermod", errors.New("exit status 1"), "")
	m.Write(shadowFile, "eve:!:1::::::\n")
	if err := s.unlock(t.Context(), "eve"); err == nil {
		t.Error("usermod failed quietly")
	}
	// An unreadable shadow file fails the step.
	m.RemoveAll(shadowFile)
	if err := os.Mkdir(m.Path(shadowFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := s.unlock(t.Context(), "eve"); err == nil {
		t.Error("read a folder as /etc/shadow")
	}
}

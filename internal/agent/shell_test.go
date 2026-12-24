package agent

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/agent/agenttest"
	"github.com/josegonzalez/tidepool/internal/directsession"
)

func newLoginShell(t *testing.T) (loginShell, *agenttest.Machine) {
	t.Helper()
	m := agenttest.New(t)
	m.Write("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\nada:x:1000:1000::/home/ada:/bin/zsh\n")
	return loginShell{sys: HostSystem{Root: m.Root, Command: m.Run, Kill: m.Kill}, self: "/opt/tidepool/bin/tidepool"}, m
}

func TestLoginShellEnsure(t *testing.T) {
	t.Parallel()
	l, m := newLoginShell(t)
	m.Write(shellsFile, "/bin/sh\n/bin/bash")
	if err := l.ensure(t.Context(), "ada"); err != nil {
		t.Fatal(err)
	}
	if got := m.Ran(); !slices.Equal(got, []string{"usermod -s " + directsession.ShellPath + " ada"}) {
		t.Errorf("ran %q", got)
	}
	if got := m.Read("/etc/passwd"); !strings.Contains(got, "ada:x:1000:1000::/home/ada:"+directsession.ShellPath) {
		t.Errorf("passwd = %q", got)
	}
	// The account's own shell is kept, and the login shell listed and
	// linked to the agent.
	if got := m.Read(directsession.ShellFile); got != "/bin/zsh\n" {
		t.Errorf("shell file = %q", got)
	}
	if got := m.Read(shellsFile); got != "/bin/sh\n/bin/bash\n"+directsession.ShellPath+"\n" {
		t.Errorf("shells = %q", got)
	}
	if got, _ := os.Readlink(m.Path(directsession.ShellPath)); got != l.self {
		t.Errorf("link = %q", got)
	}
	// Again: nothing changes, and the shell named before stays.
	if err := l.ensure(t.Context(), "ada"); err != nil {
		t.Fatal(err)
	}
	if n := len(m.Ran()); n != 1 {
		t.Errorf("ran %d commands", n)
	}
	if got := m.Read(directsession.ShellFile); got != "/bin/zsh\n" {
		t.Errorf("shell file = %q", got)
	}
	if err := l.ensure(t.Context(), "bob"); !errors.Is(err, errNoAccount) {
		t.Errorf("missing account = %v", err)
	}
}

// TestLoginShellRootFolder makes /etc/tidepool root's, mode 0755, also
// when it was there already, as a tar unpacked with umask 002 leaves it
// 0775, since the login shell reads no shell file in a folder others
// may write.
func TestLoginShellRootFolder(t *testing.T) {
	t.Parallel()
	l, m := newLoginShell(t)
	dir := filepath.Dir(directsession.ShellFile)
	if err := os.MkdirAll(m.Path(dir), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(m.Path(dir), 0o775); err != nil {
		t.Fatal(err)
	}
	if err := l.ensure(t.Context(), "ada"); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(m.Path(dir)); fi.Mode().Perm() != 0o755 {
		t.Errorf("folder mode = %v", fi.Mode())
	}
	if slices.ContainsFunc(m.Ran(), func(c string) bool { return strings.HasPrefix(c, "chown") }) {
		t.Errorf("chowned root's folder: %q", m.Ran())
	}
	// A folder root doesn't own is given to root.
	l.rootUID = uint32(os.Getuid()) + 1 // #nosec G115 -- a uid fits.
	if err := l.prepare(t.Context(), "/bin/sh"); err == nil || !strings.Contains(err.Error(), "chown isn't installed") {
		t.Errorf("no chown: %v", err)
	}
	m.Exec("/usr/bin/chown")
	if err := l.prepare(t.Context(), "/bin/sh"); err != nil || !slices.Contains(m.Ran(), "chown 0:0 "+dir) {
		t.Errorf("chown: %v %q", err, m.Ran())
	}
	m.Fail("chown", errors.New("exit status 1"), "not permitted")
	if err := l.prepare(t.Context(), "/bin/sh"); err == nil || !strings.Contains(err.Error(), "chown failed") {
		t.Errorf("failed chown: %v", err)
	}
}

func TestLoginShellWithoutUsermod(t *testing.T) {
	t.Parallel()
	l, m := newLoginShell(t)
	m.RemoveAll("/usr/sbin/usermod")
	m.RemoveAll("/bin/bash")
	m.Write("/etc/passwd", "ada:x:1000:1000::/home/ada:\n")
	if err := l.ensure(t.Context(), "ada"); err != nil {
		t.Fatal(err)
	}
	if got := m.Read("/etc/passwd"); got != "ada:x:1000:1000::/home/ada:"+directsession.ShellPath+"\n" {
		t.Errorf("passwd = %q", got)
	}
	// An account with no shell gets the default, sh without bash.
	if got := m.Read(directsession.ShellFile); got != "/bin/sh\n" {
		t.Errorf("shell file = %q", got)
	}
	if got := m.Read(shellsFile); got != directsession.ShellPath+"\n" {
		t.Errorf("shells = %q", got)
	}
}

func TestLoginShellFailures(t *testing.T) {
	t.Parallel()
	l, m := newLoginShell(t)
	m.Fail("usermod", errors.New("exit status 1"), "locked")
	if err := l.ensure(t.Context(), "ada"); err == nil || !strings.Contains(err.Error(), "locked") {
		t.Errorf("usermod = %v", err)
	}
	// A shell file naming something unsafe isn't taken.
	m.Write(directsession.ShellFile, "/bin/a b\n")
	if got := l.named(); got != "/bin/bash" {
		t.Errorf("named = %q", got)
	}
	m.Write(directsession.ShellFile, directsession.ShellPath+"\n")
	if got := l.named(); got != "/bin/bash" {
		t.Errorf("named = %q", got)
	}
	// /etc/passwd can't be read.
	m.RemoveAll("/etc/passwd")
	if err := l.ensure(t.Context(), "ada"); err == nil || errors.Is(err, errNoAccount) {
		t.Errorf("no passwd = %v", err)
	}
	// /etc/shells is a folder.
	l2, m2 := newLoginShell(t)
	m2.RemoveAll(shellsFile)
	_ = os.MkdirAll(m2.Path(shellsFile), 0o755)
	if err := l2.ensure(t.Context(), "ada"); err == nil {
		t.Error("listed the shell in a folder")
	}
	// The link's folder is a file.
	l3, m3 := newLoginShell(t)
	m3.RemoveAll("/usr/local/bin")
	m3.Write("/usr/local/bin", "")
	if err := l3.prepare(t.Context(), "/bin/sh"); err == nil {
		t.Error("linked under a file")
	}
	// The shell file's folder is a file.
	l4, m4 := newLoginShell(t)
	m4.RemoveAll("/etc/tidepool")
	m4.Write("/etc/tidepool", "")
	if err := l4.prepare(t.Context(), "/bin/sh"); err == nil {
		t.Error("named the shell under a file")
	}
	// The link can't be made.
	l5, m5 := newLoginShell(t)
	_ = os.MkdirAll(m5.Path(directsession.ShellPath+"/x"), 0o755)
	if err := l5.prepare(t.Context(), "/bin/sh"); err == nil {
		t.Error("linked over a folder")
	}
}

func TestLockPasswd(t *testing.T) {
	t.Parallel()
	m := agenttest.New(t)
	unlock, err := HostSystem{Root: m.Root}.LockPasswd()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(m.Path(passwdLock)); err != nil {
		t.Errorf("no lock file: %v", err)
	}
	unlock()
	if _, err := (HostSystem{Root: filepath.Join(m.Root, "missing")}).LockPasswd(); err == nil {
		t.Error("locked under a missing folder")
	}
}

func TestHostSystemLinks(t *testing.T) {
	t.Parallel()
	m := agenttest.New(t)
	h := HostSystem{Root: m.Root}
	_ = os.MkdirAll(m.Path("/x"), 0o755)
	if err := h.Symlink("/a", "/x/l"); err != nil {
		t.Fatal(err)
	}
	if err := h.Symlink("/a", "/x/l"); err != nil {
		t.Fatal(err)
	}
	if err := h.Symlink("/b", "/x/l"); err != nil {
		t.Fatal(err)
	}
	if got, err := h.Readlink("/x/l"); err != nil || got != "/b" {
		t.Errorf("link = %q %v", got, err)
	}
	if err := h.Symlink("/b", "/missing/l"); err == nil {
		t.Error("linked in a missing folder")
	}
}

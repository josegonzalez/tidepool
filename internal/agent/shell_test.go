package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/sys/unix"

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
	if err := l.ensure(t.Context(), "ada"); err == nil || detail(err) != "usermod failed: exit status 1\nlocked" || strings.Contains(err.Error(), "locked") {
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

// TestPasswdLockHelper isn't a test: lockedElsewhere runs it as another
// process, which says whether the file in TIDEPOOL_TEST_LOCK is locked.
func TestPasswdLockHelper(t *testing.T) {
	path := os.Getenv("TIDEPOOL_TEST_LOCK")
	if path == "" {
		t.Skip("run by other tests")
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0) // #nosec G304 -- a test's file.
	if err != nil {
		t.Fatal(err)
	}
	lk := unix.Flock_t{Type: unix.F_WRLCK, Whence: 0}
	if err := unix.FcntlFlock(f.Fd(), unix.F_GETLK, &lk); err != nil {
		t.Fatal(err)
	}
	fmt.Printf("locked=%v\n", lk.Type != unix.F_UNLCK)
	_ = f.Close()
}

// lockedElsewhere reports whether m's account files are locked for
// another process, as useradd.
func lockedElsewhere(t *testing.T, m *agenttest.Machine) bool {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestPasswdLockHelper$") // #nosec G204 -- the test itself.
	cmd.Env = append(os.Environ(), "TIDEPOOL_TEST_LOCK="+m.Path(passwdLock))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	return strings.Contains(string(out), "locked=true")
}

func TestLockPasswd(t *testing.T) {
	t.Parallel()
	m := agenttest.New(t)
	h := HostSystem{Root: m.Root}
	unlock, err := h.LockPasswd()
	if err != nil {
		t.Fatal(err)
	}
	// Another in this process doesn't get it, which would drop the first
	// one's once it is done.
	over, cancel := context.WithCancel(t.Context())
	cancel()
	if again, err := h.lockPasswd(over); err == nil {
		again()
		t.Error("taken twice in this process")
	}
	if !lockedElsewhere(t, m) {
		t.Error("the account files aren't locked")
	}
	unlock()
	if lockedElsewhere(t, m) {
		t.Error("the account files stay locked")
	}
	// One that fails holds nothing.
	for range 2 {
		if _, err := (HostSystem{Root: filepath.Join(m.Root, "missing")}).LockPasswd(); err == nil {
			t.Error("locked under a missing folder")
		}
	}
}

// TestLockRetry: a lock is tried again until the context ends.
func TestLockRetry(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), subIDLockWait)
		defer cancel()
		again, tries, start := lockRetry(ctx), 1, time.Now()
		for again() {
			tries++
		}
		if waited := time.Since(start); waited != subIDLockWait || tries < 49 {
			t.Errorf("gave up after %v and %d tries", waited, tries)
		}
	})
}

// TestLockSubIDs: the lock is the shadow tools', a file with the
// holder's pid. One a dead process left is taken over, and one a living
// process has, or that names none, is waited for and never removed.
func TestLockSubIDs(t *testing.T) {
	t.Parallel()
	m := agenttest.New(t)
	h := HostSystem{Root: m.Root}
	unlock, err := h.LockSubIDs(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if !lockedElsewhere(t, m) {
		t.Error("the account files aren't locked")
	}
	for _, file := range subIDFiles {
		if got := m.Read(file + ".lock"); got != strconv.Itoa(os.Getpid())+"\x00" {
			t.Errorf("%s.lock = %q", file, got)
		}
	}
	unlock()
	des, err := os.ReadDir(m.Path("/etc"))
	if err != nil {
		t.Fatal(err)
	}
	for _, de := range des {
		if strings.HasPrefix(de.Name(), "subuid") || strings.HasPrefix(de.Name(), "subgid") {
			t.Errorf("unlocking left %s", de.Name())
		}
	}
	if _, err := (HostSystem{Root: filepath.Join(m.Root, "missing")}).LockSubIDs(t.Context()); err == nil {
		t.Error("locked under a missing folder")
	}

	dead := exec.Command("true")
	if err := dead.Run(); err != nil {
		t.Fatal(err)
	}
	never := func() bool { t.Error("waited"); return false }
	path := m.Path("/etc/subuid")
	for _, pid := range []int{dead.Process.Pid, os.Getpid()} {
		m.Write("/etc/subuid.lock", strconv.Itoa(pid)+"\x00")
		unlock, err := lockFile(path, never)
		if err != nil {
			t.Fatalf("lock left by %d = %v", pid, err)
		}
		unlock()
	}
	for _, held := range []string{strconv.Itoa(os.Getppid()) + "\x00", "", "junk", "-1"} {
		m.Write("/etc/subuid.lock", held)
		tries := 0
		if _, err := lockFile(path, func() bool { tries++; return tries < 3 }); err == nil || tries != 3 || m.Read("/etc/subuid.lock") != held {
			t.Errorf("lock %q = %v after %d tries, now %q", held, err, tries, m.Read("/etc/subuid.lock"))
		}
		// It is taken once its holder is done.
		unlock, err := lockFile(path, func() bool { m.RemoveAll("/etc/subuid.lock"); return true })
		if err != nil {
			t.Fatal(err)
		}
		unlock()
	}
	// The second file's lock failing gives back the first's.
	if err := os.Mkdir(m.Path("/etc/subgid."+strconv.Itoa(os.Getpid())), 0o755); err != nil { // #nosec G301 -- a test's folder.
		t.Fatal(err)
	}
	if _, err := h.LockSubIDs(t.Context()); err == nil {
		t.Error("locked without the second file's lock")
	}
	if got := m.Read("/etc/subuid.lock"); got != "" {
		t.Errorf("the first file's lock stays: %q", got)
	}
	// One another process keeps is given up with the context.
	m.Write("/etc/subuid.lock", strconv.Itoa(os.Getppid())+"\x00")
	over, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := h.LockSubIDs(over); err == nil {
		t.Error("locked over another process's lock")
	}
	if lockedElsewhere(t, m) {
		t.Error("giving up left the account files locked")
	}
}

// TestWriteFileKeepsLabel: a file written anew keeps its SELinux label,
// where the test may set one.
func TestWriteFileKeepsLabel(t *testing.T) {
	t.Parallel()
	m := agenttest.New(t)
	m.Write("/etc/subuid", "old\n")
	const label = "system_u:object_r:etc_t:s0"
	if err := unix.Setxattr(m.Path("/etc/subuid"), labelAttr, []byte(label), 0); err != nil {
		t.Skipf("can't set a label: %v", err)
	}
	if err := (HostSystem{Root: m.Root}).WriteFile("/etc/subuid", []byte("new\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 100)
	n, err := unix.Getxattr(m.Path("/etc/subuid"), labelAttr, got)
	if err != nil || string(got[:n]) != label || m.Read("/etc/subuid") != "new\n" {
		t.Errorf("label = %q, %v", got[:max(n, 0)], err)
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

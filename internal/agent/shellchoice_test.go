package agent

import (
	"context"
	"errors"
	"io"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/agent/agenttest"
	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/directsession"
	"github.com/josegonzalez/tidepool/internal/loginshell"
)

// adaWith is ada's account with a chosen login shell.
func adaWith(shell string) gen.AgentAccount {
	a := ada(false)
	a.Shell = &shell
	return a
}

const adaShellFile = directsession.ShellsDir + "/10000"

// newShellSteps are steps whose machine's files the test's user owns, as
// root owns a real machine's, and which remember failed installs.
func newShellSteps(t *testing.T) (steps, *agenttest.Machine) {
	t.Helper()
	s, m := newSteps(t)
	s.rootUID = uint32(os.Getuid()) // #nosec G115 -- a uid fits.
	s.installs = &shellInstalls{}
	return s, m
}

// TestAccountStepShellFound names a chosen shell the image has in the
// account's own file, and takes the file away for the default.
func TestAccountStepShellFound(t *testing.T) {
	t.Parallel()
	s, m := newShellSteps(t)
	m.Exec("/usr/bin/zsh")
	out, err := s.account(t.Context(), adaWith("zsh"))
	if err != nil || !strings.HasSuffix(out, "; login shell zsh (/usr/bin/zsh)") {
		t.Fatalf("account = %q %v", out, err)
	}
	if got := m.Read(adaShellFile); got != "/usr/bin/zsh\n" {
		t.Errorf("shell file = %q", got)
	}
	if fi, err := os.Stat(m.Path(adaShellFile)); err != nil || fi.Mode().Perm() != 0o644 {
		t.Errorf("shell file mode: %v %v", fi, err)
	}
	if fi, err := os.Stat(m.Path(directsession.ShellsDir)); err != nil || fi.Mode().Perm() != 0o755 {
		t.Errorf("shells folder mode: %v %v", fi, err)
	}
	// The earlier path wins: /bin/zsh before /usr/bin/zsh.
	m.Exec("/bin/zsh")
	if out, _ := s.account(t.Context(), adaWith("zsh")); !strings.HasSuffix(out, "(/bin/zsh)") || m.Read(adaShellFile) != "/bin/zsh\n" {
		t.Errorf("again = %q, file %q", out, m.Read(adaShellFile))
	}
	// A file that isn't executable, others may write, or root doesn't
	// own isn't the shell.
	m.Write("/usr/bin/fish", "")
	if out, _ := s.account(t.Context(), adaWith("fish")); !strings.Contains(out, "login shell fish couldn't be installed") {
		t.Errorf("fish = %q", out)
	}
	if err := os.Chmod(m.Path("/bin/zsh"), 0o777); err != nil {
		t.Fatal(err)
	}
	if out, _ := s.account(t.Context(), adaWith("zsh")); !strings.HasSuffix(out, "(/usr/bin/zsh)") {
		t.Errorf("zsh others may write = %q", out)
	}
	other := s
	other.rootUID++
	if p := other.shellAt(mustShell(t, "zsh")); p != "" {
		t.Errorf("a shell root doesn't own = %q", p)
	}
	// Back to the default: the file goes, and nothing is installed.
	out, err = s.account(t.Context(), ada(false))
	if err != nil || !strings.HasSuffix(out, "; login shell /bin/bash (the default)") {
		t.Errorf("default = %q %v", out, err)
	}
	if _, err := os.Stat(m.Path(adaShellFile)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("shell file left: %v", err)
	}
	if got := m.Ran(); slices.ContainsFunc(got, func(c string) bool { return strings.Contains(c, "install") }) {
		t.Errorf("ran %q", got)
	}
}

// TestAccountStepShellInstall installs a missing shell with the
// machine's package manager.
func TestAccountStepShellInstall(t *testing.T) {
	t.Parallel()
	s, m := newShellSteps(t)
	m.Exec("/usr/bin/apt-get")
	m.Exec("/usr/bin/env")
	m.Handle("env", func(_ context.Context, _ io.Writer, args []string) error {
		if slices.Contains(args, "install") && args[len(args)-1] == "fish" {
			m.Exec("/usr/bin/fish")
		}
		return nil
	})
	out, err := s.account(t.Context(), adaWith("fish"))
	if err != nil || !strings.HasSuffix(out, "; login shell fish (/usr/bin/fish), installed with apt-get") {
		t.Fatalf("account = %q %v", out, err)
	}
	if got := m.Read(adaShellFile); got != "/usr/bin/fish\n" {
		t.Errorf("shell file = %q", got)
	}
	ran := m.Ran()
	if !slices.Contains(ran, "env DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=60 install -y --no-install-recommends fish") {
		t.Errorf("ran %q", ran)
	}
}

// dpkgLocked is what dpkg prints when another process holds its lock.
const dpkgLocked = "dpkg: error: dpkg frontend lock was locked by another process with pid 7\n"

// TestAccountStepShellDpkgLock waits for dpkg's lock, which apt's daily
// run or cloud-init may hold at boot, up to dpkgLockWait.
func TestAccountStepShellDpkgLock(t *testing.T) {
	t.Parallel()
	s, m := newShellSteps(t)
	clk := clock.NewFake(time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC))
	s.clock = clk
	m.Exec("/usr/bin/apt-get")
	m.Exec("/usr/bin/env")
	var locked atomic.Int32
	locked.Store(2)
	m.Handle("env", func(_ context.Context, out io.Writer, args []string) error {
		switch {
		case args[1] == "dpkg" && locked.Load() != 0:
			locked.Add(-1)
			_, _ = io.WriteString(out, dpkgLocked)
			return errors.New("exit status 2")
		case slices.Contains(args, "install"):
			m.Exec("/usr/bin/zsh")
		}
		return nil
	})
	// account runs the step while the test moves the clock past each wait.
	account := func() (string, error) {
		type result struct {
			out string
			err error
		}
		done := make(chan result, 1)
		go func() {
			out, err := s.account(t.Context(), adaWith("zsh"))
			done <- result{out, err}
		}()
		for {
			select {
			case r := <-done:
				return r.out, r.err
			case <-time.After(time.Millisecond):
				if clk.Waiters() > 0 {
					clk.Advance(dpkgLockPoll)
				}
			}
		}
	}
	out, err := account()
	if err != nil || !strings.HasSuffix(out, "installed with apt-get") {
		t.Fatalf("account = %q %v", out, err)
	}
	if n := strings.Count(strings.Join(m.Ran(), "\n"), "dpkg --configure -a"); n != 3 {
		t.Errorf("ran dpkg %d times", n)
	}
	// A lock held past the wait fails this run only, with the last
	// attempt's output and how long it waited: the next run tries again.
	m.RemoveAll("/usr/bin/zsh")
	locked.Store(1000)
	out, err = account()
	if err != nil || !strings.Contains(out, "login shell zsh couldn't be installed (installing zsh with apt-get failed: exit status 2); using /bin/bash\n"+
		"waited 60s for dpkg's lock\n"+dpkgLocked) || strings.Count(out, dpkgLocked) != 1 {
		t.Fatalf("held lock = %q %v", out, err)
	}
	if s.mayInstallShell(adaWith("zsh")) {
		t.Error("this run would install again")
	}
	s.installs.startRun("next")
	if !s.mayInstallShell(adaWith("zsh")) {
		t.Error("the next run won't install")
	}
	// A step that ends while it waits stops waiting.
	ctx, cancel := context.WithCancel(t.Context())
	go func() {
		if err := clk.BlockUntil(t.Context(), 1); err == nil {
			cancel()
		}
	}()
	if _, err := s.account(ctx, adaWith("zsh")); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled while waiting = %v", err)
	}
	cancel()
}

// TestAccountStepShellFallback keeps the default when the shell can't
// be installed, never failing the step, and tries again only an install
// that may pass.
func TestAccountStepShellFallback(t *testing.T) {
	t.Parallel()
	s, m := newShellSteps(t)
	m.Write(adaShellFile, "/bin/zsh\n")
	// No package manager: remembered.
	out, err := s.account(t.Context(), adaWith("zsh"))
	if err != nil || !strings.HasSuffix(out, "; login shell zsh couldn't be installed (the agent found no package manager it knows "+
		"(apk, apt-get, dnf, microdnf, yum or zypper)); using /bin/bash") {
		t.Fatalf("account = %q %v", out, err)
	}
	if _, err := os.Stat(m.Path(adaShellFile)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("shell file left: %v", err)
	}
	if s.mayInstallShell(adaWith("zsh")) {
		t.Error("would install a shell with no package manager again")
	}
	// A package manager that fails: its output follows, and only the next
	// run tries again.
	m.Exec("/sbin/apk")
	m.Fail("apk", errors.New("exit status 1"), "ERROR: unable to select packages\n")
	out, err = s.account(t.Context(), adaWith("fish"))
	if err != nil || !strings.Contains(out, "login shell fish couldn't be installed (installing fish with apk failed: exit status 1); using /bin/bash\n"+
		"ERROR: unable to select packages") {
		t.Fatalf("failed install = %q %v", out, err)
	}
	before := len(m.Ran())
	if out, _ := s.account(t.Context(), adaWith("fish")); !strings.Contains(out, "installing fish with apk failed") {
		t.Errorf("again = %q", out)
	}
	if got := m.Ran()[before:]; slices.ContainsFunc(got, func(c string) bool { return strings.HasPrefix(c, "apk") }) {
		t.Errorf("tried again in the run: %q", got)
	}
	s.installs.startRun("run 2")
	s.installs.startRun("run 2")
	before = len(m.Ran())
	// What the package manager printed is told apart from the agent's own
	// words.
	if said, _ := s.accountStep(t.Context(), adaWith("fish")); !strings.Contains(said.own, "installing fish with apk failed") ||
		strings.Contains(said.own, "unable to select") || !strings.Contains(said.printed, "ERROR: unable to select packages") {
		t.Errorf("next run = %+v", said)
	}
	if got := m.Ran()[before:]; !slices.ContainsFunc(got, func(c string) bool { return strings.HasPrefix(c, "apk") }) {
		t.Errorf("didn't try again in the next run: %q", got)
	}
	s.installs.startRun("run 3")
	// One that installs nothing: remembered, so the next run doesn't wait
	// on it.
	m.Fail("apk", nil, "")
	if out, _ := s.account(t.Context(), adaWith("fish")); !strings.Contains(out, "apk installed fish but there is still no fish") {
		t.Errorf("nothing installed = %q", out)
	}
	before = len(m.Ran())
	if out, _ := s.account(t.Context(), adaWith("fish")); !strings.Contains(out, "still no fish") {
		t.Errorf("remembered = %q", out)
	}
	if got := m.Ran()[before:]; slices.ContainsFunc(got, func(c string) bool { return strings.HasPrefix(c, "apk") }) {
		t.Errorf("tried again: %q", got)
	}
	// Without the agent's memory, every run tries again.
	s.installs = nil
	m.RemoveAll("/bin/bash")
	for range 2 {
		if out, _ := s.account(t.Context(), adaWith("bash")); !strings.Contains(out, "apk installed bash but there is still no bash); using /bin/bash") {
			t.Errorf("bash = %q", out)
		}
	}
	// A name the agent doesn't know.
	if out, _ := s.account(t.Context(), adaWith("/bin/evil")); !strings.HasSuffix(out, `; login shell "/bin/evil" isn't one the agent knows; using /bin/bash`) {
		t.Errorf("unknown = %q", out)
	}
}

// TestAccountStepShellCancelled fails the step when it is cancelled
// while installing, and remembers nothing.
func TestAccountStepShellCancelled(t *testing.T) {
	t.Parallel()
	s, m := newShellSteps(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	m.Exec("/sbin/apk")
	m.Handle("apk", func(context.Context, io.Writer, []string) error {
		cancel()
		return context.Canceled
	})
	if _, err := s.account(ctx, adaWith("zsh")); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled = %v", err)
	}
	if why := s.installs.failure("zsh"); why != "" {
		t.Errorf("remembered %q", why)
	}
}

// TestAccountStepShellFiles makes the shells folder root's, mode 0755,
// and fails the step when the account's file can't be written or
// removed.
func TestAccountStepShellFiles(t *testing.T) {
	t.Parallel()
	s, m := newShellSteps(t)
	m.Exec("/bin/zsh")
	// A folder others may write is made root's only.
	if err := os.MkdirAll(m.Path(directsession.ShellsDir), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(m.Path(directsession.ShellsDir), 0o777); err != nil {
		t.Fatal(err)
	}
	if _, err := s.account(t.Context(), adaWith("zsh")); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(m.Path(directsession.ShellsDir)); fi.Mode().Perm() != 0o755 {
		t.Errorf("shells folder mode = %v", fi.Mode())
	}
	// One root doesn't own is given to root.
	other := s
	other.rootUID++
	if err := other.shellsDir(t.Context()); err == nil || !strings.Contains(err.Error(), "chown isn't installed") {
		t.Errorf("no chown: %v", err)
	}
	m.Exec("/bin/chown")
	if err := other.shellsDir(t.Context()); err != nil || !slices.Contains(m.Ran(), "chown 0:0 "+directsession.ShellsDir) {
		t.Errorf("chown: %v %q", err, m.Ran())
	}
	m.Fail("chown", errors.New("exit status 1"), "")
	if err := other.shellsDir(t.Context()); err == nil {
		t.Error("a failed chown passed")
	}
	// The folder is a file.
	m.RemoveAll(directsession.ShellsDir)
	m.Write(directsession.ShellsDir, "")
	if _, err := s.account(t.Context(), adaWith("zsh")); err == nil || !strings.Contains(err.Error(), "naming the account's own shell") {
		t.Errorf("folder is a file: %v", err)
	}
	if err := s.shellsDir(t.Context()); err == nil {
		t.Error("a file is the folder")
	}
	// The file is a folder with something in it.
	m.RemoveAll(directsession.ShellsDir)
	m.Write(adaShellFile+"/x", "")
	if _, err := s.account(t.Context(), ada(false)); err == nil {
		t.Error("removed a folder")
	}
	if _, err := s.account(t.Context(), adaWith("zsh")); err == nil {
		t.Error("wrote over a folder")
	}
}

// TestAccountStepShellTimeout gives the account step the install's time
// only when it may install the shell.
func TestAccountStepShellTimeout(t *testing.T) {
	t.Parallel()
	s, m := newShellSteps(t)
	b := &booter{steps: s}
	timeout := func(a gen.AgentAccount) time.Duration {
		_, d := b.stepFunc(gen.Account, gen.AgentBootstrap{Account: a})
		return d
	}
	for _, a := range []gen.AgentAccount{ada(false), adaWith(""), adaWith("tcsh")} {
		if d := timeout(a); d != stepTimeout {
			t.Errorf("%v = %v", a.Shell, d)
		}
	}
	if d := timeout(adaWith("zsh")); d != stepTimeout+shellInstallTimeout {
		t.Errorf("zsh missing = %v", d)
	}
	s.installs.fail("zsh", "no package manager", true)
	if d := timeout(adaWith("zsh")); d != stepTimeout {
		t.Errorf("zsh failed for good = %v", d)
	}
	m.Exec("/usr/bin/fish")
	if d := timeout(adaWith("fish")); d != stepTimeout {
		t.Errorf("fish there = %v", d)
	}
}

// mustShell is the catalog's shell.
func mustShell(t *testing.T, name string) loginshell.Shell {
	t.Helper()
	sh, ok := loginshell.Lookup(name)
	if !ok {
		t.Fatalf("no shell %s", name)
	}
	return sh
}

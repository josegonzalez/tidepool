package agent

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/josegonzalez/tidepool/internal/directsession"
)

// Tidepool's login shell (§7.9.2, §7.12): every account the agent makes
// logs in with it, so a direct login's forced command runs the recorder
// before anything of the user's, and every other login runs the
// account's own shell, which the agent keeps in directsession.ShellFile.

// shellsFile lists the login shells the system allows.
const shellsFile = "/etc/shells"

// errNoAccount means the account doesn't exist yet.
var errNoAccount = errors.New("the account doesn't exist yet")

// loginShell sets up Tidepool's login shell on sys, for the agent binary
// self.
type loginShell struct {
	sys  System
	self string
	// rootUID is root's uid, for tests (ownedByRoot).
	rootUID uint32
}

// ownedByRoot reports whether root owns the file: rootUID, or, when it
// is 0, the agent's own uid, which is root's on a server and a test's
// user in tests.
func ownedByRoot(info fs.FileInfo, rootUID uint32) bool {
	if rootUID == 0 {
		rootUID = uint32(os.Geteuid()) // #nosec G115 -- a uid fits.
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid == rootUID
}

// rootFolder makes the folder dir, root's with mode 0755, and makes it so
// when it was there already, as one a tar unpacked with umask 002 left
// 0775: Tidepool's login shell reads only files in a folder nobody but
// root may write.
func rootFolder(ctx context.Context, sys System, rootUID uint32, dir string) error {
	if err := sys.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	info, err := sys.Stat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("%s isn't a folder", dir)
	}
	if !ownedByRoot(info, rootUID) {
		p, err := sys.LookPath("chown")
		if err != nil {
			return fmt.Errorf("chown isn't installed: %w", err)
		}
		out := newTail(maxStepOutput)
		if err := sys.Run(ctx, out, p, "0:0", dir); err != nil {
			return &outputError{err: fmt.Errorf("chown failed: %w", err), output: out.String()}
		}
	}
	if info.Mode().Perm() != 0o755 {
		return sys.Chmod(dir, 0o755)
	}
	return nil
}

// defaultShell is the shell an account gets: bash when the image has it,
// sh otherwise.
func (l loginShell) defaultShell() string {
	if _, err := l.sys.Stat("/bin/bash"); err == nil {
		return "/bin/bash"
	}
	return "/bin/sh"
}

// prepare links the login shell to the agent binary, lists it in
// /etc/shells, and names the account's own shell in a folder only root
// may write, before any account logs in with it.
func (l loginShell) prepare(ctx context.Context, own string) error {
	if err := l.sys.MkdirAll(filepath.Dir(directsession.ShellPath), 0o755); err != nil {
		return err
	}
	if err := l.sys.Symlink(l.self, directsession.ShellPath); err != nil {
		return err
	}
	shells, err := l.sys.ReadFile(shellsFile)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	listed := false
	for line := range strings.Lines(string(shells)) {
		if strings.TrimSpace(line) == directsession.ShellPath {
			listed = true
		}
	}
	if !listed {
		if len(shells) > 0 && !strings.HasSuffix(string(shells), "\n") {
			shells = append(shells, '\n')
		}
		if err := l.sys.WriteFile(shellsFile, append(shells, directsession.ShellPath+"\n"...), 0o644); err != nil {
			return err
		}
	}
	if err := rootFolder(ctx, l.sys, l.rootUID, filepath.Dir(directsession.ShellFile)); err != nil {
		return err
	}
	want := own + "\n"
	if old, err := l.sys.ReadFile(directsession.ShellFile); err == nil && string(old) == want {
		return nil
	}
	return l.sys.WriteFile(directsession.ShellFile, []byte(want), 0o644)
}

// ensure makes the login shell login's: the account's shell so far is
// kept as its own, unless it is already the login shell, when the one
// named before stays. It fails with errNoAccount for an account that
// doesn't exist yet.
func (l loginShell) ensure(ctx context.Context, login string) error {
	passwd, err := l.sys.ReadFile(passwdFile)
	if err != nil {
		return err
	}
	lines := strings.Split(string(passwd), "\n")
	at := -1
	var cur string
	for i, line := range lines {
		f := strings.Split(line, ":")
		if len(f) == 7 && f[0] == login {
			at, cur = i, f[6]
			break
		}
	}
	if at < 0 {
		return errNoAccount
	}
	own := cur
	if own == directsession.ShellPath || !strings.HasPrefix(own, "/") || directsession.IsShell(own) {
		own = l.named()
	}
	if err := l.prepare(ctx, own); err != nil {
		return err
	}
	if cur == directsession.ShellPath {
		return nil
	}
	if p, err := l.sys.LookPath("usermod"); err == nil {
		out := newTail(maxStepOutput)
		if err := l.sys.Run(ctx, out, p, "-s", directsession.ShellPath, login); err != nil {
			return &outputError{err: fmt.Errorf("usermod failed: %w", err), output: out.String()}
		}
		return nil
	}
	// Without usermod, the agent edits /etc/passwd itself under the lock
	// the account tools take, reading it again once it holds it.
	unlock, err := l.sys.LockPasswd()
	if err != nil {
		return err
	}
	defer unlock()
	if passwd, err = l.sys.ReadFile(passwdFile); err != nil {
		return err
	}
	lines = strings.Split(string(passwd), "\n")
	for i, line := range lines {
		if f := strings.Split(line, ":"); len(f) == 7 && f[0] == login {
			f[6] = directsession.ShellPath
			lines[i] = strings.Join(f, ":")
			return l.sys.WriteFile(passwdFile, []byte(strings.Join(lines, "\n")), 0o644)
		}
	}
	return errNoAccount
}

// set reports whether login's shell is Tidepool's.
func (l loginShell) set(login string) bool {
	shell, _ := l.current(login)
	return shell == directsession.ShellPath
}

// current is login's shell, and false when there is no such account or it
// can't be told.
func (l loginShell) current(login string) (string, bool) {
	passwd, err := l.sys.ReadFile(passwdFile)
	if err != nil {
		return "", false
	}
	for line := range strings.Lines(string(passwd)) {
		if f := strings.Split(strings.TrimSuffix(line, "\n"), ":"); len(f) == 7 && f[0] == login {
			return f[6], true
		}
	}
	return "", false
}

// named is the account's own shell as the agent named it before, or the
// default.
func (l loginShell) named() string {
	if b, err := l.sys.ReadFile(directsession.ShellFile); err == nil {
		s := strings.TrimSpace(string(b))
		if strings.HasPrefix(s, "/") && !directsession.IsShell(s) && !strings.ContainsAny(s, " \t\n") {
			return s
		}
	}
	return l.defaultShell()
}

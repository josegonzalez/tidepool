package directsession

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// Tidepool's login shell (§7.9.2, §7.12). sshd runs a key's forced
// command through the account's login shell, and a shell such as bash or
// zsh reads files of the user's own first (~/.bashrc, which Debian's bash
// reads for sshd, or ~/.zshenv), where one line could skip the recorder
// or change the PATH it runs with. So every Tidepool account's login
// shell is Tidepool's, which reads no file of the user's: it runs the
// recorder in its own process for the forced command the agent writes,
// and hands every other login (the gateway's, which the gateway records,
// su, cron) to the account's own shell, with the account's secret
// variables (env.go) and nothing else changed. The forced command
// comes from the agent's root-owned keys file and the user can't change
// it, nor what sshd passes the shell for it, so the choice rests on
// nothing the user controls.
const (
	// ShellName is the login shell's name, and ShellPath where the agent
	// links it to its binary.
	ShellName = "tidepool-shell"
	ShellPath = "/usr/local/bin/" + ShellName
	// ShellFile names the server's default shell, which the login shell
	// and the recorder run for an account without a file in ShellsDir.
	ShellFile = "/etc/tidepool/shell"
	// ShellsDir holds the shell each account's owner chose (§7.9.2), a
	// file named by the account's uid, which the kernel gives the login
	// shell, so nothing the user controls picks the file.
	ShellsDir = "/etc/tidepool/shells"
	// recordCommand is the recorder's command.
	recordCommand = "session-record"
)

// RecorderCommand is the forced command of a key for direct access: the
// agent binary self running the recorder.
func RecorderCommand(self string) string { return self + " " + recordCommand }

// IsRecorderCommand reports whether a login shell's -c command is the
// forced command the agent writes (RecorderCommand), by any absolute
// path, so a binary moved by an upgrade still records.
func IsRecorderCommand(command string) bool {
	f := strings.Fields(command)
	return len(f) == 2 && path.IsAbs(f[0]) && f[1] == recordCommand && command == f[0]+" "+f[1]
}

// AccountShellFile is the file in dir that names the shell of the
// account with the uid.
func AccountShellFile(dir string, uid int) string {
	return filepath.Join(dir, strconv.Itoa(uid))
}

// IsShell reports whether the binary was run as Tidepool's login shell:
// its name, with the dash sshd puts before a login shell's.
func IsShell(argv0 string) bool {
	return strings.TrimPrefix(filepath.Base(argv0), "-") == ShellName
}

// ErrShellFile means a shell file can't be trusted or doesn't name a
// shell.
var ErrShellFile = errors.New("directsession: the account's shell file isn't one root keeps, or names no shell")

// ReadShellFile reads the account's shell from a file only root may
// change: owned by root and written by no one else, in a folder that is
// the same. Tidepool's own shell is refused.
func ReadShellFile(file string) (string, error) {
	f, err := os.Open(file) //nolint:gosec // G304: the agent's own file, checked below
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !rootOnly(info) || !info.Mode().IsRegular() || info.Size() > 4096 {
		return "", ErrShellFile
	}
	// Its folder too, or another user could put a file of their own in
	// its place.
	if dir, err := os.Stat(filepath.Dir(file)); err != nil || !rootOnly(dir) || !dir.IsDir() {
		return "", ErrShellFile
	}
	return parseShellFile(f)
}

// rootOnly reports whether root owns the file and nobody else may write
// it.
func rootOnly(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid == 0 && info.Mode().Perm()&0o022 == 0
}

// parseShellFile reads a shell file's first line: an absolute path that
// isn't Tidepool's shell.
func parseShellFile(f *os.File) (string, error) {
	line, _, err := bufio.NewReader(f).ReadLine()
	if err != nil {
		return "", err
	}
	s := string(bytes.TrimSpace(line))
	if !path.IsAbs(s) || strings.ContainsAny(s, " \t") || IsShell(s) {
		return "", ErrShellFile
	}
	return s, nil
}

// ShellOptions configures Shell.
type ShellOptions struct {
	// Args are the login shell's arguments, its name first.
	Args []string
	// Wrap runs the recorder, with Wrap's options.
	Wrap WrapOptions
	// Exec runs the account's shell in the shell's place; syscall.Exec
	// when nil.
	Exec func(argv0 string, argv, env []string) error
}

// Shell runs as an account's login shell: the recorder for the forced
// command of a direct login, the account's own shell for everything
// else. It returns an exit status when it doesn't exec.
func Shell(ctx context.Context, o ShellOptions) int {
	if len(o.Args) == 3 && o.Args[1] == "-c" && IsRecorderCommand(o.Args[2]) {
		return Wrap(ctx, o.Wrap)
	}
	w := &wrapper{o: o.Wrap}
	if w.o.Environ == nil {
		w.o.Environ = os.Environ()
	}
	if w.o.Stderr == nil {
		w.o.Stderr = os.Stderr
	}
	sh := w.accountShell()
	name := path.Base(sh)
	if len(o.Args) > 0 && strings.HasPrefix(o.Args[0], "-") {
		name = "-" + name
	}
	argv := append([]string{name}, tail(o.Args)...)
	env := w.o.secretEnv(append(without(w.o.Environ, "SHELL"), "SHELL="+sh))
	run := o.Exec
	if run == nil {
		run = syscall.Exec
	}
	p, refused := w.enterLogin(ctx, o.Args, env)
	if refused != "" {
		return w.fail(refused)
	}
	if p != nil {
		defer w.endAgent(ctx)
		return w.supervise(ctx, p)
	}
	err := run(sh, argv, env)
	return w.fail(fmt.Sprintf("the account's shell %s couldn't start: %v", sh, err))
}

// tail is args without its first.
func tail(args []string) []string {
	if len(args) == 0 {
		return nil
	}
	return args[1:]
}

// sftpSubsystem is the program sshd's configuration names for its sftp
// subsystem: the first `Subsystem sftp` of the file and the files it
// includes, "" when there is none.
func sftpSubsystem(config string) string {
	return subsystemIn(config, 0)
}

func subsystemIn(file string, depth int) string {
	if depth > 4 {
		return ""
	}
	b, err := os.ReadFile(file) //nolint:gosec // G304: sshd's configuration
	if err != nil {
		return ""
	}
	for line := range strings.Lines(string(b)) {
		f := strings.Fields(line)
		if len(f) == 0 || strings.HasPrefix(f[0], "#") {
			continue
		}
		switch strings.ToLower(f[0]) {
		case "match":
			// What follows applies only to some connections.
			return ""
		case "include":
			for _, pat := range f[1:] {
				if !filepath.IsAbs(pat) {
					pat = filepath.Join("/etc/ssh", pat)
				}
				matches, _ := filepath.Glob(pat)
				for _, m := range matches {
					if s := subsystemIn(m, depth+1); s != "" {
						return s
					}
				}
			}
		case "subsystem":
			if len(f) >= 3 && f[1] == "sftp" {
				return f[2]
			}
		}
	}
	return ""
}

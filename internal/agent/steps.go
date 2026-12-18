package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// What the bootstrap writes on the server (§7.4.1, §7.11.3). sshd trusts
// Tidepool's SSH CA for the accounts that have a principals file, each
// holding the one principal that logs in as that account.
const (
	SSHCAFile        = "/etc/ssh/tidepool_user_ca.pub"
	PrincipalsDir    = "/etc/ssh/tidepool_principals"
	SSHDConfig       = "/etc/ssh/sshd_config"
	SSHDDropIn       = "/etc/ssh/sshd_config.d/10-tidepool.conf"
	SudoersFile      = "/etc/sudoers.d/tidepool"
	passwdFile       = "/etc/passwd"
	groupFile        = "/etc/group"
	shadowFile       = "/etc/shadow"
	setupScriptName  = "setup-script"
	setupScriptDone  = "setup-script.done"
	maxStepOutput    = 4 << 10
	sshdBlockBegin   = "# BEGIN tidepool: managed by the Tidepool agent"
	sshdBlockEnd     = "# END tidepool"
	sudoersLineSufix = " ALL=(ALL) NOPASSWD:ALL"
)

// SSHDDirectives are the sshd settings the bootstrap adds.
const SSHDDirectives = "TrustedUserCAKeys " + SSHCAFile + "\nAuthorizedPrincipalsFile " + PrincipalsDir + "/%u\n"

var (
	// includeRE finds sshd_config's include of its drop-in folder.
	includeRE = regexp.MustCompile(`(?mi)^[ \t]*Include[ \t]+/etc/ssh/sshd_config\.d/\*\.conf[ \t]*$`)
	// loginRE is a login the agent makes, as vms.Login decides it: it
	// names files and is passed to commands, so the agent checks it too.
	loginRE = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
)

// steps runs the bootstrap steps on sys.
type steps struct {
	sys      System
	stateDir string
}

// caKeysFile is the TrustedUserCAKeys file of the SSH CA's keys, one per
// line, after checking each.
func caKeysFile(caKeys []string) ([]byte, error) {
	if len(caKeys) == 0 {
		return nil, errors.New("the control server named no SSH CA key")
	}
	var b strings.Builder
	for _, k := range caKeys {
		k = strings.TrimSpace(k)
		if _, _, _, rest, err := ssh.ParseAuthorizedKey([]byte(k)); err != nil || len(rest) != 0 {
			if err == nil {
				err = errors.New("it holds more than one line")
			}
			return nil, fmt.Errorf("the SSH CA's key isn't valid: %w", err)
		}
		b.WriteString(k + "\n")
	}
	return []byte(b.String()), nil
}

// syncSSHCA writes the SSH CA's keys sshd trusts, as a rotation changes
// them (§8.7.4), when the sshd step made the file and it holds others.
// sshd reads the file at each login, so it needs no reload. It reports
// whether it wrote the file.
func (s steps) syncSSHCA(caKeys []string) (bool, error) {
	data, err := caKeysFile(caKeys)
	if err != nil {
		return false, err
	}
	old, err := s.sys.ReadFile(SSHCAFile)
	if errors.Is(err, fs.ErrNotExist) {
		// sshd doesn't trust the CA yet; the sshd step writes the keys.
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if bytes.Equal(old, data) {
		return false, nil
	}
	return true, s.sys.WriteFile(SSHCAFile, data, 0o644)
}

// sshd makes sshd trust the SSH CA (§7.11.3): the CA's keys, the
// principals folder, the two settings in a drop-in, or at the top of
// sshd_config when it includes none, and a reload. The settings are
// checked with sshd -t on a candidate sshd_config before any of them is
// put in place, after making host keys when the image has none, so
// sshd can start. sshd_config and the drop-in keep their modes. A
// machine without sshd gets the files only.
func (s steps) sshd(ctx context.Context, caKeys []string) (string, error) {
	data, err := caKeysFile(caKeys)
	if err != nil {
		return "", err
	}
	if err := s.sys.MkdirAll(PrincipalsDir, 0o755); err != nil {
		return "", err
	}
	if err := s.sys.WriteFile(SSHCAFile, data, 0o644); err != nil {
		return "", err
	}
	orig, err := s.sys.ReadFile(SSHDConfig)
	if errors.Is(err, fs.ErrNotExist) {
		return "sshd isn't installed; wrote the SSH CA's key only", nil
	}
	if err != nil {
		return "", err
	}
	mode := s.modeOf(SSHDConfig, 0o644)
	block := []byte(sshdBlockBegin + "\n" + SSHDDirectives + sshdBlockEnd + "\n")
	where, conf := SSHDDropIn, withoutBlock(orig)
	dropIn := includeRE.Match(orig)
	if !dropIn {
		// sshd takes a setting's first value, so the block goes first,
		// before any Match.
		where, conf = SSHDConfig, append(append([]byte{}, block...), conf...)
	}
	if sshd, err := s.sys.LookPath("sshd"); err == nil {
		// The candidate is sshd_config with the settings at its top, as
		// the drop-in, which its include reads first, puts them.
		if err := s.checkSSHD(ctx, sshd, append(append([]byte{}, block...), withoutBlock(orig)...), mode); err != nil {
			return "", err
		}
	}
	// undo puts back what the step changed.
	var undo []func() error
	if dropIn {
		if err := s.sys.MkdirAll(filepath.Dir(SSHDDropIn), 0o755); err != nil {
			return "", err
		}
		old, oerr := s.sys.ReadFile(SSHDDropIn)
		oldMode := s.modeOf(SSHDDropIn, 0o644)
		changed, err := s.writeIfChanged(SSHDDropIn, []byte(SSHDDirectives), oldMode)
		if err != nil {
			return "", err
		}
		switch {
		case changed && oerr == nil:
			undo = append(undo, func() error { return s.sys.WriteFile(SSHDDropIn, old, oldMode) })
		case changed:
			undo = append(undo, func() error { return s.sys.Remove(SSHDDropIn) })
		}
	}
	if _, err := s.writeIfChanged(SSHDConfig, conf, mode); err != nil {
		if uerr := undoAll(undo); uerr != nil {
			return "", fmt.Errorf("%w; putting the old drop-in back failed: %w", err, uerr)
		}
		return "", err
	}
	return "sshd trusts the SSH CA (" + where + "); " + s.reloadSSHD(ctx), nil
}

// sshdCandidate is where the sshd step writes the configuration it
// checks.
const sshdCandidate = "/etc/ssh/.sshd_config.tidepool"

// checkSSHD has sshd check the candidate configuration conf, written
// beside sshd_config and removed after, once the machine has host keys.
func (s steps) checkSSHD(ctx context.Context, sshd string, conf []byte, mode fs.FileMode) error {
	out := newTail(maxStepOutput)
	if err := s.hostKeys(ctx, out); err != nil {
		return &outputError{err: fmt.Errorf("making sshd's host keys failed: %w", err), output: out.String()}
	}
	if err := s.sys.WriteFile(sshdCandidate, conf, mode); err != nil {
		return err
	}
	err := s.sys.Run(ctx, out, sshd, "-t", "-f", sshdCandidate)
	if rerr := s.sys.Remove(sshdCandidate); err == nil && rerr != nil {
		return rerr
	}
	if err != nil {
		return &outputError{err: fmt.Errorf("sshd refuses the new configuration, so it wasn't put in place: %w", err),
			output: out.String()}
	}
	return nil
}

// hostKeys makes sshd's host keys with ssh-keygen -A when there are none,
// as on an image whose first boot makes them later: sshd -t fails
// without them.
func (s steps) hostKeys(ctx context.Context, out io.Writer) error {
	entries, err := s.sys.ReadDir(filepath.Dir(SSHDConfig))
	if err != nil {
		return err
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "ssh_host_") && strings.HasSuffix(e.Name(), "_key") {
			return nil
		}
	}
	keygen, err := s.sys.LookPath("ssh-keygen")
	if err != nil {
		return nil
	}
	return s.sys.Run(ctx, out, keygen, "-A")
}

// modeOf is the file's mode, or def when it can't be read.
func (s steps) modeOf(path string, def fs.FileMode) fs.FileMode {
	if fi, err := s.sys.Stat(path); err == nil {
		return fi.Mode().Perm()
	}
	return def
}

// undoAll runs the undos, last first.
func undoAll(undo []func() error) error {
	var errs []error
	for i := len(undo) - 1; i >= 0; i-- {
		errs = append(errs, undo[i]())
	}
	return errors.Join(errs...)
}

// withoutBlock removes the agent's block from sshd_config.
func withoutBlock(conf []byte) []byte {
	start := bytes.Index(conf, []byte(sshdBlockBegin+"\n"))
	if start < 0 {
		return conf
	}
	end := bytes.Index(conf[start:], []byte(sshdBlockEnd+"\n"))
	if end < 0 {
		return conf
	}
	return append(append([]byte{}, conf[:start]...), conf[start+end+len(sshdBlockEnd)+1:]...)
}

// writeIfChanged writes the file when it doesn't already hold data, and
// reports whether it did.
func (s steps) writeIfChanged(path string, data []byte, mode fs.FileMode) (bool, error) {
	if old, err := s.sys.ReadFile(path); err == nil && bytes.Equal(old, data) {
		return false, nil
	}
	return true, s.sys.WriteFile(path, data, mode)
}

// reloadSSHD has a running sshd read its configuration again: through
// systemd, or with a SIGHUP to the pid in its pid file. It says what it
// did.
func (s steps) reloadSSHD(ctx context.Context) string {
	if systemctl, err := s.sys.LookPath("systemctl"); err == nil {
		reloaded := false
		for _, unit := range []string{"ssh.service", "sshd.service"} {
			if s.sys.Run(ctx, io.Discard, systemctl, "try-reload-or-restart", unit) == nil {
				reloaded = true
			}
		}
		if reloaded {
			return "reloaded sshd"
		}
	}
	for _, f := range []string{"/run/sshd.pid", "/var/run/sshd.pid"} {
		b, err := s.sys.ReadFile(f)
		if err != nil {
			continue
		}
		pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
		if err != nil || pid <= 1 {
			continue
		}
		if s.sys.Signal(pid, syscall.SIGHUP) == nil {
			return "reloaded sshd"
		}
	}
	return "sshd isn't running; it reads the settings when it starts"
}

// setupScript runs the template's setup script as root (§7.20.2), once
// per server: a file in the state folder records that it ran. The
// script is written to the state folder, private to the agent, with mode
// 0700 and removed after it runs; its output's end is the step's detail.
func (s steps) setupScript(ctx context.Context, script string) (string, error) {
	done := filepath.Join(s.stateDir, setupScriptDone)
	if _, err := os.Stat(done); err == nil {
		return "the setup script already ran on this server", nil
	}
	if err := os.MkdirAll(s.stateDir, 0o700); err != nil {
		return "", err
	}
	path := filepath.Join(s.stateDir, setupScriptName)
	_ = os.Remove(path)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o700) // #nosec G302 G304 -- the agent's own script, private to it.
	if err != nil {
		return "", err
	}
	_, err = f.WriteString(script)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	defer func() { _ = os.Remove(path) }()
	if err != nil {
		return "", err
	}
	out := newTail(maxStepOutput)
	if err := s.sys.Run(ctx, out, "/bin/sh", path); err != nil {
		if ctx.Err() != nil {
			err = fmt.Errorf("it ran out of time: %w", ctx.Err())
		}
		return "", &outputError{err: fmt.Errorf("the setup script failed: %w", err), output: out.String()}
	}
	if err := os.WriteFile(done, nil, 0o600); err != nil {
		return "", err
	}
	if o := out.String(); o != "" {
		return o, nil
	}
	return "the setup script ran", nil
}

// outputError is a failure with the output that explains it, which goes
// to the progress log but not to the server's error.
type outputError struct {
	err    error
	output string
}

func (e *outputError) Error() string { return e.err.Error() }
func (e *outputError) Unwrap() error { return e.err }

// detail is an error as the progress log shows it: with its output.
func detail(err error) string {
	msg, output := details(err)
	if output != "" {
		return msg + "\n" + output
	}
	return msg
}

// details is an error's message and the output that explains it.
func details(err error) (msg, output string) {
	if oe, ok := errors.AsType[*outputError](err); ok {
		return oe.err.Error(), oe.output
	}
	return err.Error(), ""
}

// account makes the owner's account (§7.9.2) with the uid and gid the
// control server assigned, a group of its name, a home and a shell, its
// principals file, and its sudoers line when it gets sudo. An account or
// group of that name with other ids, or ids another name holds, fails
// the step rather than share files with it.
func (s steps) account(ctx context.Context, a gen.AgentAccount) (string, error) {
	if !loginRE.MatchString(a.Login) || a.Uid <= 0 || a.Gid <= 0 || strings.ContainsAny(a.Principal, "\n\r") {
		return "", fmt.Errorf("the account %q isn't one the agent makes", a.Login)
	}
	groups, err := s.readIDs(groupFile)
	if err != nil {
		return "", err
	}
	users, err := s.readIDs(passwdFile)
	if err != nil {
		return "", err
	}
	made := "exists"
	if err := checkIDs("group", groups, a.Login, a.Gid); err != nil {
		return "", err
	}
	if _, ok := groups.byName[a.Login]; !ok {
		if err := s.addGroup(ctx, a); err != nil {
			return "", err
		}
	}
	if err := checkIDs("account", users, a.Login, a.Uid); err != nil {
		return "", err
	}
	if _, ok := users.byName[a.Login]; !ok {
		if err := s.addUser(ctx, a); err != nil {
			return "", err
		}
		made = "made"
	}
	if err := s.unlock(ctx, a.Login); err != nil {
		return "", err
	}
	if err := s.sys.MkdirAll(PrincipalsDir, 0o755); err != nil {
		return "", err
	}
	if _, err := s.writeIfChanged(PrincipalsDir+"/"+a.Login, []byte(a.Principal+"\n"), 0o644); err != nil {
		return "", err
	}
	sudo, err := s.sudoers(ctx, a.Login, a.Sudo)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("account %s (uid %d, gid %d) %s; %s", a.Login, a.Uid, a.Gid, made, sudo), nil
}

// ids are the names and ids of /etc/passwd or /etc/group.
type ids struct {
	byName map[string]int
	byID   map[int]string
}

// readIDs reads the names and ids (the third field) of a passwd or
// group file.
func (s steps) readIDs(path string) (ids, error) {
	out := ids{byName: map[string]int{}, byID: map[int]string{}}
	b, err := s.sys.ReadFile(path)
	if err != nil {
		return out, fmt.Errorf("reading %s: %w", path, err)
	}
	for line := range strings.SplitSeq(string(b), "\n") {
		f := strings.Split(line, ":")
		if len(f) < 3 || strings.HasPrefix(f[0], "#") {
			continue
		}
		id, err := strconv.Atoi(f[2])
		if err != nil {
			continue
		}
		out.byName[f[0]] = id
		if _, ok := out.byID[id]; !ok {
			out.byID[id] = f[0]
		}
	}
	return out, nil
}

// checkIDs refuses a name that has another id, and an id another name
// has.
func checkIDs(what string, have ids, name string, id int) error {
	if got, ok := have.byName[name]; ok && got != id {
		return fmt.Errorf("the %s %s exists with id %d, not %d", what, name, got, id)
	}
	if other, ok := have.byID[id]; ok && other != name {
		return fmt.Errorf("id %d belongs to the %s %s, not %s", id, what, other, name)
	}
	return nil
}

// run runs a command, failing with its output.
func (s steps) run(ctx context.Context, name string, args ...string) error {
	out := newTail(maxStepOutput)
	if err := s.sys.Run(ctx, out, name, args...); err != nil {
		return &outputError{err: fmt.Errorf("%s failed: %w", filepath.Base(name), err), output: out.String()}
	}
	return nil
}

// addGroup makes the account's group with groupadd, or busybox's
// addgroup.
func (s steps) addGroup(ctx context.Context, a gen.AgentAccount) error {
	gid := strconv.Itoa(a.Gid)
	if p, err := s.sys.LookPath("groupadd"); err == nil {
		return s.run(ctx, p, "-g", gid, a.Login)
	}
	if p, err := s.sys.LookPath("addgroup"); err == nil {
		return s.run(ctx, p, "-g", gid, a.Login)
	}
	return errors.New("neither groupadd nor addgroup is installed")
}

// addUser makes the account with useradd, or busybox's adduser: its
// home in /home, bash when the image has it and sh otherwise, and no
// password.
func (s steps) addUser(ctx context.Context, a gen.AgentAccount) error {
	shell := "/bin/sh"
	if _, err := s.sys.Stat("/bin/bash"); err == nil {
		shell = "/bin/bash"
	}
	home := "/home/" + a.Login
	if err := s.sys.MkdirAll("/home", 0o755); err != nil {
		return err
	}
	if p, err := s.sys.LookPath("useradd"); err == nil {
		return s.run(ctx, p, "-m", "-d", home, "-u", strconv.Itoa(a.Uid), "-g", strconv.Itoa(a.Gid), "-s", shell, a.Login)
	}
	if p, err := s.sys.LookPath("adduser"); err == nil {
		return s.run(ctx, p, "-D", "-h", home, "-u", strconv.Itoa(a.Uid), "-G", a.Login, "-s", shell, a.Login)
	}
	return errors.New("neither useradd nor adduser is installed")
}

// noPassword are the shadow password fields of an account made without
// a password: empty, or locked with no hash.
var noPassword = []string{"", "!", "!!", "!*"}

// unlock gives the account the password "*", which no password matches,
// when its shadow entry is locked with no hash ("!", as useradd and
// busybox's adduser -D leave it) or empty: sshd without PAM refuses even
// a certificate's login to a locked account. It uses usermod, or edits
// /etc/shadow where there is none.
func (s steps) unlock(ctx context.Context, login string) error {
	b, err := s.sys.ReadFile(shadowFile)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	lines := strings.Split(string(b), "\n")
	for i, l := range lines {
		f := strings.SplitN(l, ":", 3)
		if len(f) < 3 || f[0] != login {
			continue
		}
		// A hash locked with passwd -l ("!" before it) is the user's, and
		// stays.
		if !slices.Contains(noPassword, f[1]) {
			return nil
		}
		if p, err := s.sys.LookPath("usermod"); err == nil {
			return s.run(ctx, p, "-p", "*", login)
		}
		lines[i] = f[0] + ":*:" + f[2]
		return s.sys.WriteFile(shadowFile, []byte(strings.Join(lines, "\n")), s.modeOf(shadowFile, 0o640))
	}
	return nil
}

// sudoers gives login passwordless sudo, or takes it away, in the
// agent's sudoers file, which holds one line per account and is checked
// with visudo, when the image has it, before it is put in place. It says
// what it did.
func (s steps) sudoers(ctx context.Context, login string, sudo bool) (string, error) {
	line := login + sudoersLineSufix
	old, err := s.sys.ReadFile(SudoersFile)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	var lines []string
	for l := range strings.SplitSeq(string(old), "\n") {
		if l != "" && !strings.HasPrefix(l, login+" ") {
			lines = append(lines, l)
		}
	}
	what := "no sudo"
	if sudo {
		if _, err := s.sys.LookPath("sudo"); err != nil {
			return "sudo isn't installed", nil
		}
		lines = append(lines, line)
		what = "passwordless sudo"
	}
	if len(lines) == 0 {
		if err := s.sys.Remove(SudoersFile); err != nil {
			return "", err
		}
		return what, nil
	}
	data := []byte(strings.Join(lines, "\n") + "\n")
	if bytes.Equal(old, data) {
		return what, nil
	}
	if err := s.sys.MkdirAll(filepath.Dir(SudoersFile), 0o750); err != nil {
		return "", err
	}
	if visudo, err := s.sys.LookPath("visudo"); err == nil {
		// sudo skips files whose names hold a dot, so the check's copy
		// is never read as sudoers.
		check := SudoersFile + ".check"
		if err := s.sys.WriteFile(check, data, 0o440); err != nil {
			return "", err
		}
		err := s.run(ctx, visudo, "-cf", check)
		_ = s.sys.Remove(check)
		if err != nil {
			return "", err
		}
	}
	if err := s.sys.WriteFile(SudoersFile, data, 0o440); err != nil {
		return "", err
	}
	return what, nil
}

package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/devcontainer"
	"github.com/josegonzalez/tidepool/internal/directsession"
)

// What the bootstrap writes on the server (§7.4.1, §7.11.3). sshd trusts
// Tidepool's SSH CA for the accounts that have a principals file, each
// holding the one principal that logs in as that account.
const (
	SSHCAFile        = devcontainer.UserCAFile
	PrincipalsDir    = devcontainer.PrincipalsDir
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

// SSHDDirectives are the sshd settings the bootstrap adds: trust in the
// SSH CA, and no password logins, since users reach a server with
// Tidepool's certificates; and keys only from the files the agent
// writes for direct access (§7.12), never a user's home, with the key a
// login used exposed to the session recorder.
const SSHDDirectives = "TrustedUserCAKeys " + SSHCAFile + "\nAuthorizedPrincipalsFile " + PrincipalsDir + "/%u\n" +
	"PasswordAuthentication no\nKbdInteractiveAuthentication no\n" +
	"AuthorizedKeysFile " + AuthorizedKeysDir + "/%u\nAuthorizedKeysCommand none\nExposeAuthInfo yes\nPermitUserEnvironment no\n"

// VendorSSHDConfig is the sshd_config a distribution ships outside /etc,
// as openSUSE's, which sshd reads when /etc/ssh/sshd_config is missing.
const VendorSSHDConfig = "/usr/etc/ssh/sshd_config"

var (
	// includeRE finds sshd_config's include of its drop-in folder.
	includeRE = regexp.MustCompile(`(?mi)^[ \t]*Include[ \t]+/etc/ssh/sshd_config\.d/\*\.conf[ \t]*$`)
	// loginRE is a login the agent makes, as vms.Login decides it: it
	// names files and is passed to commands, so the agent checks it too.
	loginRE = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
)

// steps runs the bootstrap steps on sys.
type steps struct {
	// noStart has reloadSSHD leave an sshd that doesn't run stopped.
	noStart  bool
	sys      System
	stateDir string
	// sshd starts sshd where no service manager does (§7.3.5); the
	// step only reloads a running sshd when nil.
	sup *sshdSupervisor
	// self is the agent's binary, Tidepool's login shell
	// (DefaultExecutable when empty), and accountReady is called once the
	// account step has set up the account, so the keys for direct access
	// are written for it.
	self         string
	accountReady func()
	// seeder applies the owner's home seed (§7.9.2.1).
	seeder *homeSeeder
	// fetcher fetches the server's secrets from their stores (§7.19).
	fetcher *secretFetcher
	// owner runs the owner's dotfiles, repository clone and
	// devcontainer (§7.20).
	owner *ownerSteps
	// installs remembers the login shells whose install failed for good
	// (§7.9.2); each install is tried on every run when nil.
	installs *shellInstalls
	// clock times the waits for dpkg's lock; the real clock when nil.
	clock clock.Clock
	// records is held for each read and write of the devcontainer
	// records (lockRecords); the agent always sets it.
	records *devcontainerRecords
	// rootUID is root's uid, for tests (ownedByRoot).
	rootUID uint32
	// killWait replaces the wait between two rounds of ending an
	// account's processes, for tests.
	killWait func(ctx context.Context) error
	// host is set on a registered host, whose accounts, homes and sudoers
	// are its operator's but for the ones the agent made (§7.35.3).
	host bool
	// departed is the id of the deregistered host whose clean-up this is.
	departed string
	// unchecked has sshd reload whatever its settings say, since the steps
	// open the host (keepsClosed).
	unchecked bool
	// checked is that the settings sshd is to read were checked, or that
	// it has read them, so only a change since is looked for.
	checked bool
	// approved is the stamp of a closed host's settings that sshd may read
	// (keepsClosed), "" for any.
	approved string
	// readBefore is the stamp of the settings that every sshd had read when
	// the plan began, or, where systemd holds its sockets, may only have been
	// told to read (noteClosed).
	readBefore string
	// logins are the ones the gateway may use on a registered host.
	logins hostLogins
	// names is the command that has a registered host's sshd take only
	// certificates that name the host (hostNames).
	names string
	// namesUnused remembers a try of names that sshd didn't use; each plan
	// tries when nil.
	namesUnused *namesUnused
	// unfinished is set on a registered host while the account is being
	// made: only then does the account step give it its password field.
	unfinished bool
	// guestFiles is the server's lock on the account files (guests);
	// none is taken when nil.
	guestFiles sync.Locker
}

// shell is the login shell's setup.
func (s steps) shell() loginShell {
	self := s.self
	if self == "" {
		self = DefaultExecutable
	}
	return loginShell{sys: s.sys, self: self, rootUID: s.rootUID}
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
// principals folder, the settings in a drop-in, or at the top of
// sshd_config when it includes none, and a reload, or a start where the
// agent runs sshd (§7.6.1), after installing sshd there when it is
// missing. The settings are checked with sshd -t on a candidate
// sshd_config before any of them is put in place, after making host keys
// when the image has none, so sshd can start. sshd_config and the
// drop-in keep their modes. Without /etc/ssh/sshd_config, as with
// openSUSE's, the vendor sshd_config is the one the settings go with,
// and only the drop-in is written when it includes the drop-in folder.
// A machine without sshd gets the files only. Once all of it succeeded,
// a marker in the state folder says so, which lets a restarted agent
// start sshd before the control server answers.
func (s steps) sshd(ctx context.Context, caKeys []string) (string, error) {
	data, err := caKeysFile(caKeys)
	if err != nil {
		return "", err
	}
	if err := s.beginStep(); err != nil {
		return "", err
	}
	if err := s.sys.MkdirAll(PrincipalsDir, 0o755); err != nil {
		return "", err
	}
	if err := s.sys.WriteFile(SSHCAFile, data, 0o644); err != nil {
		return "", err
	}
	installed, err := s.installIfMissing(ctx)
	if err != nil {
		return "", err
	}
	orig, ownConfig, err := s.readSSHDConfig()
	if err != nil {
		return "", err
	}
	if orig == nil {
		return "sshd isn't installed; wrote the SSH CA's key only", nil
	}
	mode := s.modeOf(SSHDConfig, 0o644)
	rest := withoutBlock(orig)
	// withBlock is sshd_config with the settings at its top. sshd takes a
	// setting's first value, so they go first, before any Match.
	withBlock := func(directives string) []byte {
		return append([]byte(sshdBlockBegin+"\n"+directives+sshdBlockEnd+"\n"), rest...)
	}
	directives, exempt, older := SSHDDirectives, false, ""
	sshd, serr := s.sys.LookPath("sshd")
	if serr == nil {
		if err := s.readySSHD(ctx); err != nil {
			return "", err
		}
		// The candidate is sshd_config with the settings at its top, as
		// the drop-in, which its include reads first, puts them.
		if exempt, older, _ = s.knowsPenalties(ctx); exempt {
			directives += exemption(s.ownExemptions(rest))
		}
		if err := s.checkCandidate(ctx, sshd, withBlock(directives), mode, s.sys.Run); err != nil {
			return "", err
		}
	}
	where, conf := SSHDDropIn, rest
	dropIn := includeRE.Match(orig)
	if !dropIn {
		where, conf = SSHDConfig, withBlock(directives)
	}
	// undo puts back what the step changed.
	var undo []func() error
	if dropIn {
		if err := s.sys.MkdirAll(filepath.Dir(SSHDDropIn), 0o755); err != nil {
			return "", err
		}
		old, oerr := s.sys.ReadFile(SSHDDropIn)
		oldMode := s.modeOf(SSHDDropIn, 0o644)
		changed, err := s.writeSetting(SSHDDropIn, []byte(directives), oldMode)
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
	// A vendor sshd_config that includes the drop-in folder stays where it
	// is; one that doesn't gets an sshd_config of its own with the block.
	if ownConfig || !dropIn {
		if _, err := s.writeSetting(SSHDConfig, conf, mode); err != nil {
			if uerr := undoAll(undo); uerr != nil {
				return "", fmt.Errorf("%w; putting the old drop-in back failed: %w", err, uerr)
			}
			return "", err
		}
	}
	did, state, err := s.reloadSSHD(ctx)
	if lost := (lostAddrsError{}); s.sup != nil && (err == nil || errors.As(err, &lost)) {
		again := state == sshdUntold || err != nil || s.unanswered()
		if err != nil && len(lost.taken) == 0 {
			// Nobody else has them, and sshd listens on the others.
			s.sup.log.Warn("agent: " + lost.Error())
			did, state, err = knownSSHD+"; "+lost.Error(), sshdTold, nil
		}
		err = errors.Join(err, s.sup.noteUntold(again))
	}
	if err != nil {
		return "", err
	}
	if err := s.endFirstStep(); err != nil {
		return "", err
	}
	if s.sup != nil && !s.sup.managed() {
		if err := os.MkdirAll(s.stateDir, 0o700); err != nil {
			return "", err
		}
		if err := os.WriteFile(filepath.Join(s.stateDir, sshdConfigured), nil, 0o600); err != nil {
			return "", err
		}
		s.sup.watchSSHD()
	}
	note := ""
	if exempt || older != "" {
		var why error
		if older != "" {
			why = olderError(older)
		}
		if note = s.notExempt(ctx, s.runningSSHD(sshd), why); note != "" {
			s.warn("agent: " + note)
			note = "; " + note
		}
	}
	if state == sshdUntold && s.sup != nil {
		// Not an error: that would end a server whose sshd reads these
		// settings already, as after a restart.
		s.sup.log.Warn("agent: "+did+"; until it does, password logins and keys in users' own files may still work", slog.String("settings", where), slog.String("again_in", planEvery.String()))
		return installed + did + "; its settings (" + where + ") are in place, but until it reads them password logins and keys in users' own files may still work, and certificate logins may fail; the agent tries again every 5 minutes" + note, nil
	}
	return installed + "sshd trusts the SSH CA (" + where + "); " + did + note, nil
}

// readSSHDConfig reads the sshd_config the settings go with:
// /etc/ssh/sshd_config, reporting ownConfig, or else the vendor one, or
// else, when sshd is installed, none (empty), so the settings make an
// sshd_config of their own. It is nil when there is no sshd.
func (s steps) readSSHDConfig() (conf []byte, ownConfig bool, err error) {
	conf, err = s.sys.ReadFile(SSHDConfig)
	if err == nil {
		return conf, true, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, false, err
	}
	conf, err = s.sys.ReadFile(VendorSSHDConfig)
	if err == nil {
		return conf, false, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, false, err
	}
	if _, err := s.sys.LookPath("sshd"); err == nil {
		return []byte{}, false, nil
	}
	return nil, false, nil
}

// installIfMissing installs sshd when the machine has none and no
// service manager runs, as in a container of an image without it
// (§7.3.5), and says so, ending with "; ".
func (s steps) installIfMissing(ctx context.Context) (string, error) {
	if s.sup == nil || s.sup.managed() {
		return "", nil
	}
	if _, err := s.sys.LookPath("sshd"); err == nil {
		return "", nil
	}
	did, err := s.installSSHD(ctx)
	if err != nil {
		return "", err
	}
	return did + "; ", nil
}

// sshdCandidate is where the sshd step writes the configuration it
// checks.
const sshdCandidate = "/etc/ssh/.sshd_config.tidepool"

// readySSHD makes the machine's host keys when it has none, which sshd
// needs to check its settings.
func (s steps) readySSHD(ctx context.Context) error {
	out := newTail(maxStepOutput)
	if s.sup != nil {
		// Not at once with the supervisor's start, which makes them too.
		s.sup.mu.Lock()
	}
	err := s.prepareSSHD(ctx, out)
	if s.sup != nil {
		s.sup.mu.Unlock()
	}
	if err != nil {
		return &outputError{err: err, output: out.String()}
	}
	return nil
}

// checkCandidate has sshd check the candidate configuration conf, written
// beside sshd_config and removed after, with run to run sshd.
func (s steps) checkCandidate(ctx context.Context, sshd string, conf []byte, mode fs.FileMode,
	run func(ctx context.Context, out io.Writer, name string, args ...string) error) error {
	if err := s.sys.WriteFile(sshdCandidate, conf, mode); err != nil {
		return err
	}
	out := newTail(maxStepOutput)
	err := run(ctx, out, sshd, "-t", "-f", sshdCandidate)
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
	if has, err := s.hasHostKeys(); has || err != nil {
		return err
	}
	keygen, err := s.sys.LookPath("ssh-keygen")
	if err != nil {
		return nil
	}
	return s.sys.Run(ctx, out, keygen, "-A")
}

// hasHostKeys reports whether /etc/ssh has a host key under the name sshd
// looks for by default.
func (s steps) hasHostKeys() (bool, error) {
	entries, err := s.sys.ReadDir(filepath.Dir(SSHDConfig))
	return slices.ContainsFunc(entries, func(e fs.DirEntry) bool {
		return strings.HasPrefix(e.Name(), "ssh_host_") && strings.HasSuffix(e.Name(), "_key")
	}), err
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
	start, end := blockIn(conf)
	if start < 0 || end < 0 {
		return conf
	}
	return append(bytes.Clone(conf[:start]), conf[end:]...)
}

// blockIn is where the agent's block starts and ends in sshd_config, from
// the line of its first marker to after that of its last, each a line of
// its own; -1 for one that isn't there.
func blockIn(conf []byte) (start, end int) {
	start, end = -1, -1
	at := 0
	for line := range bytes.Lines(conf) {
		text := string(bytes.TrimSuffix(line, []byte("\n")))
		switch {
		case start < 0 && text == sshdBlockBegin:
			start = at
		case start >= 0 && text == sshdBlockEnd:
			return start, at + len(line)
		}
		at += len(line)
	}
	return start, end
}

// writeIfChanged writes the file when it doesn't already hold data, and
// reports whether it did.
func (s steps) writeIfChanged(path string, data []byte, mode fs.FileMode) (bool, error) {
	if old, err := s.sys.ReadFile(path); err == nil && bytes.Equal(old, data) {
		return false, nil
	}
	return true, s.sys.WriteFile(path, data, mode)
}

// writeSetting is writeIfChanged for a file of sshd's settings.
func (s steps) writeSetting(path string, data []byte, mode fs.FileMode) (bool, error) {
	if s.holds(path, data) {
		return false, nil
	}
	if err := s.dropTold(); err != nil {
		return false, err
	}
	return s.writeIfChanged(path, data, mode)
}

// reloadState is what reloadSSHD left sshd with.
type reloadState int

const (
	// sshdStopped is no sshd that the agent saw.
	sshdStopped reloadState = iota
	// sshdUntold is an sshd that runs and may not have read its settings,
	// since the agent isn't sure of it.
	sshdUntold
	// sshdTold is an sshd that uses its settings as they are now.
	sshdTold
)

// unsureSSHD is what reloadSSHD says for sshdUntold.
const unsureSSHD = "couldn't tell sshd to read its settings: it runs, but the agent isn't sure which process to tell"

// What reloadSSHD says for sshdTold when it had sshd reload, and when
// sshd had read the settings before.
const (
	reloadedSSHD = "reloaded sshd"
	knownSSHD    = "sshd has read its settings"
)

// reloadSSHD has a running sshd read its configuration again: through
// systemd, or with a SIGHUP to the sshd it finds (findSSHD). Where no
// service manager runs, an sshd that isn't running is started, and kept
// running from then on (§7.3.5). It says what it did.
//
// A reload makes sshd start over, and one that can't start ends, so a
// running sshd whose plain sshd -t fails, as when its host keys are gone,
// is left as it runs and that is an error. One whose port a user could take
// meanwhile isn't told either (keepPorts), nor one that has read the
// settings already. An sshd that lost an address is a lostAddrsError.
func (s steps) reloadSSHD(ctx context.Context) (did string, state reloadState, err error) {
	if s.sup != nil {
		defer func() {
			s.sup.mu.Lock()
			defer s.sup.mu.Unlock()
			s.lowerLimit(ctx)
		}()
	}
	starts := true
	out := newTail(maxStepOutput)
	if sshd, lerr := s.sys.LookPath("sshd"); lerr == nil {
		err = s.sys.Run(ctx, out, sshd, "-t")
		starts = err == nil
	}
	if !starts && s.sshdRuns(ctx) {
		return "", sshdStopped, &outputError{err: fmt.Errorf("sshd runs but couldn't start again with its settings and host keys, so it wasn't reloaded: %w", err), output: out.String()}
	}
	systemctl, serr := s.sys.LookPath("systemctl")
	if serr == nil && starts {
		switch did, state, err := s.reloadUnits(ctx, systemctl); {
		case err != nil:
			return "", sshdUntold, err
		case did != "":
			return did, state, nil
		}
	}
	if starts {
		did, runs, err := s.hangUpSSHD(ctx)
		switch {
		case errors.As(err, new(errOpenPort)):
			return err.Error(), sshdUntold, nil
		case err != nil:
			return "", sshdUntold, err
		case did != "":
			return did, sshdTold, nil
		case runs:
			return s.unsure(ctx), sshdUntold, nil
		}
	}
	if serr == nil && s.startsForLogins(ctx, systemctl) {
		return "systemd starts sshd for a login, and it reads the settings then", sshdTold, nil
	}
	if s.sup == nil {
		return "sshd wasn't seen running; it reads the settings when it starts", sshdStopped, nil
	}
	if m, ok := s.sup.manager(); ok {
		// One on another port that no usual pid file names, as with -p.
		if slices.ContainsFunc(s.sshdListeners(s.listeningSockets()), func(l sshdListener) bool { return l.conf != otherConf }) {
			return s.unsure(ctx), sshdUntold, nil
		}
		s.sup.log.Warn("agent: sshd isn't running; it is left to the service manager", slog.String("pid1", m))
		return "sshd isn't running; it is left to the service manager (" + m + ") and reads the settings when it starts", sshdStopped, nil
	}
	if s.noStart {
		return "sshd isn't running; it reads the settings when it starts", sshdStopped, nil
	}
	started, err := s.sup.ensure(ctx)
	if err != nil {
		return "", sshdStopped, err
	}
	if err := s.startedLost(ctx); err != nil {
		return "", sshdUntold, err
	}
	if !started {
		// Another start won the race; it read the settings as it started.
		return "sshd runs", sshdTold, nil
	}
	return "started sshd", sshdTold, nil
}

// sshdRuns reports whether sshd runs, by its systemd unit or what seeSSHD
// sees.
func (s steps) sshdRuns(ctx context.Context) bool {
	if systemctl, err := s.sys.LookPath("systemctl"); err == nil &&
		(s.unitActive(ctx, systemctl, "ssh.service") || s.unitActive(ctx, systemctl, "sshd.service")) {
		return true
	}
	_, _, runs := s.seeSSHD(ctx)
	return runs
}

// unitActive reports whether a systemd unit is active.
func (s steps) unitActive(ctx context.Context, systemctl, unit string) bool {
	return s.sys.Run(ctx, io.Discard, systemctl, "is-active", "--quiet", unit) == nil
}

// setupScript runs the template's setup script as root (§7.20.2), once
// per server: a file in the state folder records that it ran. The
// script is written to the state folder, private to the agent, with mode
// 0700 and removed after it runs; its output's end is the step's detail.
func (s steps) setupScript(ctx context.Context, script string) (stepSaid, error) {
	done := filepath.Join(s.stateDir, setupScriptDone)
	if _, err := os.Stat(done); err == nil {
		return stepSaid{own: "the setup script already ran on this server"}, nil
	}
	if err := os.MkdirAll(s.stateDir, 0o700); err != nil {
		return stepSaid{}, err
	}
	path := filepath.Join(s.stateDir, setupScriptName)
	_ = os.Remove(path)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o700) // #nosec G302 G304 -- the agent's own script, private to it.
	if err != nil {
		return stepSaid{}, err
	}
	_, err = f.WriteString(script)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	defer func() { _ = os.Remove(path) }()
	if err != nil {
		return stepSaid{}, err
	}
	out := newTail(maxStepOutput)
	if err := s.sys.Run(ctx, out, "/bin/sh", path); err != nil {
		if ctx.Err() != nil {
			err = fmt.Errorf("it ran out of time: %w", ctx.Err())
		}
		return stepSaid{}, &outputError{err: fmt.Errorf("the setup script failed: %w", err), output: out.String()}
	}
	if err := os.WriteFile(done, nil, 0o600); err != nil {
		return stepSaid{}, err
	}
	if o := out.String(); o != "" {
		return stepSaid{printed: o}, nil
	}
	return stepSaid{own: "the setup script ran"}, nil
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

// details is an error's message, with what was said around an outputError,
// and the output that explains it.
func details(err error) (msg, output string) {
	if oe, ok := errors.AsType[*outputError](err); ok {
		output = oe.output
	}
	return err.Error(), output
}

// account is accountStep with what it says as one text.
func (s steps) account(ctx context.Context, a gen.AgentAccount) (string, error) {
	said, err := s.accountStep(ctx, a)
	return said.String(), err
}

// accountStep makes the owner's account (§7.9.2) with the uid and gid the
// control server assigned, a group of its name, a home and a shell, its
// principals file, and its sudoers line when it gets sudo. An account or
// group of that name with other ids, or ids another name holds, fails
// the step rather than share files with it.
func (s steps) accountStep(ctx context.Context, a gen.AgentAccount) (stepSaid, error) {
	if !loginRE.MatchString(a.Login) || a.Uid <= 0 || a.Gid <= 0 || strings.ContainsAny(a.Principal, "\n\r") {
		return stepSaid{}, fmt.Errorf("the account %q isn't one the agent makes", a.Login)
	}
	groups, err := s.readIDs(groupFile)
	if err != nil {
		return stepSaid{}, err
	}
	users, err := s.readIDs(passwdFile)
	if err != nil {
		return stepSaid{}, err
	}
	made := "exists"
	if err := checkIDs("group", groups, a.Login, a.Gid); err != nil {
		return stepSaid{}, err
	}
	if _, ok := groups.byName[a.Login]; !ok {
		if err := s.addGroup(ctx, a); err != nil {
			return stepSaid{}, err
		}
	}
	if err := checkIDs("account", users, a.Login, a.Uid); err != nil {
		return stepSaid{}, err
	}
	if _, ok := users.byName[a.Login]; !ok {
		_, herr := s.sys.Stat(homeOf(a.Login))
		if err := s.addUser(ctx, a); err != nil {
			return stepSaid{}, err
		}
		made = "made"
		// Only a home made with the account is made private: one that
		// was there keeps the mode it was given.
		if errors.Is(herr, fs.ErrNotExist) {
			if err := s.privateHome(homeOf(a.Login)); err != nil {
				return stepSaid{}, err
			}
		}
	}
	if !s.host || s.unfinished {
		if err := s.unlock(ctx, a.Login); err != nil {
			return stepSaid{}, err
		}
	}
	if err := s.noAgeing(a.Login); err != nil {
		return stepSaid{}, err
	}
	shell := stepSaid{own: "its own login shell"}
	if !s.host {
		if err := s.shell().ensure(ctx, a.Login); err != nil {
			return stepSaid{}, fmt.Errorf("setting the account's login shell: %w", err)
		}
		if shell, err = s.chooseShell(ctx, a); err != nil {
			return stepSaid{}, fmt.Errorf("naming the account's own shell: %w", err)
		}
	}
	if err := s.sys.MkdirAll(PrincipalsDir, 0o755); err != nil {
		return stepSaid{}, err
	}
	if _, err := s.writeIfChanged(PrincipalsDir+"/"+a.Login, []byte(a.Principal+"\n"), 0o644); err != nil {
		return stepSaid{}, err
	}
	sudo := "no sudo"
	if !s.host {
		// A registered host's is given after this (hostGuest).
		if sudo, err = s.sudoers(ctx, a.Login, a.Sudo); err != nil {
			return stepSaid{}, err
		}
	}
	if s.accountReady != nil {
		s.accountReady()
	}
	return stepSaid{own: fmt.Sprintf("account %s (uid %d, gid %d) %s; %s; %s", a.Login, a.Uid, a.Gid, made, sudo, shell.own),
		printed: shell.printed}, nil
}

// homeOf is the home of an account the agent makes.
func homeOf(login string) string { return "/home/" + login }

// privateHome makes a home that was just made with its account the
// account's alone (0700): on a shared server (§7.17.1) the accounts
// don't read each other's files. It runs once, so a mode the server's
// owner gives a home later stands. A mount point is left to the mounts
// step, and so is a home that wasn't made or whose mode the agent may
// not change.
func (s steps) privateHome(home string) error {
	if info, err := s.sys.ReadFile(mountInfo); err == nil && mountPoints(string(info))[home] {
		return nil
	}
	err := s.sys.Chmod(home, 0o700)
	if err == nil || errors.Is(err, fs.ErrNotExist) || errors.Is(err, fs.ErrPermission) {
		return nil
	}
	return fmt.Errorf("making the home %s the account's alone: %w", home, err)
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

// accountShell is the login shell of an account the agent makes:
// Tidepool's, which runs bash when the image has it and sh otherwise, and
// on a registered host that shell itself.
func (s steps) accountShell() string {
	if s.host {
		return s.shell().defaultShell()
	}
	return directsession.ShellPath
}

// addUser makes the account with useradd, or busybox's adduser: its
// home in /home, its login shell (accountShell) and no password.
func (s steps) addUser(ctx context.Context, a gen.AgentAccount) error {
	if sh := s.shell(); !s.host {
		if err := sh.prepare(ctx, sh.named()); err != nil {
			return err
		}
	}
	shell := s.accountShell()
	home := homeOf(a.Login)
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

// noAgeing keeps the password of an account that has none from expiring,
// as PASS_MAX_DAYS in /etc/login.defs would have it, after which sshd
// refuses the account its certificates. One its user gave a password is
// left as it is.
func (s steps) noAgeing(login string) error {
	f, err := s.shadowEntry(login)
	if err != nil || f == nil || !ages(f) {
		return err
	}
	unlock, err := s.sys.LockPasswd()
	if err != nil {
		return err
	}
	defer unlock()
	return s.editAccount(shadowFile, 0o640, login, 9, func(f []string) {
		if !ages(f) {
			return
		}
		if f[2] == "0" {
			f[2] = ""
		}
		f[3], f[4], f[6] = "0", "99999", ""
	})
}

// ages reports whether the account of the shadow line has no password and
// one that is to be changed at some time all the same.
func ages(f []string) bool {
	none := f[1] == "*" || slices.Contains(noPassword, f[1])
	return none && (f[2] == "0" || (f[4] != "" && f[4] != "99999") || f[6] != "")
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

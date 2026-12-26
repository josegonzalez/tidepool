package agent

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"sync"
	"time"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/directsession"
	"github.com/josegonzalez/tidepool/internal/loginshell"
)

// The owner's chosen login shell (§7.9.2): the account step names it in
// the account's file in directsession.ShellsDir, which Tidepool's login
// shell and the recorder read before the server's default, installing
// it when the image lacks it. A shell that can't be installed never
// fails the step: the account keeps the default, and the step's detail
// says why.

// shellInstallTimeout bounds installing the owner's login shell, apart
// from the account step's own limit: a package manager killed halfway
// leaves its database broken.
const shellInstallTimeout = 5 * time.Minute

// shellInstalls remembers the shells whose install failed: for good (no
// package manager, a package that left no shell, or an install out of
// time) until the agent restarts, and otherwise, as when a mirror didn't
// answer, for the rest of the bootstrap run, so a retried step doesn't
// install again and the next run does.
type shellInstalls struct {
	mu     sync.Mutex
	failed map[string]string
	// run is the bootstrap run whose failures transient holds.
	run       string
	transient map[string]string
}

// startRun forgets the failures that may pass when run is another run
// than the last.
func (f *shellInstalls) startRun(run string) {
	if f == nil {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if run != f.run {
		f.run, f.transient = run, nil
	}
}

// failure is why the shell's install failed for good or in this run, ""
// when it didn't.
func (f *shellInstalls) failure(name string) string {
	if f == nil {
		return ""
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if why, ok := f.failed[name]; ok {
		return why
	}
	return f.transient[name]
}

// fail records why the shell's install failed, for good when lasting
// and otherwise for the run.
func (f *shellInstalls) fail(name, why string, lasting bool) {
	if f == nil {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	m := &f.transient
	if lasting {
		m = &f.failed
	}
	if *m == nil {
		*m = map[string]string{}
	}
	(*m)[name] = why
}

// mayInstallShell reports whether the account step may install the
// account's chosen shell: a shell the agent knows, at none of its paths,
// whose install hasn't failed for good or in this run.
func (s steps) mayInstallShell(a gen.AgentAccount) bool {
	if a.Shell == nil {
		return false
	}
	sh, ok := loginshell.Lookup(*a.Shell)
	return ok && s.shellAt(sh) == "" && s.installs.failure(sh.Name) == ""
}

// chooseShell names the account's own shell: the owner's chosen shell,
// installed when missing, or, for the image's default or a shell that
// isn't there, no file, so the server's default runs. It says what it
// did, and fails only when the account's file can't be written or
// removed, or ctx ended.
func (s steps) chooseShell(ctx context.Context, a gen.AgentAccount) (stepSaid, error) {
	file := directsession.AccountShellFile(directsession.ShellsDir, a.Uid)
	name := ""
	if a.Shell != nil {
		name = *a.Shell
	}
	path, note, output := "", "", ""
	if name != "" {
		sh, ok := loginshell.Lookup(name)
		if !ok {
			note = fmt.Sprintf("login shell %q isn't one the agent knows", name)
		} else {
			path, note, output = s.findShell(ctx, sh)
			if err := ctx.Err(); err != nil {
				return stepSaid{}, err
			}
		}
	}
	if path == "" {
		if err := s.sys.Remove(file); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return stepSaid{}, err
		}
		def := s.shell().named()
		if note == "" {
			return stepSaid{own: "login shell " + def + " (the default)"}, nil
		}
		return stepSaid{own: note + "; using " + def, printed: output}, nil
	}
	if err := s.shellsDir(ctx); err != nil {
		return stepSaid{}, err
	}
	if _, err := s.writeIfChanged(file, []byte(path+"\n"), 0o644); err != nil {
		return stepSaid{}, err
	}
	return stepSaid{own: note}, nil
}

// shellsDir makes directsession.ShellsDir root's, mode 0755, also when
// it was there already, so only root may change which shell an account
// runs.
func (s steps) shellsDir(ctx context.Context) error {
	return rootFolder(ctx, s.sys, s.rootUID, directsession.ShellsDir)
}

// rootOwned reports whether root owns the file.
func (s steps) rootOwned(info fs.FileInfo) bool { return ownedByRoot(info, s.rootUID) }

// findShell finds the shell at its paths, installing it when it is at
// none, within shellInstallTimeout. It returns where it is, "" when it
// isn't there, what the step's detail says, and the end of what a
// failed install printed.
func (s steps) findShell(ctx context.Context, sh loginshell.Shell) (string, string, string) {
	if p := s.shellAt(sh); p != "" {
		return p, fmt.Sprintf("login shell %s (%s)", sh.Name, p), ""
	}
	if why := s.installs.failure(sh.Name); why != "" {
		return "", fmt.Sprintf("login shell %s couldn't be installed (%s)", sh.Name, why), ""
	}
	ictx, cancel := context.WithTimeout(ctx, shellInstallTimeout)
	defer cancel()
	manager, err := s.installPackage(ictx, sh.Name, sh.Package, func() bool { return s.shellAt(sh) != "" })
	if err != nil {
		why, output := details(err)
		// A failure that won't pass is remembered until the agent
		// restarts, another for the run; the step's own end (ctx) is
		// never one.
		if ctx.Err() == nil {
			s.installs.fail(sh.Name, why, errors.Is(err, errNoPackageManager) || errors.Is(err, errStillMissing) ||
				errors.Is(ictx.Err(), context.DeadlineExceeded))
		}
		return "", fmt.Sprintf("login shell %s couldn't be installed (%s)", sh.Name, why), output
	}
	p := s.shellAt(sh)
	return p, fmt.Sprintf("login shell %s (%s), installed with %s", sh.Name, p, manager), ""
}

// shellAt is the first of the shell's paths that is an executable file
// root owns and only root may write, "" when none is.
func (s steps) shellAt(sh loginshell.Shell) string {
	for _, p := range sh.Paths {
		info, err := s.sys.Stat(p)
		if err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0 && info.Mode().Perm()&0o022 == 0 && s.rootOwned(info) {
			return p
		}
	}
	return ""
}

package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/tunnel"
)

// The users' own accounts on a registered host (PRD §7.35.3) are guest
// accounts (guest.go) on a machine that isn't Tidepool's: the agent makes
// one only where nothing has its name, in the host's files or a directory
// it uses, never touches one it didn't make, leaves what the host's admin
// did to one it made, and changes sudoers only so that sudo keeps working.

// minHostUID is the lowest uid and gid an account on a registered host
// gets: those below are the system's.
const minHostUID = 1000

// untouchedError is a refusal that left the host as it was, or the
// account ended.
type untouchedError struct{ error }

func (e untouchedError) Unwrap() error { return e.error }

func untouched(format string, args ...any) error {
	return untouchedError{fmt.Errorf(format, args...)}
}

// hostMark is what a registered host's account has in its file besides a
// server's guest's.
type hostMark struct {
	// made is set once the account is there. Without it the agent was
	// about to make it, having found nothing of the name.
	made bool
	// checked is set once making it was finished, the check of its rights
	// included.
	checked bool
	// found is the id of the deregistered host whose clean-up saw the
	// account in the host's own files with its uid, right before it removed
	// it. Without it the login's home and mail may be a directory user's.
	found string
	// dropped is set once a clean-up removed the account, so one of its
	// login and uid that is there later isn't the agent's.
	dropped bool
	// closed is the home that the clean-up is about to give to root.
	closed folderID
	// home is where the host's admin moved the account's home, "" when they
	// didn't, noted as the clean-up removes the account.
	home string
	// ended is what the account was as the agent ended it, nil while it
	// isn't.
	ended *endedState
}

// endedState is what ending an account changes.
type endedState struct {
	// locked is set when its password was locked before, by the host's
	// admin.
	locked bool
	// expiry is its expiry date in /etc/shadow, and shell its login shell.
	expiry, shell string
}

// parse reads a line of the account's file.
func (m *hostMark) parse(line string) {
	switch f := strings.SplitN(line, " ", 4); {
	case line == "made":
		m.made = true
	case line == "checked":
		m.checked = true
	case f[0] == "found" && len(f) == 2:
		m.found = f[1]
	case line == "dropped":
		m.dropped = true
	case f[0] == "closed" && len(f) == 3:
		dev, derr := strconv.ParseUint(f[1], 10, 64)
		ino, ierr := strconv.ParseUint(f[2], 10, 64)
		if derr == nil && ierr == nil {
			m.closed = folderID{dev, ino}
		}
	case strings.HasPrefix(line, "home /"):
		m.home = strings.TrimPrefix(line, "home ")
	case f[0] == "ended" && len(f) == 4:
		m.ended = &endedState{locked: f[1] == "locked", shell: f[3]}
		if f[2] != "-" {
			m.ended.expiry = f[2]
		}
	}
}

// lines are the lines that say m.
func (m hostMark) lines() string {
	var b strings.Builder
	if m.made {
		b.WriteString("made\n")
	}
	if m.checked {
		b.WriteString("checked\n")
	}
	if m.found != "" {
		b.WriteString("found " + m.found + "\n")
	}
	if m.dropped {
		b.WriteString("dropped\n")
	}
	if m.closed != (folderID{}) {
		fmt.Fprintf(&b, "closed %d %d\n", m.closed.dev, m.closed.ino)
	}
	if m.home != "" {
		b.WriteString("home " + m.home + "\n")
	}
	if e := m.ended; e != nil {
		was, expiry := "open", e.expiry
		if e.locked {
			was = "locked"
		}
		if expiry == "" {
			expiry = "-"
		}
		fmt.Fprintf(&b, "ended %s %s %s\n", was, expiry, e.shell)
	}
	return b.String()
}

// hostGuest makes a user's own account on a registered host, or ends it.
// Sudo is taken away before anything else, so nothing that fails after
// that leaves the account with it, and an end that couldn't still locks
// the account and ends its processes.
func (s steps) hostGuest(ctx context.Context, req tunnel.GuestRequest) (r tunnel.GuestResult, err error) {
	if !validGuest(req) {
		return r, untouched("the account %q isn't one the agent makes", req.Login)
	}
	if req.UID < minHostUID || req.GID < minHostUID {
		return r, untouched("the account %q isn't one the agent makes: its ids are the system's", req.Login)
	}
	unlock := s.lockFiles()
	defer unlock()
	defer func() {
		if err != nil {
			// The account may have it from before.
			r.Sudo = s.hasSudoLine(req.Login)
		}
	}()
	marker := GuestsDir + "/" + req.Login
	var serr error
	if !req.Sudo || req.Remove {
		if _, serr = s.hostSudoers(ctx, req.Login, false); serr != nil && !req.Remove {
			return r, serr
		}
	}
	mark, known, err := s.readMark(marker)
	if err != nil {
		return r, errors.Join(serr, err)
	}
	if known && mark.uid != req.UID {
		return r, untouched("%s isn't of the account %q with uid %d", marker, req.Login, req.UID)
	}
	entry, err := s.passwdEntry(req.Login)
	if err != nil {
		return r, errors.Join(serr, err)
	}
	if mark.dropped && entry != nil {
		return r, errors.Join(serr, untouched("the account %s was made after Tidepool had removed its own, so it is somebody else's", req.Login))
	}
	// Its uid is the user's, so this is too, or nothing's.
	r.Made = mark.made
	if req.Remove {
		if !known {
			return r, serr
		}
		if !mark.made && entry == nil {
			// Making it stopped before the account was there.
			return r, errors.Join(serr, s.undoNew(ctx, marker, req))
		}
		r.Made = true
		if err := s.noteEnd(marker, mark, entry); err != nil {
			return r, errors.Join(serr, err)
		}
		unlock()
		r.Killed, err = s.endGuest(ctx, marker, req)
		return r, errors.Join(serr, err)
	}
	if !mark.made || entry == nil {
		if err := s.checkNew(ctx, req, known, entry); err != nil {
			return r, err
		}
	} else if err := s.checkMade(req, mark, entry); err != nil {
		return r, err
	}
	mark, err = s.makeHostGuest(ctx, marker, req, mark, entry)
	r.Made = mark.made
	if err != nil {
		return r, err
	}
	if !mark.checked {
		why, err := s.extraRights(ctx, req)
		if err == nil && why != "" {
			err = untouched("the new account %s %s, which Tidepool didn't give it, so it was ended", req.Login, why)
		}
		if err != nil {
			if entry, eerr := s.passwdEntry(req.Login); eerr == nil && entry != nil {
				_ = s.noteEnd(marker, mark, entry)
			}
			unlock()
			end := req
			end.Remove = true
			if _, eerr := s.endGuest(ctx, marker, end); eerr != nil {
				// Not as refused as it says.
				return r, fmt.Errorf("%s; ending the account failed: %w", err.Error(), eerr)
			}
			return r, untouchedError{err}
		}
		mark.checked = true
		if err := s.sys.WriteFile(marker, mark.bytes(), 0o644); err != nil {
			return r, err
		}
	}
	if req.Sudo {
		r.Sudo, err = s.hostSudoers(ctx, req.Login, true)
	}
	return r, err
}

// readMark reads an account's file, known false when there is none.
func (s steps) readMark(marker string) (mark guestMark, known bool, err error) {
	b, err := s.sys.ReadFile(marker)
	if errors.Is(err, fs.ErrNotExist) {
		return mark, false, nil
	}
	if err != nil {
		return mark, false, err
	}
	mark, _ = parseMark(b)
	return mark, true, nil
}

// checkNew refuses an account that isn't there when something on the host
// has its name or ids: an account, a group or a home in the host's files,
// unless the agent was making them (known), or an account or a group in a
// directory the host uses, as getent finds it.
func (s steps) checkNew(ctx context.Context, req tunnel.GuestRequest, known bool, entry []string) error {
	groups, err := s.readIDs(groupFile)
	if err != nil {
		return err
	}
	_, group := groups.byName[req.Login]
	home := homeOf(req.Login)
	if !known {
		for _, f := range []struct {
			what string
			have bool
		}{{"an account", entry != nil}, {"a group", group}} {
			if f.have {
				return untouched("the host has %s %q that Tidepool didn't make", f.what, req.Login)
			}
		}
		if _, err := s.sys.Stat(home); err == nil {
			return untouched("the host has a home %s that Tidepool didn't make", home)
		} else if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	if err := s.guestIDs(req); err != nil {
		return untouchedError{err}
	}
	for _, l := range []struct {
		db, what string
		local    bool
		id       int
	}{{"passwd", "account", entry != nil, req.UID}, {"group", "group", group, req.GID}} {
		if l.local {
			continue
		}
		for _, key := range []string{req.Login, strconv.Itoa(l.id)} {
			name, err := s.lookup(ctx, l.db, key)
			if err != nil {
				return untouched("looking for the %s %s in the host's directories failed: %w", l.what, key, err)
			}
			if name != "" {
				return untouched("a directory the host uses has the %s %s (looked up as %s), which Tidepool didn't make", l.what, name, key)
			}
		}
	}
	return nil
}

// lookup finds a name or id in the passwd or group database, wherever the
// host keeps it, and returns the entry's name, "" for none and where there
// is no getent.
func (s steps) lookup(ctx context.Context, db, key string) (string, error) {
	getent, err := s.sys.LookPath("getent")
	if err != nil {
		return "", nil //nolint:nilerr // Without it the host's files are all there is to look in.
	}
	out := newTail(maxStepOutput)
	err = s.sys.Run(ctx, out, getent, db, key)
	if code, ok := errors.AsType[interface {
		error
		ExitCode() int
	}](err); ok && code.ExitCode() == 2 {
		return "", nil
	}
	if err != nil {
		return "", &outputError{err: fmt.Errorf("getent failed: %w", err), output: out.String()}
	}
	name, _, _ := strings.Cut(out.String(), ":")
	if name == "" {
		name = key
	}
	return name, nil
}

// checkMade refuses an account the agent made once the host's admin has
// locked it, also before the agent ended it, or given its name or ids to
// something else.
func (s steps) checkMade(req tunnel.GuestRequest, mark guestMark, entry []string) error {
	if err := s.guestIDs(req); err != nil {
		return untouchedError{err}
	}
	if !mark.checked {
		return nil
	}
	now, err := s.stateOf(req.Login, entry, mark.ended)
	if err != nil {
		return err
	}
	if s.noLogin(now) {
		return untouched("the host's admin locked the account %s, which only they undo: its password, expiry date or login shell says so", req.Login)
	}
	return nil
}

// stateOf is what ending the account would change: what it is now, but
// for what is still as the agent left it when it ended it, which counts as
// it was before (was, nil while the account isn't ended). What the host's
// admin changed since, as to undo a lock of theirs, counts as it is. A
// locked password is the agent's only beside its expiry date or shell.
func (s steps) stateOf(login string, entry []string, was *endedState) (endedState, error) {
	f, err := s.shadowEntry(login)
	if err != nil {
		return endedState{}, err
	}
	st := endedState{shell: entry[6]}
	if f != nil {
		st.expiry, st.locked = f[7], strings.HasPrefix(f[1], "!")
	}
	shell, expiry := slices.Contains(endedShells, st.shell), st.expiry == endedExpiry
	if was == nil || !shell && !expiry {
		return st, nil
	}
	st.locked = st.locked && was.locked
	if shell {
		st.shell = was.shell
	}
	if expiry {
		st.expiry = was.expiry
	}
	return st, nil
}

// noLogin reports whether the host's admin locked an account that is as
// st says: its password is locked, it expired, or its shell logs no one
// in.
func (s steps) noLogin(st endedState) bool {
	c := s.clock
	if c == nil {
		c = clock.New()
	}
	day, err := strconv.Atoi(st.expiry)
	expired := err == nil && int64(day) <= c.Now().Unix()/int64((24*time.Hour)/time.Second)
	return st.locked || expired || slices.Contains(endedShells, st.shell)
}

// shadowEntry is the login's line of /etc/shadow, its nine fields, nil
// when it has none.
func (s steps) shadowEntry(login string) ([]string, error) {
	b, err := s.sys.ReadFile(shadowFile)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	for line := range strings.SplitSeq(string(b), "\n") {
		if f := strings.Split(line, ":"); len(f) == 9 && f[0] == login {
			return f, nil
		}
	}
	return nil, nil
}

// noteEnd writes what the account is in its file before the agent ends
// it, also again, as the host's admin may have changed it since. One whose
// making wasn't finished has no lock of the admin's yet.
func (s steps) noteEnd(marker string, mark guestMark, entry []string) error {
	if entry == nil {
		return nil
	}
	now := endedState{shell: s.accountShell()}
	if mark.checked {
		var err error
		if now, err = s.stateOf(filepath.Base(marker), entry, mark.ended); err != nil {
			return err
		}
	}
	mark.made, mark.ended = true, &now
	_, err := s.writeIfChanged(marker, mark.bytes(), 0o644)
	return err
}

// reopen undoes what ending the account changed, as was says, and leaves
// what the host's admin changed since.
func (s steps) reopen(ctx context.Context, login string, was endedState) error {
	unlock, err := s.sys.LockPasswd()
	if err != nil {
		return err
	}
	defer unlock()
	left := false // whether the agent's lock is still there (stateOf)
	if err := s.editAccount(passwdFile, 0o644, login, 7, func(f []string) {
		if slices.Contains(endedShells, f[6]) {
			f[6], left = was.shell, true
		}
	}); err != nil {
		return err
	}
	if err := s.editAccount(shadowFile, 0o640, login, 9, func(f []string) {
		if f[7] == endedExpiry {
			f[7], left = was.expiry, true
		}
		if left && !was.locked && len(f[1]) > 1 {
			f[1] = strings.TrimPrefix(f[1], "!")
		}
	}); err != nil {
		return err
	}
	s.relabel(ctx)
	return nil
}

// makeHostGuest makes the account, or finishes making it, or opens it
// again, without sudo, and returns what its file says then. One that
// couldn't be made leaves nothing. The caller holds the lock on the
// account files.
func (s steps) makeHostGuest(ctx context.Context, marker string, req tunnel.GuestRequest, mark guestMark, entry []string) (guestMark, error) {
	mark.uid = req.UID
	// What a clean-up noted is about the account that it removed.
	mark.found, mark.dropped, mark.closed, mark.home = "", false, folderID{}, ""
	if entry == nil {
		// useradd gives it subordinate ids, which are taken (makeGuest).
		mark.hostMark, mark.take = hostMark{}, true
	}
	if err := s.sys.MkdirAll(GuestsDir, 0o755); err != nil {
		return mark, err
	}
	if _, err := s.writeIfChanged(marker, mark.bytes(), 0o644); err != nil {
		return mark, err
	}
	if _, err := s.editSubIDs(ctx, req.Login, mark, subIDsReserve); err != nil {
		return mark, err
	}
	if mark.ended != nil {
		if err := s.reopen(ctx, req.Login, *mark.ended); err != nil {
			return mark, err
		}
	}
	if err := s.deny(req.Login, false); err != nil {
		return mark, err
	}
	s.unfinished = !mark.checked
	_, err := s.account(ctx, gen.AgentAccount{Login: req.Login, Uid: req.UID, Gid: req.GID, Principal: req.Principal})
	entry, eerr := s.passwdEntry(req.Login)
	if eerr != nil {
		return mark, errors.Join(err, eerr)
	}
	if entry == nil {
		if err == nil {
			err = fmt.Errorf("the account %s isn't in %s after making it", req.Login, passwdFile)
		}
		if uerr := s.undoNew(ctx, marker, req); uerr != nil {
			return mark, errors.Join(err, uerr)
		}
		return mark, untouchedError{err}
	}
	mark.made, mark.ended = true, nil
	if err == nil {
		err = s.hostHome(ctx, req, entry[5])
	}
	if err == nil && mark.take {
		mark, err = s.editSubIDs(ctx, req.Login, mark, subIDsTake)
	}
	_, werr := s.writeIfChanged(marker, mark.bytes(), 0o644)
	return mark, errors.Join(err, werr)
}

// undoNew removes what making an account left when the account itself
// isn't there: its group, its principal and its file, unless that notes
// subordinate ids.
func (s steps) undoNew(ctx context.Context, marker string, req tunnel.GuestRequest) error {
	// Also when making it ran out of time.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	groups, err := s.readIDs(groupFile)
	if err != nil {
		return err
	}
	if gid, ok := groups.byName[req.Login]; ok && gid == req.GID {
		tool, err := s.sys.LookPath("groupdel")
		if err != nil {
			tool, err = s.sys.LookPath("delgroup")
		}
		if err != nil {
			return errors.New("neither groupdel nor delgroup is installed")
		}
		if err := s.run(ctx, tool, req.Login); err != nil {
			return err
		}
	}
	if err := s.sys.Remove(PrincipalsDir + "/" + req.Login); err != nil {
		return err
	}
	if mark, _, err := s.readMark(marker); err != nil || len(mark.sub) > 0 {
		return err
	}
	return s.sys.Remove(marker)
}

// hostHome makes the account's home when it isn't there, as after useradd
// couldn't, and refuses the account when its home is elsewhere and gone.
func (s steps) hostHome(ctx context.Context, req tunnel.GuestRequest, home string) error {
	if _, err := s.sys.Stat(home); err == nil || !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if home != homeOf(req.Login) {
		return fmt.Errorf("the account's home %s isn't there, and the host's admin chose it", home)
	}
	chown, err := s.sys.LookPath("chown")
	if err != nil {
		return fmt.Errorf("the account's home %s isn't there and can't be made: %w", home, err)
	}
	if err := s.sys.MkdirAll(home, 0o700); err != nil {
		return fmt.Errorf("making the account's home %s: %w", home, err)
	}
	if err := s.run(ctx, chown, fmt.Sprintf("%d:%d", req.UID, req.GID), home); err != nil {
		return errors.Join(err, s.sys.Remove(home))
	}
	return nil
}

// useraddDefaults holds the groups useradd puts every new account in.
const useraddDefaults = "/etc/default/useradd"

// extraRights says what a new account may do that Tidepool didn't give it,
// "" for nothing: a group that lists its name, as one deleted before it
// may have left, or a sudo rule for it. What the host gives every account
// is its admin's choice: the groups in useradd's defaults with their
// rules, and the rules nobody has too.
func (s steps) extraRights(ctx context.Context, req tunnel.GuestRequest) (string, error) {
	login := req.Login
	id, err := s.sys.LookPath("id")
	if err != nil {
		return "", fmt.Errorf("the groups of the account can't be read: %w", err)
	}
	out := newTail(maxStepOutput)
	if err := s.sys.Run(ctx, out, id, "-Gn", login); err != nil {
		return "", &outputError{err: fmt.Errorf("reading the groups of the account: %w", err), output: out.String()}
	}
	usual, err := s.usualGroups()
	if err != nil {
		return "", err
	}
	usual = append(usual, login)
	given := false // whether it is in a group of the defaults
	for g := range strings.FieldsSeq(out.String()) {
		if !slices.Contains(usual, g) {
			return "is in the group " + g, nil
		}
		given = given || g != login
	}
	if named, err := s.doasNames(req); err != nil || named {
		return "has a doas rule", err
	}
	for _, name := range sudos {
		sudo, err := s.sys.LookPath(name)
		if err != nil {
			continue // Without it its rules give nothing.
		}
		if why, err := s.extraSudo(ctx, sudo, req, given); err != nil || why != "" {
			return why, err
		}
	}
	return "", nil
}

// usualGroups are the groups useradd puts every new account in.
func (s steps) usualGroups() ([]string, error) {
	b, err := s.sys.ReadFile(useraddDefaults)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	var out []string
	for line := range strings.Lines(string(b)) {
		if list, ok := strings.CutPrefix(strings.TrimSpace(line), "GROUPS="); ok {
			out = append(out, strings.Split(strings.Trim(list, `"'`), ",")...)
		}
	}
	return out, nil
}

// sudos are the sudos a host may have beside each other, as Ubuntu has:
// each reads its own settings its own way, and a user can run any.
var sudos = []string{"sudo", "sudo.ws", "sudo-rs"}

// extraSudo is extraRights for one of the host's sudos. given says that
// the account is in one of the groups of useradd's defaults.
func (s steps) extraSudo(ctx context.Context, sudo string, req tunnel.GuestRequest, given bool) (string, error) {
	rules, defaults, err := s.sudoRules(ctx, sudo, req.Login)
	if err != nil || len(rules) == 0 {
		return "", err
	}
	all, usualDefaults, err := s.sudoRules(ctx, sudo, "nobody")
	if err != nil {
		return "", err
	}
	out := newTail(maxStepOutput)
	if err := s.sys.Run(ctx, out, sudo, "-V"); err != nil {
		return "", &outputError{err: fmt.Errorf("asking %s which it is: %w", filepath.Base(sudo), err), output: out.String()}
	}
	rs := strings.HasPrefix(out.String(), "sudo-rs")
	rules = slices.DeleteFunc(rules, func(r string) bool { return slices.Contains(all, r) })
	own := "the sudo rule " + strings.Join(rules, "; ")
	if len(rules) == 0 {
		// A rule worded as everyone's can still give more, as with
		// "Defaults targetpw" and "Defaults:ivy !targetpw".
		own = "other sudo defaults than everyone: " + strings.Join(defaults, ", ")
		if slices.Equal(defaults, usualDefaults) {
			if !rs {
				return "", nil
			}
			own = "sudo settings that name it"
		}
	}
	// sudo doesn't say whom a rule is for. One that isn't for the account
	// itself is for one of the defaults' groups. Nor does sudo-rs say which
	// defaults there are.
	if given || rs && len(rules) == 0 {
		named, err := s.sudoersNames(req, rs)
		if err != nil {
			return "", fmt.Errorf("reading whom %s is for: %w", own, err)
		}
		if !named {
			return "", nil
		}
	}
	return "has " + own, nil
}

const (
	mainSudoers = "/etc/sudoers"
	// rsSudoers is what sudo-rs reads instead, where there is one.
	rsSudoers    = "/etc/sudoers-rs"
	nsswitchFile = "/etc/nsswitch.conf"
	// maxSudoers bounds the files sudoersNames reads.
	maxSudoers = 200
)

// sudoersNames reports whether the host's sudo rules may name the account
// itself: its login, uid or own group, or a netgroup or another plugin's
// group, which can't be looked into. So they may when the rules aren't in
// files alone, or their files can't be told. rs says that sudo is sudo-rs,
// which reads files alone.
func (s steps) sudoersNames(req tunnel.GuestRequest, rs bool) (bool, error) {
	files := []string{mainSudoers}
	var b []byte
	var err error
	if rs {
		if _, err := s.sys.Stat(rsSudoers); err == nil {
			files = []string{rsSudoers}
		} else if !errors.Is(err, fs.ErrNotExist) {
			return false, err
		}
	} else {
		b, err = s.sys.ReadFile(nsswitchFile)
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}
	for line := range strings.Lines(string(b)) {
		line, _, _ = strings.Cut(line, "#")
		if from, ok := strings.CutPrefix(strings.TrimSpace(line), "sudoers:"); ok && strings.TrimSpace(from) != "files" {
			return true, nil
		}
	}
	for n := 0; n < len(files); n++ {
		if n == maxSudoers {
			return true, nil
		}
		b, err := s.sys.ReadFile(files[n])
		if err != nil {
			return false, err
		}
		for line := range strings.Lines(strings.ReplaceAll(string(b), "\\\n", " ")) {
			line = strings.TrimSpace(line)
			verb, path, _ := strings.Cut(strings.ReplaceAll(line, "\t", " "), " ")
			path = strings.Trim(strings.TrimSpace(path), `"`)
			if !filepath.IsAbs(path) {
				path = filepath.Join(filepath.Dir(files[n]), path)
			}
			switch verb {
			case "@include", "#include", "@includedir", "#includedir":
				if strings.ContainsAny(path, `%\`) {
					return true, nil
				}
				if !strings.HasSuffix(verb, "dir") {
					files = append(files, path)
					continue
				}
				des, err := s.sys.ReadDir(path)
				if err != nil && !errors.Is(err, fs.ErrNotExist) {
					return false, err
				}
				for _, de := range des {
					if !strings.Contains(de.Name(), ".") && !strings.HasSuffix(de.Name(), "~") {
						files = append(files, filepath.Join(path, de.Name()))
					}
				}
				continue
			}
			if namesOne(line, req) {
				return true, nil
			}
		}
	}
	return false, nil
}

// namesOne reports whether a line of sudoers has the account's login, uid
// or own group, or what may stand for one, among its words.
func namesOne(line string, req tunnel.GuestRequest) bool {
	if len(line) > 1 && line[0] == '#' && (line[1] < '0' || line[1] > '9') {
		return false
	}
	if strings.Contains(line, `\x`) {
		return true
	}
	line = strings.NewReplacer(`\`, "", `"`, "").Replace(line)
	for w := range strings.FieldsFuncSeq(line, func(r rune) bool { return strings.ContainsRune(" \t,=!:()", r) }) {
		if w[0] == '+' && len(w) > 1 || w == "%" {
			return true
		}
		id, group := req.UID, false
		if w, group = strings.CutPrefix(w, "%"); group {
			id = req.GID
		}
		if strings.EqualFold(w, req.Login) {
			return true
		}
		// An id may have zeros before it.
		if n, ok := strings.CutPrefix(w, "#"); ok {
			if n, err := strconv.ParseInt(n, 10, 64); err == nil && n == int64(id) {
				return true
			}
		}
	}
	return false
}

// doasDir holds more rules of doas than its doas.conf, on Alpine.
const doasDir = "/etc/doas.d"

// doasNames reports whether a rule of doas permits the account itself
// something. The groups it is in are its own and the defaults'.
func (s steps) doasNames(req tunnel.GuestRequest) (bool, error) {
	if _, err := s.sys.LookPath("doas"); err != nil {
		return false, nil //nolint:nilerr // Without it no rule gives anything.
	}
	files := []string{"/etc/doas.conf"}
	des, err := s.sys.ReadDir(doasDir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}
	for _, de := range des {
		if strings.HasSuffix(de.Name(), ".conf") {
			files = append(files, filepath.Join(doasDir, de.Name()))
		}
	}
	names := []string{req.Login, strconv.Itoa(req.UID), ":" + req.Login, fmt.Sprintf(":%d", req.GID)}
	for _, path := range files {
		b, err := s.sys.ReadFile(path)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return false, err
		}
		for line := range strings.Lines(strings.ReplaceAll(string(b), "\\\n", " ")) {
			line = strings.NewReplacer(`\`, "", `"`, "").Replace(doasEnv.ReplaceAllString(line, " "))
			line, _, _ = strings.Cut(line, "#")
			words := strings.Fields(line)
			// The words after these are whom it runs as, and what.
			if i := slices.IndexFunc(words, func(w string) bool { return w == "as" || w == "cmd" }); i >= 0 {
				words = words[:i]
			}
			if len(words) > 1 && words[0] == "permit" && slices.Contains(names, words[len(words)-1]) {
				return true, nil
			}
		}
	}
	return false, nil
}

// doasEnv is the list of variables a rule of doas sets.
var doasEnv = regexp.MustCompile(`\{[^}]*\}`)

// sudoRules are the rules sudo has for the account, wherever they are, and
// the defaults that apply to it when it has any.
func (s steps) sudoRules(ctx context.Context, sudo, login string) (rules, defaults []string, err error) {
	out := newTail(maxStepOutput)
	err = s.sys.Run(ctx, out, sudo, "-n", "-l", "-U", login)
	if strings.Contains(out.String(), "must have a tty") {
		// The host's sudoers has requiretty.
		out = newTail(maxStepOutput)
		err = s.sys.RunTTY(ctx, out, sudo, "-n", "-l", "-U", login)
	}
	text := out.String()
	if head, list, ok := strings.Cut(text, "may run the following commands"); ok {
		var set strings.Builder
		for line := range strings.Lines(head) {
			// The headings name the account, and lines are wrapped.
			if strings.TrimLeft(line, " \t") != line {
				set.WriteString(line)
			}
		}
		defaults = strings.Split(strings.Join(strings.Fields(set.String()), " "), ", ")
		_, list, _ = strings.Cut(list, "\n")
		for line := range strings.Lines(list) {
			if line = strings.TrimSpace(line); line != "" {
				rules = append(rules, line)
			}
		}
		return rules, defaults, nil
	}
	// Its status for this depends on its version.
	if strings.Contains(text, "is not allowed to run sudo") {
		return nil, nil, nil
	}
	// sudo-rs says it like this in older versions, as Debian 13's 0.2.5,
	// whatever root itself may do.
	if strings.Contains(text, "sudo-rs: Sorry, user root is not allowed to execute 'list' as "+login+" on ") {
		return nil, nil, nil
	}
	if strings.Contains(text, "root is not allowed to sudo") {
		err = errors.New("the host's sudoers has \"Defaults !root_sudo\", which keeps the agent from asking")
	}
	if err == nil {
		err = errors.New("its answer isn't known")
	}
	return nil, nil, &outputError{err: fmt.Errorf("asking %s what %s may do: %w", filepath.Base(sudo), login, err), output: text}
}

// hostSudoers gives the account passwordless sudo on a registered host, or
// takes it away, in the agent's own sudoers file, one line an account, and
// reports whether it has it. Taking it away removes that line alone; a
// file with anything else in it isn't the agent's to add to. A line is
// added only when visudo passes the file before it is put in place, and
// everything sudo reads after, unless something was wrong there before;
// otherwise what was there is put back.
func (s steps) hostSudoers(ctx context.Context, login string, sudo bool) (bool, error) {
	old, err := s.sys.ReadFile(SudoersFile)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}
	existed := err == nil
	next, has, foreign := withoutSudoLine(old, login)
	if !sudo {
		switch {
		case !has:
			return false, nil
		case next.Len() == 0:
			return false, s.sys.Remove(SudoersFile)
		}
		return false, s.sys.WriteFile(SudoersFile, next.Bytes(), 0o440)
	}
	if has {
		return true, nil
	}
	if foreign {
		return false, fmt.Errorf("%s holds what the agent didn't write, so nothing is added to it", SudoersFile)
	}
	if _, err := s.sys.LookPath("sudo"); err != nil {
		return false, nil //nolint:nilerr // The control server tells the user.
	}
	visudo, err := s.sys.LookPath("visudo")
	if err != nil {
		return false, fmt.Errorf("the host has no visudo to check a change of sudoers with, so the account gets no sudo: %w", err)
	}
	if n := next.Len(); n > 0 && next.Bytes()[n-1] != '\n' {
		next.WriteByte('\n')
	}
	next.WriteString(login + sudoersLineSufix + "\n")
	if err := s.sys.MkdirAll(filepath.Dir(SudoersFile), 0o750); err != nil {
		return false, err
	}
	// What is wrong already, as another file with the wrong mode, is
	// nothing the change did.
	before := s.run(ctx, visudo, "-c")
	// sudo skips files whose names hold a dot, so the check's copy is
	// never read as sudoers.
	check := SudoersFile + ".check"
	if err := s.sys.WriteFile(check, next.Bytes(), 0o440); err != nil {
		return false, err
	}
	err = s.run(ctx, visudo, "-cf", check)
	_ = s.sys.Remove(check)
	if err != nil {
		return false, err
	}
	if err := s.sys.WriteFile(SudoersFile, next.Bytes(), 0o440); err != nil {
		return false, err
	}
	if before != nil {
		return true, nil
	}
	if err := s.run(ctx, visudo, "-c"); err != nil {
		undo := func() error { return s.sys.Remove(SudoersFile) }
		if existed {
			undo = func() error { return s.sys.WriteFile(SudoersFile, old, 0o440) }
		}
		return false, errors.Join(fmt.Errorf("visudo refuses the host's sudoers with the change, which was undone: %w", err), undo())
	}
	return true, nil
}

// withoutSudoLine is the agent's sudoers file without the login's line,
// whether it has that, and whether it has anything the agent didn't write.
func withoutSudoLine(old []byte, login string) (next *bytes.Buffer, has, foreign bool) {
	next = &bytes.Buffer{}
	continued := false
	for line := range strings.Lines(string(old)) {
		text := strings.TrimSuffix(line, "\n")
		who, ok := strings.CutSuffix(text, sudoersLineSufix)
		ours := ok && !continued && loginRE.MatchString(who)
		continued = strings.HasSuffix(text, `\`)
		if ours && who == login {
			has = true
			continue
		}
		foreign = foreign || !ours
		next.WriteString(line)
	}
	return next, has, foreign
}

// hasSudoLine reports whether the login's line is in the agent's sudoers
// file, also when the file can't be read: then it may be.
func (s steps) hasSudoLine(login string) bool {
	b, err := s.sys.ReadFile(SudoersFile)
	if errors.Is(err, fs.ErrNotExist) {
		return false
	}
	_, has, _ := withoutSudoLine(b, login)
	return has || err != nil
}

// madeAccounts are the accounts the agent's files say it made on the
// host, which it names as it enrolls: the control server gives their
// logins to no one else (§7.35.3).
func (s steps) madeAccounts() ([]gen.AgentMadeAccount, error) {
	des, err := s.sys.ReadDir(GuestsDir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	out := []gen.AgentMadeAccount{}
	for _, de := range des {
		if !loginRE.MatchString(de.Name()) {
			continue
		}
		mark, _, err := s.readMark(GuestsDir + "/" + de.Name())
		if err != nil {
			return nil, err
		}
		if mark.dropped {
			if entry, err := s.passwdEntry(de.Name()); err != nil {
				return nil, err
			} else if entry != nil {
				continue // It was made after the agent removed its own.
			}
		}
		if mark.made {
			out = append(out, gen.AgentMadeAccount{Login: de.Name(), Uid: mark.uid})
		}
	}
	return out, nil
}

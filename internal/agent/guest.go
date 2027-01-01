package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"math/rand/v2"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/tunnel"
)

// Guest accounts (PRD §7.17.1): a user the server is shared with logs in
// to an account of their own, which the agent makes when the control
// server asks, before their first connection. It is the account step's
// account without sudo, with a plain home on the server's disk: no home
// volume, seed, secrets or keys for direct access. When the user may no
// longer connect, the control server has the account ended: its
// principal is removed, it is locked and refused by cron and at, its
// subordinate ids are taken away, what it scheduled is removed and its
// processes are killed, and again each time a tunnel opens while it
// stays ended. The account and its home stay until the server is
// terminated.
//
// On a registered host the users' own accounts (§7.35.3) are made and
// ended the same way, with sudo when the control server says so, and with
// the checks of hostaccount.go, since the host isn't Tidepool's.

// GuestsDir holds a file for each guest account the agent made, named
// for its login and holding its uid on its first line: only those are
// ever ended. While an account is being ended its file also lists the
// subordinate uids taken from it, a line "sub <first> <count>" each,
// whose processes are killed with its own. They stay until an end
// finished clean, also when it is shared with again, and meanwhile a
// line under reservedName keeps each in /etc/subuid and /etc/subgid, so
// useradd gives none to another account, whose processes an end would
// kill. A line "take" says the account is new, and what useradd gave it
// in those files is still to be removed.
const GuestsDir = "/etc/tidepool/guests"

// idRange is a range of subordinate ids, as a line of /etc/subuid.
type idRange struct{ first, count int }

// guestMark is what a guest account's file in GuestsDir says.
type guestMark struct {
	uid  int
	sub  []idRange
	take bool
	// removed is set for an account that isn't in /etc/passwd any more:
	// its uid may be another's by now, and only sub is still its own. It
	// isn't in the file.
	removed bool
	// hostMark is set on a registered host alone.
	hostMark
}

// parseMark reads a guest account's file, and reports whether it names
// a uid.
func parseMark(b []byte) (guestMark, bool) {
	var m guestMark
	for i, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		f := strings.Fields(line)
		if i == 0 {
			if len(f) != 1 {
				return m, false
			}
			uid, err := strconv.Atoi(f[0])
			if err != nil || uid <= 0 {
				return m, false
			}
			m.uid = uid
			continue
		}
		m.parse(line)
		if len(f) == 1 && f[0] == "take" {
			m.take = true
		}
		if len(f) == 3 && f[0] == "sub" {
			first, err1 := strconv.Atoi(f[1])
			count, err2 := strconv.Atoi(f[2])
			if err1 == nil && err2 == nil && first > 0 && count > 0 {
				m.sub = append(m.sub, idRange{first, count})
			}
		}
	}
	return m, true
}

// bytes is the file that says m.
func (m guestMark) bytes() []byte {
	var b strings.Builder
	b.WriteString(strconv.Itoa(m.uid) + "\n")
	for _, r := range m.sub {
		fmt.Fprintf(&b, "sub %d %d\n", r.first, r.count)
	}
	if m.take {
		b.WriteString("take\n")
	}
	b.WriteString(m.lines())
	return []byte(b.String())
}

// holds reports whether uid is the account's, unless it was removed, or
// one of the subordinate uids taken from it.
func (m guestMark) holds(uid int) bool { return !m.removed && uid == m.uid || m.subordinate(uid) }

// subordinate reports whether uid is one of the subordinate uids taken
// from the account.
func (m guestMark) subordinate(uid int) bool {
	for _, r := range m.sub {
		if uid >= r.first && uid-r.first < r.count {
			return true
		}
	}
	return false
}

// guestTimeout bounds making or ending a guest account.
const guestTimeout = time.Minute

// guests are the locks of the guest requests, taken in this order: an
// account's own, held for as long as it is made or ended, so neither
// runs in the middle of the other; and then files, held while the
// account files are edited, since the account tools take the same
// locks, and for each run of the kill helper, since two at once could
// take the same spare uid and kill each other. Ending an account takes
// up to guestTimeout, and holds up no other account's requests.
type guests struct {
	files sync.Mutex

	mu       sync.Mutex
	accounts map[string]chan struct{}
}

// account takes the login's own lock and returns what releases it. It
// waits until ctx ends, and doesn't take it once it has.
func (g *guests) account(ctx context.Context, login string) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	g.mu.Lock()
	l := g.accounts[login]
	if l == nil {
		l = make(chan struct{}, 1)
		if g.accounts == nil {
			g.accounts = map[string]chan struct{}{}
		}
		g.accounts[login] = l
	}
	g.mu.Unlock()
	select {
	case l <- struct{}{}:
		return func() { <-l }, nil
	case <-ctx.Done():
		return nil, fmt.Errorf("the account %q is still being made or ended: %w", login, ctx.Err())
	}
}

// guestSteps are the steps that make and end guest accounts. The owner's
// keys for direct access aren't planned again for a guest's account.
func (a *Agent) guestSteps() steps {
	st := a.boot.steps
	st.accountReady = nil
	st.host = a.host.Load()
	st.guestFiles = &a.guests.files
	return st
}

// lockFiles takes the server's lock on the account files (guests), and
// returns what releases it, once.
func (s steps) lockFiles() func() {
	if s.guestFiles == nil {
		return func() {}
	}
	s.guestFiles.Lock()
	return sync.OnceFunc(s.guestFiles.Unlock)
}

// guestStream serves a guest stream: it answers, reads the request,
// makes or ends the account, and writes the result.
func (a *Agent) guestStream(ctx context.Context, s *tunnel.Stream) {
	if err := s.Accept(); err != nil {
		return
	}
	req, err := tunnel.ReadGuestRequest(s)
	var r tunnel.GuestResult
	if err == nil {
		gctx, cancel := context.WithTimeout(ctx, guestTimeout)
		r, err = a.guest(gctx, req)
		cancel()
	}
	if err != nil {
		msg := err.Error()
		if _, output := details(err); output != "" {
			msg += ": " + strings.Join(strings.Fields(output), " ")
		}
		_, r.Refused = errors.AsType[untouchedError](err)
		r.Error = keepStart(msg, maxReportedError)
		a.log.Warn("agent: a guest account's request failed", slog.String("login", req.Login), slog.String("error", msg))
	} else {
		r.OK = true
		a.log.Info("agent: guest account", slog.String("login", req.Login), slog.Bool("removed", req.Remove), slog.Int("killed", r.Killed))
	}
	_ = tunnel.WriteGuestResult(s, r)
}

// guest is steps.guest with the account's lock (guests).
func (a *Agent) guest(ctx context.Context, req tunnel.GuestRequest) (r tunnel.GuestResult, err error) {
	unlock, err := a.guests.account(ctx, req.Login)
	if err != nil {
		return r, err
	}
	defer unlock()
	st := a.guestSteps()
	if st.host {
		return st.hostGuest(ctx, req)
	}
	r.Killed, err = st.guest(ctx, req)
	return r, err
}

// validGuest reports whether the request names an account the agent may
// make.
func validGuest(req tunnel.GuestRequest) bool {
	return loginRE.MatchString(req.Login) && req.UID > 0 && req.GID > 0
}

// guest makes the guest account of the request, or ends it, returning
// how many processes ending it killed.
func (s steps) guest(ctx context.Context, req tunnel.GuestRequest) (int, error) {
	if !validGuest(req) {
		return 0, fmt.Errorf("the account %q isn't one the agent makes", req.Login)
	}
	marker := GuestsDir + "/" + req.Login
	if req.Sudo {
		return 0, fmt.Errorf("the account %q can't have sudo here: only accounts on registered hosts may", req.Login)
	}
	if req.Remove {
		return s.endGuest(ctx, marker, req)
	}
	defer s.lockFiles()()
	return 0, s.makeGuest(ctx, marker, req)
}

// makeGuest makes the account of the request, or brings it in line with
// it. The caller holds the server's lock on the account files.
func (s steps) makeGuest(ctx context.Context, marker string, req tunnel.GuestRequest) error {
	// The marker is written only once the name and ids are known to be
	// the guest's to have: an account or group of another's is never
	// marked as one the agent may end.
	if err := s.guestIDs(req); err != nil {
		return err
	}
	if err := s.sys.MkdirAll(GuestsDir, 0o755); err != nil {
		return err
	}
	// The subordinate uids taken from the account when it was ended
	// before stay in its file: a process may still hold one.
	mark := guestMark{uid: req.UID}
	b, err := s.sys.ReadFile(marker)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if old, ok := parseMark(b); ok && old.uid == req.UID {
		mark.sub, mark.take = old.sub, old.take
	}
	// A guest's account is made without subordinate ids, which useradd
	// gives by default: with them its processes could take uids the
	// agent wouldn't know to kill. That they are to be taken is written
	// before useradd runs, so a try that fails before they are leaves it
	// to the next. Ranges the server's owner gives it later stay until
	// it is ended.
	entry, err := s.passwdEntry(req.Login)
	if err != nil {
		return err
	}
	mark.take = mark.take || entry == nil
	if _, err := s.writeIfChanged(marker, mark.bytes(), 0o644); err != nil {
		return err
	}
	if _, err := s.editSubIDs(ctx, req.Login, mark, subIDsReserve); err != nil {
		return err
	}
	// An account ended before logs in again, and may use cron and at.
	if err := s.setEnded(ctx, req.Login, false); err != nil {
		return err
	}
	if err := s.deny(req.Login, false); err != nil {
		return err
	}
	_, err = s.account(ctx, gen.AgentAccount{Login: req.Login, Uid: req.UID, Gid: req.GID, Principal: req.Principal, Sudo: req.Sudo})
	if err != nil {
		return err
	}
	if !mark.take {
		return nil
	}
	if mark, err = s.editSubIDs(ctx, req.Login, mark, subIDsTake); err != nil {
		return err
	}
	return s.sys.WriteFile(marker, mark.bytes(), 0o644)
}

// subIDFiles list the subordinate uids and gids of each account, a line
// "<login or uid>:<first>:<count>" a range.
var subIDFiles = []string{"/etc/subuid", "/etc/subgid"}

// subIDLine splits a line of a subordinate id file into its name and
// range, and reports whether it has the three fields of one. A range
// that isn't two numbers is empty.
func subIDLine(line string) (name string, r idRange, ok bool) {
	f := strings.Split(strings.TrimRight(line, "\r\n"), ":")
	if len(f) != 3 {
		return "", r, false
	}
	first, err1 := strconv.Atoi(f[1])
	count, err2 := strconv.Atoi(f[2])
	if err1 == nil && err2 == nil && first > 0 && count > 0 {
		r = idRange{first, count}
	}
	return f[0], r, true
}

// subRanges are the ranges a subordinate id file gives the names match
// takes.
func subRanges(b []byte, match func(name string) bool) []idRange {
	var out []idRange
	for line := range strings.Lines(string(b)) {
		if name, r, ok := subIDLine(line); ok && r.count > 0 && match(name) {
			out = append(out, r)
		}
	}
	return out
}

// reservedName is the name the ranges noted in the login's file are kept
// under in subIDFiles. No account has it: useradd refuses the "," unless
// root tells it to take bad names. It can't start with "+" or "-":
// useradd skips such lines, and gives their ranges out.
func reservedName(login string) string { return "!tidepool," + login }

// ownSubIDs reports whether a name in subIDFiles is the account's, its
// login or its uid.
func ownSubIDs(login string, uid int) func(name string) bool {
	return func(name string) bool { return name == login || name == strconv.Itoa(uid) }
}

// reserveSubIDs is a subordinate id file with a line under the login's
// reservedName for each range in mark and no other, and, when take is
// set, without the account's own lines. Every other line stays as it is.
func reserveSubIDs(b []byte, login string, mark guestMark, take bool) []byte {
	own := ownSubIDs(login, mark.uid)
	var out bytes.Buffer
	var have []idRange
	for line := range strings.Lines(string(b)) {
		name, r, ok := subIDLine(line)
		switch {
		case ok && take && own(name):
			continue
		case ok && name == reservedName(login):
			if !slices.Contains(mark.sub, r) || slices.Contains(have, r) {
				continue
			}
			have = append(have, r)
		}
		out.WriteString(line)
	}
	for _, r := range mark.sub {
		if slices.Contains(have, r) {
			continue
		}
		have = append(have, r)
		if n := out.Len(); n > 0 && out.Bytes()[n-1] != '\n' {
			out.WriteByte('\n')
		}
		fmt.Fprintf(&out, "%s:%d:%d\n", reservedName(login), r.first, r.count)
	}
	return out.Bytes()
}

// What editSubIDs does besides reserving the ranges noted.
type subIDEdit int

const (
	// subIDsReserve does nothing else.
	subIDsReserve subIDEdit = iota
	// subIDsTake removes the account's own lines.
	subIDsTake
	// subIDsNote removes them, and first notes their uids in the
	// account's file.
	subIDsNote
)

// editSubIDs brings subIDFiles in line with the account's file, which
// says mark, and returns what it says then. It takes the locks useradd
// takes, and only when there is something to change. The uids to note are
// noted before it takes them, and again under them, so while another
// process keeps the locks the account's processes under them can be
// killed: the kill helper refuses a uid no file names. Their lines are
// still there then, so useradd gives them to no one. Once the account's
// own lines are removed, the mark returned has no more to take, which
// the caller writes.
func (s steps) editSubIDs(ctx context.Context, login string, mark guestMark, edit subIDEdit) (guestMark, error) {
	mark, changed, err := s.subIDs(login, mark, edit, false)
	if err != nil {
		return mark, err
	}
	if changed {
		unlock, err := s.sys.LockSubIDs(ctx)
		if err != nil {
			return mark, err
		}
		defer unlock()
		if mark, _, err = s.subIDs(login, mark, edit, true); err != nil {
			return mark, err
		}
	}
	mark.take = mark.take && edit == subIDsReserve
	return mark, nil
}

// subIDs is editSubIDs under the locks or, without write, notes the uids
// and reports whether subIDFiles would change. The uids are noted before
// anything else is written, so a crash leaves no range taken and not
// noted, and a file's lines are swapped for the reservation in one
// write, so no range noted is free meanwhile.
// A file that isn't there is left so: useradd gives no range then.
func (s steps) subIDs(login string, mark guestMark, edit subIDEdit, write bool) (guestMark, bool, error) {
	var files [][]byte
	for _, file := range subIDFiles {
		b, err := s.sys.ReadFile(file)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return mark, false, err
		}
		files = append(files, b)
	}
	if edit == subIDsNote {
		noted := slices.Clone(mark.sub)
		for _, r := range subRanges(files[0], ownSubIDs(login, mark.uid)) {
			if !slices.Contains(noted, r) {
				noted = append(noted, r)
			}
		}
		if len(noted) > len(mark.sub) {
			mark.sub = noted
			if err := s.sys.WriteFile(GuestsDir+"/"+login, mark.bytes(), 0o644); err != nil {
				return mark, false, err
			}
		}
	}
	changed := false
	for i, file := range subIDFiles {
		if files[i] == nil {
			continue
		}
		next := reserveSubIDs(files[i], login, mark, edit != subIDsReserve)
		if bytes.Equal(next, files[i]) {
			continue
		}
		changed = true
		if write {
			if err := s.sys.WriteFile(file, next, s.modeOf(file, 0o644)); err != nil {
				return mark, false, err
			}
		}
	}
	return mark, changed, nil
}

// guestIDs is the account step's check of the name and ids, before
// anything is written.
func (s steps) guestIDs(req tunnel.GuestRequest) error {
	groups, err := s.readIDs(groupFile)
	if err != nil {
		return err
	}
	users, err := s.readIDs(passwdFile)
	if err != nil {
		return err
	}
	if err := checkIDs("group", groups, req.Login, req.GID); err != nil {
		return err
	}
	return checkIDs("account", users, req.Login, req.UID)
}

// endGuest ends a guest account: its principal is removed, it is locked
// and expired with a shell that logs no one in, cron and at refuse it,
// its subordinate ids are taken away, noted in its file and reserved
// (editSubIDs), and then, in rounds (endProcesses), its processes are
// killed and what would start them again is removed. An account the
// agent didn't make as a guest's, or whose login isn't the uid's in
// /etc/passwd, is left alone.
func (s steps) endGuest(ctx context.Context, marker string, req tunnel.GuestRequest) (int, error) {
	unlock := s.lockFiles()
	defer unlock()
	b, err := s.sys.ReadFile(marker)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	mark, ok := parseMark(b)
	if !ok || mark.uid != req.UID {
		return 0, fmt.Errorf("the account %q isn't the guest account with uid %d", req.Login, req.UID)
	}
	if err := s.sys.Remove(PrincipalsDir + "/" + req.Login); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return 0, err
	}
	users, err := s.readIDs(passwdFile)
	if err != nil {
		return 0, err
	}
	uid, ok := users.byName[req.Login]
	if !ok {
		// The account was never made, or the server's owner removed it.
		_, rerr := s.editSubIDs(ctx, req.Login, mark, subIDsReserve)
		unlock()
		if len(mark.sub) == 0 {
			return 0, rerr
		}
		n, err := s.endRemoved(ctx, req.Login, mark)
		return n, errors.Join(rerr, err)
	}
	if uid != req.UID || users.byID[uid] != req.Login {
		return 0, fmt.Errorf("the account %q isn't the uid %d's in %s", req.Login, req.UID, passwdFile)
	}
	if err := s.setEnded(ctx, req.Login, true); err != nil {
		return 0, err
	}
	if err := s.deny(req.Login, true); err != nil {
		return 0, err
	}
	entry, err := s.passwdEntry(req.Login)
	if err != nil || entry == nil {
		return 0, err
	}
	gid, err := strconv.Atoi(entry[3])
	if err != nil || gid <= 0 {
		return 0, fmt.Errorf("the account %q has no group of its own in %s", req.Login, passwdFile)
	}
	mark, err = s.editSubIDs(ctx, req.Login, mark, subIDsNote)
	unlock()
	if err != nil {
		// As when another process keeps the lock: the end fails and is
		// tried again, and every process of the account, under a
		// subordinate uid too, is killed meanwhile.
		n, kerr := s.endProcesses(ctx, req.Login, mark, gid)
		return n, errors.Join(err, kerr)
	}
	return s.finishEnd(ctx, req.Login, mark, gid)
}

// endRemoved ends what runs under the subordinate uids noted for an
// account that isn't in /etc/passwd any more, and forgets them once that
// finished clean. Its own uid, which another account may have by now, is
// only the kill helper's group here.
func (s steps) endRemoved(ctx context.Context, login string, mark guestMark) (int, error) {
	mark.removed = true
	return s.finishEnd(ctx, login, mark, mark.uid)
}

// finishEnd ends the account's processes (endProcesses), without the
// server's lock on the account files, and once that finished clean
// forgets the subordinate uids noted: no process has one, so another
// account may. They leave the account's file before their reservation
// goes, so none is ever noted and free. That the account's own lines are
// still to be taken stays there as mark says it.
func (s steps) finishEnd(ctx context.Context, login string, mark guestMark, gid int) (int, error) {
	n, err := s.endProcesses(ctx, login, mark, gid)
	if err != nil {
		return n, err
	}
	defer s.lockFiles()()
	mark.sub = nil
	if _, err := s.writeIfChanged(GuestsDir+"/"+login, mark.bytes(), 0o644); err != nil {
		return n, err
	}
	_, err = s.editSubIDs(ctx, login, mark, subIDsReserve)
	return n, err
}

// endedShells are the shells an ended account gets, the first there is.
var endedShells = []string{"/usr/sbin/nologin", "/sbin/nologin", "/bin/false"}

// endedExpiry is an ended account's expiry date in /etc/shadow: the day
// after the epoch.
const endedExpiry = "1"

// passwdEntry is the login's line of /etc/passwd, its seven fields, nil
// when it has none.
func (s steps) passwdEntry(login string) ([]string, error) {
	b, err := s.sys.ReadFile(passwdFile)
	if err != nil {
		return nil, err
	}
	for line := range strings.SplitSeq(string(b), "\n") {
		if f := strings.Split(line, ":"); len(f) == 7 && f[0] == login {
			return f, nil
		}
	}
	return nil, nil
}

// isEnded reports whether the account is one setEnded ended: expired
// the day after the epoch or, where /etc/shadow has no line for it,
// with a shell that logs no one in.
func (s steps) isEnded(login, shell string) (bool, error) {
	b, err := s.sys.ReadFile(shadowFile)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}
	for line := range strings.SplitSeq(string(b), "\n") {
		if f := strings.Split(line, ":"); len(f) == 9 && f[0] == login {
			return f[7] == endedExpiry, nil
		}
	}
	return slices.Contains(endedShells, shell), nil
}

// setEnded locks and expires the account and gives it a shell that logs
// no one in, or undoes that for an account it ended, which also undoes
// a lock the server's owner set on it meanwhile. It uses usermod, and
// where there is none, or it refuses, edits /etc/passwd and /etc/shadow
// itself. An account that isn't made yet is left to the account step.
func (s steps) setEnded(ctx context.Context, login string, ended bool) error {
	entry, err := s.passwdEntry(login)
	if err != nil || entry == nil {
		return err
	}
	if !ended {
		if was, err := s.isEnded(login, entry[6]); err != nil || !was {
			return err
		}
	}
	shell := endedShells[len(endedShells)-1]
	for _, p := range endedShells {
		if _, err := s.sys.Stat(p); err == nil {
			shell = p
			break
		}
	}
	if p, err := s.sys.LookPath("usermod"); err == nil {
		args := []string{"-L", "-e", endedExpiry, "-s", shell, login}
		if !ended {
			args = []string{"-U", "-e", ""}
			if slices.Contains(endedShells, entry[6]) {
				args = append(args, "-s", s.accountShell())
			}
			args = append(args, login)
		}
		if s.run(ctx, p, args...) == nil {
			return nil
		}
		// usermod refuses what it won't do, as unlocking an account
		// that has no password: the files are edited instead.
	}
	if err := s.editEnded(login, shell, ended); err != nil {
		return err
	}
	s.relabel(ctx)
	return nil
}

// relabel gives the account files, written anew, their SELinux labels
// back.
func (s steps) relabel(ctx context.Context) {
	if p, err := s.sys.LookPath("restorecon"); err == nil {
		_ = s.sys.Run(ctx, io.Discard, p, passwdFile, shadowFile)
	}
}

// editEnded is setEnded by editing /etc/passwd and /etc/shadow under
// the lock the account tools take, as on busybox, which has no usermod.
func (s steps) editEnded(login, shell string, ended bool) error {
	unlock, err := s.sys.LockPasswd()
	if err != nil {
		return err
	}
	defer unlock()
	if err := s.editAccount(passwdFile, 0o644, login, 7, func(f []string) {
		if ended {
			f[6] = shell
		} else if slices.Contains(endedShells, f[6]) {
			f[6] = s.accountShell()
		}
	}); err != nil {
		return err
	}
	return s.editAccount(shadowFile, 0o640, login, 9, func(f []string) {
		switch {
		case ended:
			if !strings.HasPrefix(f[1], "!") {
				f[1] = "!" + f[1]
			}
			f[7] = endedExpiry
		case f[7] == endedExpiry:
			f[7] = ""
			if len(f[1]) > 1 {
				f[1] = strings.TrimPrefix(f[1], "!")
			}
		}
	})
}

// editAccount changes the login's line of a passwd or shadow file, of n
// fields, and writes the file when the line changed. A file or a line
// that isn't there is left alone.
func (s steps) editAccount(path string, mode fs.FileMode, login string, n int, edit func(f []string)) error {
	b, err := s.sys.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	lines := strings.Split(string(b), "\n")
	for i, l := range lines {
		f := strings.Split(l, ":")
		if len(f) != n || f[0] != login {
			continue
		}
		edit(f)
		if next := strings.Join(f, ":"); next != l {
			lines[i] = next
			return s.sys.WriteFile(path, []byte(strings.Join(lines, "\n")), s.modeOf(path, mode))
		}
		return nil
	}
	return nil
}

// denyFiles list the logins cron and at refuse. Neither is made when it
// isn't there: at without one lets only root in, and some crons too, so
// making one would let every other account in. Busybox's crontab reads
// neither. What an ended account still schedules is removed by the
// rounds that end its processes (endProcesses).
var denyFiles = []string{"/etc/cron.deny", "/etc/at.deny"}

// deny has cron and at refuse the login, where they keep a list of
// those they refuse, so an ended account schedules nothing new, or
// takes that back.
func (s steps) deny(login string, on bool) error {
	for _, path := range denyFiles {
		b, err := s.sys.ReadFile(path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		var lines []string
		has := false
		for l := range strings.Lines(string(b)) {
			l = strings.TrimRight(l, "\r\n")
			if strings.TrimSpace(l) == login {
				has = true
				if !on {
					continue
				}
			}
			lines = append(lines, l)
		}
		if has == on {
			continue
		}
		if on {
			lines = append(lines, login)
		}
		data := strings.Join(lines, "\n")
		if data != "" {
			data += "\n"
		}
		if err := s.sys.WriteFile(path, []byte(data), s.modeOf(path, 0o644)); err != nil {
			return err
		}
	}
	return nil
}

// cronDirs are where crontabs are kept, by login.
var cronDirs = []string{"/var/spool/cron/crontabs/", "/var/spool/cron/", "/etc/crontabs/"}

// lingerDir holds a file for each login whose systemd user manager
// outlives its sessions.
const lingerDir = "/var/lib/systemd/linger"

// toolTimeout bounds each tool that removes what an account scheduled:
// one that hangs, as loginctl without its service, leaves the others to
// run.
const toolTimeout = 10 * time.Second

// tool runs a tool the image may have, for at most toolTimeout, and
// returns what it printed to standard output: nothing when it isn't there.
func (s steps) tool(ctx context.Context, name string, args ...string) string {
	p, err := s.sys.LookPath(name)
	if err != nil {
		return ""
	}
	ctx, cancel := context.WithTimeout(ctx, toolTimeout)
	defer cancel()
	out, _, _ := askCommand(ctx, s.sys, p, args...)
	return out
}

// crontabs are the login's crontab files.
func (s steps) crontabs(login string) []string {
	var out []string
	for _, dir := range cronDirs {
		if fi, err := s.sys.Stat(dir + login); err == nil && fi.Mode().IsRegular() {
			out = append(out, dir+login)
		}
	}
	return out
}

// atJobs are the ids of the login's at jobs: atq as root lists
// everyone's, each line its id first and its login last.
func (s steps) atJobs(ctx context.Context, login string) []string {
	var out []string
	for line := range strings.Lines(s.tool(ctx, "atq")) {
		f := strings.Fields(line)
		if len(f) < 2 || f[len(f)-1] != login {
			continue
		}
		if _, err := strconv.ParseUint(f[0], 10, 64); err == nil {
			out = append(out, f[0])
		}
	}
	return out
}

// removeScheduled removes what would start the account's processes
// again: its crontab, its at jobs, and its systemd user manager with
// its linger. Each is tried; a tool that isn't there or that fails
// leaves the others to run, and systemd isn't waited for.
func (s steps) removeScheduled(ctx context.Context, login string, uid int) {
	s.tool(ctx, "crontab", "-r", "-u", login)
	for _, p := range s.crontabs(login) {
		_ = s.sys.Remove(p)
	}
	for _, id := range s.atJobs(ctx, login) {
		s.tool(ctx, "atrm", id)
	}
	_ = s.sys.Remove(lingerDir + "/" + login)
	s.tool(ctx, "loginctl", "disable-linger", login)
	s.tool(ctx, "loginctl", "terminate-user", login)
	s.tool(ctx, "systemctl", "stop", "--no-block", "user@"+strconv.Itoa(uid)+".service")
}

// scheduled reports whether the account still has a crontab, an at job
// or its linger.
func (s steps) scheduled(ctx context.Context, login string) bool {
	if len(s.crontabs(login)) > 0 {
		return true
	}
	if _, err := s.sys.Stat(lingerDir + "/" + login); err == nil {
		return true
	}
	return len(s.atJobs(ctx, login)) > 0
}

// killPasses bounds the rounds that ending an account's processes
// takes, and killPause is the wait between two.
const (
	killPasses = 50
	killPause  = 100 * time.Millisecond
)

// The uids the agent's kill helper may take as its real uid
// (KillAccount): one that no account has, no process holds, no
// subordinate range covers and no guest's file names.
const (
	spareFirst = 64900
	spareLast  = 64999
)

// spareUID picks the kill helper's real uid.
func (s steps) spareUID() (int, error) {
	users, err := s.readIDs(passwdFile)
	if err != nil {
		return 0, err
	}
	ps, _, err := uidProcesses(s.sys)
	if err != nil {
		return 0, err
	}
	held := map[int]bool{}
	for _, p := range ps {
		for _, uid := range p.uids {
			held[uid] = true
		}
	}
	var ranges guestMark
	if b, err := s.sys.ReadFile(subIDFiles[0]); err == nil {
		ranges.sub = subRanges(b, func(string) bool { return true })
	}
	guest, err := guestUIDs(s.sys, GuestsDir)
	if err != nil {
		return 0, err
	}
	for uid := spareFirst; uid <= spareLast; uid++ {
		if _, taken := users.byID[uid]; !taken && !held[uid] && !ranges.subordinate(uid) && !guest(uid) {
			return uid, nil
		}
	}
	return 0, fmt.Errorf("no uid from %d to %d is free for the kill helper", spareFirst, spareLast)
}

// killBatch is how many uids one run of the kill helper gets at most. It
// bounds the command's arguments, and how long a run keeps the server's
// lock from other guests' requests (guests).
const killBatch = 128

// killAll kills every process of the uids: the agent's binary, as
// guest-kill, takes each in turn as its effective uid with as, a uid
// nothing else has, as its real uid, and signals all it may
// (KillAccount). It has toolTimeout for all of them.
func (s steps) killAll(ctx context.Context, uids []int, gid, as int) error {
	self := s.self
	if self == "" {
		self = DefaultExecutable
	}
	list := make([]string, len(uids))
	for i, uid := range uids {
		list[i] = strconv.Itoa(uid)
	}
	ctx, cancel := context.WithTimeout(ctx, toolTimeout)
	defer cancel()
	return s.run(ctx, self, GuestKillCommand, "--uid", strings.Join(list, ","), "--gid", strconv.Itoa(gid), "--as", strconv.Itoa(as))
}

// killOnce is killAll with a spare uid, under the lock that has one
// helper run at a time (guests). The spare uid is picked under it, by the
// accounts and processes there are then, however long it waited: systemd
// may give a service with DynamicUser one of these uids at any time.
func (s steps) killOnce(ctx context.Context, uids []int, gid int) error {
	defer s.lockFiles()()
	as, err := s.spareUID()
	if err != nil {
		return err
	}
	return s.killAll(ctx, uids, gid, as)
}

// endProcesses ends what an ended account runs, in rounds: its
// processes are killed at once, what would start them again is removed
// (removeScheduled), and its processes are killed again, since one may
// have scheduled something as the first was removed. The kill runs in
// every round, whatever /proc shows, for the account's uid, and for
// each subordinate uid taken from it that a process holds, up to
// killBatch of them in one run of the helper. What /proc
// then shows that this can't reach is killed by pid (killUnreached). A
// round that then finds no process and nothing scheduled is the last.
// /proc is otherwise read only to see whether any is left, and how many
// there were, which it returns; it fails when some are left after
// killPasses rounds, or when the kill couldn't run.
//
// A process under a subordinate uid that forks and exits over and over,
// each time under another uid, can be listed in /proc and have ended
// before its uids are read, by then gone or a zombie. So for an account
// with subordinate uids a round isn't the last either when any process
// went that way, or when a zombie under one of them is new since the
// round before. Nor is one in which /proc couldn't be listed, for any
// account.
//
// For an account that was removed only its subordinate uids are killed:
// its uid, and what is scheduled for its login, may be another's.
func (s steps) endProcesses(ctx context.Context, login string, mark guestMark, gid int) (int, error) {
	seen, zombies := map[int]bool{}, map[int]bool{}
	var kerr error
	kill := func() {
		var uids []int
		if !mark.removed {
			uids = append(uids, mark.uid)
		}
		ps, _, _ := uidProcesses(s.sys)
		for _, p := range ps {
			for _, uid := range p.uids {
				if !mark.holds(uid) {
					continue
				}
				if alive(s.sys, p.pid) {
					seen[p.pid] = true
				}
				if !slices.Contains(uids, uid) {
					uids = append(uids, uid)
				}
			}
		}
		kerr = nil
		// The account's own uid first, and the others in a new order each
		// time: a process that slows the helper down at its uid until the
		// run is ended doesn't keep the same uids after it from being
		// reached.
		sub := uids
		if !mark.removed {
			sub = uids[1:]
		}
		rand.Shuffle(len(sub), func(i, j int) { sub[i], sub[j] = sub[j], sub[i] })
		for batch := range slices.Chunk(uids, killBatch) {
			if err := s.killOnce(ctx, batch, gid); err != nil {
				kerr = err
			}
		}
	}
	for pass := 0; ; pass++ {
		kill()
		if !mark.removed {
			s.removeScheduled(ctx, login, mark.uid)
		}
		kill()
		left, dead, gone, perr := processesOf(s.sys, mark)
		scheduled, unsure := !mark.removed && s.scheduled(ctx, login), perr != nil || gone && len(mark.sub) > 0
		before := zombies
		zombies = map[int]bool{}
		for _, p := range dead {
			if slices.ContainsFunc(p.uids, mark.subordinate) {
				zombies[p.pid] = true
				unsure = unsure || !before[p.pid]
			}
		}
		for _, p := range left {
			delete(seen, p.pid)
			if s.killUnreached(p, mark) {
				seen[p.pid] = true
			}
		}
		switch {
		case len(left) == 0 && !scheduled && !unsure && kerr != nil:
			return len(seen), fmt.Errorf("killing the processes of uid %d: %w", mark.uid, kerr)
		case len(left) == 0 && !scheduled && !unsure:
			return len(seen), nil
		case pass < killPasses-1:
		case perr != nil:
			return len(seen), fmt.Errorf("listing the processes: %w", perr)
		case len(left) == 0 && scheduled:
			return len(seen), fmt.Errorf("what the account %s scheduled is left", login)
		case len(left) == 0:
			return len(seen), fmt.Errorf("processes kept ending before their uids were read; one of uid %d's subordinate uids may be left", mark.uid)
		case kerr != nil:
			return len(seen), fmt.Errorf("%d processes of uid %d are left: %w", len(left), mark.uid, kerr)
		default:
			return len(seen), fmt.Errorf("%d processes of uid %d are left", len(left), mark.uid)
		}
		if err := s.pause(ctx, killPause); err != nil {
			return len(seen), err
		}
	}
}

// unreached reports whether p holds a uid of the account's that the kill
// helper can't signal it by: only as its effective or filesystem uid, as
// when another account runs a set-uid program the guest left and gives
// up its saved uid. The agent, init and a process that holds root's uid
// never count: a daemon of root's takes a user's effective uid for a
// moment, and no guest's process gets root's.
func (p uidProcess) unreached(mark guestMark) bool {
	if p.pid <= 1 || p.pid == os.Getpid() || len(p.uids) != 4 || slices.Contains(p.uids, 0) {
		return false
	}
	ruid, euid, suid, fsuid := p.uids[0], p.uids[1], p.uids[2], p.uids[3]
	return !mark.holds(ruid) && !mark.holds(suid) && (mark.holds(euid) || mark.holds(fsuid))
}

// killUnreached kills p by its pid, as root, if the kill helper can't
// reach it, and reports whether it did. Its uids are read again once the
// pid is held (System.KillIf), so another process that got the pid
// meanwhile isn't hit.
func (s steps) killUnreached(p uidProcess, mark guestMark) bool {
	if !p.unreached(mark) {
		return false
	}
	killed := false
	err := s.sys.KillIf(p.pid, func() bool {
		now, err := readUIDs(s.sys, p.pid)
		killed = err == nil && now.unreached(mark)
		return killed
	})
	return killed && err == nil
}

// pause waits d, or until ctx ends.
func (s steps) pause(ctx context.Context, d time.Duration) error {
	if s.killWait != nil {
		return s.killWait(ctx)
	}
	c := s.clock
	if c == nil {
		c = clock.New()
	}
	select {
	case <-c.After(d):
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// uidProcess is a process and the uids it holds: its real, effective,
// saved and filesystem uids.
type uidProcess struct {
	pid  int
	uids []int
}

// readUIDs reads the uids of the process pid.
func readUIDs(sys System, pid int) (uidProcess, error) {
	p := uidProcess{pid: pid}
	b, err := readProc(sys, strconv.Itoa(pid), "status")
	if err != nil {
		return p, err
	}
	for line := range strings.Lines(string(b)) {
		if rest, ok := strings.CutPrefix(line, "Uid:"); ok {
			for _, f := range strings.Fields(rest) {
				if uid, err := strconv.Atoi(f); err == nil {
					p.uids = append(p.uids, uid)
				}
			}
		}
	}
	return p, nil
}

// uidProcesses are the system's processes but init, those the agent can
// read the uids of, and whether any ended after it was listed and before
// its uids were read. It fails when they can't be listed.
func uidProcesses(sys System) (out []uidProcess, gone bool, err error) {
	des, err := sys.ReadDir(procDir)
	if err != nil {
		return nil, false, err
	}
	for _, de := range des {
		pid, err := strconv.Atoi(de.Name())
		if err != nil || pid <= 1 {
			continue
		}
		p, err := readUIDs(sys, pid)
		if err != nil {
			gone = gone || errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ESRCH)
			continue
		}
		out = append(out, p)
	}
	return out, gone, nil
}

// processesOf are the processes that hold the account's uid or a
// subordinate uid taken from it, those alive and those dead but not yet
// waited for, and whether any process was gone before its uids were read
// (uidProcesses).
func processesOf(sys System, mark guestMark) (left, dead []uidProcess, gone bool, err error) {
	ps, gone, err := uidProcesses(sys)
	for _, p := range ps {
		switch {
		case !slices.ContainsFunc(p.uids, mark.holds):
		case alive(sys, p.pid):
			left = append(left, p)
		default:
			dead = append(dead, p)
		}
	}
	return left, dead, gone, err
}

// dead reports whether a /proc stat file is of a task that is dead and
// only waits for its parent to read how it ended.
func dead(sys System, path string) bool {
	_, state, ok := statOf(sys, path)
	return ok && (state == "Z" || state == "X")
}

// alive reports whether a process still runs: its leader does, or,
// with the leader dead, any thread of it does, as a process whose main
// thread exited while others go on shows as a zombie.
func alive(sys System, pid int) bool {
	dir := procDir + "/" + strconv.Itoa(pid)
	if !dead(sys, dir+"/stat") {
		return true
	}
	tasks, err := sys.ReadDir(dir + "/task")
	if err != nil {
		return false
	}
	for _, t := range tasks {
		if !dead(sys, dir+"/task/"+t.Name()+"/stat") {
			return true
		}
	}
	return false
}

// sweepGuests ends again what the guest accounts that are ended run,
// when a tunnel opens: what an account left to start later, as a timer
// the agent doesn't know of, doesn't outlive the next connection.
func (a *Agent) sweepGuests(ctx context.Context) {
	des, err := a.boot.steps.sys.ReadDir(GuestsDir)
	if err != nil {
		return
	}
	for _, de := range des {
		if ctx.Err() != nil {
			return
		}
		login := de.Name()
		// Not a file being written, or left by a write that a crash cut.
		if !loginRE.MatchString(login) {
			continue
		}
		unlock, err := a.guests.account(ctx, login)
		if err != nil {
			return
		}
		n, err := a.guestSteps().sweepGuest(ctx, login)
		unlock()
		if n > 0 || err != nil {
			a.log.Warn("agent: an ended guest account had processes", slog.String("login", login), slog.Int("killed", n), slog.Any("error", err))
		}
	}
}

// sweepGuest reserves again the subordinate uids noted for the account,
// whether it is ended or not, and ends its processes if it is ended:
// marked, without a principal. One that was removed from /etc/passwd has
// only what runs under the noted uids ended.
func (s steps) sweepGuest(ctx context.Context, login string) (int, error) {
	unlock := s.lockFiles()
	defer unlock()
	b, err := s.sys.ReadFile(GuestsDir + "/" + login)
	if err != nil {
		return 0, err
	}
	mark, ok := parseMark(b)
	if !ok {
		return 0, nil
	}
	// A reservation that failed doesn't keep the processes from being
	// ended.
	_, rerr := s.editSubIDs(ctx, login, mark, subIDsReserve)
	if _, err := s.sys.Stat(PrincipalsDir + "/" + login); !errors.Is(err, fs.ErrNotExist) {
		return 0, rerr
	}
	users, err := s.readIDs(passwdFile)
	if err != nil {
		return 0, errors.Join(rerr, err)
	}
	if _, ok := users.byName[login]; !ok && len(mark.sub) > 0 {
		unlock()
		ctx, cancel := context.WithTimeout(ctx, guestTimeout)
		defer cancel()
		n, err := s.endRemoved(ctx, login, mark)
		return n, errors.Join(rerr, err)
	}
	if mark.dropped || users.byName[login] != mark.uid || users.byID[mark.uid] != login {
		return 0, rerr
	}
	entry, err := s.passwdEntry(login)
	if err != nil || entry == nil {
		return 0, errors.Join(rerr, err)
	}
	gid, err := strconv.Atoi(entry[3])
	if err != nil || gid <= 0 {
		return 0, rerr
	}
	// What useradd gave a new account is still its own when making it
	// stopped before that was taken, or an end couldn't take it.
	var terr error
	if mark.take {
		mark, terr = s.editSubIDs(ctx, login, mark, subIDsNote)
	}
	unlock()
	ctx, cancel := context.WithTimeout(ctx, guestTimeout)
	defer cancel()
	if terr != nil {
		n, err := s.endProcesses(ctx, login, mark, gid)
		return n, errors.Join(rerr, terr, err)
	}
	n, err := s.finishEnd(ctx, login, mark, gid)
	return n, errors.Join(rerr, err)
}

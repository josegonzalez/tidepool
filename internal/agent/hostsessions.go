package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/josegonzalez/tidepool/internal/directsession"
)

// Direct sessions on a registered host (PRD §7.35.4): the line that lets a
// lease in runs the recorder with the lease's id, and the agent records the
// session as the lease's, whose user and login the control server knows. The
// accounts and their login shells are the host's own, so whoever has a shell
// in one can have it start something else than the recorder, and anybody who
// shares it can name another's lease: what is recorded is best effort.

// hostDirectName keeps what the control server last said of direct logins, so
// that they are recorded, and ended, while it can't be reached.
const hostDirectName = "host-direct.json"

// uidsEvery is how often a connection of an account that isn't known has the
// agent look up all accounts again, as one may have been made anew. One whose
// look-up failed is looked up again after as long.
const uidsEvery = 10 * time.Second

// hostLeases is what the control server last said of direct logins.
type hostLeases struct {
	Host   string        `json:"host"`
	Logins []directLogin `json:"logins"`
	// Ended are the leases whose open sessions are to end: their users may
	// no longer log in. One that only expired isn't among them, as a session
	// goes on as long as its user may have it.
	Ended []string `json:"ended"`
}

// forLeases has the agent record the direct sessions of a registered host.
// Call it before run.
func (d *directSessions) forLeases() {
	d.host = true
	b, err := os.ReadFile(filepath.Join(d.stateDir, hostDirectName)) //nolint:gosec // G304: the agent's own state folder
	if err == nil {
		_ = json.Unmarshal(b, &d.leases)
	}
}

// takeLeases takes what the control server says now. The sessions that are to
// end are left to endLeased, once sshd lets nobody in for them.
func (d *directSessions) takeLeases(l hostLeases) error {
	d.mu.Lock()
	d.leases = l
	d.mu.Unlock()
	b, err := json.Marshal(l)
	if err != nil {
		return err
	}
	return writeFile(d.stateDir, hostDirectName, b)
}

// endLeased ends the open sessions whose lease ended, and those that wait to
// be resumed. A session that is starting finds out by itself (Server.session).
func (d *directSessions) endLeased() { d.endWhere(d.leaseEnded) }

func (d *directSessions) endWhere(ended func(lease string) bool) {
	d.mu.Lock()
	srv, sp := d.srv, d.spool
	d.mu.Unlock()
	n := 0
	if srv != nil {
		n = srv.EndLeases(ended, directsession.MsgLeaseEnded)
	}
	if sp != nil {
		n += sp.EndHeldLeases(ended)()
	}
	if n > 0 {
		d.log.Info("agent: ended direct sessions whose user may no longer log in", slog.Int("sessions", n))
	}
}

// unsent says which sessions the control server didn't get before the host was
// deregistered. It takes none of them any more, and they are the only record
// of what was done, so they are left to the host's admin.
func (d *directSessions) unsent() error {
	dir := filepath.Join(d.stateDir, spoolDirName)
	des, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	n := 0
	for _, de := range des {
		if filepath.Ext(de.Name()) == ".json" {
			n++
		}
	}
	if err != nil || n == 0 {
		return err
	}
	return fmt.Errorf("the control server didn't get %d of them before the host was deregistered; they are in %s and may hold what was typed, so read or delete them there", n, dir)
}

// leaseEnded reports whether the lease's sessions are to end.
func (d *directSessions) leaseEnded(lease string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Contains(d.leases.Ended, lease)
}

// leased is the login that the lease lets in now.
func (d *directSessions) leased(lease string) (directLogin, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, l := range d.leases.Logins {
		if l.Lease == lease {
			return l, true
		}
	}
	return directLogin{}, false
}

// leasePolicy is the recording policy of the lease's sessions.
func (d *directSessions) leasePolicy(lease string) string {
	l, _ := d.leased(lease)
	return l.Recording
}

// leaseAccount is directsession.ServerOptions.Lease: the user of a socket's
// peer credentials must be the lease's login.
func (d *directSessions) leaseAccount(ctx context.Context, lease string, uid int) (directsession.Account, string) {
	l, ok := d.leased(lease)
	if !ok {
		return directsession.Account{}, "this login has ended, or the Tidepool agent doesn't know it yet; connect again"
	}
	of, err := d.uidOf(ctx, l.Login)
	switch {
	case err != nil:
		d.log.Error("agent: looking up the account of a direct login failed", slog.String("login", l.Login), slog.String("error", err.Error()))
		return directsession.Account{}, "the Tidepool agent couldn't look up this account on the host; connect again"
	case of != uid:
		return directsession.Account{}, "this session isn't of the account that its certificate is for"
	}
	return directsession.Account{Login: l.Login, UID: uid}, ""
}

// knownUID is directsession.ServerOptions.Known: whether the uid is of an
// account that a direct login is for now, or that has a session waiting to be
// resumed. Nobody else gets as far as sending the agent something. The uids
// are kept, and so is that a look-up failed, so that connections don't each
// start a process.
func (d *directSessions) knownUID(ctx context.Context, uid int) bool {
	if known, _ := d.cachedUID(uid); known {
		return true
	}
	d.looking.Lock()
	defer d.looking.Unlock()
	known, logins := d.cachedUID(uid)
	if known {
		return true
	}
	now := d.clock.Now()
	all := now.Sub(d.looked) >= uidsEvery
	d.mu.Lock()
	uids := make(map[string]int, len(logins))
	for _, login := range logins {
		if of, ok := d.uids[login]; ok {
			uids[login] = of
		}
	}
	d.mu.Unlock()
	missed := make(map[string]time.Time)
	for _, login := range logins {
		if _, ok := uids[login]; ok && !all {
			continue
		}
		if at, ok := d.missed[login]; ok && now.Sub(at) < uidsEvery {
			missed[login] = at
			continue
		}
		of, err := d.uidOf(ctx, login)
		if err != nil {
			missed[login] = now
			d.log.Error("agent: looking up the account of a direct login failed", slog.String("login", login), slog.String("error", err.Error()))
			continue
		}
		uids[login] = of
	}
	d.missed = missed
	if all {
		d.looked = now
	}
	d.mu.Lock()
	d.uids = uids
	d.mu.Unlock()
	known, _ = d.cachedUID(uid)
	return known
}

// cachedUID is knownUID going by the uids that are kept, and the logins they
// are to be of.
func (d *directSessions) cachedUID(uid int) (known bool, logins []string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.spool != nil {
		logins = d.spool.HeldLogins()
	}
	for _, l := range d.leases.Logins {
		logins = append(logins, l.Login)
	}
	slices.Sort(logins)
	logins = slices.Compact(logins)
	return slices.ContainsFunc(logins, func(login string) bool { of, ok := d.uids[login]; return ok && of == uid }), logins
}

// passwd is the entry of a login or a uid in the passwd database, wherever
// the host keeps it, nil when it has none.
func (d *directSessions) passwd(ctx context.Context, key string, field int) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, stepTimeout)
	defer cancel()
	if getent, err := d.sys.LookPath("getent"); err == nil {
		out := newTail(maxStepOutput)
		err := d.sys.Run(ctx, out, getent, "passwd", key)
		if code, ok := errors.AsType[interface {
			error
			ExitCode() int
		}](err); ok && code.ExitCode() == 2 {
			return nil, nil
		}
		if err != nil {
			return nil, &outputError{err: fmt.Errorf("getent failed: %w", err), output: out.String()}
		}
		if f := entryIn(out.String(), key, field); f != nil {
			return f, nil
		}
		// Only its exit status says that there is none. On a full disk it can
		// print nothing and say that all went well.
		return nil, fmt.Errorf("getent found %s and didn't print its entry", key)
	}
	b, err := d.sys.ReadFile(passwdFile)
	if err != nil {
		return nil, err
	}
	return entryIn(string(b), key, field), nil
}

// entryIn is the entry in text whose field is key, nil for none.
func entryIn(text, key string, field int) []string {
	for line := range strings.Lines(text) {
		if f := strings.Split(strings.TrimSpace(line), ":"); len(f) == 7 && f[field] == key {
			return f
		}
	}
	return nil
}

// uidOf is the login's uid, -1 when it has none.
func (d *directSessions) uidOf(ctx context.Context, login string) (int, error) {
	f, err := d.passwd(ctx, login, 0)
	if f == nil {
		return -1, err
	}
	uid, err := strconv.Atoi(f[2])
	if err != nil {
		return -1, fmt.Errorf("the entry of %s has no uid: %w", login, err)
	}
	return uid, nil
}

// loginOf is the login with the uid, "" for none. The token a session is
// resumed with tells whose it is; this only names the account.
func (d *directSessions) loginOf(ctx context.Context, uid int) string {
	f, err := d.passwd(ctx, strconv.Itoa(uid), 2)
	if err != nil {
		d.log.Error("agent: looking up the account of a direct session failed", slog.Int("uid", uid), slog.String("error", err.Error()))
	}
	if f == nil {
		return ""
	}
	return f[0]
}

package agent

import (
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/enroll"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/tunnel"
)

// A deregistered host (PRD §7.35.11). An agent whose certificate is refused
// or expired asks the control server, which it knows by the TLS CA, whether
// its host is deregistered. Only then, and never because the server can't be
// reached or doesn't know the host, it undoes what it set up on the host,
// says what it did, and stays idle.

// departureName is the file of the state directory that says that the host
// is deregistered and how far undoing what the agent set up there is.
const departureName = "deregistered.json"

// departure is what departureName holds.
type departure struct {
	ID   string `json:"id"`
	Name string `json:"name,omitempty"`
	// Token is the SHA-256 of the last join token the host used, which
	// enrolls nothing any more.
	Token       string `json:"token_sha256,omitempty"`
	RemoveHomes bool   `json:"remove_homes,omitempty"`
	// SoFar is what it undid when it was cut short, whose steps may find
	// nothing the next time.
	SoFar enroll.Cleanup `json:"so_far,omitzero"`
	// Did is what the agent undid, nil until it is done.
	Did *enroll.Cleanup `json:"did,omitempty"`
	// Shut is set while the host's own ways in may still be closed, which is
	// tried again until they aren't.
	Shut bool `json:"shut,omitempty"`
	// Told is set once the control server has it, or won't take it.
	Told bool `json:"told,omitempty"`
}

// errDeparted means that the agent's host is deregistered.
var errDeparted = errors.New("agent: the host is deregistered")

const (
	// idleEvery is how often the agent of a deregistered host looks for a
	// join token that enrolls the machine again.
	idleEvery = time.Minute
	// openSlowly is how long a host that its own settings keep closed waits
	// before the agent looks again.
	openSlowly = time.Hour
	// maxCleanupReport bounds what the agent says it did, below what the
	// control server takes.
	maxCleanupReport = 128 << 10
)

// departure reads the file, false when there is none to read.
func (a *Agent) departure() (d departure, ok bool) {
	b, err := os.ReadFile(filepath.Join(a.dir, departureName))
	return d, err == nil && json.Unmarshal(b, &d) == nil && d.ID != ""
}

func (a *Agent) saveDeparture(d departure) error {
	b, err := json.Marshal(d)
	if err != nil {
		return err
	}
	return writeFile(a.dir, departureName, b)
}

// askDeregistered asks the control server whether the host of id is
// deregistered, saying what the agent undid there, "" for nothing yet.
func (a *Agent) askDeregistered(ctx context.Context, id Identity, report string) (gen.AgentDeregistered, error) {
	var out gen.AgentDeregistered
	key, ok := id.Cert.PrivateKey.(*ecdsa.PrivateKey)
	if !ok {
		return out, errBadIdentity
	}
	at := a.clock.Now().UTC().Truncate(time.Second)
	sig, err := ecdsa.SignASN1(rand.Reader, key, enroll.DeregisteredDigest(pki.SerialString(id.Leaf.SerialNumber.Bytes()), hostID(id), at, report))
	if err != nil {
		return out, err
	}
	req := gen.AgentDeregisteredRequest{Signature: sig, SignedAt: at,
		Certificate: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: id.Leaf.Raw}))}
	if report != "" {
		req.Report = &report
	}
	ctx, cancel := context.WithTimeout(ctx, attemptTimeout)
	defer cancel()
	if err := a.post(ctx, "/agent/deregistered", nil, req, &out); err != nil {
		return out, err
	}
	if out.HostId != hostID(id) {
		return out, fmt.Errorf("agent: the control server says that the host %q is deregistered, and this is %q", out.HostId, hostID(id))
	}
	return out, nil
}

// definite reports whether err is an answer of the control server's that
// asking again won't change: no deregistration of the host is recorded, or
// it is of a release that knows nothing of this. A wrong clock is mended.
func definite(err error) bool {
	ae, ok := errors.AsType[*APIError](err)
	return ok && ae.Code != "clock_skew" && ae.Status >= 400 && ae.Status < 500 && ae.Status != http.StatusTooManyRequests && ae.Status != http.StatusRequestTimeout
}

// departed is errDeparted once the control server says that the host of id,
// whose certificate it refused or which expired, is deregistered, and nil
// when it isn't. Another error means that it couldn't say, and the identity
// has to stay until it does.
func (a *Agent) departed(ctx context.Context, id Identity) error {
	if !isHost(id) {
		return nil
	}
	ans, err := a.askDeregistered(ctx, id, "")
	if definite(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("agent: asking whether the host is deregistered: %w", err)
	}
	d := departure{ID: hostID(id), RemoveHomes: ans.RemoveHomes}
	if rec, ok := a.hostRecord(); ok && rec.ID == d.ID {
		d.Name, d.Token = rec.Name, rec.Token
	}
	if err := a.saveDeparture(d); err != nil {
		return fmt.Errorf("agent: noting that the host is deregistered: %w", err)
	}
	return errDeparted
}

// leave does what is left to do on a deregistered host, and then waits
// until ctx ends or a join token enrolls the machine again. It returns at
// once on a host that isn't deregistered.
func (a *Agent) leave(ctx context.Context) {
	d, ok := a.departure()
	if !ok {
		return
	}
	a.openNext = time.Time{}
	log := a.log.With(slog.String("host", d.ID), slog.String("name", d.Name))
	if d.Did == nil {
		log.Warn("agent: the host is deregistered; removing what Tidepool set up on it")
		did, shut := a.cleanUp(ctx, d.ID, d.RemoveHomes, d.SoFar, func(soFar enroll.Cleanup) {
			d.SoFar = soFar
			a.noteDeparture(log, d)
		})
		if ctx.Err() != nil {
			// The next agent starts over.
			return
		}
		d.Did, d.SoFar, d.Shut = &did, enroll.Cleanup{}, shut
		// A token that was typed or piped in isn't asked for in the
		// process that found out.
		a.leftNow = true
		a.noteDeparture(log, d)
		for _, it := range did.Removed {
			log.Info("agent: " + it)
		}
		for _, it := range did.Left {
			log.Error("agent: left on the host: " + it)
		}
	}
	if !d.Told {
		if !a.tellCleanup(ctx, log, &d) {
			return
		}
		d.Told = true
		a.noteDeparture(log, d)
	}
	// Its certificate is good for nothing else.
	if err := a.forget(); !errors.Is(err, errNoIdentity) {
		log.Warn("agent: removing the certificate of the deregistered host failed", slog.String("error", err.Error()))
	}
	log.Info("agent: the host is deregistered, so there is nothing left to do; remove the agent's service, or enroll the machine again with a new join token")
	for first := true; ctx.Err() == nil; first = false {
		a.reopen(ctx, log, &d)
		// A token that was asked for is asked for once.
		if (first || !a.fixedToken()) && a.newToken(d) {
			if err := os.Remove(filepath.Join(a.dir, departureName)); err != nil && !errors.Is(err, fs.ErrNotExist) {
				log.Error("agent: enrolling the machine again failed", slog.String("error", err.Error()))
			} else {
				a.checked = false
				return
			}
		}
		a.sleep(ctx, idleEvery)
	}
}

func (a *Agent) fixedToken() bool { return a.enroll != nil && a.enroll.FixedToken }

// noteDeparture saves d. When that fails the next agent does again what d
// says is done, which finds nothing to do.
func (a *Agent) noteDeparture(log *slog.Logger, d departure) {
	if err := a.saveDeparture(d); err != nil {
		log.Warn("agent: noting how far leaving the host is failed", slog.String("error", err.Error()))
	}
}

// newToken reports whether there is a join token that the deregistered host
// didn't use.
func (a *Agent) newToken(d departure) bool {
	if a.enroll == nil || (a.fixedToken() && a.leftNow) {
		return false
	}
	token, err := a.token()
	if err != nil || token == "" || tokenSum(token) == d.Token {
		return false
	}
	if a.fixedToken() {
		// It can't be read a second time.
		a.token = func() (string, error) { return token, nil }
	}
	return true
}

// tellCleanup tells the control server what the agent undid, until it has
// it or won't take it, and goes on trying to open a closed host meanwhile. It
// is false when ctx ended before.
func (a *Agent) tellCleanup(ctx context.Context, log *slog.Logger, d *departure) bool {
	id, err := loadIdentity(a.dir)
	if a.cur != nil {
		id, err = *a.cur, nil
	}
	if err != nil {
		log.Warn("agent: can't tell the control server what was removed from the host", slog.String("error", err.Error()))
		return true
	}
	report := cleanupReport(*d.Did)
	wait := Backoff{Min: a.backoff.Min, Max: a.backoff.Max, Rand: a.backoff.Rand}
	for {
		_, err := a.askDeregistered(ctx, id, report)
		if err == nil {
			return true
		}
		if ctx.Err() != nil {
			return false
		}
		if definite(err) {
			log.Warn("agent: the control server doesn't take what was removed from the host", slog.String("error", err.Error()))
			return true
		}
		pause := wait.Next()
		if ae, ok := errors.AsType[*APIError](err); ok {
			pause = max(pause, ae.RetryAfter)
		}
		log.Warn("agent: telling the control server what was removed from the host failed; trying again", slog.String("error", err.Error()),
			slog.String("wait", pause.String()))
		a.sleep(ctx, pause)
		a.reopen(ctx, log, d)
	}
}

// cleanupReport is did as the control server takes it, without the last of
// what was removed, and then of what was left, when it is too long.
func cleanupReport(did enroll.Cleanup) string {
	for {
		b, _ := json.Marshal(did)
		if len(b) <= maxCleanupReport {
			return string(b)
		}
		if n := len(did.Removed); n > 0 {
			did.Removed = did.Removed[:n/2]
		} else {
			did.Left = did.Left[:len(did.Left)/2]
		}
	}
}

// undone collects what cleanUp did.
type undone struct{ enroll.Cleanup }

// did adds what one step removed, "" for nothing.
func (u *undone) did(did string) {
	if did != "" && !slices.Contains(u.Removed, did) {
		u.Removed = append(u.Removed, did)
	}
}

// note adds what one step removed, "" for nothing, and why it left the rest,
// in place of why it did before the clean-up was cut short.
func (u *undone) note(what, did string, err error) {
	u.did(did)
	u.Left = slices.DeleteFunc(u.Left, func(it string) bool { return strings.HasPrefix(it, what+": ") })
	if err != nil {
		msg, output := details(err)
		if output != "" {
			msg += ": " + strings.Join(strings.Fields(output), " ")
		}
		u.Left = append(u.Left, what+": "+keepStart(msg, maxWhy))
	}
}

// cleanUp undoes what the agent set up on the machine as the host with that
// id. The host's own ways in come first, so nothing that fails after leaves
// its operator out, and removing homes, which can take long, last. What
// fails keeps nothing else from being undone, and what is gone already is nothing to do, so it can
// run again after it was cut short, with what it had done as soFar, which
// save keeps after each step. shut is true when the host's own ways in may
// still be closed.
func (a *Agent) cleanUp(ctx context.Context, host string, removeHomes bool, soFar enroll.Cleanup, save func(enroll.Cleanup)) (did enroll.Cleanup, shut bool) {
	a.hostSettings.Lock()
	defer a.hostSettings.Unlock()
	a.ownSSHD.Store(false)
	u := &undone{enroll.Cleanup{Removed: append([]string{}, soFar.Removed...), Left: append([]string{}, soFar.Left...)}}
	s := a.leavingSteps()
	s.departed = host
	step := func(what string, limit time.Duration, fn func(ctx context.Context) (string, error)) bool {
		if ctx.Err() != nil {
			return false
		}
		tctx, cancel := context.WithTimeout(ctx, limit)
		defer cancel()
		did, err := fn(tctx)
		if ctx.Err() != nil {
			// The next start says what is left.
			u.did(did)
		} else {
			u.note(what, did, err)
		}
		save(u.Cleanup)
		return err == nil
	}
	shut = !step("the host's own ways in", stepTimeout, s.hostOpen)
	var gone, homes []string
	for _, login := range a.guestLogins(u) {
		unlock, err := a.guests.account(ctx, login)
		if err != nil {
			break
		}
		g := a.guestSteps()
		g.departed = host
		if step("the account "+login, guestTimeout+stepTimeout, func(ctx context.Context) (string, error) {
			return g.dropAccount(ctx, login)
		}) {
			gone = append(gone, login)
			step("the group "+login, stepTimeout, func(ctx context.Context) (string, error) { return g.dropGroup(ctx, login) })
			closed := false
			step("the home of "+login, stepTimeout, func(ctx context.Context) (did string, err error) {
				closed, err = g.closeHome(ctx, login)
				if closed && !removeHomes {
					did = "kept " + homeOf(login) + ", for root only"
				}
				return did, err
			})
			if closed && removeHomes {
				homes = append(homes, login)
			}
			step("the mail of "+login, stepTimeout, func(ctx context.Context) (string, error) { return g.dropMail(ctx, login, removeHomes) })
		}
		unlock()
	}
	// Before the keys to look for are gone. Without them this was done
	// before, and what it found stands.
	if _, err := s.sys.Stat(SSHCAFile); !errors.Is(err, fs.ErrNotExist) {
		step("the trust in the SSH CA", stepTimeout, func(context.Context) (string, error) { return "", s.trustElsewhere() })
	}
	step("the direct logins", stepTimeout, func(ctx context.Context) (string, error) {
		_, err := s.writeDirect(ctx, "", nil)
		if terr := a.direct.takeLeases(hostLeases{}); terr != nil {
			err = errors.Join(err, terr)
		}
		a.direct.endWhere(func(string) bool { return true })
		return "", err
	})
	step("the recordings of direct sessions", stepTimeout, func(context.Context) (string, error) { return "", a.direct.unsent() })
	step("sshd's settings", stepTimeout, func(ctx context.Context) (string, error) {
		did, err := s.dropSettings(ctx)
		if err == nil && s.unseen() {
			// They were taken out before the clean-up was cut short.
			if _, err = s.reloadHost(ctx); errors.Is(err, errUnseen) {
				err = errNotRead
			}
		}
		return did, err
	})
	step("the listener for the gateway", stepTimeout, func(ctx context.Context) (string, error) {
		_, serr := s.sys.Stat(filepath.Join(ownUnitDir, ownSocket))
		if err := a.direct.gateway.own.remove(ctx); err != nil || serr != nil {
			return "", err
		}
		return "removed the listener for the gateway's connections", nil
	})
	for _, login := range homes {
		step("the home of "+login, homeTimeout, func(ctx context.Context) (string, error) { return s.removeHome(ctx, login) })
	}
	// The accounts' files stay until their homes are done, so that a
	// clean-up that starts over finds them.
	for _, login := range gone {
		step("the file of the account "+login, stepTimeout, func(context.Context) (string, error) {
			return "", s.sys.Remove(GuestsDir + "/" + login)
		})
	}
	step("the agent's folders", stepTimeout, func(context.Context) (string, error) { return "", s.dropFolders() })
	return u.Cleanup, shut
}

// leavingSteps are the steps that take the agent's settings out of sshd's.
func (a *Agent) leavingSteps() steps {
	return steps{sys: a.boot.steps.sys, stateDir: a.dir, clock: a.clock, unchecked: true}
}

// reopen tries openLate where the clean-up left the host closed, seldom
// once only its operator can open it.
func (a *Agent) reopen(ctx context.Context, log *slog.Logger, d *departure) {
	if !d.Shut || a.clock.Now().Before(a.openNext) {
		return
	}
	if err := a.openLate(ctx); err != nil {
		if errors.Is(err, errOwnClosed) {
			a.openNext = a.clock.Now().Add(openSlowly)
		}
		log.Error("agent: the host's own ways in may still be closed; trying again", slog.String("error", err.Error()))
		return
	}
	d.Shut = false
	a.noteDeparture(log, *d)
	log.Info("agent: the host's own ways in are open again")
}

// openLate opens the host's own ways in after the clean-up couldn't, and
// takes out what it left in sshd's settings.
func (a *Agent) openLate(ctx context.Context) error {
	a.hostSettings.Lock()
	defer a.hostSettings.Unlock()
	ctx, cancel := context.WithTimeout(ctx, stepTimeout)
	defer cancel()
	s := a.leavingSteps()
	if _, err := s.hostOpen(ctx); err != nil {
		return err
	}
	_, err := s.dropSettings(ctx)
	return err
}

// guestLogins are the logins of the accounts the agent has files of.
func (a *Agent) guestLogins(u *undone) []string {
	des, err := a.boot.steps.sys.ReadDir(GuestsDir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		u.note("the accounts", "", err)
	}
	var out []string
	for _, de := range des {
		if loginRE.MatchString(de.Name()) {
			out = append(out, de.Name())
		}
	}
	return out
}

// dropAccount takes the account's sudo away, whoever has the login now, ends
// the account as when its user loses it, and removes it from the host. The
// caller holds the account's lock.
func (s steps) dropAccount(ctx context.Context, login string) (did string, err error) {
	unlock := s.lockFiles()
	_, serr := s.hostSudoers(ctx, login, false)
	unlock()
	if serr != nil {
		serr = fmt.Errorf("taking its sudo away: %w", serr)
	}
	mark, _, err := s.readMark(GuestsDir + "/" + login)
	if err != nil {
		return "", errors.Join(serr, err)
	}
	if _, err := s.ours(login, mark); err != nil {
		return "", errors.Join(serr, err)
	}
	if _, err := s.hostGuest(ctx, tunnel.GuestRequest{Login: login, UID: mark.uid, GID: mark.uid, Remove: true}); err != nil {
		return "", err
	}
	defer s.lockFiles()()
	removed, err := s.removeAccount(ctx, login)
	if removed {
		did = fmt.Sprintf("removed the account %s (uid %d)", login, mark.uid)
	}
	if err != nil {
		return did, err
	}
	return did, s.deny(login, false)
}

// ours is the login's entry in the host's own files, nil for none. It is an
// error when that isn't the account the agent made.
func (s steps) ours(login string, mark guestMark) ([]string, error) {
	entry, err := s.passwdEntry(login)
	if err != nil || entry == nil {
		return nil, err
	}
	if entry[2] != strconv.Itoa(mark.uid) {
		return nil, fmt.Errorf("its uid is %s and not %d, which Tidepool gave it, so it is somebody else's now", entry[2], mark.uid)
	}
	if mark.dropped {
		return nil, errors.New("it was made after the clean-up had removed Tidepool's, so it is somebody else's now")
	}
	return entry, nil
}

// removeAccount removes an account that was ended, when it is there, and
// reports whether it did. What it finds is noted in the account's file
// right before, and only stays when the account is gone: a later clean-up
// can't tell by it whose the home is by then. The caller holds the lock on
// the account files.
func (s steps) removeAccount(ctx context.Context, login string) (removed bool, err error) {
	marker := GuestsDir + "/" + login
	// Ending the account changed the file, and took a while.
	mark, known, err := s.readMark(marker)
	if err != nil || !known {
		return false, err
	}
	entry, err := s.ours(login, mark)
	if err != nil || entry == nil {
		return false, err
	}
	before := mark
	before.found, before.closed, before.home = "", folderID{}, ""
	mark.found, mark.closed, mark.home = s.departed, folderID{}, ""
	if filepath.Clean(entry[5]) != homeOf(login) {
		mark.home = entry[5]
	}
	if _, err := s.writeIfChanged(marker, mark.bytes(), 0o644); err != nil {
		return false, err
	}
	if err := s.userdel(ctx, login); err != nil {
		_, werr := s.writeIfChanged(marker, before.bytes(), 0o644)
		return false, errors.Join(err, werr)
	}
	mark.dropped = true
	_, err = s.writeIfChanged(marker, mark.bytes(), 0o644)
	return true, err
}

// found reports whether this clean-up found the account that mark is of, and
// not one before it.
func (s steps) found(mark guestMark) bool { return s.departed != "" && mark.found == s.departed }

// userdel removes the account, but not its home.
func (s steps) userdel(ctx context.Context, login string) error {
	tool, err := s.sys.LookPath("userdel")
	if err != nil {
		tool, err = s.sys.LookPath("deluser")
	}
	if err != nil {
		return errors.New("neither userdel nor deluser is installed; it is locked, and none of its processes is left")
	}
	rerr := s.run(ctx, tool, login)
	entry, err := s.passwdEntry(login)
	if err != nil {
		return err
	}
	if entry != nil {
		return cmp.Or(rerr, fmt.Errorf("%s left it there", filepath.Base(tool)))
	}
	return nil
}

// dropGroup removes the group the agent made for an account that is gone,
// which userdel leaves on some hosts.
func (s steps) dropGroup(ctx context.Context, login string) (string, error) {
	mark, known, err := s.readMark(GuestsDir + "/" + login)
	if err != nil || !known {
		return "", err
	}
	defer s.lockFiles()()
	groups, err := s.readIDs(groupFile)
	if err != nil {
		return "", err
	}
	if gid, ok := groups.byName[login]; !ok || gid != mark.uid {
		return "", nil
	}
	b, err := s.sys.ReadFile(passwdFile)
	if err != nil {
		return "", err
	}
	for line := range strings.SplitSeq(string(b), "\n") {
		if f := strings.Split(line, ":"); len(f) > 3 && f[3] == strconv.Itoa(mark.uid) {
			return "", fmt.Errorf("it is the group of the account %s, so it was left as it is", f[0])
		}
	}
	tool, err := s.sys.LookPath("groupdel")
	if err != nil {
		tool, err = s.sys.LookPath("delgroup")
	}
	if err != nil {
		return "", err
	}
	if err := s.run(ctx, tool, login); err != nil {
		return "", err
	}
	return "removed the group " + login, nil
}

// realPath is path without the symbolic links in it, as on a host whose
// /home is one to /var/home.
func (s steps) realPath(path string) (string, error) {
	done, left := "/", strings.Split(path, "/")
	for links := 0; len(left) > 0; {
		next := filepath.Join(done, left[0])
		left = left[1:]
		to, err := s.sys.Readlink(next)
		if errors.Is(err, syscall.EINVAL) {
			done = next
			continue
		}
		if err != nil {
			return "", err
		}
		if links++; links > maxLinks {
			return "", fmt.Errorf("%s has too many symbolic links", path)
		}
		if filepath.IsAbs(to) {
			done = "/"
		}
		left = append(strings.Split(to, "/"), left...)
	}
	return done, nil
}

// inPath reports whether p is path or below it.
func inPath(p, path string) bool { return p == path || strings.HasPrefix(p, path+"/") }

// mountUnder is a mount point at path, which whole says, or below it, ""
// for none.
func (s steps) mountUnder(path string) (at string, whole bool, err error) {
	b, err := s.sys.ReadFile(mountInfo)
	if err != nil {
		return "", false, fmt.Errorf("reading what is mounted: %w", err)
	}
	// The list has the paths without links.
	path, err = s.realPath(path)
	if err != nil {
		return "", false, err
	}
	for _, at := range slices.Sorted(maps.Keys(mountPoints(string(b)))) {
		if inPath(at, path) {
			return at, at == path, nil
		}
	}
	return "", false, nil
}

// heldBy says which account in the host's own files has the uid, as one that
// was renamed, or a home at path or in it, "" for none. path is "" for the uid alone.
func (s steps) heldBy(uid int, path string) (string, error) {
	b, err := s.sys.ReadFile(passwdFile)
	if err != nil {
		return "", err
	}
	resolved := func(p string) string {
		if r, err := s.realPath(p); err == nil {
			return r
		}
		return filepath.Clean(p)
	}
	for line := range strings.SplitSeq(string(b), "\n") {
		f := strings.Split(line, ":")
		if len(f) < 3 {
			continue
		}
		if id, err := strconv.Atoi(f[2]); err == nil && id == uid {
			return fmt.Sprintf("the account %s has the uid %d", f[0], uid), nil
		}
		if path != "" && len(f) > 5 && inPath(resolved(f[5]), resolved(path)) {
			return fmt.Sprintf("it is the home of the account %s", f[0]), nil
		}
	}
	return "", nil
}

// directoryTimeout bounds asking the host's directories about an account.
const directoryTimeout = 10 * time.Second

// held is heldBy for an account that is gone, and also says who has its
// login or uid in a directory the host uses, as getent finds them. It is an
// error when getent fails. That getent finds nobody is no proof, as it also
// says so of a directory that is down (hostMark.found).
func (s steps) held(ctx context.Context, login string, uid int, path string) (string, error) {
	if who, err := s.heldBy(uid, path); err != nil || who != "" {
		return who, err
	}
	ctx, cancel := context.WithTimeout(ctx, directoryTimeout)
	defer cancel()
	for _, key := range []string{strconv.Itoa(uid), login} {
		name, err := s.lookup(ctx, "passwd", key)
		if err != nil {
			return "", fmt.Errorf("looking for the account %s in the host's directories failed: %w", key, err)
		}
		if name != "" {
			return fmt.Sprintf("a directory the host uses has the account %s (looked up as %s)", name, key), nil
		}
	}
	return "", nil
}

// notFound is why something of a login is left whose account the clean-up
// didn't find.
func notFound(path string) error {
	return fmt.Errorf("the account was gone from %s before the clean-up, and %s may be that of a user of a directory by now, so it was left as it is", passwdFile, path)
}

// homeTimeout bounds removing one home.
const homeTimeout = time.Hour

// closeHome gives the home the agent made for an account that is gone to
// root and closes it to everyone else, as the account's uid may be another's
// next, and reports whether it did. A home that isn't the account's own
// folder any more, that another account has, or that is a mount, is left as
// it is, and so is one whose account the clean-up didn't find.
func (s steps) closeHome(ctx context.Context, login string) (closed bool, err error) {
	path, marker := homeOf(login), GuestsDir+"/"+login
	mark, known, err := s.readMark(marker)
	if err != nil || !known {
		// Without a file the account was never made, so a home isn't its.
		return false, err
	}
	if mark.home != "" {
		return false, fmt.Errorf("the host's admin made it %s, so it was left as it is", mark.home)
	}
	fi, err := s.sys.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !s.found(mark) {
		return false, notFound(path)
	}
	who, err := s.held(ctx, login, mark.uid, path)
	if err != nil {
		return false, fmt.Errorf("%w; %s was left as it is", err, path)
	}
	if who != "" {
		return false, fmt.Errorf("%s, so %s was left as it is", who, path)
	}
	if !fi.IsDir() {
		return false, fmt.Errorf("%s is a link or a file and not the folder Tidepool made, so it was left as it is", path)
	}
	// Root's is one that this clean-up closed before it was cut short.
	uid := ownerOf(fi)
	if uid == 0 && mark.closed != (folderID{}) && idOf(fi) != mark.closed {
		return false, fmt.Errorf("%s belongs to root, but isn't the folder that the clean-up closed, or the host's device numbers changed since, as after a restart, so it was left as it is; remove it yourself if you don't need it", path)
	}
	if uid != mark.uid && (uid != 0 || mark.closed == (folderID{})) {
		return false, fmt.Errorf("%s belongs to the uid %d and not to the account, so it was left as it is", path, uid)
	}
	_, whole, err := s.mountUnder(path)
	if err != nil {
		return false, err
	}
	if whole {
		return false, fmt.Errorf("%s is a mount, so it was left as it is", path)
	}
	chown, err := s.sys.LookPath("chown")
	if err != nil {
		return false, fmt.Errorf("giving %s to root: %w", path, err)
	}
	mark.closed = idOf(fi)
	if _, err := s.writeIfChanged(marker, mark.bytes(), 0o644); err != nil {
		return false, err
	}
	if err := s.run(ctx, chown, "-h", "0:0", path); err != nil {
		return false, err
	}
	if err := s.sys.Chmod(path, 0o700); err != nil {
		return false, err
	}
	return true, nil
}

// removeHome removes a home that closeHome closed, as long as it is still
// root's and nobody else's: other homes may have taken hours since. Nothing
// is removed while something is mounted in it.
func (s steps) removeHome(ctx context.Context, login string) (string, error) {
	path := homeOf(login)
	mark, _, err := s.readMark(GuestsDir + "/" + login)
	if err != nil {
		return "", err
	}
	if !s.found(mark) || mark.closed == (folderID{}) || mark.home != "" {
		return "", fmt.Errorf("%s isn't a home that the clean-up closed, so it was left as it is", path)
	}
	if _, err := s.sys.Lstat(path); errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	who, err := s.held(ctx, login, mark.uid, path)
	if err != nil {
		return "", fmt.Errorf("%w; %s was kept", err, path)
	}
	if who != "" {
		return "", fmt.Errorf("%s, so %s was kept", who, path)
	}
	at, _, err := s.mountUnder(path)
	if err != nil {
		return "", err
	}
	if at != "" {
		return "", fmt.Errorf("something is mounted at %s, so %s was kept, for root only", at, path)
	}
	if err := s.sys.RemoveTree(ctx, path, 0, mark.closed); err != nil {
		return "", fmt.Errorf("%s wasn't removed whole: %w", path, err)
	}
	return "removed " + path, nil
}

// ownerOf is the uid that owns the file, -1 when that isn't known.
func ownerOf(fi fs.FileInfo) int {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return int(st.Uid)
	}
	return -1
}

// mailDirs hold a mailbox for each login. One is often a link to the other.
var mailDirs = []string{"/var/spool/mail", "/var/mail"}

// dropMail removes the mailbox of an account that is gone, which useradd
// makes on some hosts, when it is empty or with remove, and otherwise gives
// it to root. Like a home, it is left as it is when it may be another's.
func (s steps) dropMail(ctx context.Context, login string, remove bool) (string, error) {
	mark, known, err := s.readMark(GuestsDir + "/" + login)
	if err != nil || !known {
		return "", err
	}
	var did []string
	for _, dir := range mailDirs {
		path := dir + "/" + login
		fi, err := s.sys.Lstat(path)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return strings.Join(did, "; "), err
		}
		if err != nil || ownerOf(fi) != mark.uid {
			continue
		}
		if !s.found(mark) {
			return strings.Join(did, "; "), notFound(path)
		}
		who, err := s.held(ctx, login, mark.uid, "")
		if err != nil {
			return strings.Join(did, "; "), fmt.Errorf("%w; %s was left as it is", err, path)
		}
		if who != "" {
			return strings.Join(did, "; "), fmt.Errorf("%s, so %s was left as it is", who, path)
		}
		if !fi.Mode().IsRegular() {
			return strings.Join(did, "; "), fmt.Errorf("%s isn't a file, so it was left as it is", path)
		}
		if remove || fi.Size() == 0 {
			if err := s.sys.Remove(path); err != nil {
				return strings.Join(did, "; "), err
			}
			did = append(did, "removed "+path)
			continue
		}
		chown, err := s.sys.LookPath("chown")
		if err == nil {
			err = s.run(ctx, chown, "-h", "0:0", path)
		}
		if err == nil {
			err = s.sys.Chmod(path, 0o600)
		}
		if err != nil {
			return strings.Join(did, "; "), fmt.Errorf("giving %s to root: %w", path, err)
		}
		did = append(did, "gave "+path+" to root")
	}
	return strings.Join(did, "; "), nil
}

// trustElsewhere is an error that names the files with the SSH CA's keys
// that sshd's settings name besides Tidepool's, as a host's admin puts them
// in their own: sshd goes on trusting the CA by them.
func (s steps) trustElsewhere() error {
	b, err := s.sys.ReadFile(SSHCAFile)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	ours := caKeysIn(b)
	conf, _, err := s.readSSHDConfig()
	if err != nil {
		return err
	}
	var found sshdConf
	if err := s.scanSSHD(conf, &found, false, 0); err != nil {
		return fmt.Errorf("reading sshd's settings: %w", err)
	}
	var where []string
	var errs []error
	for _, path := range found.caFiles {
		b, err := s.sys.ReadFile(path)
		if err != nil {
			if !errors.Is(err, fs.ErrNotExist) {
				errs = append(errs, err)
			}
			continue
		}
		if slices.ContainsFunc(caKeysIn(b), func(k string) bool { return slices.Contains(ours, k) }) {
			where = append(where, path)
		}
	}
	if len(where) > 0 {
		errs = append(errs, fmt.Errorf("sshd goes on trusting Tidepool's SSH CA, whose keys are also in %s; take them out there", strings.Join(where, " and ")))
	}
	return errors.Join(errs...)
}

// caKeysIn are the keys in a file as TrustedUserCAKeys names it.
func caKeysIn(b []byte) []string {
	var out []string
	for line := range strings.Lines(string(b)) {
		if k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line)); err == nil {
			out = append(out, string(k.Marshal()))
		}
	}
	return out
}

// errNotRead is that sshd may still have the agent's settings.
var errNotRead = errors.New("the settings are out of its files, but the agent didn't see sshd read them; check that sshd -t takes its settings and that they still let you in, then reload sshd")

// dropSettings takes all of the agent's settings out of sshd's, has it
// reload, and removes the SSH CA's keys, without which a setting that
// couldn't be taken out lets nobody in either.
func (s steps) dropSettings(ctx context.Context) (string, error) {
	did, err := s.dropFromSSHD(ctx)
	_, serr := s.sys.Stat(SSHCAFile)
	if rerr := s.sys.Remove(SSHCAFile); rerr != nil && !errors.Is(rerr, fs.ErrNotExist) {
		err = errors.Join(err, rerr)
	} else if serr == nil {
		did = strings.TrimPrefix(did+"; removed "+SSHCAFile, "; ")
	}
	return did, err
}

func (s steps) dropFromSSHD(ctx context.Context) (string, error) {
	if err := s.finishEdit(ctx); err != nil {
		return "", fmt.Errorf("finishing an interrupted change of sshd's settings: %w", err)
	}
	files, err := s.filesWith(func(own []byte) bool { return len(own) > 0 })
	if err != nil {
		return "", err
	}
	var paths []string
	var errs []error
	for _, f := range files {
		err := s.dropFile(ctx, f)
		if errors.Is(err, errUnseen) {
			err = errNotRead
		} else if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", f.path, err))
			continue
		}
		errs = append(errs, err)
		paths = append(paths, f.path)
	}
	// An empty drop-in says nothing to sshd, so removing it needs no reload.
	if b, err := s.sys.ReadFile(SSHDDropIn); err == nil && len(b) == 0 {
		errs = append(errs, s.sys.Remove(SSHDDropIn))
	}
	if len(paths) == 0 {
		return "", errors.Join(errs...)
	}
	return "took Tidepool's settings out of " + strings.Join(paths, " and "), errors.Join(errs...)
}

// dropFile takes the agent's settings out of one file.
func (s steps) dropFile(ctx context.Context, f ownFile) error {
	sshd, err := s.sys.LookPath("sshd")
	if err != nil {
		return err
	}
	e := sshdEdit{Path: f.path, Existed: true, Old: f.old, Mode: f.mode}
	if f.path == SSHDConfig {
		start, end := blockIn(f.old)
		if end < 0 {
			return fmt.Errorf("it has Tidepool's settings, but not the line %q after them, so the agent can't tell which are its own; remove them, check that sshd -t takes its settings and that they still let you in, then reload sshd", sshdBlockEnd)
		}
		if to, err := s.sys.Readlink(SSHDConfig); err == nil {
			return fmt.Errorf("it is a symbolic link to %s, so the agent doesn't change it", to)
		}
		e.New = slices.Concat(f.old[:start], f.old[end:])
	}
	_, err = s.editSSHD(ctx, sshd, e, func(context.Context) error { return nil }, nil)
	return err
}

// dropFolders removes the folders the agent made once they are empty.
func (s steps) dropFolders() error {
	var errs []error
	for _, dir := range []string{GuestsDir, PrincipalsDir} {
		des, err := s.sys.ReadDir(dir)
		if err != nil || len(des) > 0 {
			if err != nil && !errors.Is(err, fs.ErrNotExist) {
				errs = append(errs, err)
			}
			continue
		}
		errs = append(errs, s.sys.Remove(dir))
	}
	return errors.Join(errs...)
}

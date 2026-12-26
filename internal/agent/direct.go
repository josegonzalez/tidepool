package agent

import (
	"cmp"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/directsession"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/recording"
)

// Direct sessions (§7.12, §7.13.4): the agent writes the owner's keys,
// each forced through `tidepool session-record`, to the file sshd reads
// for the account (AuthorizedKeysFile), serves the recorders over its
// socket, keeps what they record in its spool, and sends it to the
// control server while its tunnel is open.
const (
	// AuthorizedKeysDir holds each account's keys for direct access,
	// which sshd reads (AuthorizedKeysFile ...%u); keys in a user's home
	// don't log in.
	AuthorizedKeysDir = "/etc/ssh/tidepool_authorized_keys"
	// DefaultExecutable is the agent's binary when it can't tell.
	DefaultExecutable = "/usr/local/bin/tidepool"
	// directStateName keeps what the last plan said for direct sessions,
	// so they're recorded while the control server can't be reached.
	directStateName = "direct.json"
	// spoolDirName is the spool's folder in the state directory.
	spoolDirName = "sessions"
	// uploadEvery is how often the agent sends what its spool holds
	// while a session is open.
	uploadEvery = 5 * time.Second
	// maxPiece is the most of a recording one request sends.
	maxPiece = 1 << 20
	// maxEndFiles is the most bytes of files in a report of a session's end,
	// of which the control server reads 2 MiB.
	maxEndFiles = 2<<20 - 4<<10
	// sweepEvery is how often the agent ends spooled sessions no
	// recorder holds, as one whose end couldn't be saved.
	sweepEvery = time.Minute
)

// directConfig is what the agent records direct sessions with.
type directConfig struct {
	ServerID string `json:"server_id"`
	Login    string `json:"login"`
	UID      int    `json:"uid"`
	Policy   string `json:"policy"`
}

// directSessions records the server's direct sessions.
type directSessions struct {
	sys      System
	stateDir string
	self     string
	socket   string
	clock    clock.Clock
	log      *slog.Logger
	backoff  Backoff
	// gateway keeps which of sshd's connections are the gateway's.
	gateway *gatewayConns
	// applying is held while an account's keys are written, and by settle.
	// Only under it does a revocation start. It guards want.
	applying sync.Mutex
	// want is the access that isn't in place yet, nil when there is none,
	// and placing wakes what puts it in place (keepPlacing). setting is
	// held while that sets the login shell, which can take minutes, and
	// taken before applying.
	want    *access
	placing chan struct{}
	setting sync.Mutex
	// ending waits for the revocations under way.
	ending sync.WaitGroup
	// revoking are the accounts whose access was taken away and whose
	// connections haven't all ended, and how many revocations of each are
	// under way. noteMu guards it and the note of it on disk.
	noteMu   sync.Mutex
	revoking map[revokee]*underWay
	// uptime is sinceBoot, or a test's.
	uptime func() time.Duration
	// homeNotice, when set, is the line written into each new direct
	// session, "" for none, as a temporary home's warning (§7.9.6).
	homeNotice func() string
	// agentSocket makes a socket for the owner's SSH agent in their
	// devcontainer (containerSockets.open).
	agentSocket func(ctx context.Context, uid int, r directsession.AgentRequest) (*directsession.AgentSocket, error)
	// shellOutput, when set, keeps what a usermod that failed printed, and
	// drops it for "".
	shellOutput func(a gen.AgentAccount, printed string)

	// host says that they are a registered host's (forLeases).
	host bool

	mu  sync.Mutex
	cfg directConfig
	// leases is what the control server last said of direct logins to a
	// registered host.
	leases hostLeases
	// uids are the uids of the accounts that may log in, by login, as last
	// looked up, -1 for one there isn't (knownUID).
	uids map[string]int
	// looking is held while they are looked up, and guards looked, which is
	// when all of them were, and missed, which is when each look-up that
	// failed did. It is taken before mu.
	looking sync.Mutex
	looked  time.Time
	missed  map[string]time.Time
	// allowed is each direct key's options, by fingerprint, as last
	// written; srv serves the recorders.
	allowed map[string]string
	srv     *directsession.Server
	// unheld are the revocations whose held sessions end once spool is
	// open.
	unheld []notedRevokee

	spool *recording.Spool
	// ready is closed once spool is open.
	ready chan struct{}
	kick  chan struct{}
	// sent is what the control server has of each spooled session.
	sent map[string]*sentState
	// swept is when the uploader last swept the spool.
	swept time.Time
	// piecesAfter is when the control server takes recordings again.
	piecesAfter time.Time
}

// sentState is what the control server has of a spooled session.
type sentState struct {
	id   string
	size int64
	// stopped is set once the recording can't be sent any further, so
	// it ends incomplete.
	stopped bool
}

func newDirectSessions(sys System, stateDir, self, socket string, c clock.Clock, log *slog.Logger, b Backoff) *directSessions {
	if self == "" {
		self = DefaultExecutable
	}
	d := &directSessions{sys: sys, stateDir: stateDir, self: self, socket: socket, clock: c, log: log, backoff: b,
		kick: make(chan struct{}, 1), placing: make(chan struct{}, 1), ready: make(chan struct{}), sent: map[string]*sentState{}, revoking: map[revokee]*underWay{}, uptime: sinceBoot, gateway: newGatewayConns(sys, c, log)}
	if b, err := os.ReadFile(filepath.Join(stateDir, directStateName)); err == nil { //nolint:gosec // G304: the agent's own state folder
		_ = json.Unmarshal(b, &d.cfg)
	}
	d.allowed = d.written(d.cfg.Login)
	return d
}

// heldBack starts the line of a key that the account keeps but that logs
// nobody in for now (share). sshd takes it for a comment.
const heldBack = "#held back: "

// written is each key's options in the keys an earlier agent wrote for
// login, those held back included, by fingerprint, so a key taken away
// while no agent ran ends the sessions opened meanwhile once the plan is
// read. nil when there is no file.
func (d *directSessions) written(login string) map[string]string {
	if !loginRE.MatchString(login) {
		return nil
	}
	b, err := d.sys.ReadFile(AuthorizedKeysDir + "/" + login)
	if err != nil {
		return nil
	}
	allowed := map[string]string{}
	for line := range strings.Lines(string(b)) {
		pub, _, opts, _, err := ssh.ParseAuthorizedKey([]byte(strings.TrimPrefix(line, heldBack)))
		if err != nil {
			continue
		}
		var keep []string
		for _, o := range opts {
			if !strings.HasPrefix(o, "command=") {
				keep = append(keep, o)
			}
		}
		allowed[ssh.FingerprintSHA256(pub)] = strings.Join(keep, ",")
	}
	return allowed
}

// forget drops the settings an earlier agent kept.
func (d *directSessions) forget() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.cfg, d.allowed = directConfig{}, nil
}

func (d *directSessions) config() directConfig {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.cfg
}

// changed wakes the uploader.
func (d *directSessions) changed() {
	select {
	case d.kick <- struct{}{}:
	default:
	}
}

// access is what an account's keys file should let in.
type access struct {
	cfg  directConfig
	keys []string
	// opts are the options of each key, "" for those it had, as of keys
	// that were held back when the agent started.
	opts string
}

// follow takes what a plan says for direct sessions: the recording policy
// and the account, kept in the state directory, and the owner's keys,
// written for sshd, none when the template doesn't allow direct access.
//
// What the plan takes away goes at once. The rest is in place on return
// unless the account's login shell has to be changed, which can take
// minutes, or something fails: keepPlacing then sees to it.
func (d *directSessions) follow(p gen.AgentBootstrap, serverID string) {
	d.take(p, serverID)
	if sh, ok := (loginShell{sys: d.sys, self: d.self}).current(p.Account.Login); (!ok || sh == directsession.ShellPath) && d.setting.TryLock() {
		err := d.placeNow()
		d.setting.Unlock()
		if err == nil {
			return
		}
	}
	d.wakePlacing()
}

// wakePlacing has keepPlacing try now.
func (d *directSessions) wakePlacing() {
	select {
	case d.placing <- struct{}{}:
	default:
	}
}

// take makes the plan's access the one wanted, and takes away what it
// doesn't give.
func (d *directSessions) take(p gen.AgentBootstrap, serverID string) {
	d.applying.Lock()
	defer d.applying.Unlock()
	policy := recording.PolicyOutput
	if p.Recording != nil {
		policy = string(*p.Recording)
	}
	w := &access{cfg: directConfig{ServerID: serverID, Login: p.Account.Login, UID: p.Account.Uid, Policy: policy}, opts: "restrict,pty"}
	d.mu.Lock()
	d.cfg = w.cfg
	d.mu.Unlock()
	if b, err := json.Marshal(w.cfg); err == nil {
		if err := writeFile(d.stateDir, directStateName, b); err != nil {
			d.log.Error("agent: saving the direct session settings", slog.String("error", err.Error()))
		}
	}
	if p.DirectKeys != nil {
		w.keys = *p.DirectKeys
	}
	if p.DirectPortForwarding != nil && *p.DirectPortForwarding {
		w.opts += ",port-forwarding"
	}
	if p.DirectAgentForwarding != nil && *p.DirectAgentForwarding {
		w.opts += ",agent-forwarding"
	}
	d.want = w
	// One that fails is tried again as the access is put in place.
	_ = d.share(w)
}

// takeHeld makes the keys that an earlier agent held back the access
// wanted, unless a plan came first, so that they log in again without the
// control server: the last plan it read allowed them.
func (d *directSessions) takeHeld() {
	d.applying.Lock()
	defer d.applying.Unlock()
	cfg := d.config()
	if d.want != nil || cfg.ServerID == "" || !loginRE.MatchString(cfg.Login) {
		return
	}
	b, err := d.sys.ReadFile(AuthorizedKeysDir + "/" + cfg.Login)
	if err != nil {
		return
	}
	w, held := &access{cfg: cfg}, false
	for line := range strings.Lines(string(b)) {
		key, back := strings.CutPrefix(strings.TrimSpace(line), heldBack)
		if held = held || back; key != "" && !strings.HasPrefix(key, "#") {
			w.keys = append(w.keys, key)
		}
	}
	if held {
		d.want = w
		d.wakePlacing()
	}
}

// keepPlacing puts the access wanted in place until ctx ends, trying again
// with the agent's backoff, whether the control server is there or not.
func (d *directSessions) keepPlacing(ctx context.Context) {
	d.takeHeld()
	wait := Backoff{Min: d.backoff.Min, Max: d.backoff.Max, Rand: d.backoff.Rand}
	var retry <-chan time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-d.placing:
		case <-retry:
		}
		retry = nil
		if err := d.place(); err != nil {
			after := wait.Next()
			d.log.Warn("agent: direct access isn't as the plan says yet; trying again", slog.String("error", err.Error()),
				slog.String("wait", after.String()))
			retry = d.clock.After(after)
			continue
		}
		wait.Reset()
	}
}

// place puts the access wanted in place.
func (d *directSessions) place() error {
	d.setting.Lock()
	defer d.setting.Unlock()
	return d.placeNow()
}

// placeNow makes the account's login shell Tidepool's and then has the
// wanted keys log in. Until the shell is, access stays as it was, less
// what was taken away (share). A plan that comes meanwhile takes this
// one's place, and is put in place after it. setting is held.
func (d *directSessions) placeNow() error {
	d.applying.Lock()
	w := d.want
	var err error
	if w != nil {
		err = d.share(w)
	}
	d.applying.Unlock()
	if w == nil || err != nil {
		return err
	}
	shell := loginShell{sys: d.sys, self: d.self}
	if len(w.keys) > 0 {
		// A key logs in only to an account whose login shell runs the
		// recorder first; an account the account step hasn't made yet
		// gets its keys once it has (steps.accountReady).
		ctx, cancel := context.WithTimeout(context.Background(), stepTimeout)
		err = shell.ensure(ctx, w.cfg.Login)
		cancel()
		if d.shellOutput != nil {
			printed := ""
			if err != nil {
				_, printed = details(err)
			}
			d.shellOutput(gen.AgentAccount{Login: w.cfg.Login, Uid: w.cfg.UID}, printed)
		}
	}
	d.applying.Lock()
	defer d.applying.Unlock()
	if d.want != w {
		return nil
	}
	keys := w.keys
	switch {
	case errors.Is(err, errNoAccount) && w.opts != "":
		keys = nil
	case err != nil:
		d.log.Error("agent: setting the login shell for direct access failed; no key is added until it is set",
			slog.String("error", err.Error()), slog.Bool("logins_refused", !shell.set(w.cfg.Login)))
		return errors.Join(fmt.Errorf("setting the login shell for direct access: %w", err), d.share(w))
	}
	if err := d.grant(w.cfg, keys, d.granted(w, w.opts == ""), false); err != nil {
		return err
	}
	d.want = nil
	return nil
}

// granted gives each key the options w gives it, or with shared only
// those the account's keys file has now.
func (d *directSessions) granted(w *access, shared bool) func(fp string) (string, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	last := d.allowed
	return func(fp string) (string, bool) {
		if !shared {
			return w.opts, true
		}
		had, ok := last[fp]
		if w.opts == "" {
			return had, ok
		}
		return common(w.opts, had), ok
	}
}

// share has the account keep what it has and w gives too: the keys and
// forwardings both have. A login with a shell that isn't Tidepool's could
// skip the recorder, so with one those keys are held back, whatever the
// policy: they log nobody in, and end no session. applying is held.
func (d *directSessions) share(w *access) error {
	d.mu.Lock()
	had := len(d.allowed)
	d.mu.Unlock()
	if had == 0 && len(w.keys) > 0 || !loginRE.MatchString(w.cfg.Login) {
		return nil
	}
	hold := len(w.keys) > 0 && !(loginShell{sys: d.sys, self: d.self}).set(w.cfg.Login)
	return d.grant(w.cfg, w.keys, d.granted(w, true), hold)
}

// grant writes the account's keys file, of the keys that granted gives
// options, and ends the account's direct connections when that takes a key
// or an option away. applying is held.
func (d *directSessions) grant(cfg directConfig, keys []string, granted func(fp string) (string, bool), hold bool) error {
	who := revokee{Login: cfg.Login, UID: cfg.UID}
	allowed, file, err := d.keysFile(cfg.Login, keys, granted, hold)
	if err != nil {
		// The agent writes no keys for such an account at all.
		d.log.Error("agent: writing the keys for direct access", slog.String("error", err.Error()))
		return nil
	}
	d.mu.Lock()
	revoke := d.allowed != nil && revoked(d.allowed, allowed)
	d.mu.Unlock()
	var at moment
	if revoke {
		// Once the keys are written nothing else tells an agent that takes
		// this one's place that the connections have to end.
		at = d.now()
		d.note(who, at)
	}
	if err := d.writeKeys(cfg.Login, file); err != nil {
		d.log.Error("agent: writing the keys for direct access", slog.String("error", err.Error()))
		if revoke {
			// The next plan finds the key taken away again.
			d.noted(who)
		}
		return fmt.Errorf("writing the keys for direct access: %w", err)
	}
	d.mu.Lock()
	d.allowed = allowed
	d.mu.Unlock()
	if revoke {
		// A disk that took long to write them has used up the margin.
		if now := d.now(); now.Uptime > at.Uptime+noteMargin/2 {
			d.noteAgain(who, now)
		}
		d.endAll(who, moment{})
	}
	return nil
}

// common are the options of a that b has too.
func common(a, b string) string {
	have := strings.Split(b, ",")
	return strings.Join(slices.DeleteFunc(strings.Split(a, ","), func(o string) bool { return !slices.Contains(have, o) }), ",")
}

// settle has the access being put in place and the revocations under way
// end before another process takes the agent's place, which wouldn't know
// of them, and holds back the next plan's until release. It waits at most
// endFor, as long as a revocation takes, and for the revocations first:
// setting the login shell can take longer than that.
func (d *directSessions) settle() (release func()) {
	ended, settled := make(chan struct{}), make(chan struct{})
	go func() {
		d.applying.Lock()
		d.ending.Wait()
		d.applying.Unlock()
		close(ended)
		d.setting.Lock()
		d.applying.Lock()
		d.ending.Wait()
		close(settled)
	}()
	select {
	case <-settled:
	case <-d.clock.After(endFor):
		select {
		case <-ended:
			d.log.Warn("agent: restarting before the login shell for direct access is set; the next agent sets it")
		default:
			d.log.Warn("agent: restarting before the direct sessions whose access was taken away have ended")
		}
	}
	return func() {
		go func() { <-settled; d.applying.Unlock(); d.setting.Unlock() }()
	}
}

// endAll ends every open direct session of the account, whose access was
// taken away: a key deleted (the owner disabled or unlinked leaves none)
// or a forwarding option lost, as the gateway closes a user's
// connections. Sessions are told apart only by the caller's uid, which
// the user can't forge, so a deleted key ends the owner's other direct
// sessions too. Those begun after before, when it is set, are left alone.
// The caller has noted who.
func (d *directSessions) endAll(who revokee, before moment) {
	d.mu.Lock()
	srv := d.srv
	d.mu.Unlock()
	n := 0
	if srv != nil {
		// Before the connections, so that the user reads why. No recorder
		// holds it up for long.
		n = srv.End(who.UID, revokedMsg)
	}
	// A connection that only forwards, or the channels a recorder left,
	// end with the account's sshd connections; the gateway's stay.
	v := d.gateway.revokeBefore(who.Login, who.UID, before.Uptime)
	held := d.endHeld(who, before)
	// What sshd was still starting ends in the background: the plan, the
	// heartbeats and the next revocation don't wait for it. So do the held
	// sessions, whose recordings can be long, beside it.
	d.ending.Go(func() {
		saved := make(chan int, 1)
		go func() { saved <- held() }()
		r := v.finish()
		n += <-saved
		if n > 0 || r.ended > 0 {
			d.log.Info("agent: ended direct sessions whose access was taken away", slog.Int("sessions", n),
				slog.Int("processes", r.ended))
		}
		if r.unsure > 0 {
			d.log.Warn("agent: ended sshd processes that may have been the gateway's, as the agent couldn't tell",
				slog.Int("processes", r.unsure))
		}
		if r.left > 0 {
			d.log.Warn("agent: sshd processes whose access was taken away haven't ended yet", slog.Int("processes", r.left))
		}
		// Those left have been sent their signals: a later agent has
		// nothing to add, and would end connections made since.
		d.noted(who)
	})
}

// endHeld ends the account's sessions that wait to be resumed, which none
// is from then on. The caller calls finish to save their ends, which
// returns how many it ended. A spool that isn't open yet ends them before
// a recorder can resume one, and the account stays noted until then.
func (d *directSessions) endHeld(who revokee, before moment) (finish func() int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	select {
	case <-d.ready:
		return d.spool.EndHeld(who.Login, before.until())
	default:
		at := before
		if at.At.IsZero() {
			at = d.now()
		}
		d.note(who, at)
		d.unheld = append(d.unheld, notedRevokee{revokee: who, moment: before})
		return func() int { return 0 }
	}
}

// revokee is an account whose direct access was taken away.
type revokee struct {
	Login string `json:"login"`
	UID   int    `json:"uid"`
}

// revokingName is the file in the state folder that names the accounts
// whose access was taken away and whose connections, or sessions that
// wait to be resumed, haven't all ended, so that an agent that takes over
// from one that was killed, stopped or upgraded in between ends them.
const revokingName = "revoking.json"

// noteMargin is how long after a note's moment a connection may have
// begun and still be ended for it: the keys are written after the note,
// and sshd may have read them just before that.
const noteMargin = 10 * time.Second

// moment is when an account was noted. An agent from before there were
// notes leaves one there: after a rollback to one, and an upgrade, it
// says nothing of the connections made since.
type moment struct {
	// Uptime is the time since the machine started, which no change of the
	// clock moves, 0 when it couldn't be told.
	Uptime time.Duration `json:"uptime"`
	At     time.Time     `json:"at"`
}

// now is the moment of a revocation that starts.
func (d *directSessions) now() moment { return moment{Uptime: d.uptime(), At: d.clock.Now()} }

// until is the uptime by which a connection or session that ends for the
// moment began, 0 for any.
func (m moment) until() time.Duration {
	if m.Uptime == 0 {
		return 0
	}
	return m.Uptime + noteMargin
}

// revokingNote is what the file holds.
type revokingNote struct {
	// Boot is the boot the note is of ("" when it can't be told), which
	// no connection outlives.
	Boot     string         `json:"boot"`
	Accounts []notedRevokee `json:"accounts"`
}

// notedRevokee is an account in the note, and when it was noted.
type notedRevokee struct {
	revokee
	moment
}

// underWay are an account's revocations that aren't over: how many, and
// when the last was noted, which covers the connections of them all.
type underWay struct {
	n    int
	last moment
}

// note says that a revocation of the account is under way, noted then.
func (d *directSessions) note(who revokee, at moment) {
	d.noteMu.Lock()
	defer d.noteMu.Unlock()
	u := d.revoking[who]
	if u == nil {
		u = &underWay{last: at}
		d.revoking[who] = u
	}
	u.n++
	u.cover(at)
	d.saveRevoking()
}

// noteAgain has the note of a revocation under way cover the connections
// up to a later moment.
func (d *directSessions) noteAgain(who revokee, at moment) {
	d.noteMu.Lock()
	defer d.noteMu.Unlock()
	d.revoking[who].cover(at)
	d.saveRevoking()
}

// cover has u cover the connections up to at too. One whose uptime can't
// be told covers every connection.
func (u *underWay) cover(at moment) {
	if at.Uptime == 0 || (u.last.Uptime != 0 && at.Uptime > u.last.Uptime) {
		u.last = at
	}
}

// noted says that a revocation of the account is over.
func (d *directSessions) noted(who revokee) {
	d.noteMu.Lock()
	defer d.noteMu.Unlock()
	if d.revoking[who].n--; d.revoking[who].n > 0 {
		return
	}
	delete(d.revoking, who)
	d.saveRevoking()
}

// saveRevoking writes the note, or removes it when no revocation is under
// way. noteMu is held. A revocation goes on without a note that can't be
// written.
func (d *directSessions) saveRevoking() {
	var err error
	if len(d.revoking) == 0 {
		if err = os.Remove(filepath.Join(d.stateDir, revokingName)); errors.Is(err, fs.ErrNotExist) {
			err = nil
		}
	} else {
		n := revokingNote{Boot: steps{sys: d.sys}.bootID()}
		for who, u := range d.revoking {
			n.Accounts = append(n.Accounts, notedRevokee{revokee: who, moment: u.last})
		}
		var b []byte
		if b, err = json.Marshal(n); err == nil {
			err = writeFile(d.stateDir, revokingName, b)
		}
	}
	if err != nil {
		d.log.Error("agent: noting which direct sessions are being ended", slog.String("error", err.Error()))
	}
}

// finishRevoking ends the connections an earlier agent was ending when it
// went away. It is called before the agent serves recorders and connects
// to sshd for the gateway.
func (d *directSessions) finishRevoking() {
	b, err := os.ReadFile(filepath.Join(d.stateDir, revokingName)) //nolint:gosec // G304: the agent's own state folder
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	var n revokingNote
	if err == nil {
		err = json.Unmarshal(b, &n)
	}
	if err != nil {
		// Its account is most likely the one of the last plan.
		d.log.Error("agent: reading which direct sessions were being ended", slog.String("error", err.Error()))
		c := d.config()
		n = revokingNote{Accounts: []notedRevokee{{revokee: revokee{Login: c.Login, UID: c.UID}, moment: moment{At: d.clock.Now()}}}}
	}
	boot := steps{sys: d.sys}.bootID()
	sameBoot := n.Boot != "" && n.Boot == boot
	rebooted := n.Boot != "" && boot != "" && !sameBoot
	var list []notedRevokee
	for _, who := range n.Accounts {
		why := ""
		switch {
		case !loginRE.MatchString(who.Login) || who.UID <= 0:
			why = "it names no account of the agent's"
		case rebooted:
			why = "the machine has restarted since, which ended them"
		}
		if why != "" {
			d.log.Warn("agent: not ending the direct sessions an earlier agent noted", slog.String("login", who.Login),
				slog.Time("noted", who.At), slog.String("reason", why))
			continue
		}
		if !sameBoot {
			// The uptime may be another boot's.
			who.Uptime = 0
		}
		list = append(list, who)
	}
	if len(list) == 0 {
		d.noteMu.Lock()
		defer d.noteMu.Unlock()
		d.saveRevoking()
		return
	}
	for _, who := range list {
		d.note(who.revokee, who.moment)
	}
	for _, who := range list {
		d.log.Info("agent: ending the direct sessions an earlier agent hadn't finished ending", slog.String("login", who.Login),
			slog.Time("noted", who.At))
		d.endAll(who.revokee, who.moment)
	}
}

// revoked reports whether a key of prev is gone from now, or lost an
// option it had.
func revoked(prev, now map[string]string) bool {
	for fp, o := range prev {
		n, ok := now[fp]
		if !ok {
			return true
		}
		have := strings.Split(n, ",")
		for opt := range strings.SplitSeq(o, ",") {
			if !slices.Contains(have, opt) {
				return true
			}
		}
	}
	return false
}

// revokedMsg is what a direct session ended for a revocation sees.
const revokedMsg = "access to this server was changed or taken away, so the session ended"

// keysFile is an account's keys file for direct access, each key that is
// granted options, by its fingerprint, forced through the session
// recorder with them, and each such key's options by fingerprint. With
// hold no key logs in (heldBack).
func (d *directSessions) keysFile(login string, keys []string, granted func(fp string) (string, bool), hold bool) (map[string]string, string, error) {
	if !loginRE.MatchString(login) {
		return nil, "", fmt.Errorf("the login %q isn't one the agent writes", login)
	}
	if strings.ContainsAny(d.self, "\" \t\n\\") {
		return nil, "", fmt.Errorf("the agent's path %q can't be named in authorized_keys", d.self)
	}
	allowed := map[string]string{}
	var b strings.Builder
	b.WriteString("# Managed by the Tidepool agent: direct logins, each recorded (PRD §7.12).\n")
	for _, k := range keys {
		pub, _, _, rest, err := ssh.ParseAuthorizedKey([]byte(k))
		if err != nil || len(strings.TrimSpace(string(rest))) != 0 {
			d.log.Warn("agent: skipped a key for direct access that doesn't parse")
			continue
		}
		fp := ssh.FingerprintSHA256(pub)
		opts, ok := granted(fp)
		if _, dup := allowed[fp]; dup || !ok {
			continue
		}
		if hold {
			b.WriteString(heldBack)
		}
		fmt.Fprintf(&b, "%s,command=\"%s\" %s", opts, directsession.RecorderCommand(d.self), ssh.MarshalAuthorizedKey(pub))
		allowed[fp] = opts
	}
	return allowed, b.String(), nil
}

// writeKeys writes an account's keys file, unless it is there already.
func (d *directSessions) writeKeys(login, file string) error {
	if err := d.sys.MkdirAll(AuthorizedKeysDir, 0o755); err != nil {
		return err
	}
	path := AuthorizedKeysDir + "/" + login
	if old, err := d.sys.ReadFile(path); err == nil && string(old) == file {
		return nil
	}
	return d.sys.WriteFile(path, []byte(file), 0o644)
}

// openSpool makes the spool and closes what an agent that stopped left
// open in it.
func (d *directSessions) openSpool() error {
	sp, err := recording.NewSpool(recording.SpoolOptions{Dir: filepath.Join(d.stateDir, spoolDirName),
		Policy: func() string { return d.config().Policy }, LeasePolicy: d.leasePolicy, Changed: d.changed, ResumeWindow: directsession.DefaultResumeWindow,
		Uptime: d.uptime, Clock: d.clock, Logger: d.log})
	if err != nil {
		return err
	}
	if err := sp.Recover(); err != nil {
		return err
	}
	d.mu.Lock()
	d.spool = sp
	unheld := d.unheld
	close(d.ready)
	d.mu.Unlock()
	for _, who := range unheld {
		sp.EndHeld(who.Login, who.until())()
		d.noted(who.revokee)
	}
	return nil
}

// run serves the session recorders until ctx ends. A spool or a socket
// it can't make is logged: the recorders then refuse every direct
// session.
// notice writes msg into the server's direct sessions, as a warning
// before its idle or lifetime action (§7.22), through the recorders,
// which own their terminals: never to every terminal on the machine.
func (d *directSessions) notice(msg string) {
	d.mu.Lock()
	srv := d.srv
	d.mu.Unlock()
	if srv == nil {
		return
	}
	if n := srv.Notify(msg); n > 0 {
		d.log.Info("agent: wrote a notice into direct sessions", slog.Int("sessions", n))
	}
}

func (d *directSessions) run(ctx context.Context) {
	if err := d.openSpool(); err != nil {
		d.log.Error("agent: opening the spool of direct sessions; they are refused", slog.String("error", err.Error()))
		return
	}
	o := directsession.ServerOptions{Path: d.socket, Taps: d.spool,
		ServerID: func() string { return d.config().ServerID },
		Accounts: func() []directsession.Account {
			c := d.config()
			if c.Login == "" || c.ServerID == "" {
				return nil
			}
			return []directsession.Account{{Login: c.Login, UID: c.UID}}
		}, Notice: d.homeNotice, AgentSocket: d.agentSocket, Logger: d.log, Clock: d.clock}
	if d.host {
		o.ServerID = func() string { d.mu.Lock(); defer d.mu.Unlock(); return d.leases.Host }
		// AgentSocket is for the devcontainers of a server.
		o.AgentSocket = nil
		o.Accounts, o.Notice = func() []directsession.Account { return nil }, nil
		o.Lease, o.Ended, o.LoginOf, o.Known = d.leaseAccount, d.leaseEnded, d.loginOf, d.knownUID
	}
	srv, err := directsession.NewServer(o)
	if err == nil {
		err = srv.Listen()
	}
	if err != nil {
		d.log.Error("agent: serving the direct session recorders; direct sessions are refused", slog.String("error", err.Error()))
		return
	}
	d.mu.Lock()
	d.srv = srv
	d.mu.Unlock()
	srv.Serve(ctx)
}

// sweep ends, at most every sweepEvery, the spooled sessions no recorder
// holds, as one whose end couldn't be saved when the disk was full, so
// they can be sent.
func (d *directSessions) sweep() {
	now := d.clock.Now()
	if !d.swept.IsZero() && now.Sub(d.swept) < sweepEvery {
		return
	}
	d.swept = now
	if n := d.spool.Sweep(); n > 0 {
		d.log.Warn("agent: ended direct sessions no recorder held", slog.Int("sessions", n))
	}
}

// requester sends requests to the control server with the agent's
// certificate: Agent.doRaw.
type requester func(ctx context.Context, method, path string, ctype string, body []byte, out any) error

// upload sends the spool to the control server until ctx ends: at once,
// whenever a session starts or ends, and every uploadEvery while
// sessions are spooled.
func (d *directSessions) upload(ctx context.Context, send requester) {
	// The spool is opened when the agent starts; one that can't be has
	// nothing to send.
	select {
	case <-ctx.Done():
		return
	case <-d.ready:
	}
	t := d.clock.NewTicker(uploadEvery)
	defer t.Stop()
	for {
		wait, err := d.uploadOnce(ctx, send)
		if err != nil && ctx.Err() == nil {
			if wait <= 0 {
				wait = d.backoff.Next()
			}
			d.log.Warn("agent: sending direct sessions failed; trying again", slog.String("error", err.Error()),
				slog.String("wait", wait.String()))
			timer := d.clock.NewTimer(wait)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C():
			}
			continue
		}
		d.backoff.Reset()
		select {
		case <-ctx.Done():
			return
		case <-d.kick:
		case <-t.C():
		}
	}
}

// uploadOnce sends what the spool holds. Starts and ends go before recordings,
// which take much longer, and the logins take turns in both, so nobody's
// sessions keep another's from being reported. What keeps it from sending one
// session keeps no other from being sent. It returns the first error, with how
// long to wait before it tries again, 0 for the agent's backoff.
func (d *directSessions) uploadOnce(ctx context.Context, send requester) (time.Duration, error) {
	r := round{d: d, send: send, failed: map[string]bool{}}
	for {
		d.sweep()
		list, err := d.spool.List()
		if err != nil {
			return 0, err
		}
		r.reports(ctx, list)
		more := r.recordings(ctx, list)
		// What came meanwhile is reported before the next pieces. What failed
		// waits for the next round, so this one doesn't go on for long.
		if !more || r.stop || ctx.Err() != nil || (r.err != nil && d.clock.Now().Sub(r.failedAt) >= uploadEvery) {
			return r.wait, r.err
		}
	}
}

// round is one uploadOnce.
type round struct {
	d    *directSessions
	send requester
	// failed are the sessions left for the next round, and failedAt is when
	// the first of them was.
	failed   map[string]bool
	failedAt time.Time
	// stop is set once no more reports may be sent in this round, and down
	// once nothing may.
	stop, down bool
	wait       time.Duration
	err        error
}

// fail notes what kept a session from being sent.
func (r *round) fail(id string, err error) {
	r.failed[id] = true
	if r.err == nil {
		r.failedAt = r.d.clock.Now()
	}
	r.err = cmp.Or(r.err, err)
	wait := uploadEvery
	if ae, ok := errors.AsType[*APIError](err); ok && ae.RetryAfter > 0 {
		wait = min(wait, ae.RetryAfter)
	}
	if keepsAll(err) {
		r.stop, r.down = true, true
	}
	switch {
	case r.down:
		r.wait = 0
	case r.wait == 0 || wait < r.wait:
		r.wait = wait
	}
}

// turns has the logins take turns in a list: first the oldest of each, then
// each one's second.
func turns(list []recording.SpoolEntry) []recording.SpoolEntry {
	seen, turn := map[string]int{}, map[string]int{}
	for _, e := range list {
		turn[e.ID] = seen[e.Login]
		seen[e.Login]++
	}
	out := slices.Clone(list)
	slices.SortStableFunc(out, func(a, b recording.SpoolEntry) int { return cmp.Compare(turn[a.ID], turn[b.ID]) })
	return out
}

// reports sends the starts, and then the ends of sessions whose recording is
// sent.
func (r *round) reports(ctx context.Context, list []recording.SpoolEntry) {
	d := r.d
	var starts, ends []recording.SpoolEntry
	for _, e := range list {
		if d.sent[e.ID] == nil {
			starts = append(starts, e)
		}
		if e.End != nil {
			ends = append(ends, e)
		}
	}
	// goOn says whether more may be sent after err.
	goOn := func(e recording.SpoolEntry, err error) bool {
		if err == nil {
			return true
		}
		r.fail(e.ID, err)
		if ae, ok := errors.AsType[*APIError](err); ok && ae.Status == http.StatusTooManyRequests && ae.Code != tooManySessions {
			r.stop = true
		}
		return !r.stop && ctx.Err() == nil
	}
	for _, e := range turns(starts) {
		if r.failed[e.ID] {
			continue
		}
		err := d.sendStart(ctx, r.send, e)
		if !goOn(e, err) {
			return
		}
		if ae, ok := errors.AsType[*APIError](err); ok && ae.Code == tooManySessions {
			// Each other start would be refused too, and only an end makes
			// room.
			break
		}
	}
	for _, e := range turns(ends) {
		st := d.sent[e.ID]
		if st == nil || r.failed[e.ID] {
			continue
		}
		left, err := d.unsentBytes(e, st)
		if left > 0 {
			continue
		}
		if err == nil {
			err = d.sendEnd(ctx, r.send, e, st)
		}
		if !goOn(e, err) {
			return
		}
	}
}

// recordings sends a piece of a recording of each login, and reports whether
// it sent any.
func (r *round) recordings(ctx context.Context, list []recording.SpoolEntry) (sent bool) {
	d := r.d
	if r.down || d.clock.Now().Before(d.piecesAfter) {
		return false
	}
	served := map[string]bool{}
	for _, e := range list {
		st := d.sent[e.ID]
		if st == nil || served[e.Login] || r.failed[e.ID] {
			continue
		}
		left, err := d.unsentBytes(e, st)
		if err == nil && left <= 0 {
			continue
		}
		served[e.Login] = true
		if err == nil {
			err = d.sendPiece(ctx, r.send, e, st, left)
		}
		if err == nil {
			sent = true
			continue
		}
		r.fail(e.ID, err)
		if ae, ok := errors.AsType[*APIError](err); ok && (ae.Status == http.StatusTooManyRequests || ae.Status == http.StatusServiceUnavailable) {
			// It takes no recordings for now, and still takes reports.
			d.piecesAfter = d.clock.Now().Add(ae.RetryAfter)
			return false
		}
		if r.down || ctx.Err() != nil {
			return false
		}
	}
	return sent
}

// tooManySessions is the control server's code for a start past the most
// sessions it has open for a server.
const tooManySessions = "too_many_sessions"

// keepsAll reports whether what kept the agent from sending one session keeps
// it from sending anything: the control server can't be reached or doesn't
// know this agent.
func keepsAll(err error) bool {
	if ae, ok := errors.AsType[*APIError](err); ok {
		return ae.Status == http.StatusUnauthorized || ae.Code == "not_a_server"
	}
	// One of the agent's own files concerns only its session.
	_, file := errors.AsType[*fs.PathError](err)
	return !file
}

// sendStart reports a spooled session's start.
func (d *directSessions) sendStart(ctx context.Context, send requester, e recording.SpoolEntry) error {
	var out gen.AgentSession
	in := gen.AgentSessionStart{Ref: e.ID, Kind: gen.AgentSessionStartKind(e.Kind), Login: e.Login, Pty: e.PTY,
		StartedAt: e.StartedAt, Command: optional(e.Command), ClientAddr: optional(e.ClientAddr),
		KeyFingerprint: optional(e.KeyFingerprint), Lease: optional(e.Lease)}
	if e.CommandBytes > 0 {
		in.CommandBytes = &e.CommandBytes
		if e.Transfer != "" {
			in.Transfer = new(gen.AgentSessionStartTransfer(e.Transfer))
		}
	}
	b, _ := json.Marshal(in)
	err := send(ctx, http.MethodPost, "/agent/sessions", "application/json", b, &out)
	if ae, ok := errors.AsType[*APIError](err); ok && ae.Status == http.StatusBadRequest && in.CommandBytes != nil {
		// A control server that was rolled back doesn't know the
		// fields, and refuses a report with them.
		in.CommandBytes, in.Transfer = nil, nil
		b, _ = json.Marshal(in)
		err = send(ctx, http.MethodPost, "/agent/sessions", "application/json", b, &out)
	}
	if dropped(err) {
		d.log.Warn("agent: the control server won't take a direct session; dropping it", slog.String("session", e.ID),
			slog.String("error", err.Error()))
		return d.drop(e.ID)
	}
	if err != nil {
		return err
	}
	d.sent[e.ID] = &sentState{id: out.Id, size: out.RecordingSize}
	return nil
}

// unsentBytes is how much of the session's recording the control server is
// still to get now.
func (d *directSessions) unsentBytes(e recording.SpoolEntry, st *sentState) (int64, error) {
	if !e.Recorded || st.stopped {
		return 0, nil
	}
	info, err := os.Stat(d.spool.CastPath(e.ID))
	if errors.Is(err, os.ErrNotExist) {
		st.stopped = true
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	size := info.Size()
	if limit := e.Sendable(); limit >= 0 {
		// What lies past what the agent saved of an open session may be cut
		// when the session is resumed.
		size = min(size, limit)
	}
	return size - st.size, nil
}

// sendPiece sends the next piece of the recording, of which left bytes are
// unsent, from where the control server's copy ends.
func (d *directSessions) sendPiece(ctx context.Context, send requester, e recording.SpoolEntry, st *sentState, left int64) error {
	f, err := os.Open(d.spool.CastPath(e.ID))
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	buf := make([]byte, min(left, maxPiece))
	n, err := f.ReadAt(buf, st.size)
	if n == 0 {
		return err
	}
	var out gen.AgentRecordingSize
	path := "/agent/recordings/" + url.PathEscape(st.id) + "?offset=" + strconv.FormatInt(st.size, 10)
	err = send(ctx, http.MethodPost, path, "application/octet-stream", buf[:n], &out)
	var ae *APIError
	switch {
	case err == nil:
		st.size = out.Size
	case errors.As(err, &ae) && ae.Code == "offset_mismatch":
		// Ask where the control server's copy ends.
		delete(d.sent, e.ID)
		return err
	case errors.As(err, &ae) && (ae.Code == "recording_too_large" || ae.Code == "not_recorded" || ae.Code == "session_ended"):
		d.log.Warn("agent: the control server takes no more of a recording; it is incomplete", slog.String("session", e.ID),
			slog.String("code", ae.Code))
		st.stopped = true
	case dropped(err):
		// The session is gone: its end, refused too, drops it.
		st.stopped = true
	default:
		return err
	}
	return nil
}

// sendEnd reports a session's end, and drops it from the spool once the
// control server has it.
func (d *directSessions) sendEnd(ctx context.Context, send requester, e recording.SpoolEntry, st *sentState) error {
	x := e.End
	in := gen.AgentSessionEnd{EndedAt: x.At, Reason: gen.AgentSessionEndReason(x.Reason), ExitStatus: x.ExitStatus,
		BytesIn: x.BytesIn, BytesOut: x.BytesOut}
	if len(x.Files) > 0 || x.FilesIncomplete || x.FilesOmitted > 0 {
		files := make([]gen.TransferFile, len(x.Files))
		for i, f := range x.Files {
			files[i] = gen.TransferFile{Path: f.Path, Direction: gen.TransferFileDirection(f.Direction), SizeBytes: f.Size,
				TransferredBytes: f.Transferred, Outcome: gen.TransferFileOutcome(f.Outcome), Error: optional(f.Error)}
		}
		files = files[:fitting(files, maxEndFiles)]
		omitted := x.FilesOmitted + len(x.Files) - len(files)
		in.Files, in.FilesIncomplete, in.FilesOmitted = &files, &x.FilesIncomplete, &omitted
	}
	if e.Recorded {
		in.Recording = &gen.AgentRecordingResult{SizeBytes: x.Size, Sha256: x.SHA256, Incomplete: x.Incomplete || st.stopped}
	}
	path := "/agent/sessions/" + url.PathEscape(st.id) + "/end"
	b, _ := json.Marshal(in)
	err := send(ctx, http.MethodPost, path, "application/json", b, nil)
	var ae *APIError
	if errors.As(err, &ae) && ae.Status == http.StatusRequestEntityTooLarge && in.Files != nil {
		omitted := x.FilesOmitted + len(x.Files)
		in.Files, in.FilesOmitted = &[]gen.TransferFile{}, &omitted
		b, _ = json.Marshal(in)
		err = send(ctx, http.MethodPost, path, "application/json", b, nil)
	}
	if err != nil && (!errors.As(err, &ae) || ae.Code != "session_ended") && !dropped(err) {
		return err
	}
	return d.drop(e.ID)
}

// fitting is how many of the files, from the first on, take at most limit bytes
// in a report. A name can take six times its length there.
func fitting(files []gen.TransferFile, limit int) int {
	for i, f := range files {
		b, _ := json.Marshal(f)
		if limit -= len(b) + 1; limit < 0 {
			return i
		}
	}
	return len(files)
}

// drop removes a session from the spool.
func (d *directSessions) drop(id string) error {
	delete(d.sent, id)
	return d.spool.Remove(id)
}

// dropped reports whether the control server refused a session for good:
// it isn't valid or is too long, or the server or the session is gone.
func dropped(err error) bool {
	var ae *APIError
	// A control server that was rolled back to before direct logins to hosts
	// takes none of their sessions until it is upgraded again.
	return errors.As(err, &ae) && ae.Code != "not_a_server" && (ae.Status == http.StatusBadRequest || ae.Status == http.StatusNotFound ||
		ae.Status == http.StatusForbidden || ae.Status == http.StatusRequestEntityTooLarge)
}

func optional(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// serverID is the id of the server the agent's certificate names.
func serverID(id Identity) string {
	if id.Leaf == nil {
		return ""
	}
	ident, err := pki.AgentIdentity(id.Leaf)
	if err != nil || ident.Kind != pki.KindVM {
		return ""
	}
	return ident.ID
}

// directSender is the requester of requests with the agent's certificate.
func (a *Agent) directSender(cert *tls.Certificate) requester {
	return func(ctx context.Context, method, path, ctype string, body []byte, out any) error {
		rctx, cancel := context.WithTimeout(ctx, attemptTimeout)
		defer cancel()
		return a.doRaw(rctx, method, path, cert, ctype, body, out, maxResponse)
	}
}

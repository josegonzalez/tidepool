// Package agent is `tidepool agent` (PRD §7.6): it joins the control
// server, holds and renews its identity (§7.4.4), and keeps its tunnel
// open (§7.6.2), reconnecting with backoff.
//
// The identity is a key the agent makes and the certificate the control
// server issues for it, kept in the state directory. The agent renews
// the certificate at half its lifetime; the server revokes the old one
// at once and closes the tunnel opened with it, so the agent reconnects
// with the new one. A certificate that expired, as while the server was
// stopped, or that the server refuses, is dropped, and the agent joins
// again with the join token it reads then, without presenting it.
//
// When the control server runs another version, the agent upgrades
// itself to it (§7.6.4, upgrade.go).
package agent

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/homeseed"
	"github.com/josegonzalez/tidepool/internal/tunnel"
)

// errClosed means the control server ended the tunnel.
var errClosed = errors.New("agent: the control server closed the tunnel")

// ErrNoJoinToken means the agent needs to join and has no join token.
var ErrNoJoinToken = errors.New("agent: no join token to join with")

// ErrJoinTokenRefused means the control server refused the join token
// the agent holds, as unknown, used or expired: the agent doesn't send
// it again, which would count against its address, until the token
// changes.
var ErrJoinTokenRefused = errors.New("agent: the control server refused the join token; waiting for a new one")

// Options configures an Agent.
type Options struct {
	// URL is the agent listener's address, server.agent_url, such as
	// https://tidepool.example.com:8443.
	URL string
	// CAPEM is the CA file's contents: the TLS CA's certificates, which
	// the agent trusts with the bundle the control server sends.
	CAPEM []byte
	// CAFile reads the CA file again, before each connection, so new
	// roots a start's user-data brings are trusted at once (§8.7.4);
	// CAPEM is kept when nil.
	CAFile func() ([]byte, error)
	// StateDir keeps the agent's key and certificate.
	StateDir string
	// JoinToken returns the join token to join with, or "" when there
	// is none. It is read each time the agent needs to join, so a new
	// token, as for a server whose certificate expired while it was
	// stopped (§7.4.5), is picked up.
	JoinToken func() (string, error)
	// Enroll, when set, makes the agent a registered host's: JoinToken
	// is then a host join token (§7.35.1, host.go).
	Enroll *EnrollOptions
	// Streams serves the streams the control server opens over the
	// tunnel; tunnel.LoopbackDialer when nil.
	Streams tunnel.StreamHandler
	// Version is the agent's version, which it tells the control server.
	Version string
	// Backoff is the wait between failed attempts; DefaultBackoff when
	// zero.
	Backoff Backoff
	Clock   clock.Clock
	Logger  *slog.Logger
	// Dial makes the TCP connections to the agent listener; a
	// net.Dialer's when nil.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// SecretsHTTP makes the requests to secret stores (§7.19); a client
	// that follows no redirect when nil.
	SecretsHTTP *http.Client
	// OwnerRun runs the owner's own commands (§7.20): their dotfiles,
	// the clone of their repository and its devcontainer. Commands run
	// with the owner's uid, gid and groups when nil.
	OwnerRun OwnerRunner

	// Executable is the agent's own binary, which an upgrade replaces
	// (§7.6.4); upgrades are off when it is empty.
	Executable string
	// Arch is the agent's architecture, whose binary it downloads;
	// runtime.GOARCH when empty.
	Arch string
	// Exec replaces the agent's process with the binary at path, and
	// returns only when it failed; syscall.Exec when nil.
	Exec func(path string, args, env []string) error
	// Args are the agent's arguments for Exec; os.Args when nil.
	Args []string
	// RunVersion runs `path version` and returns what it printed, to
	// check a new binary before it is installed; exec's when nil.
	RunVersion func(ctx context.Context, path string) (string, error)

	// System is the machine the agent bootstraps and reads its activity
	// from (§7.4.1, §7.6.3); a HostSystem keeping command output in
	// StateDir when nil.
	System System
	// DirectSocket is where the agent serves the direct session
	// recorders (§7.12); directsession.SocketPath when empty.
	DirectSocket string
	// HomeSync runs a sync home's restores and pushes as its owner
	// (§7.9.5); an ExecSyncRunner of Executable, with the owner's uid and
	// gid, when nil.
	HomeSync HomeSyncRunner
}

// Agent is a running agent.
type Agent struct {
	url      string
	trust    *trust
	dir      string
	token    func() (string, error)
	enroll   *EnrollOptions
	streams  tunnel.StreamHandler
	version  string
	backoff  Backoff
	clock    clock.Clock
	log      *slog.Logger
	dial     func(ctx context.Context, network, addr string) (net.Conn, error)
	retryAt  time.Time
	onListen func()
	// refused is the SHA-256 of the last join token the server refused.
	refused [sha256.Size]byte
	// renewBackoff spaces failed renewals, apart from reconnects.
	renewBackoff Backoff
	// cur is the identity the agent holds; unsaved when saving it
	// failed.
	cur     *Identity
	unsaved bool
	// refresh says the control server opened a refresh stream: the keys
	// the agent trusts changed (§8.7.4).
	refresh chan struct{}
	// up upgrades the agent (§7.6.4).
	up *upgrader
	// out sends control messages over the open tunnel, boot runs the
	// bootstrap and probe reads the activity signals (§7.4.1, §7.6.3).
	out   *sender
	boot  *booter
	probe *probe
	// keys reports sshd's host keys (§7.11.7).
	keys *hostKeyReporter
	// sshd keeps sshd running where no service manager does (§7.3.5).
	sshd *sshdSupervisor
	// off takes the offline action (§7.6.6).
	off *offliner
	// direct records direct sessions and sends them (§7.12).
	direct *directSessions
	// sync restores and pushes a sync home (§7.9.5).
	sync *syncer
	// homes is the server's network home (§7.9.6).
	homes *homeState
	// guests serializes the guest account requests (guest.go).
	guests guests
	// seedID is the identity the open tunnel came with, which reads the
	// home seed, and account the owner's account of the last plan, whose
	// home a home_apply stream writes (§7.9.2.1).
	seedID atomic.Pointer[Identity]
	// host says the open tunnel's identity is a registered host's, which
	// takes no server's streams (§7.35.1).
	host atomic.Bool
	// ownSSHD is set while a registered host's profile has gateway_sshd.
	ownSSHD atomic.Bool
	// checked is set once checkEnrolled has, and trustSaid is the last
	// report reportTrust sent on this tunnel; enforceSaid is
	// reportEnforcement's, and dialSSHD reaches the host's sshd.
	checked bool
	// leftNow is set once this process cleaned up a deregistered host.
	leftNow bool
	// openNext is when a deregistered host that couldn't be opened is next
	// tried again.
	openNext    time.Time
	trustSaid   string
	enforceSaid string
	// warned is the warning about sshd's settings that was logged last.
	warned string
	// unread is the last plan's unreadWarning.
	unread string
	// unseen is that the last plan couldn't keep what sshd has read.
	unseen bool
	// hostSettings is held while the settings of a host's sshd change.
	hostSettings sync.Mutex
	// namesSaid is what was logged last of certificates that name the host,
	// and namesRefused when sshd last refused one (applyNames).
	namesSaid    string
	namesRefused time.Time
	namesUnused  namesUnused
	// logins are the direct logins of a registered host.
	logins   hostDirectLogins
	dialSSHD func(ctx context.Context, network, addr string) (net.Conn, error)
	account  atomic.Pointer[gen.AgentAccount]
	// life ends when Run does, which a run of the owner's dotfiles the
	// control server asked for runs on (§7.20.1), dots waits for those
	// runs, and dotEnd is the end of one no tunnel took yet.
	life   atomic.Pointer[context.Context]
	dots   sync.WaitGroup
	dotMu  sync.Mutex
	dotEnd []byte
	// dotLast answers a question about the last run once its end went
	// out: its id and how it ended.
	dotLast tunnel.DotfilesAnswer
	// secEnd is the end of a refresh of the server's secrets no tunnel
	// took yet (§7.19.2); dots waits for those refreshes too.
	secEndMu sync.Mutex
	secEnd   []byte
	// secLast is dotLast's of the last refresh.
	secLast tunnel.DotfilesAnswer
	// stop keeps a refresh and a run of the dotfiles from starting once a
	// stop's final push began.
	stop finalPush
}

const (
	// stableAfter is how long a tunnel stays open before the reconnect
	// backoff starts over.
	stableAfter = time.Minute
	// attemptTimeout bounds one join, renewal or tunnel connection,
	// from the TCP connection to the answer.
	attemptTimeout = 30 * time.Second
)

// New checks the options and returns an Agent.
func New(o Options) (*Agent, error) {
	u, err := url.Parse(o.URL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, fmt.Errorf("agent: the control server's agent URL %q must be https://host[:port]", o.URL)
	}
	if len(certificates(o.CAPEM)) == 0 {
		return nil, errors.New("agent: the CA certificate holds no PEM certificate")
	}
	if o.StateDir == "" {
		return nil, errors.New("agent: a state directory is needed")
	}
	a := &Agent{url: strings.TrimSuffix(u.String(), "/"), dir: o.StateDir, token: o.JoinToken, enroll: o.Enroll,
		streams: o.Streams, version: o.Version, backoff: o.Backoff, clock: o.Clock, log: o.Logger, dial: o.Dial}
	if a.token == nil {
		a.token = func() (string, error) { return "", nil }
	}
	// The gateway's sessions reach sshd from the agent's loopback
	// connections, which a revocation of direct access leaves (conns.go).
	containers := newStreams(a.streams, func(ctx context.Context, network, addr string) (net.Conn, error) {
		return a.direct.gateway.dial(ctx, network, addr)
	}, a.account.Load)
	a.streams = containers
	a.refresh = make(chan struct{}, 1)
	a.homes = &homeState{}
	a.streams = refreshStreams{refresh: a.refresh, host: a.host.Load, notice: func(msg string) { a.direct.notice(msg) },
		sync: func(ctx context.Context, st *tunnel.Stream) { a.sync.serve(ctx, st) }, unmount: a.unmountStream,
		guest: a.guestStream, direct: a.directStream, homeApply: a.homeApply, dotfiles: a.startDotfiles, secrets: a.startSecrets, next: a.streams}
	if a.backoff.Min <= 0 || a.backoff.Max < a.backoff.Min {
		a.backoff = DefaultBackoff
	}
	a.renewBackoff = Backoff{Min: a.backoff.Min, Max: a.backoff.Max, Rand: a.backoff.Rand}
	if a.clock == nil {
		a.clock = clock.New()
	}
	if a.log == nil {
		a.log = slog.Default()
	}
	a.trust = newTrust(o.StateDir, o.CAPEM, o.CAFile, a.log)
	if a.dial == nil {
		a.dial = (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext
	}
	a.dialSSHD = (&net.Dialer{Timeout: 10 * time.Second}).DialContext
	if o.Arch == "" {
		o.Arch = runtime.GOARCH
	}
	if o.System == nil {
		o.System = HostSystem{OutputDir: o.StateDir, Log: a.log}
	}
	a.out = &sender{}
	a.sshd = newSSHDSupervisor(o.System, o.StateDir, a.clock, a.log, Backoff{Min: a.backoff.Min, Max: a.backoff.Max, Rand: a.backoff.Rand})
	a.off = newOffliner(o.System, o.StateDir, a.clock, a.log, a.sshd.managed)
	fetcher := a.newSecretFetcher(o.SecretsHTTP)
	seeder := &homeSeeder{fetch: a.seedFetch, download: a.seedDownload, stateDir: o.StateDir, write: execWriter(o.Executable),
		secrets: fetcher}
	a.boot = &booter{steps: steps{sys: o.System, records: &devcontainerRecords{}, stateDir: o.StateDir, sup: a.sshd, self: o.Executable, accountReady: a.replan,
		installs: &shellInstalls{}, clock: a.clock,
		seeder: seeder, fetcher: fetcher, owner: &ownerSteps{sys: o.System, fetch: a.seedFetch, run: o.OwnerRun, stateDir: o.StateDir, now: a.clock.Now, log: a.log}},
		out: a.out, sleep: a.sleep, log: a.log}
	if a.boot.steps.owner.run == nil {
		a.boot.steps.owner.run = execOwner(o.StateDir)
	}
	run, write, remove := a.boot.steps.owner.run, seeder.write, execRemover(o.Executable)
	a.boot.steps.owner.run = func(ctx context.Context, acct gen.AgentAccount, c OwnerCommand, out io.Writer) error {
		return warnLeft(a.log, c.Name, run(ctx, acct, c, out))
	}
	seeder.write = func(ctx context.Context, acct gen.AgentAccount, home string, dryRun bool, allow map[string]bool, r io.Reader) (homeseed.Result, error) {
		res, err := write(ctx, acct, home, dryRun, allow, r)
		return res, warnLeft(a.log, HomeWriteCommand, err)
	}
	a.boot.steps.owner.remove = func(ctx context.Context, acct gen.AgentAccount, home string, req homeseed.RemoveRequest) ([]homeseed.Removal, error) {
		res, err := remove(ctx, acct, home, req)
		return res, warnLeft(a.log, HomeWriteCommand, err)
	}
	seeder.held, seeder.wrote = a.boot.steps.owner.setSeedSecretFiles, a.boot.steps.owner.seedWrote
	a.probe = &probe{sys: o.System, now: a.clock.Now}
	a.keys = &hostKeyReporter{sys: o.System, out: a.out}
	a.boot.sshdDone = a.keys.report
	runner := o.HomeSync
	if runner == nil {
		runner = ExecSyncRunner{Executable: o.Executable, Credential: true, Log: a.log}
	}
	a.sync = &syncer{runner: runner, clock: a.clock, log: a.log}
	a.stop.clock = a.clock
	a.sync.quiesce, a.sync.ask, a.sync.current = a.beginFinalPush, a.askSyncPush, a.tunnelRequester
	a.boot.replan = a.replan
	a.sync.hold = a.boot.holdPush
	a.sync.stopped = func() <-chan struct{} {
		if life := a.life.Load(); life != nil {
			return (*life).Done()
		}
		return nil
	}
	a.boot.syncRestore = a.sync.restore
	a.sync.noteNew = a.boot.noteSyncNew
	a.direct = newDirectSessions(o.System, o.StateDir, o.Executable, o.DirectSocket, a.clock, a.log,
		Backoff{Min: a.backoff.Min, Max: a.backoff.Max, Rand: a.backoff.Rand})
	a.logins.sessions = a.direct
	a.direct.homeNotice, a.direct.shellOutput = a.homes.notice, a.boot.keepLoginShellOutput
	a.direct.agentSocket = newContainerSockets(containers, o.Executable).open
	// A registered host's sshd is its operator's, who turns this on.
	a.direct.gateway.own = newOwnSSHD(o.System, o.StateDir, a.clock, a.log, func() bool { return a.host.Load() && !a.ownSSHD.Load() })
	a.boot.homes, a.boot.homeNotice = a.homes, a.direct.notice
	a.up = newUpgrader(o)
	a.up.keys = a.trust.keys
	a.up.backoff = Backoff{Min: a.backoff.Min, Max: max(a.backoff.Max, maxDownloadWait), Rand: a.backoff.Rand}
	if err := a.checkStateDir(); err != nil {
		return nil, err
	}
	a.removeOutputs()
	// A network home's credentials an earlier agent left, as one killed
	// while a script ran, go (§7.9.6.1).
	a.boot.steps.removeCredentials()
	return a, nil
}

// checkStateDir makes an existing state directory, which holds the
// agent's key, private to its owner.
func (a *Agent) checkStateDir() error {
	fi, err := os.Lstat(a.dir)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil
	case err != nil:
		return fmt.Errorf("agent: the state directory: %w", err)
	case fi.Mode()&fs.ModeSymlink != 0:
		return fmt.Errorf("agent: the state directory %s is a symbolic link; name the directory itself", a.dir)
	case !fi.IsDir():
		return fmt.Errorf("agent: the state directory %s isn't a directory", a.dir)
	case !ownedByMe(fi):
		return fmt.Errorf("agent: the state directory %s belongs to another user", a.dir)
	case fi.Mode().Perm()&0o077 == 0:
		return nil
	}
	if err := os.Chmod(a.dir, fi.Mode().Perm()&0o700); err != nil {
		return fmt.Errorf("agent: making the state directory private: %w", err)
	}
	a.log.Warn("agent: the state directory was open to other users; made it private", slog.String("dir", a.dir),
		slog.String("was", fi.Mode().Perm().String()))
	return nil
}

// removeOutputs removes the files of commands' output, and those of their
// standard error alone, that an earlier agent left in the state directory,
// as when it stopped while a command ran; a daemon still writing to one
// keeps writing to its unlinked file.
func (a *Agent) removeOutputs() {
	for _, name := range []string{"command-*.out", "command-*.err"} {
		left, _ := filepath.Glob(filepath.Join(a.dir, name))
		for _, f := range left {
			_ = os.Remove(f)
		}
	}
}

// Run keeps the agent's identity and tunnel until ctx ends, and returns
// nil then. An agent that enrolls a host returns sooner with a refusal
// that trying again can't mend, as of the host's name.
func (a *Agent) Run(ctx context.Context) error {
	if a.forHost() {
		a.forgetServer()
		a.direct.forLeases()
	}
	// A dotfiles run the owner asked for ends with the agent, also when
	// Run returns by itself.
	ctx, end := context.WithCancel(ctx)
	defer end()
	a.life.Store(&ctx)
	defer a.dots.Wait()
	// A revocation goes on to its end, a few seconds at most, so that it
	// doesn't wait for the next agent, which finishes one cut short.
	defer a.direct.ending.Wait()
	a.direct.finishRevoking()
	a.direct.gateway.own.adopt()
	a.resumeUpgrade()
	defer a.stopUpgrade()
	sctx, stopSSHD := context.WithCancel(ctx)
	supervised := make(chan struct{})
	go func() {
		defer close(supervised)
		if a.isServer(sctx) {
			a.sshd.run(sctx)
		}
	}()
	defer func() { stopSSHD(); <-supervised }()
	recorded := make(chan struct{})
	go func() { a.direct.run(sctx); close(recorded) }()
	defer func() { stopSSHD(); <-recorded }()
	placed := make(chan struct{})
	go func() { a.direct.keepPlacing(sctx); close(placed) }()
	defer func() { stopSSHD(); <-placed }()
	defer a.boot.stop()
	defer a.sync.stop()
	defer end()
	for ctx.Err() == nil {
		if a.leave(ctx); ctx.Err() != nil {
			break
		}
		a.dropOldLeftOut()
		id, err := a.identity(ctx)
		if err == nil {
			err = a.session(ctx, id)
		}
		if err == nil || ctx.Err() != nil {
			continue
		}
		if errors.Is(err, errDeparted) {
			continue
		}
		if a.final(err) {
			return err
		}
		wait := a.backoff.Next()
		var ae *APIError
		if errors.As(err, &ae) && ae.RetryAfter > wait {
			wait = ae.RetryAfter
		}
		// A tunnel refused as opened too often says when to try again.
		var se *tunnel.StatusError
		if errors.As(err, &se) && se.RetryAfter > wait {
			wait = se.RetryAfter
		}
		a.log.Warn("agent: can't reach the control server; trying again", slog.String("error", err.Error()),
			slog.String("wait", wait.String()))
		// The offline action is checked at each failed attempt, which
		// come at least a minute apart only after a Retry-After.
		if !a.forHost() && a.off.due() {
			a.off.poweroff(ctx)
		}
		a.sleep(ctx, wait)
	}
	return nil
}

// sleep waits d on the agent's clock, or until ctx ends.
func (a *Agent) sleep(ctx context.Context, d time.Duration) {
	t := a.clock.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C():
	}
}

// identity returns the agent's identity: the one it holds, renewed when
// it is due, or a new one from a join when it holds none, or one that
// expired.
func (a *Agent) identity(ctx context.Context) (Identity, error) {
	if a.cur == nil {
		id, err := loadIdentity(a.dir)
		switch {
		case err == nil:
			a.cur = &id
		case errors.Is(err, errBadIdentity):
			a.log.Warn("agent: the stored identity can't be read; joining again", slog.String("error", err.Error()))
			if err := a.forget(); !errors.Is(err, errNoIdentity) {
				return Identity{}, err
			}
		case !errors.Is(err, errNoIdentity):
			// Not the identity's fault, as a permission: kept, and tried
			// again after the backoff.
			return Identity{}, fmt.Errorf("agent: reading the identity: %w", err)
		}
	}
	if a.enroll != nil && a.cur != nil && !isHost(*a.cur) {
		return Identity{}, ErrNotHost
	}
	if err := a.checkEnrolled(ctx); err != nil {
		return Identity{}, err
	}
	if a.cur != nil && !a.clock.Now().Before(a.cur.Leaf.NotAfter) {
		// The listener checks a presented certificate in the handshake,
		// so an expired one would fail it: join without it (§7.4.4), unless
		// the host is deregistered.
		if err := a.departed(ctx, *a.cur); err != nil {
			return Identity{}, err
		}
		a.log.Info("agent: the certificate expired; joining again", slog.String("not_after", a.cur.Leaf.NotAfter.Format(time.RFC3339)))
		if err := a.forget(); !errors.Is(err, errNoIdentity) {
			return Identity{}, err
		}
	}
	if a.cur != nil {
		if a.unsaved {
			a.keep(*a.cur)
		}
		return a.renewIfDue(ctx, *a.cur)
	}
	token, err := a.token()
	if err != nil {
		return Identity{}, fmt.Errorf("%w: %w", ErrToken, err)
	}
	if token == "" {
		return Identity{}, ErrNoJoinToken
	}
	sum := sha256.Sum256([]byte(token))
	if sum == a.refused {
		return Identity{}, ErrJoinTokenRefused
	}
	actx, cancel := context.WithTimeout(ctx, attemptTimeout)
	defer cancel()
	join := a.join
	if a.enroll != nil {
		join = a.enrollHost
	}
	id, err := join(actx, token)
	var ae *APIError
	if errors.As(err, &ae) && (ae.Code == "invalid_token" || ae.Code == "token_kind") {
		a.refused = sum
	}
	if err != nil {
		return Identity{}, err
	}
	a.keep(id)
	a.retryAt = time.Time{}
	a.renewBackoff.Reset()
	a.log.Info("agent: joined", slog.String("agent", id.Leaf.Subject.CommonName), slog.String("serial", serial(id)))
	return id, nil
}

// keep makes id the agent's identity and saves it. When the save fails,
// the agent goes on with id in memory, since the server has issued it
// and revoked any earlier one, and saves it again next time.
func (a *Agent) keep(id Identity) {
	a.cur = &id
	if err := saveIdentity(a.dir, id); err != nil {
		a.unsaved = true
		a.log.Error("agent: saving the identity failed; keeping it in memory and trying again", slog.String("error", err.Error()))
		return
	}
	a.unsaved = false
}

// forget drops the identity and reports errNoIdentity, or why it
// couldn't.
func (a *Agent) forget() error {
	a.cur, a.unsaved = nil, false
	if err := dropIdentity(a.dir); err != nil {
		return fmt.Errorf("agent: dropping the identity: %w", err)
	}
	return errNoIdentity
}

// renewAt is when the agent next tries to renew id: at half its
// lifetime, or later after a failed try.
func (a *Agent) renewAt(id Identity) time.Time {
	if a.retryAt.After(id.RenewAfter) {
		return a.retryAt
	}
	return id.RenewAfter
}

// renewIfDue renews id when its renewal is due. A certificate the server
// refuses is dropped, so the agent joins again; on any other failure the
// agent goes on with id, which is still valid, and tries again after the
// renewal's own backoff.
func (a *Agent) renewIfDue(ctx context.Context, id Identity) (Identity, error) {
	if a.clock.Now().Before(a.renewAt(id)) {
		return id, nil
	}
	actx, cancel := context.WithTimeout(ctx, attemptTimeout)
	defer cancel()
	next, err := a.renew(actx, id)
	var ae *APIError
	switch {
	case err == nil:
		a.keep(next)
		a.retryAt = time.Time{}
		a.renewBackoff.Reset()
		a.log.Info("agent: renewed the certificate", slog.String("serial", serial(next)), slog.String("replaces", serial(id)))
		return next, nil
	case errors.As(err, &ae) && (ae.Status == 401 || ae.Code == "not_newest"):
		// Revoked, or replaced by a renewal this agent didn't make.
		if derr := a.departed(ctx, id); derr != nil {
			return Identity{}, derr
		}
		a.log.Warn("agent: the control server refused the certificate; joining again", slog.String("error", err.Error()))
		if ferr := a.forget(); !errors.Is(ferr, errNoIdentity) {
			return Identity{}, ferr
		}
		return Identity{}, err
	}
	wait := a.renewBackoff.Next()
	if errors.As(err, &ae) && ae.RetryAfter > wait {
		wait = ae.RetryAfter
	}
	a.retryAt = a.clock.Now().Add(wait)
	a.log.Warn("agent: renewing the certificate failed; trying again later", slog.String("error", err.Error()),
		slog.String("wait", wait.String()))
	return id, nil
}

// session opens the tunnel with id and serves it until it ends or ctx
// ends. The agent renews the certificate while the tunnel stays open; a
// renewal revokes the certificate the tunnel opened with, so after one
// the agent reconnects at once with the new certificate, and after a
// failed one keeps the tunnel and tries again later. The reconnect
// backoff starts over only once a tunnel has stayed open for
// stableAfter, so a tunnel the server keeps closing, as for two agents
// sharing an identity, is retried ever more slowly.
func (a *Agent) session(ctx context.Context, id Identity) error {
	dctx, cancel := context.WithTimeout(ctx, attemptTimeout)
	host := isHost(id)
	if host && !a.host.Swap(true) {
		a.forgetServer()
	}
	a.host.Store(host)
	hello := a.hello()
	t, err := tunnel.Dial(dctx, tunnel.DialOptions{URL: a.url, TLS: tlsConfig(a.trust.pool(), a.clock.Now, &id.Cert),
		DialContext: a.dial, Hello: hello, Logger: a.log})
	cancel()
	if err != nil {
		if a.trialFault(ctx, err) {
			return err
		}
		var se *tunnel.StatusError
		if errors.As(err, &se) && se.Status == 401 {
			if derr := a.departed(ctx, id); derr != nil {
				return derr
			}
			a.log.Warn("agent: the control server refused the certificate; joining again", slog.String("error", err.Error()))
			if ferr := a.forget(); !errors.Is(ferr, errNoIdentity) {
				return ferr
			}
		}
		return err
	}
	if !host {
		// Before any stream is served, since some read it.
		a.seedID.Store(&id)
	}
	served := make(chan struct{})
	sctx, stop := context.WithCancel(ctx)
	go func() { t.Serve(sctx, a.streams); close(served) }()
	// The bootstrap and heartbeats use the tunnel while it is open.
	a.out.use(t)
	a.off.up()
	// A registered host's are reported once sshd said which it uses
	// (hostWork).
	takes := t.ServerVersion() != "" && t.ServerVersion() == a.version
	a.keys.reset(takes && !host)
	worked := make(chan struct{})
	go func() {
		defer close(worked)
		if host {
			a.hostWork(sctx, id, takes)
			return
		}
		a.tunnelWork(sctx, ctx, id)
	}()
	defer func() {
		stop()
		a.off.down()
		a.out.use(nil)
		_ = t.Close()
		<-served
		<-worked
	}()
	a.log.Info("agent: the tunnel is open", slog.String("serial", serial(id)))
	a.helloSent(hello)
	if a.onListen != nil {
		a.onListen()
	}
	// The upgrade to the server's version runs now or when its wait
	// ends, and once a trial ends. It replaces the process when it
	// succeeds, closing the tunnel first. When it records a failure, the
	// agent reconnects at once, so the new tunnel's hello reports it.
	sv := t.ServerVersion()
	upgradeAt := a.clock.NewTimer(stableAfter)
	upgradeAt.Stop()
	defer upgradeAt.Stop()
	// holding is set while an upgrade waits for the bootstrap, and
	// unheld says that it may go on.
	holding, unheld := false, make(chan struct{}, 1)
	// arrived ends the wait's hold on new runs (await).
	arrived := func() {}
	defer func() { arrived() }()
	upgrade := func() bool {
		for ctx.Err() == nil {
			at, ok := a.upgradeAt(sv)
			if !ok {
				arrived()
				return false
			}
			if wait := a.clock.Until(at); wait > 0 {
				arrived()
				upgradeAt.Reset(wait)
				return false
			}
			// A new process would kill or orphan the bootstrap under way
			// and run its steps again, so the upgrade waits until the run
			// has ended, and no run starts while it is tried. Nor does one
			// the owner asks for while it waits.
			if !a.boot.claim() {
				if !holding {
					holding = true
					again := a.boot.await()
					arrived()
					arrived = again
					a.log.Info("agent: holding the upgrade until the bootstrap ends", slog.String("target", sv))
					go func() {
						a.boot.waitIdle(sctx)
						select {
						case unheld <- struct{}{}:
						default:
						}
					}()
				}
				return false
			}
			arrived()
			if host {
				if err := a.leaveNames(ctx, id); err != nil {
					a.boot.release()
					a.log.Warn("agent: holding the upgrade, since the host isn't ready for another release", slog.String("target", sv),
						slog.String("error", err.Error()))
					upgradeAt.Reset(leaveRetry)
					return false
				}
			}
			failed := a.upgrade(ctx, id, sv, func() {
				stop()
				_ = t.Close()
				<-served
			})
			a.boot.release()
			if failed {
				return true
			}
		}
		return false
	}
	if upgrade() {
		return nil
	}
	stable := a.clock.NewTimer(stableAfter)
	defer stable.Stop()
	renew := a.clock.NewTimer(a.clock.Until(a.renewAt(id)))
	defer renew.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-stable.C():
			a.backoff.Reset()
			// A trial ends here; the server may have changed version
			// during it.
			if a.commitUpgrade() && upgrade() {
				return nil
			}
		case <-upgradeAt.C():
			if upgrade() {
				return nil
			}
		case <-unheld:
			holding = false
			if upgrade() {
				return nil
			}
		case <-renew.C():
			next, err := a.renewIfDue(ctx, id)
			if err != nil {
				return err
			}
			if next.Leaf != id.Leaf {
				return nil
			}
			renew.Reset(a.clock.Until(a.renewAt(id)))
		case <-t.Done():
			return errClosed
		}
	}
}

func serial(id Identity) string { return fmt.Sprintf("%x", id.Leaf.SerialNumber.Bytes()) }

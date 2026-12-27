package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/homeseed"
	"github.com/josegonzalez/tidepool/internal/tunnel"
)

// Step time limits (§7.34.1): an attempt of the setup script may run 30
// minutes, of any other step 2.
const (
	setupScriptTimeout = 30 * time.Minute
	stepTimeout        = 2 * time.Minute
	// syncRestoreTimeout bounds an attempt of the sync_restore step,
	// which downloads the home.
	syncRestoreTimeout = 30 * time.Minute
	// maxPlan bounds GET /agent/bootstrap's answer, which holds the
	// setup script (64 KiB, more once escaped).
	maxPlan = 1 << 20
	// maxReportedError is the most of a failed step's error the
	// bootstrap's end carries.
	maxReportedError = 1 << 10
	// maxStepAttempts is the most attempts of a step, as
	// config.MaxRetryAttempts bounds a template's.
	maxStepAttempts = 20
	// maxStepWait is the longest wait between a step's attempts.
	maxStepWait = 10 * time.Minute
)

// messenger sends control messages: a tunnel.Client.
type messenger interface {
	Send(typ string, body json.RawMessage) error
}

// sender sends control messages over the tunnel that is open, if any.
type sender struct {
	mu sync.Mutex
	c  messenger
}

// use makes c the tunnel messages go over; nil when none is open.
func (s *sender) use(c messenger) {
	s.mu.Lock()
	s.c = c
	s.mu.Unlock()
}

// sendRaw sends an encoded message, reporting whether a tunnel took it.
// One sent while no tunnel is open is lost; the bootstrap's end is kept
// and sent again on the next tunnel.
func (s *sender) sendRaw(typ string, b []byte) bool {
	s.mu.Lock()
	c := s.c
	s.mu.Unlock()
	return c != nil && c.Send(typ, b) == nil
}

// fit encodes the message build makes from head and tail, on lines of
// their own, keeping less of tail's end and then of head's start until
// it fits in limit bytes: escaping can make text much longer, and a
// message over its type's limit closes the tunnel. head is what failed,
// whose start says the most, and tail a command's output, whose end
// does.
func fit(limit int, head, tail string, build func(text string) any) []byte {
	for {
		text := head + tail
		if head != "" && tail != "" {
			text = head + "\n" + tail
		}
		b, _ := json.Marshal(build(text))
		if len(b) <= limit || text == "" {
			return b
		}
		if tail != "" {
			tail = keepEnd(tail, len(tail)/2)
		} else {
			head = keepStart(head, len(head)/2)
		}
	}
}

// booter runs the bootstrap runs the control server asks for, one at a
// time, across tunnels (§7.4.1).
type booter struct {
	steps  steps
	out    *sender
	sleep  func(ctx context.Context, d time.Duration)
	log    *slog.Logger
	mu     sync.Mutex
	run    string
	cancel context.CancelFunc
	done   chan struct{}
	// result is the end of the run, sent again on each tunnel until the
	// server's plan names another run or none.
	result []byte
	// claimed is set while an upgrade or rollback may replace the
	// process: no run starts, and a plan that comes meanwhile waits in
	// deferred until the claim is released.
	claimed  bool
	deferred *deferredPlan
	// holds counts what else an upgrade waits for: a run of the owner's
	// dotfiles they asked for (hold) and a push of a sync home
	// (holdPush). held is closed when the last ends.
	holds int
	held  chan struct{}
	// paused counts the stops that keep a run from starting (pause), and
	// pauses all there ever were: a plan read before one began may name
	// the run it ended. replan, when set, has the plan read again, which
	// again asks for once nothing is paused: a run was ended, or a plan
	// passed over.
	paused, pauses int
	again          bool
	replan         func()
	// waiting counts the upgrades and rollbacks that wait for the holds
	// and the run under way to end (await).
	waiting int
	// dotUnread is whether the run's dotfiles step couldn't read the
	// owner's settings, which its report says.
	dotUnread atomic.Bool
	// sshdDone runs once the sshd step succeeded, which may have made
	// the host keys: they are reported before the run ends.
	sshdDone func()
	// syncRestore is the sync_restore step (§7.9.5).
	syncRestore func(ctx context.Context) (string, error)
	// homes is the server's network home (networkhome.go), lastNew
	// whether the run's mount found its home new, and homeNotice writes
	// a temporary home's warning into the direct sessions.
	homes      *homeState
	lastNew    bool
	homeNotice func(msg string)
	// homeNew is what the run's sync restore (§7.9.5) or network mount
	// (§7.9.6) found: whether the owner's home was new, nil before one
	// says. A home_seed step that runs only if the home is new reads it.
	homeNew atomic.Pointer[bool]
}

// deferredPlan is a plan that came while an upgrade held the booter.
type deferredPlan struct {
	ctx  context.Context
	p    gen.AgentBootstrap
	seen int
}

// plan takes the server's plan, read after a tunnel opened: it starts a
// run it names that isn't the one under way, sends again the end of the
// run it names that already ended, and stops one the server no longer
// wants. seen is what epoch said before the plan was read.
func (b *booter) plan(ctx context.Context, p gen.AgentBootstrap, seen int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.claimed {
		b.log.Info("agent: an upgrade is under way; the bootstrap waits for it")
		b.deferred = &deferredPlan{ctx: ctx, p: p, seen: seen}
		return
	}
	b.planLocked(ctx, p, seen)
}

// planLocked is plan, with b.mu held.
func (b *booter) planLocked(ctx context.Context, p gen.AgentBootstrap, seen int) {
	run := ""
	if p.Bootstrap && p.Run != nil {
		run = *p.Run
	}
	if run != "" && run == b.run {
		if b.result != nil {
			b.out.sendRaw(tunnel.MessageBootstrap, b.result)
		}
		return
	}
	if run != "" && b.passOver(seen) {
		return
	}
	b.stopLocked()
	// An upgrade may have claimed the booter while the run ended, or a
	// stop begun.
	if b.claimed {
		b.deferred = &deferredPlan{ctx: ctx, p: p, seen: seen}
		return
	}
	if run != "" && b.passOver(seen) {
		return
	}
	b.run, b.result = run, nil
	if run == "" {
		return
	}
	rctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	b.cancel, b.done = cancel, done
	go func() {
		defer close(done)
		res := b.bootstrap(rctx, run, p)
		if rctx.Err() != nil {
			return
		}
		b.mu.Lock()
		defer b.mu.Unlock()
		if b.run == run {
			b.result = res
			b.out.sendRaw(tunnel.MessageBootstrap, res)
		}
	}()
}

// epoch counts the stops there were (pause), for a plan about to be read.
func (b *booter) epoch() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.pauses
}

// passOver reports whether the run of a plan read at seen may not start,
// with b.mu held: a stop is under way, or began since and may have ended
// that very run. The plan is read again once it may.
func (b *booter) passOver(seen int) bool {
	if b.paused == 0 && seen == b.pauses {
		return false
	}
	b.again = true
	b.readAgain()
	return true
}

// readAgain has the plan read again when one is due and nothing is
// paused, with b.mu held.
func (b *booter) readAgain() {
	if b.again && b.paused == 0 {
		b.again = false
		if b.replan != nil {
			b.replan()
		}
	}
}

// pause ends the run under way for a stop, and keeps any from starting
// until resume. The channel it returns closes once the run ended; it is
// nil when there is none. The control server ended that run as the server
// began to stop, so it is forgotten: should the server go on, its plan
// names a new one, which does all of the steps.
func (b *booter) pause() <-chan struct{} {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.paused++
	b.pauses++
	if b.cancel == nil || b.result != nil {
		return b.done
	}
	// cancel stays set, so the next run waits for this one's end.
	b.cancel()
	b.run, b.again = "", true
	return b.done
}

// resume ends a pause, and has the plan read again when the pause ended a
// run or passed over a plan.
func (b *booter) resume() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.paused--
	b.readAgain()
}

// stopLocked ends the run under way and waits for it, for writersWait at
// most: one that doesn't end by then does nothing more, and the next goes
// on without it.
func (b *booter) stopLocked() {
	if b.cancel == nil {
		return
	}
	b.cancel()
	done := b.done
	b.cancel = nil
	// done stays set while the run ends, so the booter is busy and an
	// upgrade can't claim it in the meantime.
	b.mu.Unlock()
	clk := b.steps.clock
	if clk == nil {
		clk = clock.New()
	}
	late := clk.NewTimer(writersWait)
	defer late.Stop()
	select {
	case <-done:
	case <-late.C():
		b.log.Warn("agent: the bootstrap run doesn't end; going on without it", slog.String("waited", writersWait.String()))
	}
	b.mu.Lock()
	if b.done == done {
		b.done = nil
	}
}

// busy reports whether a run is under way.
func (b *booter) busy() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.busyLocked()
}

func (b *booter) busyLocked() bool {
	if b.holds > 0 {
		return true
	}
	if b.done == nil {
		return false
	}
	select {
	case <-b.done:
		return false
	default:
		return true
	}
}

// claim holds off new runs for an upgrade or a rollback, which would
// replace the process, and reports whether it did: it doesn't while a
// run is under way.
func (b *booter) claim() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.busyLocked() {
		return false
	}
	b.claimed = true
	return true
}

// release ends a claim whose upgrade didn't replace the process, and
// takes the plan that came meanwhile.
func (b *booter) release() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.claimed = false
	if d := b.deferred; d != nil {
		b.deferred = nil
		b.planLocked(d.ctx, d.p, d.seen)
	}
}

// hold keeps an upgrade from replacing the process until the func it
// returns is called, as a bootstrap run does. It reports false while an
// upgrade holds the booter, or waits for it: holds that overlap would
// keep it waiting for ever.
func (b *booter) hold() (func(), bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.claimed || b.waiting > 0 {
		return nil, false
	}
	return b.holdLocked(), true
}

// holdPush is hold for a push of the sync home. A final one, which a stop
// or terminate waits for, holds an upgrade that waits too, and goes on
// when one is already under way, which it may be cut short by: the control
// server then asks again.
func (b *booter) holdPush(final bool) (func(), bool) {
	if !final {
		return b.hold()
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.claimed {
		return func() {}, true
	}
	return b.holdLocked(), true
}

// holdLocked adds a hold, with b.mu held.
func (b *booter) holdLocked() func() {
	if b.holds == 0 {
		b.held = make(chan struct{})
	}
	b.holds++
	return sync.OnceFunc(func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		if b.holds--; b.holds == 0 {
			close(b.held)
			b.held = nil
		}
	})
}

// upgradingError is the answer to a run the owner asked for that is
// refused for an upgrade (hold).
const upgradingError = "the agent is about to upgrade; try again shortly"

// await says that an upgrade waits for the booter, so that nothing more
// holds it, until the func it returns is called.
func (b *booter) await() func() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.waiting++
	return sync.OnceFunc(func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		b.waiting--
	})
}

// claimWhenIdle waits until no run is under way and claims the booter,
// reporting false when ctx ends first.
func (b *booter) claimWhenIdle(ctx context.Context) bool {
	defer b.await()()
	for {
		b.waitIdle(ctx)
		if ctx.Err() != nil {
			return false
		}
		if b.claim() {
			return true
		}
	}
}

// waitIdle waits until no run is under way, or ctx ends.
func (b *booter) waitIdle(ctx context.Context) {
	b.mu.Lock()
	done, held := b.done, b.held
	b.mu.Unlock()
	for _, c := range []chan struct{}{done, held} {
		if c == nil {
			continue
		}
		select {
		case <-c:
		case <-ctx.Done():
			return
		}
	}
}

// stop ends the run under way, as when the agent stops.
func (b *booter) stop() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.stopLocked()
}

// bootstrap runs the plan's steps in order, each tried the plan's number
// of times with a doubling wait, and returns the run's end, encoded: a
// step that fails after its last attempt ends it.
func (b *booter) bootstrap(ctx context.Context, run string, p gen.AgentBootstrap) []byte {
	b.log.Info("agent: bootstrapping the server", slog.String("run", run), slog.Int("steps", len(p.Steps)))
	b.homeNew.Store(nil)
	if !slices.Contains(p.Steps, gen.Secrets) {
		// A server without secret refs keeps no secret variables, as
		// one whose refs were all removed since its last run.
		o := b.steps.owner
		o.remember(p.Account, o.secretValues(p.Account))
		b.steps.clearSecretEnv()
	}
	if !slices.Contains(p.Steps, gen.StepDevcontainer) {
		// Nor does one without a devcontainer step keep a record that
		// sessions would enter.
		b.steps.clearDevcontainers()
	}
	// And, once the home is there, none of the files it wrote for refs
	// since removed (pruneSecrets).
	pruned := slices.Contains(p.Steps, gen.Secrets)
	for _, step := range p.Steps {
		if !pruned && !slices.Contains(homeSteps, step) {
			b.pruneSecrets(ctx, p)
			pruned = true
		}
		err := ctx.Err()
		if err == nil {
			err = b.step(ctx, run, step, p)
		}
		if err != nil {
			// The run's own error leaves masked too, as its steps' do.
			msg := b.stepMasker(step, p.Account, nil).own(err.Error())
			return fit(tunnel.MaxBootstrapBody, keepStart(msg, maxReportedError), "", func(e string) any {
				return gen.AgentBootstrapMessage{Run: run, Step: &step, Error: &e}
			})
		}
	}
	if !pruned {
		b.pruneSecrets(ctx, p)
	}
	b.log.Info("agent: bootstrapped the server", slog.String("run", run))
	ok, _ := json.Marshal(gen.AgentBootstrapMessage{Run: run, Ok: true})
	return ok
}

// homeSteps are the steps that may come before the home is there: its
// volume, its network mount, its account and its sync restore among
// them.
var homeSteps = []gen.BootstrapStep{gen.Mounts, gen.Sshd, gen.SetupScript, gen.NetworkMount, gen.Account, gen.SyncRestore}

// pruneSecrets removes the secret files of a server that has no secret
// refs any more, as the secrets step would (pruneSecretFiles).
func (b *booter) pruneSecrets(ctx context.Context, p gen.AgentBootstrap) {
	p.Secrets = nil
	if said := strings.TrimSpace(b.steps.owner.pruneSecretFiles(ctx, p, nil).text()); said != "" {
		b.log.Info("agent: " + strings.ReplaceAll(said, "\n", "; "))
	}
}

// step runs one step with its retries, reporting each attempt.
func (b *booter) step(ctx context.Context, run string, step gen.BootstrapStep, p gen.AgentBootstrap) error {
	// home is what a network_mount step's success reports.
	var home *gen.AgentStepMessageHome
	// pending is what a step's success says of the owner's dotfiles:
	// that the home still waits for them (§7.20.1).
	var pending *bool
	// unread is why not every secret file in the home that a mount script
	// which failed may have mounted was read (unmountFailed).
	var unread error
	// report sends a line: head and tail are the agent's own words, and
	// printed is what a command printed.
	report := func(status gen.BootstrapStatus, head, tail, printed string) {
		// The owner's secrets never leave in a step's line (§7.19),
		// whichever step printed them: masked before anything is cut.
		m := b.stepMasker(step, p.Account, unread)
		head, tail = m.own(head), m.said(string(step), stepSaid{own: tail, printed: printed})
		head, tail = keepStart(head, maxReportedError), keepEnd(tail, maxStepOutput)
		b.out.sendRaw(tunnel.MessageStep, fit(tunnel.MaxStepBody, head, tail, func(d string) any {
			return gen.AgentStepMessage{Run: run, Step: step, Status: status, Detail: &d, Home: home, DotfilesPending: pending}
		}))
	}
	// wait says whether the home the step found, or left, waits for
	// the owner's dotfiles: one a restore or a mount found new, in a
	// run that has them to run, or one whose settings couldn't be read.
	wait := func() *bool {
		yes := true
		switch step {
		case gen.SyncRestore, gen.NetworkMount:
			isNew := b.homeNew.Load()
			local := home != nil && *home == gen.AgentStepMessageHomeLocal
			if isNew != nil && *isNew && !local && slices.Contains(p.Steps, gen.StepDotfiles) {
				return &yes
			}
		case gen.StepDotfiles:
			if b.dotUnread.Load() {
				return &yes
			}
		}
		return nil
	}
	fn, timeout := b.stepFunc(step, p)
	// mountedBefore is whether a network home was mounted before the
	// step's first attempt: what a failed attempt mounts is undone.
	mountedBefore := false
	if step == gen.NetworkMount && p.NetworkHome != nil {
		mountedBefore, _ = b.steps.mounted(p.NetworkHome.Home)
	}
	b.dropLeftOut(string(step))
	report(gen.BootstrapStatusStarted, "", "", "")
	attempts := min(max(p.Attempts, 1), maxStepAttempts)
	if slices.Contains(ownerStepNames, step) {
		// The owner's own steps are tried once (§7.20): a script may
		// not be safe to run twice, and the deadline counts one try.
		attempts = 1
	}
	backoff := min(time.Duration(p.BackoffSeconds)*time.Second, maxStepWait)
	for n := 1; ; n++ {
		unread = nil
		sctx, cancel := context.WithTimeout(ctx, timeout)
		out, err := fn(sctx)
		if err != nil && sctx.Err() == context.DeadlineExceeded && ctx.Err() == nil {
			err = fmt.Errorf("the step ran out of time after %s: %w", timeout, err)
		}
		cancel()
		if err == nil {
			if step == gen.NetworkMount {
				home = b.homeMounted(false)
			}
			pending = wait()
			report(gen.BootstrapStatusSucceeded, "", out.own, out.printed)
			if step == gen.Sshd && b.sshdDone != nil {
				b.sshdDone()
			}
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		b.log.Warn("agent: a bootstrap step failed", slog.String("step", string(step)), slog.Int("attempt", n),
			slog.String("error", err.Error()))
		if step == gen.NetworkMount && p.NetworkHome != nil {
			unread = b.unmountFailed(ctx, p.Account, p.NetworkHome.Home, mountedBefore)
		}
		// A failure another attempt can't mend, such as a missing home
		// credential, is the last.
		if n >= attempts || isPermanent(err) {
			msg, output := details(err)
			if step == gen.NetworkMount && p.NetworkHome != nil && p.NetworkHome.Unreachable == gen.AgentNetworkHomeUnreachableLocal {
				// The template gives a temporary home instead (§7.9.6),
				// unless the network home turns out to be mounted.
				if out, mounted, lerr := b.localHome(ctx, p); lerr == nil {
					home = b.homeMounted(!mounted)
					if !mounted {
						out += "\n" + msg
					} else {
						output = ""
					}
					report(gen.BootstrapStatusSucceeded, "", out, output)
					return nil
				} else if ctx.Err() == nil {
					msg += "; making a temporary home failed too: " + lerr.Error()
				}
			}
			report(gen.BootstrapStatusFailed, msg, "", output)
			return err
		}
		msg, output := details(err)
		report(gen.BootstrapStatusRetrying, fmt.Sprintf("attempt %d of %d failed: %s", n, attempts, msg), "", output)
		b.sleep(ctx, backoff)
		backoff = min(backoff*2, maxStepWait)
	}
}

// stepSaid is what a step that succeeded says: the agent's own words, and
// what a command or script printed, which may hold a secret.
type stepSaid struct{ own, printed string }

// String is both, the agent's own words first.
func (s stepSaid) String() string {
	if s.own != "" && s.printed != "" {
		return s.own + "\n" + s.printed
	}
	return s.own + s.printed
}

// ownWords is the work of a step that says only the agent's own words. The
// owner's own steps are among them, as they leave out what can't be masked
// themselves.
func ownWords(fn func(context.Context) (string, error)) func(context.Context) (stepSaid, error) {
	return func(ctx context.Context) (stepSaid, error) {
		out, err := fn(ctx)
		return stepSaid{own: out}, err
	}
}

// masker takes the owner's secrets out of what a step, or the mount or
// unmount of a network home, says.
type masker struct {
	b      *booter
	values []string
	// login is the account's, whose home's path stays (maskText).
	login string
	// unread is why the values aren't all of them.
	unread error
}

// stepMasker is masker for a bootstrap step, with the home credentials for the
// steps that run the template's scripts.
func (b *booter) stepMasker(step gen.BootstrapStep, a gen.AgentAccount, unread error) masker {
	m := b.masker(a, unread)
	if step == gen.SetupScript || step == gen.NetworkMount {
		m = m.withCredentials()
	}
	return m
}

// withCredentials masks the network home's credentials (rememberCredentials)
// too. It is only for what the template's scripts say, which run as root: the
// owner can't read a credential, and in a text of theirs, or one that names a
// file, repository or secret of theirs, the mask would confirm their guess of
// it, or of a part.
func (m masker) withCredentials() masker {
	if o := m.b.steps.owner; o != nil {
		m.values = o.withCredentials(m.values)
	}
	return m
}

// masker masks the account's secrets, its secret files read for it. With
// unread, why a secret file that may be out of reach now wasn't read before,
// no file is read again.
func (b *booter) masker(a gen.AgentAccount, unread error) masker {
	if unread != nil {
		return b.knownMasker(a, unread)
	}
	values, unread := b.steps.owner.maskValues(a)
	return masker{b: b, values: values, login: a.Login, unread: unread}
}

// knownMasker is masker that reads no file: unread is why the files weren't
// all read before, nil when they were.
func (b *booter) knownMasker(a gen.AgentAccount, unread error) masker {
	values, _ := b.steps.owner.knownValues(a)
	return masker{b: b, values: values, login: a.Login, unread: unread}
}

// own is the agent's own words, masked.
func (m masker) own(text string) string { return maskText(text, m.values, false, m.login) }

// said is what the step, or script, with the name said, masked. What a
// command printed is left out when a secret in it may not be known.
func (m masker) said(name string, s stepSaid) string {
	s.own, s.printed = m.own(s.own), m.own(s.printed)
	if m.unread != nil && s.printed != "" {
		// It may be what says why the file can't be read, as a mount
		// that hangs.
		m.b.keepLeftOut(name, s.printed, m.unread)
		s.printed = leftOut(m.unread)
	}
	return s.String()
}

// The names of what runs outside a bootstrap step, for what it printed that
// is left out: the network home's scripts, and usermod for direct access.
const (
	remountName    = "network_remount"
	unmountName    = "network_unmount"
	loginShellName = "login_shell"
)

// leftOutKept is how long what was left out is kept.
const leftOutKept = 24 * time.Hour

// leftOutName is the file in the state folder that gets what a command of
// the step, or script, with the name printed when it is left out of the
// progress log.
func leftOutName(name string) string { return "left-out-" + name + ".txt" }

// dropLeftOut removes what was left out of what the name's last run printed.
func (b *booter) dropLeftOut(name string) {
	_ = os.Remove(filepath.Join(b.steps.stateDir, leftOutName(name)))
}

// dropOldLeftOut removes what was left out leftOutKept ago or longer. It
// runs with each heartbeat, and with each try to reach the control server.
func (a *Agent) dropOldLeftOut() {
	// One that an agent was stopped while it wrote ends in ".new".
	files, _ := filepath.Glob(filepath.Join(a.dir, leftOutName("*")+"*"))
	for _, f := range files {
		if info, err := os.Lstat(f); err == nil && a.clock.Now().Sub(info.ModTime()) >= leftOutKept {
			_ = os.Remove(f)
		}
	}
}

// keepLoginShellOutput keeps what a usermod that failed for direct access
// printed, which no progress log gets, with the secrets known masked. ""
// drops what was kept.
func (b *booter) keepLoginShellOutput(a gen.AgentAccount, printed string) {
	if printed == "" {
		b.dropLeftOut(loginShellName)
		return
	}
	b.keepLeftOut(loginShellName, b.knownMasker(a, nil).own(printed), errors.New("it may hold a secret, and others may read this log"))
}

// keepLeftOut writes what a command of the step, or script, with the name
// printed to a file only the agent's user may read, in the last one's place.
// The log, which others may read, only says where.
func (b *booter) keepLeftOut(name, printed string, unread error) {
	p := filepath.Join(b.steps.stateDir, leftOutName(name))
	attrs := []any{slog.String("step", name), slog.String("why", unread.Error()), slog.String("file", p)}
	if err := replacePrivate(p, []byte(printed)); err != nil {
		attrs = append(attrs, slog.String("error", err.Error()))
	}
	b.log.Warn("agent: what a command printed is left out", attrs...)
}

// stepFunc is the step's work and its time limit.
func (b *booter) stepFunc(step gen.BootstrapStep, p gen.AgentBootstrap) (func(context.Context) (stepSaid, error), time.Duration) {
	switch step {
	case gen.Sshd:
		timeout := stepTimeout
		if b.steps.needsInstall() {
			// Installing sshd has a limit of its own (§7.6.1).
			timeout += sshdInstallTimeout
		}
		return ownWords(func(ctx context.Context) (string, error) { return b.steps.sshd(ctx, sshCAKeys(p)) }), timeout
	case gen.SetupScript:
		return func(ctx context.Context) (stepSaid, error) { return b.steps.setupScript(ctx, p.SetupScript) }, setupScriptTimeout
	case gen.Account:
		run := ""
		if p.Run != nil {
			run = *p.Run
		}
		b.steps.installs.startRun(run)
		timeout := stepTimeout
		if b.steps.mayInstallShell(p.Account) {
			// Installing the login shell has a limit of its own (§7.9.2).
			timeout += shellInstallTimeout
		}
		return func(ctx context.Context) (stepSaid, error) { return b.steps.accountStep(ctx, p.Account) }, timeout
	case gen.NetworkMount:
		return func(ctx context.Context) (stepSaid, error) { return b.networkMount(ctx, p) }, stepTimeout
	case gen.HomeSeed:
		return ownWords(func(ctx context.Context) (string, error) { return b.homeSeed(ctx, p) }), homeSeedTimeout
	case gen.Secrets:
		return ownWords(func(ctx context.Context) (string, error) {
			// One at a time with a refresh (§7.19.2).
			o := b.steps.owner
			if o != nil {
				if err := o.secMu.lock(ctx); err != nil {
					return "", fmt.Errorf("waiting for the secrets refresh under way to end: %w", err)
				}
				defer o.secMu.unlock()
			}
			return b.steps.secrets(ctx, p)
		}), stepTimeout
	case gen.StepDotfiles:
		return ownWords(func(ctx context.Context) (string, error) { return b.dotfiles(ctx, p) }), dotfilesTimeout
	case gen.StepRepo:
		return ownWords(func(ctx context.Context) (string, error) { return b.steps.owner.repo(ctx, p.Account, p.Repo) }), repoTimeout
	case gen.StepDevcontainer:
		return ownWords(func(ctx context.Context) (string, error) { return b.steps.devcontainer(ctx, p.Account, p.Repo) }),
			devcontainerTimeout
	case gen.Mounts:
		var vols []gen.AgentVolume
		if p.Volumes != nil {
			vols = *p.Volumes
		}
		return ownWords(func(ctx context.Context) (string, error) { return b.steps.mounts(ctx, p.Account, vols) }), stepTimeout
	case gen.SyncRestore:
		if b.syncRestore != nil {
			return ownWords(b.syncRestore), syncRestoreTimeout
		}
	}
	return func(context.Context) (stepSaid, error) {
		return stepSaid{}, fmt.Errorf("the agent doesn't know the step %q", step)
	}, stepTimeout
}

// ownerStepNames are the owner's own steps (§7.20).
var ownerStepNames = []gen.BootstrapStep{gen.StepDotfiles, gen.StepRepo, gen.StepDevcontainer}

// noteSyncNew records what the run's sync restore found. A home found
// new stays new, in the state folder, until the last of its steps ran
// on it, as a network home's does (homePendingName): a run that ended
// between them pushed the home, so the next restore finds a manifest,
// and still owes the home its seed and dotfiles. A reader's home is
// never new, as a seed it wrote would never reach the home.
func (b *booter) noteSyncNew(isNew, writer bool) {
	if !writer {
		b.noteHomeNew(false)
		return
	}
	if isNew {
		b.steps.setHomePending(true)
	}
	b.noteHomeNew(isNew || b.steps.homePending())
}

// noteHomeNew records what the run's sync restore or network mount
// found: whether the owner's home was new. The sync_restore and
// network_mount steps call it.
func (b *booter) noteHomeNew(isNew bool) { b.homeNew.Store(&isNew) }

// homeSeed is the home_seed step (§7.9.2.1): the owner's home seed,
// written into their new home. In sync and network modes it waits on
// the restore's or mount's word that the home is new, and does nothing
// otherwise. A home found new stops waiting once the last of its steps
// ran: this one, or the dotfiles step when the plan has one, so a run
// that ends between the two leaves the home new for the next run, which
// runs both again (§7.20.1).
func (b *booter) homeSeed(ctx context.Context, p gen.AgentBootstrap) (string, error) {
	done := b.seedDone
	if slices.Contains(p.Steps, gen.StepDotfiles) {
		done = func() {}
	}
	if hs := p.HomeSeed; hs != nil && hs.OnlyIfNew != nil && *hs.OnlyIfNew {
		if isNew := b.homeNew.Load(); isNew == nil || !*isNew {
			b.seedDone()
			return "the home isn't new, so it isn't seeded", nil
		}
	}
	res, err := b.steps.seeder.apply(ctx, p.Account, false, nil)
	if ce, ok := errors.AsType[*contentError](err); ok {
		// A seed that can't be written never keeps the server from
		// starting: the home goes without it, and the step says why.
		done()
		return "the home seed couldn't be written, so the home was left without it: " + ce.Error(), nil
	}
	if err != nil {
		return "", err
	}
	done()
	return seedSummary(res, false), nil
}

// sshCAKeys are the SSH CA keys a plan names: ssh_ca_keys, or the one
// ssh_ca_key of a control server that doesn't send them.
func sshCAKeys(p gen.AgentBootstrap) []string {
	if len(p.SshCaKeys) > 0 {
		return p.SshCaKeys
	}
	if p.SshCaKey == "" {
		return nil
	}
	return []string{p.SshCaKey}
}

// applyTrust takes the keys a plan says the agent and sshd trust
// (§8.7.4): the TLS CA bundle, and the SSH CA keys sshd trusts once the
// sshd step has run.
func (a *Agent) applyTrust(p gen.AgentBootstrap) {
	a.trust.save([]byte(p.CaBundle))
	keys := sshCAKeys(p)
	if len(keys) == 0 {
		return
	}
	wrote, err := a.boot.steps.syncSSHCA(keys)
	switch {
	case err != nil:
		a.log.Error("agent: writing the SSH CA's keys failed", slog.String("error", err.Error()))
	case wrote:
		a.log.Info("agent: the SSH CA's keys sshd trusts changed", slog.Int("keys", len(keys)))
	}
}

// keepEnd cuts s to at most n bytes, keeping its end, on a rune's
// start.
func keepEnd(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := len(s) - n
	for cut < len(s) && !utf8.RuneStart(s[cut]) {
		cut++
	}
	return s[cut:]
}

// keepStart cuts s to at most n bytes, keeping its start, on a rune's
// start.
func keepStart(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// errNoPlan means the control server has no plan for the agent: it
// isn't a live server's, or its server is terminating.
var errNoPlan = errors.New("agent: the control server has no plan for this agent")

// readPlan reads the agent's plan (GET /agent/bootstrap) with id.
func (a *Agent) readPlan(ctx context.Context, id Identity) (gen.AgentBootstrap, error) {
	var p gen.AgentBootstrap
	err := a.do(ctx, http.MethodGet, "/agent/bootstrap", &id.Cert, nil, &p, maxPlan)
	var ae *APIError
	if errors.As(err, &ae) && (ae.Status == http.StatusNotFound || ae.Status == http.StatusForbidden) {
		return p, errNoPlan
	}
	return p, err
}

// tunnelWork is what the agent does while a tunnel is open, besides its
// streams: it sends heartbeats, on the defaults until it has its plan,
// and reads its plan, retrying on its own backoff until it gets it, and
// hands it to the bootstrap. It then reads the plan's keys again each
// time the control server opens a refresh stream. It ends with ctx.
func (a *Agent) tunnelWork(ctx, runCtx context.Context, id Identity) {
	// The guest accounts ended before are swept again (§7.17.1).
	swept := make(chan struct{})
	go func() { a.sweepGuests(ctx); close(swept) }()
	defer func() { <-swept }()
	plans := make(chan gen.AgentHeartbeatPlan, 1)
	beating := make(chan struct{})
	go func() { a.heartbeats(ctx, gen.AgentHeartbeatPlan{}, plans); close(beating) }()
	defer func() { <-beating }()
	wait := Backoff{Min: a.backoff.Min, Max: a.backoff.Max, Rand: a.backoff.Rand}
	// none is whether the control server said it has no plan.
	none := false
	for ctx.Err() == nil {
		rctx, cancel := context.WithTimeout(ctx, attemptTimeout)
		seen := a.boot.epoch()
		p, err := a.readPlan(rctx, id)
		cancel()
		if errors.Is(err, errNoPlan) {
			// A server that is going away has none, and gets one again when
			// its terminate is given up (§7.9.5), so the agent goes on
			// asking, and at once when the control server says so.
			if !none {
				a.log.Info("agent: the control server has no plan for this agent; asking again until it does")
			}
			none = true
			t := a.clock.NewTimer(wait.Next())
			select {
			case <-ctx.Done():
			case <-a.refresh:
			case <-t.C():
			}
			t.Stop()
			continue
		}
		if err == nil {
			a.applyTrust(p)
			a.account.Store(&p.Account)
			a.off.set(p.Offline)
			a.homes.set(p, serverID(id))
			a.boot.steps.owner.rememberCredentials(p.NetworkHome)
			a.direct.follow(p, serverID(id))
			a.sync.configure(runCtx, p, a.syncRequesterFor(&id.Cert), serverID(id))
			a.boot.plan(runCtx, p, seen)
			// The end of a dotfiles run or a secrets refresh the last
			// tunnel didn't take.
			a.sendDotfilesEnd()
			a.sendSecretsEnd()
			// A network home a reboot Tidepool didn't make left
			// unmounted is mounted again (§7.9.6).
			remounted := make(chan struct{})
			go func() { a.boot.remountHome(ctx, p); close(remounted) }()
			defer func() { <-remounted }()
			plans <- p.Heartbeat
			uploaded := make(chan struct{})
			go func() { a.direct.upload(ctx, a.directSender(&id.Cert)); close(uploaded) }()
			defer func() { <-uploaded }()
			followed := make(chan struct{})
			go func() { a.watchDevcontainer(ctx); close(followed) }()
			defer func() { <-followed }()
			a.refreshes(ctx, runCtx, id)
			return
		}
		if ctx.Err() != nil {
			return
		}
		d := wait.Next()
		a.log.Warn("agent: reading the plan failed; trying again", slog.String("error", err.Error()), slog.String("wait", d.String()))
		a.sleep(ctx, d)
	}
}

// planEvery is how often the agent reads its plan again while its tunnel
// is open, for the keys of direct access, should a refresh be missed.
const planEvery = 5 * time.Minute

// replan asks the agent to read its plan again, as a refresh stream does.
func (a *Agent) replan() {
	select {
	case a.refresh <- struct{}{}:
	default:
	}
}

// refreshes reads the plan again for its keys each time the control
// server opens a refresh stream (§8.7.4), for the keys of direct access
// (§7.12), and every planEvery, until ctx ends. A plan that names a
// bootstrap run goes to the booter, which starts it when it is new, as
// when a create claimed the agent's warm pool server (§7.5): its run
// makes the owner's account. A read that fails is logged and tried
// again with the agent's backoff.
func (a *Agent) refreshes(ctx, runCtx context.Context, id Identity) {
	every := a.clock.NewTicker(planEvery)
	defer every.Stop()
	wait := Backoff{Min: a.backoff.Min, Max: a.backoff.Max, Rand: a.backoff.Rand}
	var retry <-chan time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-a.refresh:
		case <-every.C():
		case <-retry:
		}
		retry = nil
		rctx, cancel := context.WithTimeout(ctx, attemptTimeout)
		seen := a.boot.epoch()
		p, err := a.readPlan(rctx, id)
		cancel()
		if err != nil {
			if ctx.Err() == nil {
				d := wait.Next()
				a.log.Warn("agent: reading the plan again failed; trying again", slog.String("error", err.Error()),
					slog.String("wait", d.String()))
				retry = a.clock.After(d)
			}
			continue
		}
		wait.Reset()
		a.applyTrust(p)
		a.homes.set(p, serverID(id))
		a.boot.steps.owner.rememberCredentials(p.NetworkHome)
		a.account.Store(&p.Account)
		a.direct.follow(p, serverID(id))
		a.sync.configure(runCtx, p, a.syncRequesterFor(&id.Cert), serverID(id))
		if p.Bootstrap {
			a.boot.plan(runCtx, p, seen)
		}
	}
}

// refreshStreams serves the control server's refresh streams, which say
// the keys the agent trusts changed (§8.7.4), and its notice streams,
// whose message goes to the server's direct sessions (§7.22), and its
// unmount streams, which unmount a network home (§7.9.6), and hands
// every other stream to next.
type refreshStreams struct {
	refresh chan struct{}
	// host reports whether the agent is a registered host's, which
	// serves no stream made for a server: next refuses those.
	host   func() bool
	notice func(msg string)
	// sync serves a sync stream: a push the control server asks for
	// (§7.9.5).
	sync    func(ctx context.Context, s *tunnel.Stream)
	unmount func(ctx context.Context, s *tunnel.Stream)
	// guest answers guest streams (§7.17.1, guest.go).
	guest func(ctx context.Context, s *tunnel.Stream)
	// direct answers direct streams (§7.35.4, hostdirect.go).
	direct func(ctx context.Context, s *tunnel.Stream)
	// homeApply answers home_apply streams (§7.9.2.1).
	homeApply func(ctx context.Context, prev *homeseed.Preview) (homeseed.Result, error)
	// dotfiles answers dotfiles streams (§7.20.1).
	dotfiles func(ctx context.Context, h tunnel.Header) tunnel.DotfilesAnswer
	// secrets answers secrets streams (§7.19.2).
	secrets func(ctx context.Context, h tunnel.Header) tunnel.DotfilesAnswer
	next    tunnel.StreamHandler
}

// starter is what answers a stream of the type that starts a run: a
// dotfiles or a secrets stream. Nil for another type.
func (r refreshStreams) starter(typ string) func(ctx context.Context, h tunnel.Header) tunnel.DotfilesAnswer {
	switch typ {
	case tunnel.TypeDotfiles:
		return r.dotfiles
	case tunnel.TypeSecrets:
		return r.secrets
	}
	return nil
}

// ServeStream implements tunnel.StreamHandler.
func (r refreshStreams) ServeStream(ctx context.Context, h tunnel.Header, s *tunnel.Stream) {
	host := r.host != nil && r.host()
	if host && h.Type == tunnel.TypeDirect && r.direct != nil {
		r.direct(ctx, s)
		return
	}
	if host && h.Type != tunnel.TypeRefresh && (h.Type != tunnel.TypeGuest || r.guest == nil) {
		r.next.ServeStream(ctx, h, s)
		return
	}
	if h.Type == tunnel.TypeSync && r.sync != nil {
		r.sync(ctx, s)
		return
	}
	if h.Type == tunnel.TypeUnmount && r.unmount != nil {
		r.unmount(ctx, s)
		return
	}
	if h.Type == tunnel.TypeGuest && r.guest != nil {
		r.guest(ctx, s)
		return
	}
	if h.Type == tunnel.TypeNotice && r.notice != nil {
		if err := s.Accept(); err == nil && h.Message != "" {
			r.notice(h.Message)
		}
		return
	}
	if h.Type == tunnel.TypeHomeApply && r.homeApply != nil {
		serveHomeApply(ctx, h, s, r.homeApply)
		return
	}
	if start := r.starter(h.Type); start != nil {
		defer func() { _ = s.Close() }()
		if err := s.Accept(); err == nil {
			// The run it starts isn't the stream's.
			b, _ := json.Marshal(start(ctx, h))
			_, _ = s.Write(b)
		}
		return
	}
	if h.Type != tunnel.TypeRefresh {
		r.next.ServeStream(ctx, h, s)
		return
	}
	if err := s.Accept(); err != nil {
		return
	}
	select {
	case r.refresh <- struct{}{}:
	default:
	}
}

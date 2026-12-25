package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/josegonzalez/tidepool/internal/api/gen"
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
	ctx context.Context
	p   gen.AgentBootstrap
}

// plan takes the server's plan, read after a tunnel opened: it starts a
// run it names that isn't the one under way, sends again the end of the
// run it names that already ended, and stops one the server no longer
// wants.
func (b *booter) plan(ctx context.Context, p gen.AgentBootstrap) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.claimed {
		b.log.Info("agent: an upgrade is under way; the bootstrap waits for it")
		b.deferred = &deferredPlan{ctx: ctx, p: p}
		return
	}
	b.planLocked(ctx, p)
}

// planLocked is plan, with b.mu held.
func (b *booter) planLocked(ctx context.Context, p gen.AgentBootstrap) {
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
	b.stopLocked()
	// An upgrade may have claimed the booter while the run ended.
	if b.claimed {
		b.deferred = &deferredPlan{ctx: ctx, p: p}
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

// stopLocked ends the run under way and waits for it.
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
	<-done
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
		b.planLocked(d.ctx, d.p)
	}
}

// claimWhenIdle waits until no run is under way and claims the booter,
// reporting false when ctx ends first.
func (b *booter) claimWhenIdle(ctx context.Context) bool {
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
	done := b.done
	b.mu.Unlock()
	if done == nil {
		return
	}
	select {
	case <-done:
	case <-ctx.Done():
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
		b.steps.clearSecretEnv()
	}
	for _, step := range p.Steps {
		if err := b.step(ctx, run, step, p); err != nil {
			return fit(tunnel.MaxBootstrapBody, keepStart(err.Error(), maxReportedError), "", func(e string) any {
				return gen.AgentBootstrapMessage{Run: run, Step: &step, Error: &e}
			})
		}
	}
	b.log.Info("agent: bootstrapped the server", slog.String("run", run))
	ok, _ := json.Marshal(gen.AgentBootstrapMessage{Run: run, Ok: true})
	return ok
}

// step runs one step with its retries, reporting each attempt.
func (b *booter) step(ctx context.Context, run string, step gen.BootstrapStep, p gen.AgentBootstrap) error {
	// home is what a network_mount step's success reports.
	var home *gen.AgentStepMessageHome
	report := func(status gen.BootstrapStatus, head, tail string) {
		head, tail = keepStart(head, maxReportedError), keepEnd(tail, maxStepOutput)
		b.out.sendRaw(tunnel.MessageStep, fit(tunnel.MaxStepBody, head, tail, func(d string) any {
			return gen.AgentStepMessage{Run: run, Step: step, Status: status, Detail: &d, Home: home}
		}))
	}
	fn, timeout := b.stepFunc(step, p)
	// mountedBefore is whether a network home was mounted before the
	// step's first attempt: what a failed attempt mounts is undone.
	mountedBefore := false
	if step == gen.NetworkMount && p.NetworkHome != nil {
		mountedBefore, _ = b.steps.mounted(p.NetworkHome.Home)
	}
	report(gen.BootstrapStatusStarted, "", "")
	attempts := min(max(p.Attempts, 1), maxStepAttempts)
	wait := min(time.Duration(p.BackoffSeconds)*time.Second, maxStepWait)
	for n := 1; ; n++ {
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
			report(gen.BootstrapStatusSucceeded, "", out)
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
			b.unmountFailed(ctx, p.NetworkHome.Home, mountedBefore)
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
						out += "\n" + msg + "\n" + output
					}
					report(gen.BootstrapStatusSucceeded, "", strings.TrimSpace(out))
					return nil
				} else if ctx.Err() == nil {
					msg += "; making a temporary home failed too: " + lerr.Error()
				}
			}
			report(gen.BootstrapStatusFailed, msg, output)
			return err
		}
		msg, output := details(err)
		report(gen.BootstrapStatusRetrying, fmt.Sprintf("attempt %d of %d failed: %s", n, attempts, msg), output)
		b.sleep(ctx, wait)
		wait = min(wait*2, maxStepWait)
	}
}

// stepFunc is the step's work and its time limit.
func (b *booter) stepFunc(step gen.BootstrapStep, p gen.AgentBootstrap) (func(context.Context) (string, error), time.Duration) {
	switch step {
	case gen.Sshd:
		timeout := stepTimeout
		if b.steps.needsInstall() {
			// Installing sshd has a limit of its own (§7.6.1).
			timeout += sshdInstallTimeout
		}
		return func(ctx context.Context) (string, error) { return b.steps.sshd(ctx, sshCAKeys(p)) }, timeout
	case gen.SetupScript:
		return func(ctx context.Context) (string, error) { return b.steps.setupScript(ctx, p.SetupScript) }, setupScriptTimeout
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
		return func(ctx context.Context) (string, error) { return b.steps.account(ctx, p.Account) }, timeout
	case gen.NetworkMount:
		return func(ctx context.Context) (string, error) { return b.networkMount(ctx, p) }, stepTimeout
	case gen.HomeSeed:
		return func(ctx context.Context) (string, error) { return b.homeSeed(ctx, p) }, homeSeedTimeout
	case gen.Secrets:
		return func(ctx context.Context) (string, error) { return b.steps.secrets(ctx, p) }, stepTimeout
	case gen.Mounts:
		var vols []gen.AgentVolume
		if p.Volumes != nil {
			vols = *p.Volumes
		}
		return func(ctx context.Context) (string, error) { return b.steps.mounts(ctx, p.Account, vols) }, stepTimeout
	case gen.SyncRestore:
		if b.syncRestore != nil {
			return b.syncRestore, syncRestoreTimeout
		}
	}
	return func(context.Context) (string, error) {
		return "", fmt.Errorf("the agent doesn't know the step %q", step)
	}, stepTimeout
}

// noteHomeNew records what the run's sync restore or network mount
// found: whether the owner's home was new. The sync_restore and
// network_mount steps call it.
func (b *booter) noteHomeNew(isNew bool) { b.homeNew.Store(&isNew) }

// homeSeed is the home_seed step (§7.9.2.1): the owner's home seed,
// written into their new home. In sync and network modes it waits on
// the restore's or mount's word that the home is new, and does nothing
// otherwise.
func (b *booter) homeSeed(ctx context.Context, p gen.AgentBootstrap) (string, error) {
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
		b.seedDone()
		return "the home seed couldn't be written, so the home was left without it: " + ce.Error(), nil
	}
	if err != nil {
		return "", err
	}
	b.seedDone()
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
// isn't a live server's.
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
	a.seedID.Store(&id)
	plans := make(chan gen.AgentHeartbeatPlan, 1)
	beating := make(chan struct{})
	go func() { a.heartbeats(ctx, gen.AgentHeartbeatPlan{}, plans); close(beating) }()
	defer func() { <-beating }()
	wait := Backoff{Min: a.backoff.Min, Max: a.backoff.Max, Rand: a.backoff.Rand}
	for ctx.Err() == nil {
		rctx, cancel := context.WithTimeout(ctx, attemptTimeout)
		p, err := a.readPlan(rctx, id)
		cancel()
		if errors.Is(err, errNoPlan) {
			a.log.Info("agent: the control server has no plan for this agent; nothing to bootstrap")
			return
		}
		if err == nil {
			a.applyTrust(p)
			a.account.Store(&p.Account)
			a.off.set(p.Offline)
			a.homes.set(p, serverID(id))
			a.direct.apply(p, serverID(id))
			a.sync.configure(runCtx, p, a.syncRequesterFor(&id.Cert), serverID(id))
			a.boot.plan(runCtx, p)
			// A network home a reboot Tidepool didn't make left
			// unmounted is mounted again (§7.9.6).
			remounted := make(chan struct{})
			go func() { a.boot.remountHome(ctx, p); close(remounted) }()
			defer func() { <-remounted }()
			plans <- p.Heartbeat
			uploaded := make(chan struct{})
			go func() { a.direct.upload(ctx, a.directSender(&id.Cert)); close(uploaded) }()
			defer func() { <-uploaded }()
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
		a.account.Store(&p.Account)
		a.direct.apply(p, serverID(id))
		a.sync.configure(runCtx, p, a.syncRequesterFor(&id.Cert), serverID(id))
		if p.Bootstrap {
			a.boot.plan(runCtx, p)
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
	notice  func(msg string)
	// sync serves a sync stream: a push the control server asks for
	// (§7.9.5).
	sync    func(ctx context.Context, s *tunnel.Stream)
	unmount func(ctx context.Context, s *tunnel.Stream)
	// homeApply answers home_apply streams (§7.9.2.1).
	homeApply func(ctx context.Context, prev *homeseed.Preview) (homeseed.Result, error)
	next      tunnel.StreamHandler
}

// ServeStream implements tunnel.StreamHandler.
func (r refreshStreams) ServeStream(ctx context.Context, h tunnel.Header, s *tunnel.Stream) {
	if h.Type == tunnel.TypeSync && r.sync != nil {
		r.sync(ctx, s)
		return
	}
	if h.Type == tunnel.TypeUnmount && r.unmount != nil {
		r.unmount(ctx, s)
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

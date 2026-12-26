package agent

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/homesync"
	"github.com/josegonzalez/tidepool/internal/tunnel"
)

// Sync homes (PRD §7.9.5). The sync_restore step takes the home's write
// lease if it is free and restores the home from object storage; a
// holder that stopped with changes it couldn't push pushes them instead.
// While the server holds the lease the agent pushes the home every
// push_interval, and when the control server opens a sync stream, as
// before a stop or terminate. Pushes never overlap.
//
// The agent runs each restore and push in a worker process of its own
// binary as the home's owner (HomeSyncRunner), so nothing in the home
// can make it read or write as root, and answers the worker's requests
// for presigned URLs with its certificate, which the worker never sees.

// HomeSyncRunner runs a restore or push of a home as its owner, uid and
// gid, asking broker for presigned URLs.
type HomeSyncRunner interface {
	Run(ctx context.Context, job homesync.Job, uid, gid int, broker homesync.Broker) (homesync.Result, error)
}

// HomeSyncCommand is the hidden command of the agent's binary that runs
// the worker.
const HomeSyncCommand = "home-sync"

// ExecSyncRunner runs the worker as `<Executable> home-sync`, started
// with the owner's uid and gid, in /, with no environment but HOME and
// PATH.
type ExecSyncRunner struct {
	Executable string
	// Credential is whether the worker gets the owner's uid and gid,
	// which needs root; a test leaves it off.
	Credential bool
	// Log is told of a worker that doesn't end once it was killed.
	Log *slog.Logger
	// stays is how long such a one is waited for; writersWait when 0.
	stays time.Duration
}

// Run implements HomeSyncRunner.
func (r ExecSyncRunner) Run(ctx context.Context, job homesync.Job, uid, gid int, broker homesync.Broker) (homesync.Result, error) {
	if r.Executable == "" {
		return homesync.Result{}, errors.New("the agent doesn't know its own binary to run the sync worker")
	}
	// The worker is the agent's binary, but it runs as the owner, who can
	// stop it, or have it start others that keep its pipes open: once ctx
	// ends, it is killed and its pipes close. It isn't asked to end first: it
	// has no handler that would do more.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := exec.CommandContext(ctx, r.Executable, HomeSyncCommand) // #nosec G204 -- the agent's own binary.
	// Not the home, as execOwner's commands (inDir).
	cmd.Dir = "/"
	cmd.WaitDelay = commandWait
	setProcessGroup(cmd)
	cmd.Env = []string{"HOME=" + job.Root, "PATH=/usr/local/bin:/usr/bin:/bin"}
	if r.Credential {
		// #nosec G115 -- uids and gids come from the plan, checked positive.
		cmd.SysProcAttr.Credential = &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}
	}
	var stderr bytes.Buffer
	cmd.Stderr = &limitedBuffer{b: &stderr, n: 4 << 10}
	in, err := cmd.StdinPipe()
	if err != nil {
		return homesync.Result{}, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return homesync.Result{}, err
	}
	if err := cmd.Start(); err != nil {
		return homesync.Result{}, fmt.Errorf("starting the sync worker: %w", err)
	}
	// WaitDelay isn't enough to end the read: with stderr closed there is
	// nothing left for it to wait for, and it leaves stdout open.
	stop := context.AfterFunc(ctx, func() { _, _ = in.Close(), out.Close() })
	defer stop()
	res, derr := homesync.Drive(ctx, job, in, out, broker)
	_ = in.Close()
	// It has nothing left to do.
	late := time.AfterFunc(commandWait, cancel)
	defer late.Stop()
	werr := warnLeft(r.Log, HomeSyncCommand, runWithin(ctx, cmd.Wait, cmp.Or(r.stays, writersWait)))
	if errors.Is(werr, errStays) {
		// Its answer stands, and stderr may still change.
		return res, derr
	}
	if derr != nil {
		if stderr.Len() > 0 && werr != nil {
			return homesync.Result{}, fmt.Errorf("%w (%s)", derr, bytes.TrimSpace(stderr.Bytes()))
		}
		return homesync.Result{}, derr
	}
	return res, nil
}

// limitedBuffer keeps the first n bytes written to it.
type limitedBuffer struct {
	b *bytes.Buffer
	n int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if room := l.n - l.b.Len(); room > 0 {
		l.b.Write(p[:min(room, len(p))])
	}
	return len(p), nil
}

// syncRequester makes a request of the control server with the agent's
// certificate.
type syncRequester func(ctx context.Context, method, path string, body, out any) error

// maxSyncResponse bounds a sync answer: a batch of presigned URLs.
const maxSyncResponse = 1 << 20

// syncer is the agent's sync home: what the plan says of it, and its
// pushes.
type syncer struct {
	runner HomeSyncRunner
	clock  clock.Clock
	log    *slog.Logger
	vmID   string

	mu   sync.Mutex
	plan *gen.AgentSyncPlan
	uid  int
	gid  int
	req  syncRequester
	// loop is the periodic push's, while one runs.
	loop context.CancelFunc
	// push serializes restores and pushes.
	push ctxLock
	// intervals end the interval's pushes under way or waiting, and finals
	// counts the final pushes under way, which let none begin (yielding).
	intervals map[int]context.CancelCauseFunc
	nextID    int
	finals    int
	// partial, with push held, is whether the last restore didn't
	// finish, as one a stop ended: the home may hold only some of its
	// files, so it isn't pushed over the stored ones.
	partial bool
	// left, with push held, closes once a worker ends that was given up
	// on (work), nil when there is none.
	left <-chan struct{}
	// noteNew is told whether a sync_restore step found the owner's home
	// new, and whether the server is the home's writer, for the
	// home_seed and dotfiles steps after it (§7.9.2.1, §7.20.1).
	noteNew func(isNew, writer bool)
	// ask, when set, asks the control server for what a final push needs
	// when the agent has no plan, as after it started again while its
	// server is terminating, and gives the way to reach it and the
	// server's id.
	ask func(ctx context.Context) (gen.AgentSyncPush, syncRequester, string, error)
	// current, when set, is the way to the control server with the open
	// tunnel's certificate, nil when no tunnel opened yet. The one the plan
	// was read with may be of an earlier certificate, revoked by a renewal
	// since, when the server has no plan any more.
	current func() syncRequester
	// quiesce, when set, ends what writes into the home before the push
	// that comes before a stop or terminate, and keeps it from starting
	// until the func it returns is called with the push's error.
	quiesce func(ctx context.Context) func(error)
	// hold, when set, keeps an upgrade from replacing the process until
	// the func it returns is called. It reports false when a push should
	// wait for the upgrade instead (booter.holdPush).
	hold func(final bool) (func(), bool)
}

// maxPushHold is how long an upgrade waits for an interval's push: one
// that takes longer is cut short, and the next push goes on from the files
// it stored. A final push has its own limit (finalPushLimit).
const maxPushHold = 10 * time.Minute

// pushStall is how long an interval's push may get nowhere, as when its
// owner stopped the worker or a connection hangs, before it is ended. It
// has no other limit: the first push of a large home may take hours.
const pushStall = 10 * time.Minute

// finishWait is how long a worker that is storing its manifest or deleting
// files may go on once its push is ended. A request it was killed in could
// reach object storage after the next push, and undo part of it.
const finishWait = 5 * time.Second

var (
	// errFinalPush ended an interval's push for a final one.
	errFinalPush = errors.New("ended for the push before a stop or terminate, which goes on from the files it stored")
	// errPushStalled ended an interval's push that got nowhere.
	errPushStalled = fmt.Errorf("ended, as it got nowhere for %s; the next push goes on from the files it stored", pushStall)
)

// pushParent is the key of the context an interval's push began on, which
// ends when the agent stops.
type pushParent struct{}

// yielding returns ctx for an interval's push, which a final push ends
// (ending), and the func to call once the push is over.
func (s *syncer) yielding(ctx context.Context) (context.Context, func()) {
	ctx, cancel := context.WithCancelCause(context.WithValue(ctx, pushParent{}, ctx))
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.finals > 0 {
		cancel(errFinalPush)
	}
	if s.intervals == nil {
		s.intervals = map[int]context.CancelCauseFunc{}
	}
	id := s.nextID
	s.nextID++
	s.intervals[id] = cancel
	return ctx, func() {
		s.mu.Lock()
		delete(s.intervals, id)
		s.mu.Unlock()
		cancel(nil)
	}
}

// ending ends the interval's pushes for a final one, and lets none begin
// until the func it returns is called.
func (s *syncer) ending() func() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.finals++
	for _, cancel := range s.intervals {
		cancel(errFinalPush)
	}
	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.finals--
	}
}

// whileMoving returns ctx for a push, which ends once the push got nowhere
// for pushStall, the func to call as it gets on, and the one to call once
// it is over.
func (s *syncer) whileMoving(ctx context.Context) (context.Context, func(), func()) {
	ctx, cancel := context.WithCancelCause(ctx)
	t := s.clock.AfterFunc(pushStall, func() { cancel(errPushStalled) })
	return ctx, func() { t.Reset(pushStall) }, func() {
		t.Stop()
		cancel(nil)
	}
}

// endedPush reports whether the agent ended the push of ctx for a final one
// or as it got nowhere.
func endedPush(ctx context.Context) bool {
	c := context.Cause(ctx)
	return errors.Is(c, errFinalPush) || errors.Is(c, errPushStalled)
}

// ended is err, or why the agent ended the push of ctx when it did.
func ended(ctx context.Context, err error) error {
	if err != nil && endedPush(ctx) {
		return context.Cause(ctx)
	}
	return err
}

// holdUpgrade is hold for an interval's push, for at most maxPushHold.
func (s *syncer) holdUpgrade() (func(), bool) {
	if s.hold == nil {
		return func() {}, true
	}
	release, ok := s.hold(false)
	if !ok {
		return nil, false
	}
	t := s.clock.AfterFunc(maxPushHold, release)
	return func() {
		t.Stop()
		release()
	}, true
}

// note tells noteNew whether the restore found the home new.
func (s *syncer) note(isNew, writer bool) {
	if s.noteNew != nil {
		s.noteNew(isNew, writer)
	}
}

// configure takes the plan's sync settings and the agent's way to the
// control server; a plan without them stops the periodic push.
func (s *syncer) configure(ctx context.Context, p gen.AgentBootstrap, req syncRequester, vmID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.req, s.vmID = req, vmID
	s.uid, s.gid = p.Account.Uid, p.Account.Gid
	changed := (s.plan == nil) != (p.Sync == nil) ||
		(s.plan != nil && p.Sync != nil && s.plan.PushIntervalSeconds != p.Sync.PushIntervalSeconds)
	s.plan = p.Sync
	if !changed && s.loop != nil {
		return
	}
	if s.loop != nil {
		s.loop()
		s.loop = nil
	}
	if p.Sync == nil {
		return
	}
	lctx, cancel := context.WithCancel(ctx)
	s.loop = cancel
	every := time.Duration(max(p.Sync.PushIntervalSeconds, 60)) * time.Second
	go s.periodic(lctx, every)
}

// stop ends the periodic push.
func (s *syncer) stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.loop != nil {
		s.loop()
		s.loop = nil
	}
}

// periodic pushes every interval while the server holds the lease.
func (s *syncer) periodic(ctx context.Context, every time.Duration) {
	t := s.clock.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C():
		}
		_, err := s.pushIfHolder(ctx, false)
		switch {
		case err == nil || ctx.Err() != nil:
		case errors.Is(err, errFinalPush):
			s.log.Info("agent: the interval's push of the sync home ended for the one before a stop or terminate")
		default:
			s.log.Warn("agent: pushing the sync home failed", slog.String("error", err.Error()))
		}
	}
}

// state returns what the plan says.
func (s *syncer) state() (*gen.AgentSyncPlan, int, int, syncRequester) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.plan, s.uid, s.gid, s.req
}

// id is the server's id, as the plan was read with.
func (s *syncer) id() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.vmID
}

// errNoSyncPlan means the agent has no sync home in its plan.
var errNoSyncPlan = errors.New("the server's plan has no sync home")

// errNoSyncAccount means there is no uid and gid but root's to run the
// worker as.
var errNoSyncAccount = errors.New("the account has no uid and gid to sync the home as")

// lease reads or takes the server's role in the home's write lease.
func (s *syncer) lease(ctx context.Context, req syncRequester, take bool) (gen.AgentSyncLease, error) {
	var l gen.AgentSyncLease
	err := req(ctx, http.MethodPost, "/agent/sync/lease", gen.AgentSyncLeaseRequest{Take: take}, &l)
	return l, err
}

// broker presigns through the control server.
func (s *syncer) broker(req syncRequester) homesync.Broker {
	return homesync.BrokerFunc(func(ctx context.Context, ops []homesync.Op) ([]homesync.Signed, error) {
		in := gen.AgentSyncPresignRequest{Ops: make([]gen.AgentSyncOp, len(ops))}
		for i, op := range ops {
			o := gen.AgentSyncOp{Op: gen.AgentSyncOpOp(op.Op), Key: op.Key}
			if op.Op == "PUT" {
				size, home := op.Size, op.HomeBytes
				o.Size, o.HomeBytes = &size, &home
			}
			if op.After != "" {
				after := op.After
				o.After = &after
			}
			in.Ops[i] = o
		}
		var out gen.AgentSyncPresign
		if err := req(ctx, http.MethodPost, "/agent/sync/presign", in, &out); err != nil {
			return nil, err
		}
		signed := make([]homesync.Signed, len(out.Urls))
		for i, u := range out.Urls {
			signed[i] = homesync.Signed{Method: u.Method, URL: u.Url}
			if u.Headers != nil {
				signed[i].Headers = *u.Headers
			}
		}
		return signed, nil
	})
}

// run runs one job and reports it to the control server. A restore whose
// report the control server didn't take failed (reportRestored); any other
// report is best effort. final is a push the control server asked for
// before it stops or terminates the server; any other push is ended when it
// gets nowhere (whileMoving), and one that a final push ended isn't
// reported, as that push's outcome is what counts.
func (s *syncer) run(ctx context.Context, op string, final bool, vmID string, plan *gen.AgentSyncPlan, uid, gid int, req syncRequester) (homesync.Result, error) {
	job := homesync.Job{Op: op, Root: plan.Home, Excludes: plan.Excludes, MaxBytes: plan.MaxBytes, VMID: vmID, Final: final}
	if op == homesync.OpPush && !final {
		mctx, gotOn, over := s.whileMoving(ctx)
		defer over()
		ctx, job.OnProgress = mctx, gotOn
	}
	res, err := s.work(ctx, job, uid, gid, s.broker(req))
	if err = ended(ctx, err); errors.Is(err, errFinalPush) {
		return res, err
	}
	rep := gen.AgentSyncReport{Kind: gen.AgentSyncReportKind(op), Ok: err == nil}
	if err != nil {
		msg := keepStart(err.Error(), 2048)
		rep.Error = &msg
	} else {
		files, bytes, moved, deleted := res.Files, res.Bytes, res.Transferred, res.Deleted
		rep.Files, rep.Bytes, rep.Transferred, rep.Deleted, rep.New = &files, &bytes, &moved, &deleted, &res.New
		if len(res.Warnings) > 0 {
			w := make([]string, 0, len(res.Warnings))
			for _, x := range res.Warnings {
				w = append(w, keepStart(x, 512))
			}
			rep.Warnings = &w
		}
	}
	if op == homesync.OpRestore && err == nil {
		// The home is whole, whatever comes of the report: when only its
		// answer is lost, a final push may already be due.
		s.partial = false
		return res, s.reportRestored(ctx, req, rep)
	}
	// The outcome stands whether the report arrives or not.
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), attemptTimeout)
	defer cancel()
	if rerr := req(rctx, http.MethodPost, "/agent/sync/report", rep, nil); rerr != nil {
		s.log.Warn("agent: reporting a sync home "+op+" failed", slog.String("error", rerr.Error()))
	}
	return res, err
}

// work runs the worker, with push held, and kills it once ctx ends, or
// at most finishWait later when the agent ended the push (endedPush) while
// the worker was storing its manifest or deleting files. An agent that stops
// kills it at once, or it could outlive the agent. It gets no URL after ctx
// ended.
// work returns ctx's error when the worker hasn't ended soon after it was
// killed, as one that another process of the owner's traces, which the
// agent can't collect: nothing waits for it past its limit but the next
// worker, for a while (unlockPush).
func (s *syncer) work(ctx context.Context, job homesync.Job, uid, gid int, broker homesync.Broker) (homesync.Result, error) {
	var res homesync.Result
	var err error
	var finishing atomic.Bool
	asked := homesync.BrokerFunc(func(_ context.Context, ops []homesync.Op) ([]homesync.Signed, error) {
		finishing.Store(slices.ContainsFunc(ops, homesync.Op.Finishes))
		return broker.Presign(ctx, ops)
	})
	wctx := ctx
	if !job.Final {
		wctx = context.WithoutCancel(ctx)
	}
	wctx, kill := context.WithCancel(wctx)
	defer kill()
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		res, err = s.runner.Run(wctx, job, uid, gid, asked)
	}()
	waitDone(ctx, ended)
	if parent, ok := ctx.Value(pushParent{}).(context.Context); ok && finishing.Load() && endedPush(ctx) {
		late := s.clock.NewTimer(finishWait)
		defer late.Stop()
		select {
		case <-ended:
		case <-late.C():
		case <-parent.Done():
		}
	}
	kill()
	if !endsWithin(ended, killedWait) {
		s.left = ended
		return homesync.Result{}, fmt.Errorf("the sync worker doesn't end: %w", ctx.Err())
	}
	return res, err
}

// unlockPush lets the next restore or push run, once a worker that was
// given up on ended, or writersWait after: it was killed, so it writes no
// more, and a server whose home can't be pushed can't be terminated.
func (s *syncer) unlockPush() {
	left := s.left
	s.left = nil
	if left == nil {
		s.push.unlock()
		return
	}
	late := s.clock.NewTimer(writersWait)
	go func() {
		defer late.Stop()
		select {
		case <-left:
		case <-late.C():
			s.log.Warn("agent: the last sync worker doesn't end; going on without it", slog.String("waited", writersWait.String()))
		}
		s.push.unlock()
	}()
}

// reportRestored reports a restore that succeeded, again until the control
// server takes it or ctx ends: until then the server counts as holding an
// incomplete home, which no push stores.
func (s *syncer) reportRestored(ctx context.Context, req syncRequester, rep gen.AgentSyncReport) error {
	backoff := DefaultBackoff
	for {
		rctx, cancel := context.WithTimeout(ctx, attemptTimeout)
		err := req(rctx, http.MethodPost, "/agent/sync/report", rep, nil)
		cancel()
		if err == nil {
			return nil
		}
		err = fmt.Errorf("reporting the restored home: %w", err)
		if ae, ok := errors.AsType[*APIError](err); ok && ae.Status < 500 && ae.Status != http.StatusTooManyRequests {
			return err
		}
		s.log.Warn("agent: reporting a sync home restore failed; trying again", slog.String("error", err.Error()))
		select {
		case <-ctx.Done():
			return err
		case <-s.clock.After(backoff.Next()):
		}
	}
}

// restore is the sync_restore step: it takes the lease when it is free,
// pushes a holder's unpushed changes, and otherwise restores the home.
func (s *syncer) restore(ctx context.Context) (string, error) {
	plan, uid, gid, req := s.state()
	if plan == nil || req == nil {
		return "", errNoSyncPlan
	}
	if uid <= 0 || gid <= 0 {
		return "", errNoSyncAccount
	}
	if err := s.push.lock(ctx); err != nil {
		return "", errSyncUnderWay(err)
	}
	defer s.unlockPush()
	l, err := s.lease(ctx, req, true)
	if err != nil {
		return "", fmt.Errorf("taking the sync home's write lease: %w", err)
	}
	if l.Role == gen.AgentSyncLeaseRoleWriter && l.Unpushed {
		// The home holds changes object storage doesn't: never restored
		// over. A push that fails is reported, and the server comes up
		// keeping them and the lease, and pushes again on its interval.
		s.partial = false
		s.note(false, true)
		pctx, over := s.yielding(ctx)
		defer over()
		res, err := s.run(pctx, homesync.OpPush, false, s.id(), plan, uid, gid, req)
		if err != nil {
			return fmt.Sprintf("couldn't push the changes this server kept, so it keeps them and the write lease and tries again "+
				"every %ds: %s", plan.PushIntervalSeconds, keepStart(err.Error(), 512)), nil
		}
		return fmt.Sprintf("pushed the changes this server kept (%d files, %d bytes); it holds the write lease", res.Files, res.Bytes), nil
	}
	s.partial = true
	res, err := s.run(ctx, homesync.OpRestore, false, s.id(), plan, uid, gid, req)
	if err != nil {
		return "", err
	}
	// Only the writer's home is new: a reader, as a snapshot_copy one
	// that restores a snapshot, never pushes, so a seed it wrote would
	// never reach the home (§7.9.2.1).
	s.note(res.New, l.Role == gen.AgentSyncLeaseRoleWriter)
	role := "it holds the write lease and pushes every " + strconv.Itoa(plan.PushIntervalSeconds) + "s"
	if l.Role != gen.AgentSyncLeaseRoleWriter {
		role = "read-only: another server holds the write lease, so this one doesn't push"
	}
	if res.New {
		return "the sync home is new; " + role, nil
	}
	return fmt.Sprintf("restored %d files (%d bytes, %d fetched); %s", res.Files, res.Bytes, res.Transferred, role), nil
}

// pushIfHolder pushes the home when the server holds the lease with a
// finished restore, reporting whether it pushed. final is the push
// before a stop or terminate (homesync.Job.Final), which holds an upgrade
// itself (serve). An upgrade waits for any other push, which waits for an
// upgrade in turn: it is left to the next interval. A final push ends any
// other (ending), rather than wait for it: one can take longer than a final
// push has, or not end at all.
func (s *syncer) pushIfHolder(ctx context.Context, final bool) (bool, error) {
	if final {
		defer s.ending()()
		return s.pushHeld(ctx, true)
	}
	ctx, over := s.yielding(ctx)
	defer over()
	pushed, err := s.pushHeld(ctx, false)
	return pushed, ended(ctx, err)
}

// pushHeld is pushIfHolder's push.
func (s *syncer) pushHeld(ctx context.Context, final bool) (bool, error) {
	plan, uid, gid, req := s.state()
	vmID := s.id()
	if plan == nil && final && s.ask != nil {
		// Only for this push: what else the server does stays its plan's
		// to say.
		p, r, id, err := s.ask(ctx)
		if err != nil {
			return false, fmt.Errorf("%w, and asking for its settings failed: %w", errNoSyncPlan, err)
		}
		plan, uid, gid, req, vmID = &p.Sync, p.Uid, p.Gid, r, id
	} else if final && s.current != nil {
		if r := s.current(); r != nil {
			req = r
		}
	}
	if plan == nil || req == nil {
		return false, errNoSyncPlan
	}
	if uid <= 0 || gid <= 0 {
		return false, errNoSyncAccount
	}
	if !final {
		release, ok := s.holdUpgrade()
		if !ok {
			return false, nil
		}
		defer release()
	}
	if err := s.push.lock(ctx); err != nil {
		return false, errSyncUnderWay(err)
	}
	defer s.unlockPush()
	l, err := s.lease(ctx, req, false)
	if err != nil {
		return false, err
	}
	if l.Role != gen.AgentSyncLeaseRoleWriter || !l.Ready || s.partial {
		return false, nil
	}
	_, err = s.run(ctx, homesync.OpPush, final, vmID, plan, uid, gid, req)
	return err == nil, err
}

// errSyncUnderWay is a wait for the restore or push under way that ended
// with err.
func errSyncUnderWay(err error) error {
	return fmt.Errorf("waiting for the sync under way to end: %w", err)
}

// finalPushLimit bounds a final push, with the wait for what writes into
// the home and for a push before it, as the control server's own limit on
// it does (vms.finalPushTimeout). It ends the worker, one its owner
// stopped too, and what the push refuses may start again then.
const finalPushLimit = 10 * time.Minute

// serve answers a sync stream, which the control server opens before it
// stops or terminates the server: it makes the final push now and writes
// the outcome, at its limit also when what writes into the home, or the
// killed worker, doesn't end (work).
func (s *syncer) serve(ctx context.Context, st *tunnel.Stream) {
	if err := st.Accept(); err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, finalPushLimit)
	defer cancel()
	if s.hold != nil {
		// Before the writers end, as an upgrade that waits for them would
		// come in and cut the push short.
		release, _ := s.hold(true)
		defer release()
	}
	// Before the writers end too, so that the wait for them doesn't leave
	// the interval's push going.
	over := s.ending()
	pushed := func(error) {}
	if s.quiesce != nil {
		pushed = s.quiesce(ctx)
	}
	_, err := s.pushIfHolder(ctx, true)
	pushed(err)
	// Before the answer, after which other pushes go on.
	over()
	if err != nil {
		s.log.Warn("agent: the control server's sync push failed", slog.String("error", err.Error()))
	}
	_ = st.Finish(err)
}

// ctxLock is a mutex whose wait ends with a context.
type ctxLock struct {
	once sync.Once
	c    chan struct{}
}

func (l *ctxLock) init() { l.once.Do(func() { l.c = make(chan struct{}, 1) }) }

// tryLock takes the lock when it is free, and reports whether it did.
func (l *ctxLock) tryLock() bool {
	l.init()
	select {
	case l.c <- struct{}{}:
		return true
	default:
		return false
	}
}

// lock takes the lock, or returns ctx's error when that ends first.
func (l *ctxLock) lock(ctx context.Context) error {
	l.init()
	select {
	case l.c <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// unlock lets the next take it.
func (l *ctxLock) unlock() { <-l.c }

// syncRequesterFor makes requests with cert, waiting and trying again
// when the control server answers 429.
func (a *Agent) syncRequesterFor(cert *tls.Certificate) syncRequester {
	return retryLimited(a.clock, func(ctx context.Context, method, path string, body, out any) error {
		rctx, cancel := context.WithTimeout(ctx, attemptTimeout)
		defer cancel()
		return a.do(rctx, method, path, cert, body, out, maxSyncResponse)
	})
}

// tunnelRequester makes requests with the open tunnel's certificate
// (syncer.current).
func (a *Agent) tunnelRequester() syncRequester {
	id := a.seedID.Load()
	if id == nil {
		return nil
	}
	return a.syncRequesterFor(&id.Cert)
}

// askSyncPush reads what a final push needs when there is no plan
// (syncer.ask).
func (a *Agent) askSyncPush(ctx context.Context) (gen.AgentSyncPush, syncRequester, string, error) {
	var p gen.AgentSyncPush
	id := a.seedID.Load()
	if id == nil {
		return p, nil, "", errors.New("the agent has no identity yet")
	}
	req := a.syncRequesterFor(&id.Cert)
	err := req(ctx, http.MethodGet, "/agent/sync", nil, &p)
	return p, req, serverID(*id), err
}

// Waits after a 429 from the sync routes: the server's Retry-After, at
// least syncRetryMin, doubling to syncRetryMax, for syncRetries tries.
const (
	syncRetries  = 8
	syncRetryMin = time.Second
	syncRetryMax = 30 * time.Second
)

// retryLimited is req, tried again after a wait when it is refused with
// 429.
func retryLimited(clk clock.Clock, req syncRequester) syncRequester {
	return func(ctx context.Context, method, path string, body, out any) error {
		wait := syncRetryMin
		for i := 0; ; i++ {
			err := req(ctx, method, path, body, out)
			ae, ok := errors.AsType[*APIError](err)
			if !ok || ae.Status != http.StatusTooManyRequests || i == syncRetries-1 {
				return err
			}
			d := max(wait, ae.RetryAfter)
			select {
			case <-ctx.Done():
				return err
			case <-clk.After(d):
			}
			wait = min(wait*2, syncRetryMax)
		}
	}
}

// RunHomeSync is the worker: `tidepool home-sync`, which the agent starts
// as the home's owner. It reads its job from stdin and talks to the
// agent over stdin and stdout.
func RunHomeSync(ctx context.Context) int {
	return homesync.Serve(ctx, os.Stdin, os.Stdout, nil)
}

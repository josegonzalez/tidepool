package agent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/agent/agenttest"
	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/homeseed"
	"github.com/josegonzalez/tidepool/internal/homesync"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/tunnel"
)

// within fails the test with what when c gives nothing in time.
func within[T any](t *testing.T, what string, c <-chan T) T {
	t.Helper()
	select {
	case v := <-c:
		return v
	case <-time.After(30 * time.Second):
		t.Fatalf("waited too long for %s", what)
		panic("unreachable")
	}
}

// writerLease is a control server whose lease the agent's server holds.
func writerLease() *syncControl {
	return &syncControl{lease: gen.AgentSyncLease{Role: gen.AgentSyncLeaseRoleWriter, Ready: true}}
}

// syncs gives the agent a sync home whose worker is r, which only the
// test pushes.
func syncs(t *testing.T, a *Agent, r HomeSyncRunner) {
	t.Helper()
	a.sync.runner = r
	plan := testSyncPlan("/home/ada")
	plan.Sync.PushIntervalSeconds = 3600
	a.sync.configure(t.Context(), plan, writerLease().req, "vm-1")
	t.Cleanup(a.sync.stop)
}

// finalPushOf has the agent serve the stream of a final push, and returns
// the push's outcome.
func finalPushOf(t *testing.T, ctx context.Context, a *Agent) tunnel.Reply {
	t.Helper()
	here, there := net.Pipe()
	defer func() { _ = there.Close() }()
	go a.sync.serve(ctx, &tunnel.Stream{Conn: here})
	replies := make(chan tunnel.Reply, 2)
	go func() {
		read := frames(there)
		for range 2 {
			var r tunnel.Reply
			_ = read(&r)
			replies <- r
		}
	}()
	if r := within(t, "the stream's answer", replies); !r.OK {
		t.Fatalf("the stream's answer = %+v", r)
	}
	return within(t, "the push's outcome", replies)
}

// TestStopEndsADotfilesRun: a stop ends a run of the owner's dotfiles
// before the final push: the script is asked to end, and it and the
// children it started, also one that won't, are gone as the push begins.
// The run's end says why.
func TestStopEndsADotfilesRun(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	a := e.newRunless(t)
	dir := t.TempDir()
	read := func(name string) string {
		b, _ := os.ReadFile(filepath.Join(dir, name))
		return strings.TrimSpace(string(b))
	}
	// What is left is killed once the script has done what it does when it
	// is asked to end, however long that takes.
	exe := execOwnerWait(t.TempDir(), func() <-chan time.Time {
		done := make(chan time.Time)
		go func() {
			for read("asked") == "" && t.Context().Err() == nil {
				time.Sleep(5 * time.Millisecond)
			}
			close(done)
		}()
		return done
	}, writersWait)
	a.boot.steps.owner.run = func(ctx context.Context, acct gen.AgentAccount, c OwnerCommand, out io.Writer) error {
		acct.Uid, acct.Gid, c.Dir = os.Geteuid(), os.Getegid(), dir
		return exe(ctx, acct, c, out)
	}
	a.boot.steps.owner.fetch = func(_ context.Context, _ string, out any, _ int64) error {
		out.(*gen.AgentDotfiles).Script = `trap 'echo asked > asked; exit 0' TERM
sh -c 'trap "" TERM; echo $$ > child; while :; do sleep 1; done' &
while :; do sleep 0.05; done`
		return nil
	}
	w := newWire()
	a.out.use(w)
	child := 0
	t.Cleanup(func() {
		if child > 0 {
			_ = syscall.Kill(child, syscall.SIGKILL)
		}
	})
	syncs(t, a, pushRunner{on: func() error {
		if read("asked") == "" {
			t.Error("the script wasn't asked to end before the push")
		}
		// One that was killed may still wait for init to reap it.
		if stat, _ := exec.CommandContext(t.Context(), "ps", "-o", "stat=", "-p", strconv.Itoa(child)).Output(); len(stat) > 0 && stat[0] != 'Z' {
			t.Errorf("the script's child runs during the push: %s", stat)
		}
		return nil
	}})
	if ans := a.startDotfiles(t.Context(), tunnel.Header{Run: 7}); !ans.Started {
		t.Fatalf("start = %+v", ans)
	}
	eventually(t, "the script's child", func() bool {
		child, _ = strconv.Atoi(read("child"))
		return child > 0
	})
	if r := finalPushOf(t, t.Context(), a); !r.OK {
		t.Errorf("the push = %+v", r)
	}
	eventually(t, "the run's end", func() bool { return len(w.of(tunnel.MessageDotfiles)) == 2 })
	if end := w.of(tunnel.MessageDotfiles)[1]; !strings.Contains(end, "the dotfiles run was ended: the server is stopping") {
		t.Errorf("the run's end = %s", end)
	}
}

// TestStopEndsAHomeApply: an apply of the owner's home files that is
// under way as a stop begins ends before the final push, one that comes
// once it began is refused, and an upgrade waits for one. A preview
// writes nothing, so none of it applies.
func TestStopEndsAHomeApply(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	a := e.newRunless(t)
	h := a.boot.steps.seeder
	h.fetch = func(context.Context, string, any, int64) error { return nil }
	writing, ended := make(chan struct{}, 2), make(chan struct{})
	once := sync.OnceFunc(func() { close(ended) })
	h.write = func(ctx context.Context, _ gen.AgentAccount, _ string, dryRun bool, _ map[string]bool, in io.Reader) (homeseed.Result, error) {
		_, _ = io.Copy(io.Discard, in)
		if dryRun {
			return homeseed.Result{}, nil
		}
		writing <- struct{}{}
		<-ctx.Done()
		once()
		return homeseed.Result{}, errUnsaid
	}
	syncs(t, a, pushRunner{on: func() error {
		select {
		case <-ended:
		default:
			t.Error("the apply still writes during the push")
		}
		if _, err := a.homeApply(t.Context(), nil); err != nil {
			t.Errorf("a preview during the push = %v", err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		if _, err := a.homeApply(ctx, &homeseed.Preview{}); err == nil || err.Error() != stoppingError {
			t.Errorf("an apply during the push = %v", err)
		}
		return nil
	}})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	applied := make(chan error, 1)
	go func() {
		_, err := a.homeApply(ctx, &homeseed.Preview{})
		applied <- err
	}()
	within(t, "the apply's writer", writing)
	if a.boot.claim() {
		t.Error("an upgrade claimed the agent during an apply")
		a.boot.release()
	}
	if r := finalPushOf(t, t.Context(), a); !r.OK {
		t.Errorf("the push = %+v", r)
	}
	cancel()
	if err := within(t, "the apply's end", applied); err == nil || !strings.HasPrefix(err.Error(), "the server is stopping") {
		t.Errorf("the apply's end = %v", err)
	}
	e.clock.Advance(finalPushHold)
	// The push holds an upgrade until its answer is sent.
	eventually(t, "a claim after the apply", a.boot.claim)
	upgrading, over := context.WithTimeout(t.Context(), 5*time.Second)
	defer over()
	if _, err := a.homeApply(upgrading, &homeseed.Preview{}); err == nil || err.Error() != upgradingError {
		t.Errorf("an apply during an upgrade = %v", err)
	}
}

// limitRunner is a sync worker that waits for its limit, or for free.
type limitRunner struct {
	limits chan time.Duration
	free   chan struct{}
}

func (r limitRunner) Run(ctx context.Context, _ homesync.Job, _, _ int, _ homesync.Broker) (homesync.Result, error) {
	left := time.Duration(0)
	if at, ok := ctx.Deadline(); ok {
		left = time.Until(at)
	}
	r.limits <- left
	<-r.free
	return homesync.Result{}, nil
}

// TestFinalPushHasALimit: a final push ends about when the control server
// gives up on it, whether its worker doesn't end or it waits for a push
// before it that doesn't, so what it refuses isn't refused for ever.
func TestFinalPushHasALimit(t *testing.T) {
	t.Parallel()
	a := newEnv(t, server.AgentLimits{}).newRunless(t)
	r := limitRunner{limits: make(chan time.Duration, 2), free: make(chan struct{}, 2)}
	syncs(t, a, r)
	r.free <- struct{}{}
	finalPushOf(t, t.Context(), a)
	if left := <-r.limits; left <= 9*time.Minute || left > 10*time.Minute {
		t.Errorf("a final push's limit = %s", left)
	}
	// A periodic push whose worker is stuck.
	stuck := make(chan struct{})
	go func() { _, _ = a.sync.pushIfHolder(t.Context(), false); close(stuck) }()
	<-r.limits
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	served := make(chan tunnel.Reply, 1)
	go func() { served <- finalPushOf(t, ctx, a) }()
	select {
	case r := <-served:
		if r.OK {
			t.Error("a push that couldn't begin succeeded")
		}
	case <-time.After(10 * time.Second):
		t.Error("a final push waits for a stuck one past its limit")
	}
	r.free <- struct{}{}
	r.free <- struct{}{}
	within(t, "the stuck push", stuck)
}

// TestStopEndsTheBootstrap: a stop ends a bootstrap run before the final
// push, and none starts while it goes on. After a push that failed the
// agent reads its plan again, and does the run the control server then
// has for it whole, never the one that was ended.
func TestStopEndsTheBootstrap(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	e.newToken(t)
	a := e.newAgent(t, t.TempDir())
	f := &ownerFake{}
	a.boot.steps.owner.run = f.run
	plan := func(run string) string {
		p := testSyncPlan("/home/ada")
		p.Sync.PushIntervalSeconds = 3600
		p.Account = ada(false)
		p.Bootstrap, p.Run, p.Steps = true, &run, []gen.BootstrapStep{gen.StepDotfiles}
		b, _ := json.Marshal(p)
		return string(b)
	}
	e.setPlan(http.StatusOK, plan("r1"))
	e.mu.Lock()
	e.dotfiles = &gen.AgentDotfiles{Script: "echo hi\n"}
	e.mu.Unlock()
	var mu sync.Mutex
	running, starts := 0, 0
	block := true
	f.on = func(ctx context.Context, _ string, _ OwnerCommand, _ io.Writer) error {
		mu.Lock()
		running, starts = running+1, starts+1
		wait := block
		mu.Unlock()
		if wait {
			<-ctx.Done()
		}
		mu.Lock()
		running--
		mu.Unlock()
		return ctx.Err()
	}
	count := func() (int, int) {
		mu.Lock()
		defer mu.Unlock()
		return running, starts
	}
	a.sync.runner = pushRunner{on: func() error {
		if n, _ := count(); n != 0 {
			t.Error("the bootstrap goes on during the push")
		}
		// The control server's next run, read as the push goes on.
		mu.Lock()
		block = false
		mu.Unlock()
		e.setPlan(http.StatusOK, plan("r2"))
		var next gen.AgentBootstrap
		_ = json.Unmarshal([]byte(plan("r2")), &next)
		a.boot.plan(t.Context(), next, a.boot.epoch())
		// The push itself holds the booter, so only a run is waited for.
		a.boot.mu.Lock()
		began := a.boot.done
		a.boot.mu.Unlock()
		if began != nil {
			<-began
		}
		if _, n := count(); n != 1 {
			t.Errorf("%d runs began by the push's end", n)
		}
		return errors.New("disk full")
	}}
	run(t, a)
	e.tunnelSerial(t, "")
	eventually(t, "the bootstrap", func() bool { n, _ := count(); return n == 1 })
	a.sync.mu.Lock()
	a.sync.req = writerLease().req
	a.sync.mu.Unlock()
	if r := finalPushOf(t, t.Context(), a); r.OK || !strings.Contains(r.Error, "disk full") {
		t.Errorf("the push = %+v", r)
	}
	eventually(t, "the next run's end", func() bool { return len(e.sent(tunnel.MessageBootstrap)) > 0 })
	if got := result(t, e.sent(tunnel.MessageBootstrap)[0]); got.Run != "r2" || !got.Ok {
		t.Errorf("the end = %+v", got)
	}
	if _, n := count(); n != 2 {
		t.Errorf("%d runs began", n)
	}
}

// TestNoWritesIntoAnUnmountedHome: a run of the dotfiles, or an apply of
// the home files, that comes after a network home's unmount writes
// nothing into the empty folder it was mounted at, and says why.
func TestNoWritesIntoAnUnmountedHome(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	m := agenttest.New(t)
	a := e.newAgentOn(t, t.TempDir(), HostSystem{Root: m.Root, Command: m.Run, Kill: m.Kill})
	ctx, acct := t.Context(), ada(false)
	a.seedID.Store(&Identity{})
	a.life.Store(&ctx)
	a.account.Store(&acct)
	a.homes.set(gen.AgentBootstrap{Account: acct, NetworkHome: testNetworkHome(gen.AgentNetworkHomeUnreachableFail)}, "vm1")
	f := &ownerFake{}
	a.boot.steps.owner.run = f.run
	a.boot.steps.owner.fetch = func(_ context.Context, _ string, out any, _ int64) error {
		out.(*gen.AgentDotfiles).Script = "echo hi\n"
		return nil
	}
	h := a.boot.steps.seeder
	h.fetch = func(context.Context, string, any, int64) error { return nil }
	wrote := 0
	h.write = func(_ context.Context, _ gen.AgentAccount, _ string, dryRun bool, _ map[string]bool, in io.Reader) (homeseed.Result, error) {
		_, _ = io.Copy(io.Discard, in)
		if !dryRun {
			wrote++
		}
		return homeseed.Result{}, nil
	}
	w := newWire()
	a.out.use(w)
	try := func(id int64) (string, error) {
		t.Helper()
		n := len(w.of(tunnel.MessageDotfiles))
		if ans := a.startDotfiles(t.Context(), tunnel.Header{Run: id}); !ans.Started {
			t.Fatalf("start = %+v", ans)
		}
		a.boot.waitIdle(t.Context())
		_, err := a.homeApply(t.Context(), &homeseed.Preview{})
		return strings.Join(w.of(tunnel.MessageDotfiles)[n:], "\n"), err
	}
	m.Write(mountInfo, "")
	end, err := try(1)
	if !strings.Contains(end, "the dotfiles didn't run: the network home isn't mounted") || len(f.lines()) != 0 {
		t.Errorf("the run's end = %s, ran %q", end, f.lines())
	}
	if err == nil || err.Error() != "the network home isn't mounted" || wrote != 0 {
		t.Errorf("the apply = %v, %d writes", err, wrote)
	}
	// One that is mounted, and a temporary home in its place, take both.
	m.Write(mountInfo, homeMountInfo)
	if end, err := try(2); !strings.Contains(end, "succeeded") || err != nil || wrote != 1 {
		t.Errorf("a mounted home = %s, %v, %d writes", end, err, wrote)
	}
	m.Write(mountInfo, "")
	a.homes.mountedHome(string(gen.AgentNetworkHomeModeLocal), false)
	if end, err := try(3); !strings.Contains(end, "succeeded") || err != nil || wrote != 2 {
		t.Errorf("a temporary home = %s, %v, %d writes", end, err, wrote)
	}
}

// TestStopNeverPushesHalfARestore: a home whose restore a stop ended isn't
// pushed over the stored one, until a restore finishes or the server
// holds changes of its own.
func TestStopNeverPushesHalfARestore(t *testing.T) {
	t.Parallel()
	a := newEnv(t, server.AgentLimits{}).newRunless(t)
	r := &fakeRunner{err: context.Canceled}
	syncs(t, a, r)
	if _, err := a.sync.restore(t.Context()); err == nil {
		t.Fatal("the restore succeeded")
	}
	if out := finalPushOf(t, t.Context(), a); !out.OK || strings.Join(r.ops(), " ") != homesync.OpRestore {
		t.Errorf("the push = %+v, ran %q", out, r.ops())
	}
	r.err = nil
	if _, err := a.sync.restore(t.Context()); err != nil {
		t.Fatal(err)
	}
	if out := finalPushOf(t, t.Context(), a); !out.OK || len(r.ops()) != 3 || r.ops()[2] != homesync.OpPush {
		t.Errorf("the push after a restore = %+v, ran %q", out, r.ops())
	}
	// A restore that waits for a push ends with its stop.
	if err := a.sync.push.lock(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer a.sync.push.unlock()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := a.sync.restore(ctx); !errors.Is(err, context.Canceled) {
		t.Errorf("a restore that waits = %v", err)
	}
}

// TestPlansAroundAStop: the run of a plan that was read before a stop
// began never starts, whenever the plan arrives, as the stop ended that
// run for the control server too: the plan is read again instead, once
// the stop is over.
func TestPlansAroundAStop(t *testing.T) {
	t.Parallel()
	b := newBooter(t)
	reads := 0
	b.replan = func() { reads++ }
	began := func(want bool) {
		t.Helper()
		b.waitIdle(t.Context())
		b.booter.mu.Lock()
		defer b.booter.mu.Unlock()
		if got := b.run != ""; got != want {
			t.Errorf("a run began = %v", got)
		}
	}
	// With no run and no plan, a stop asks for nothing.
	seen := b.epoch()
	if b.pause() != nil {
		t.Error("there was a run to wait for")
	}
	b.resume()
	if reads != 0 {
		t.Errorf("%d plans read", reads)
	}
	// A plan from before it.
	b.booter.plan(t.Context(), testPlan("r1", gen.Sshd), seen)
	began(false)
	if reads != 1 {
		t.Errorf("%d plans read for one from before the stop", reads)
	}
	// One during it, and during the stop after it that overlaps.
	b.pause()
	b.pause()
	b.plan(t.Context(), testPlan("r1", gen.Sshd))
	b.resume()
	if began(false); reads != 1 {
		t.Error("the plan was read again during a stop")
	}
	b.resume()
	if reads != 2 {
		t.Errorf("%d plans read once the stop was over", reads)
	}
	// One an upgrade held back meanwhile.
	if !b.claim() {
		t.Fatal("no claim")
	}
	b.plan(t.Context(), testPlan("r1", gen.Sshd))
	b.pause()
	b.resume()
	b.release()
	if began(false); reads != 3 {
		t.Errorf("%d plans read after the upgrade", reads)
	}
	// One whose stop begins as it ends the run before it.
	b.booter.mu.Lock()
	b.cancel, b.done = func() {}, make(chan struct{})
	done, seen := b.done, b.pauses
	b.booter.mu.Unlock()
	planned := make(chan struct{})
	go func() { b.booter.plan(t.Context(), testPlan("r2", gen.Sshd), seen); close(planned) }()
	eventually(t, "the plan to end the run", func() bool {
		b.booter.mu.Lock()
		defer b.booter.mu.Unlock()
		return b.cancel == nil
	})
	b.pause()
	close(done)
	within(t, "the plan", planned)
	b.resume()
	if began(false); reads != 4 {
		t.Errorf("%d plans read", reads)
	}
	// A run that ended keeps its end, for the next tunnel, and a plan
	// read after the stop starts the next.
	b.plan(t.Context(), testPlan("r3", gen.Sshd))
	b.wire.waitFor(t, tunnel.MessageBootstrap, 1)
	b.waitIdle(t.Context())
	b.pause()
	b.resume()
	b.plan(t.Context(), testPlan("r3", gen.Sshd))
	if got := b.wire.waitFor(t, tunnel.MessageBootstrap, 2); got[0] != got[1] || reads != 4 {
		t.Errorf("ends = %q, %d plans read", got, reads)
	}
}

// TestAStopLeavesNoStepAfter: a run a stop ended does no step after the
// one under way, also when that one succeeded all the same.
func TestAStopLeavesNoStepAfter(t *testing.T) {
	t.Parallel()
	b := newBooter(t)
	b.syncRestore = func(context.Context) (string, error) {
		b.pause()
		return "restored", nil
	}
	b.plan(t.Context(), testPlan("r1", gen.SyncRestore, gen.Sshd))
	b.waitIdle(t.Context())
	for _, s := range b.wire.of(tunnel.MessageStep) {
		if strings.Contains(s, `"sshd"`) {
			t.Errorf("a step after the stop: %s", s)
		}
	}
	if got := b.wire.of(tunnel.MessageBootstrap); len(got) != 0 {
		t.Errorf("the ended run's end = %q", got)
	}
}

// TestOwnerCommandsAreAskedFirst: a command that ends when it is asked to
// isn't waited for longer, nor killed.
func TestOwnerCommandsAreAskedFirst(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	ready := filepath.Join(dir, "ready")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	me := gen.AgentAccount{Login: "ada", Uid: os.Geteuid(), Gid: os.Getegid()}
	var out strings.Builder
	ran := make(chan error, 1)
	go func() {
		ran <- execOwnerWait(t.TempDir(), forAsked(time.Hour), writersWait)(ctx, me, OwnerCommand{Dir: dir, Name: "/bin/sh", Env: []string{"PATH=" + ownerPath},
			Args: []string{"-c", `trap 'echo tidied; exit 0' TERM; : > ready; while :; do sleep 0.05; done`}}, &out)
	}()
	eventually(t, "the command", func() bool { _, err := os.Stat(ready); return err == nil })
	cancel()
	if err := within(t, "the command's end", ran); !errors.Is(err, context.Canceled) || !strings.HasSuffix(out.String(), "tidied\n") {
		t.Errorf("ended = %v, %q", err, out.String())
	}
}

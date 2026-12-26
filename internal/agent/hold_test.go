package agent

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/agent/agenttest"
	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/tunnel"
)

// machine is a fake machine whose commands wait for u.release when it
// is set.
func (u *upgrading) machine(t *testing.T) System {
	m := agenttest.New(t)
	return HostSystem{Root: m.Root, Kill: m.Kill, Command: func(ctx context.Context, out io.Writer, name string, args ...string) error {
		u.mu.Lock()
		release := u.release
		u.mu.Unlock()
		if release != nil {
			select {
			case <-release:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		return m.Run(ctx, out, name, args...)
	}}
}

func (u *upgrading) hold() chan struct{} {
	c := make(chan struct{})
	u.mu.Lock()
	u.release = c
	u.mu.Unlock()
	return c
}

// TestUpgradeWaitsForTheBootstrap has the control server run 2.0.0 while
// the agent's bootstrap runs a setup script: the upgrade waits until the
// run ends, since a new process would kill the script and run it again.
func TestUpgradeWaitsForTheBootstrap(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	e.newToken(t)
	e.serveBinaries(t, "2.0.0", nil, map[string]string{"amd64": bin("2.0.0")})
	b, _ := json.Marshal(testPlan("r1", gen.SetupScript))
	e.setPlan(http.StatusOK, string(b))
	u := e.newUpgrading(t, "1.0.0", t.TempDir())
	release := u.hold()
	// The run is under way when the tunnel opens, as one an earlier
	// tunnel started.
	u.boot.plan(t.Context(), testPlan("r1", gen.SetupScript), u.boot.epoch())
	run(t, u.Agent)
	eventually(t, "the hold", func() bool {
		return strings.Contains(u.logs.String(), "holding the upgrade until the bootstrap ends") && u.boot.busy()
	})
	if n := len(u.calls()); n != 0 {
		t.Fatalf("%d execs during the bootstrap", n)
	}
	close(release)
	eventually(t, "the bootstrap's end", func() bool { return len(e.sent(tunnel.MessageBootstrap)) >= 1 })
	eventually(t, "an exec", func() bool { return len(u.calls()) == 1 })
}

// TestUpgradeGetsThroughOverlappingRuns: while an upgrade waits for a run
// the owner asked for, no other starts, so runs that overlap don't keep it
// waiting for ever.
func TestUpgradeGetsThroughOverlappingRuns(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	e.newToken(t)
	e.serveBinaries(t, "2.0.0", nil, map[string]string{"amd64": bin("2.0.0")})
	b, _ := json.Marshal(gen.AgentBootstrap{Account: ada(false)})
	e.setPlan(http.StatusOK, string(b))
	u := e.newUpgrading(t, "1.0.0", t.TempDir())
	u.boot.steps.owner.run = (&ownerFake{}).run
	acct := ada(false)
	u.account.Store(&acct)
	// A run is under way as the upgrade comes.
	one, ok := u.boot.hold()
	if !ok {
		t.Fatal("no hold")
	}
	run(t, u.Agent)
	eventually(t, "the wait", func() bool { return strings.Contains(u.logs.String(), "holding the upgrade until") })
	for what, start := range map[string]func(context.Context, tunnel.Header) tunnel.DotfilesAnswer{
		"secrets": u.startSecrets, "dotfiles": u.startDotfiles} {
		if ans := start(t.Context(), tunnel.Header{Run: 1}); ans.Started || ans.Error != upgradingError {
			t.Errorf("%s while an upgrade waits = %+v", what, ans)
		}
	}
	if n := len(u.calls()); n != 0 {
		t.Fatalf("%d execs during the run", n)
	}
	// An overlapping run would hold on past the first one's end.
	two, overlaps := u.boot.hold()
	one()
	if overlaps {
		t.Error("a run overlapped the one the upgrade waits for")
		two()
	}
	eventually(t, "an exec", func() bool { return len(u.calls()) == 1 })
	// The upgrade failed, so runs start again.
	eventually(t, "a refresh after the upgrade", func() bool { return u.startSecrets(t.Context(), tunnel.Header{Run: 1}).Started })
}

// TestTheWaitEndsWithTheTunnel: an upgrade that waits when its tunnel
// closes waits anew on the next one, and once it failed, runs the owner
// asks for start again.
func TestTheWaitEndsWithTheTunnel(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	e.newToken(t)
	e.serveBinaries(t, "2.0.0", nil, map[string]string{"amd64": bin("2.0.0")})
	b, _ := json.Marshal(gen.AgentBootstrap{Account: ada(false)})
	e.setPlan(http.StatusOK, string(b))
	u := e.newUpgrading(t, "1.0.0", t.TempDir())
	release, ok := u.boot.hold()
	if !ok {
		t.Fatal("no hold")
	}
	run(t, u.Agent)
	waits := func(n int) bool { return strings.Count(u.logs.String(), "holding the upgrade until") >= n }
	eventually(t, "the wait", func() bool { return waits(1) })
	e.tunnelSerial(t, "")
	tn, _ := e.hub.Get(vm1)
	_ = tn.Close()
	eventually(t, "the wait on the next tunnel", func() bool {
		// The agent's backoff.
		e.clock.Advance(time.Second)
		return waits(2)
	})
	release()
	eventually(t, "an exec", func() bool { return len(u.calls()) == 1 })
	eventually(t, "a refresh after the upgrade", func() bool { return u.startSecrets(t.Context(), tunnel.Header{Run: 1}).Started })
}

// TestUpgradeWithoutAPlan has the plan's read fail: the upgrade and the
// heartbeats go on regardless.
func TestUpgradeWithoutAPlan(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	e.newToken(t)
	e.serveBinaries(t, "2.0.0", nil, map[string]string{"amd64": bin("2.0.0")})
	e.setPlan(http.StatusInternalServerError, `{"error":{"code":"internal_error","message":"boom"}}`)
	u := e.newUpgrading(t, "1.0.0", t.TempDir())
	run(t, u.Agent)
	eventually(t, "a heartbeat", func() bool { return len(e.sent(tunnel.MessageHeartbeat)) >= 1 })
	eventually(t, "an exec", func() bool { return len(u.calls()) == 1 })
}

// TestClaimDefersThePlan: a plan that comes while an upgrade holds the
// booter starts its run when the upgrade gives up, and a claim waits for
// the run under way.
func TestClaimDefersThePlan(t *testing.T) {
	t.Parallel()
	b := newBooter(t)
	if !b.claim() {
		t.Fatal("an idle booter refused the claim")
	}
	b.plan(t.Context(), testPlan("r1", gen.Sshd))
	if b.busy() || len(b.wire.steps()) != 0 {
		t.Fatal("a run started during the claim")
	}
	b.release()
	b.wire.waitFor(t, tunnel.MessageBootstrap, 1)
	// A release with nothing deferred does nothing.
	b.release()

	release := make(chan struct{})
	b.steps.sys = HostSystem{Root: b.m.Root, Kill: b.m.Kill, Command: func(ctx context.Context, out io.Writer, name string, args ...string) error {
		select {
		case <-release:
		case <-ctx.Done():
			return ctx.Err()
		}
		return b.m.Run(ctx, out, name, args...)
	}}
	b.plan(t.Context(), testPlan("r2", gen.SetupScript))
	if b.claim() {
		t.Fatal("claimed during a run")
	}
	claimed := make(chan bool, 1)
	go func() { claimed <- b.claimWhenIdle(t.Context()) }()
	close(release)
	if !<-claimed {
		t.Error("no claim after the run")
	}
	b.release()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	b.plan(t.Context(), testPlan("r3", gen.SetupScript))
	b.wire.waitFor(t, tunnel.MessageBootstrap, 3)
	if b.claimWhenIdle(ctx) {
		t.Error("claimed after ctx ended")
	}
}

// TestHoldKeepsAnUpgradeWaiting: what holds the booter, as a dotfiles
// run the owner asked for, keeps an upgrade from claiming it until every
// hold is given back, and can't be taken during an upgrade.
func TestHoldKeepsAnUpgradeWaiting(t *testing.T) {
	t.Parallel()
	b := newBooter(t)
	one, ok := b.hold()
	two, ok2 := b.hold()
	if !ok || !ok2 || !b.busy() || b.claim() {
		t.Fatal("a held booter was claimed")
	}
	claimed := make(chan bool, 1)
	go func() { claimed <- b.claimWhenIdle(t.Context()) }()
	one()
	one()
	if b.claim() {
		t.Fatal("claimed with a hold left")
	}
	// The second hold is still there, so the claim waits.
	eventually(t, "no more holds while an upgrade waits", func() bool {
		more, ok := b.hold()
		if ok {
			more()
		}
		return !ok
	})
	two()
	if !<-claimed {
		t.Fatal("no claim after the holds")
	}
	if _, ok := b.hold(); ok {
		t.Error("held during an upgrade")
	}
	b.release()
	three, ok := b.hold()
	if !ok {
		t.Fatal("no hold after the upgrade gave up")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if b.claimWhenIdle(ctx) {
		t.Error("claimed a held booter after ctx ended")
	}
	// An upgrade that gave up waiting is waited for no more.
	if four, ok := b.hold(); !ok {
		t.Error("no hold after the wait")
	} else {
		four()
	}
	three()
}

// TestRollbackWaitsForTheBootstrap has a binary on trial whose tunnel is
// refused while its bootstrap runs: it rolls back once the run ends.
func TestRollbackWaitsForTheBootstrap(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	dir := t.TempDir()
	u := e.newUpgrading(t, "2.0.0", dir)
	if err := os.WriteFile(u.exe+".old", []byte(bin("1.0.0")), 0o600); err != nil {
		t.Fatal(err)
	}
	saveState(t, dir, upgradeState{Pending: &pendingUpgrade{From: "1.0.0", To: "2.0.0"}})
	u.resumeUpgrade()
	release := u.hold()
	u.boot.plan(t.Context(), testPlan("r1", gen.SetupScript), u.boot.epoch())
	rolled := make(chan bool, 1)
	go func() { rolled <- u.trialFault(t.Context(), &tunnel.StatusError{Status: 400}) }()
	select {
	case <-rolled:
		t.Fatal("rolled back during the bootstrap")
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	if !<-rolled || len(u.calls()) != 1 {
		t.Errorf("rollback after the bootstrap: %d execs", len(u.calls()))
	}

	// An agent that stops while it waits doesn't roll back.
	u2 := e.newUpgrading(t, "2.0.0", t.TempDir())
	saveState(t, u2.dir, upgradeState{Pending: &pendingUpgrade{From: "1.0.0", To: "2.0.0"}})
	u2.resumeUpgrade()
	u2.hold()
	u2.boot.plan(t.Context(), testPlan("r1", gen.SetupScript), u2.boot.epoch())
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if u2.trialFault(ctx, &tunnel.StatusError{Status: 400}) {
		t.Error("rolled back after the agent stopped")
	}
	if !u2.boot.busy() {
		t.Error("the run ended")
	}
	u2.boot.stop()
	if u2.boot.busy() {
		t.Error("a stopped run is busy")
	}
	u2.boot.waitIdle(t.Context())
}

// TestClaimWaitsForAStoppingRun: a run a new plan stops keeps the booter
// busy until it has ended, so an upgrade can't claim it in between and
// exec over its commands.
func TestClaimWaitsForAStoppingRun(t *testing.T) {
	t.Parallel()
	b := newBooter(t)
	started, canceled, release := make(chan struct{}, 100), make(chan struct{}, 100), make(chan struct{})
	b.steps.sys = HostSystem{Root: b.m.Root, Kill: b.m.Kill, Command: func(ctx context.Context, out io.Writer, name string, args ...string) error {
		started <- struct{}{}
		select {
		case <-release:
		case <-ctx.Done():
			canceled <- struct{}{}
			// A command that takes its time to end.
			<-release
			return ctx.Err()
		}
		return b.m.Run(ctx, out, name, args...)
	}}
	b.plan(t.Context(), testPlan("r1", gen.SetupScript))
	<-started
	planned := make(chan struct{})
	go func() { b.plan(t.Context(), testPlan("r2", gen.Sshd)); close(planned) }()
	<-canceled
	if b.claim() {
		t.Error("claimed while the stopped run was ending")
		b.release()
	}
	close(release)
	<-planned
	b.wire.waitFor(t, tunnel.MessageBootstrap, 1)

	// A claim that comes once the run has ended, before the new run
	// starts, defers the plan.
	b2 := newBooter(t)
	b2.plan(t.Context(), testPlan("r1", gen.Sshd))
	b2.wire.waitFor(t, tunnel.MessageBootstrap, 1)
	b2.booter.mu.Lock()
	b2.claimed = true
	b2.cancel, b2.done = func() {}, closedChan()
	b2.planLocked(t.Context(), testPlan("r2", gen.Sshd), b2.pauses)
	deferred := b2.deferred != nil
	b2.booter.mu.Unlock()
	if !deferred {
		t.Error("the plan wasn't deferred")
	}
}

func closedChan() chan struct{} {
	c := make(chan struct{})
	close(c)
	return c
}

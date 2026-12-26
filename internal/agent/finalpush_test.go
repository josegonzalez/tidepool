package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/homesync"
	"github.com/josegonzalez/tidepool/internal/secrets"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/tunnel"
)

// pushRunner is a sync worker that calls on for its answer.
type pushRunner struct{ on func() error }

func (r pushRunner) Run(context.Context, homesync.Job, int, int, homesync.Broker) (homesync.Result, error) {
	return homesync.Result{}, r.on()
}

// newRunless returns an agent that has what a refresh and a run of the
// dotfiles need to start, and doesn't run: neither gets far, and each has
// an end all the same.
func (e *env) newRunless(t *testing.T) *Agent {
	t.Helper()
	a := e.newAgent(t, t.TempDir())
	a.boot.steps.owner.run = (&ownerFake{}).run
	ctx, acct := t.Context(), ada(false)
	a.seedID.Store(&Identity{})
	a.life.Store(&ctx)
	a.account.Store(&acct)
	// Its tests give the syncer their own way to the control server.
	a.sync.current = nil
	return a
}

// TestNoRefreshDuringTheFinalPush: once the push that comes before a stop
// has looked for a refresh to end, no refresh and no run of the dotfiles
// starts, which would write into the home as it is pushed or after. They
// start again as soon as the push failed, and once a server whose push
// succeeded runs all the same.
func TestNoRefreshDuringTheFinalPush(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	a := e.newRunless(t)
	starts := map[string]func(context.Context, tunnel.Header) tunnel.DotfilesAnswer{
		"secrets": a.startSecrets, "dotfiles": a.startDotfiles}
	refused := func(when string) {
		t.Helper()
		for what, start := range starts {
			if ans := start(t.Context(), tunnel.Header{Run: 1}); ans.Started || !strings.Contains(ans.Error, "the server is stopping") {
				t.Errorf("%s %s = %+v", what, when, ans)
			}
		}
	}
	started := func(when string) {
		t.Helper()
		for what, start := range starts {
			if ans := start(t.Context(), tunnel.Header{Run: 1}); !ans.Started {
				t.Errorf("%s %s = %+v", what, when, ans)
			}
		}
		a.boot.waitIdle(t.Context())
	}
	var fail error
	a.sync.runner = pushRunner{on: func() error { refused("during the push"); return fail }}
	c := &syncControl{leaseFn: func(bool) (gen.AgentSyncLease, error) {
		refused("between the stop's check and its push")
		return gen.AgentSyncLease{Role: gen.AgentSyncLeaseRoleWriter, Ready: true}, nil
	}}
	// Only the test pushes.
	plan := testSyncPlan("/home/ada")
	plan.Sync.PushIntervalSeconds = 3600
	a.sync.configure(t.Context(), plan, c.req, "vm-1")
	defer a.sync.stop()
	push := func(want bool) {
		t.Helper()
		here, there := net.Pipe()
		go a.sync.serve(t.Context(), &tunnel.Stream{Conn: here})
		read := frames(there)
		for _, ok := range []bool{true, want} {
			var r tunnel.Reply
			if err := read(&r); err != nil || r.OK != ok {
				t.Fatalf("the push's reply = %+v, %v", r, err)
			}
		}
		_ = there.Close()
	}
	started("before a stop")
	fail = errors.New("disk full")
	push(false)
	started("after a push that failed")
	fail = nil
	push(true)
	refused("after the push")
	e.clock.Advance(finalPushHold - time.Second)
	refused("while the stop goes on")
	e.clock.Advance(time.Second)
	started("on a server that runs again")
}

// TestNoRefreshWhileAStopEndsOne: no refresh and no run of the dotfiles
// starts while a stop waits for the refresh under way to end.
func TestNoRefreshWhileAStopEndsOne(t *testing.T) {
	t.Parallel()
	a := newEnv(t, server.AgentLimits{}).newRunless(t)
	ctx, ended, err := a.startWriting(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	began := make(chan func(error), 1)
	go func() { began <- a.beginFinalPush(t.Context()) }()
	<-ctx.Done()
	if !errors.Is(context.Cause(ctx), errStopping) {
		t.Errorf("the refresh was ended by %v", context.Cause(ctx))
	}
	for what, start := range map[string]func(context.Context, tunnel.Header) tunnel.DotfilesAnswer{
		"secrets": a.startSecrets, "dotfiles": a.startDotfiles} {
		if ans := start(t.Context(), tunnel.Header{Run: 1}); ans.Started || ans.Error != stoppingError {
			t.Errorf("%s while a stop waits = %+v", what, ans)
		}
	}
	select {
	case <-began:
		t.Fatal("the stop didn't wait")
	default:
	}
	ended()
	(<-began)(errors.New("no push"))
	a.boot.waitIdle(t.Context())
}

// TestStopEndsTheNextRefresh: a refresh that started as the last one's end
// went out is the one a stop ends, once the last one is over.
func TestStopEndsTheNextRefresh(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	e.newToken(t)
	a := e.newAgent(t, t.TempDir())
	addr := "https://vault.example"
	p, _ := json.Marshal(gen.AgentBootstrap{Account: ada(false), Secrets: &gen.AgentSecrets{
		Stores: []gen.AgentSecretStore{{Name: "vault", Type: secrets.TypeVault, Audience: "vault", Address: &addr, Role: new("r")}},
		Refs:   []gen.AgentSecretRef{{Source: source("npm", "vault", "npm", "", false), Env: new("NPM_TOKEN")}}}})
	e.setPlan(http.StatusOK, string(p))
	// The store answers the first refresh with a failure, and the second
	// not until it is stopped.
	asked, first := make(chan struct{}, 2), make(chan struct{})
	calls := 0
	a.boot.steps.fetcher.token = func(ctx context.Context, _ string) (string, error) {
		if calls++; calls == 1 {
			<-first
			return "", errors.New("no")
		}
		asked <- struct{}{}
		<-ctx.Done()
		return "", ctx.Err()
	}
	run(t, a)
	eventually(t, "the agent's tunnel", func() bool {
		a.out.mu.Lock()
		defer a.out.mu.Unlock()
		return a.out.c != nil
	})
	ends := make(chan string, 2)
	next := false
	var over chan struct{}
	a.out.use(onEnd{next: func(typ string) {
		if typ != tunnel.MessageSecrets {
			return
		}
		ends <- string(a.secEnd)
		if !next {
			next = true
			if ans := a.startSecrets(t.Context(), tunnel.Header{Run: 2}); !ans.Started {
				t.Errorf("the next refresh = %+v", ans)
			}
		}
	}})
	if ans := a.startSecrets(t.Context(), tunnel.Header{Run: 1}); !ans.Started {
		t.Fatalf("the first refresh = %+v", ans)
	}
	a.stop.mu.Lock()
	for one := range a.stop.writers {
		over = one.done
	}
	a.stop.mu.Unlock()
	close(first)
	<-over
	<-ends
	select {
	case <-asked:
	case <-time.After(30 * time.Second):
		t.Fatal("the second refresh didn't ask its store")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	a.beginFinalPush(ctx)(errors.New("no push"))
	select {
	case end := <-ends:
		if !strings.Contains(end, `"run":2`) || !strings.Contains(end, errStopping.Error()) {
			t.Errorf("the second refresh's end = %s", end)
		}
	default:
		t.Error("the stop missed the refresh under way")
	}
}

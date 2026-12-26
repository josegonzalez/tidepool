package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/agent/agenttest"
	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/exectest"
	"github.com/josegonzalez/tidepool/internal/secrets"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/tunnel"
)

// TestFinalPushEndsWithoutItsWorker: a final push whose worker can't be
// collected, as one another process of the owner's traces, ends at its
// limit: its stream is answered and what it refused starts again. The next
// worker runs once that one ended, or after a while without it.
func TestFinalPushEndsWithoutItsWorker(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	a := e.newRunless(t)
	r := limitRunner{limits: make(chan time.Duration, 4), free: make(chan struct{}, 4)}
	t.Cleanup(func() { close(r.free) })
	syncs(t, a, r)
	try := func() tunnel.Reply {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
		defer cancel()
		return finalPushOf(t, ctx, a)
	}
	if got := try(); got.OK || !strings.Contains(got.Error, "the sync worker doesn't end") {
		t.Errorf("the push = %+v", got)
	}
	if _, ended, err := a.startWriting(t.Context()); err != nil {
		t.Errorf("a writer after the push = %v", err)
	} else {
		ended()
	}
	if got := try(); got.OK || !strings.Contains(got.Error, "waiting for the sync under way to end") || len(r.limits) != 1 {
		t.Errorf("the push after it = %+v, %d workers", got, len(r.limits))
	}
	r.free <- struct{}{}
	r.free <- struct{}{}
	if got := finalPushOf(t, t.Context(), a); !got.OK || len(r.limits) != 2 {
		t.Errorf("the push once the worker ended = %+v, %d workers", got, len(r.limits))
	}
	if got := try(); got.OK {
		t.Errorf("another push whose worker doesn't end = %+v", got)
	}
	e.clock.Advance(writersWait)
	if got := try(); got.OK || !strings.Contains(got.Error, "the sync worker doesn't end") || len(r.limits) != 4 {
		t.Errorf("the push after a while = %+v, %d workers", got, len(r.limits))
	}
}

// goingOn advances the clock by the wait for what writes into the home,
// again until done, as nothing says when that wait begins.
func goingOn(t *testing.T, clk *clock.Fake, what string, done func() bool) {
	t.Helper()
	eventually(t, what, func() bool { clk.Advance(writersWait); return done() })
}

// closed reports whether c is closed.
func closed(c <-chan struct{}) func() bool {
	return func() bool {
		select {
		case <-c:
			return true
		default:
			return false
		}
	}
}

// TestFinalPushGoesOnWithoutAStuckWriter: a run of the dotfiles, or a
// bootstrap, that doesn't end once it was ended is waited for a while, and
// the home is pushed all the same, well within the push's limit.
func TestFinalPushGoesOnWithoutAStuckWriter(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		start func(t *testing.T, a *Agent)
	}{
		{"writer", func(t *testing.T, a *Agent) {
			_, ended, err := a.startWriting(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(ended)
		}},
		{"bootstrap", func(t *testing.T, a *Agent) {
			began, free := make(chan struct{}), make(chan struct{})
			a.boot.syncRestore = func(context.Context) (string, error) { close(began); <-free; return "", nil }
			t.Cleanup(func() { close(free) })
			a.boot.plan(t.Context(), testPlan("r1", gen.SyncRestore), a.boot.epoch())
			within(t, "the bootstrap", began)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t, server.AgentLimits{})
			a := e.newRunless(t)
			pushed := make(chan struct{})
			// The periodic push may come as the clock goes on.
			push := sync.OnceFunc(func() { close(pushed) })
			syncs(t, a, pushRunner{on: func() error { push(); return nil }})
			tc.start(t, a)
			reply := make(chan tunnel.Reply, 1)
			go func() { reply <- finalPushOf(t, t.Context(), a) }()
			goingOn(t, e.clock, "the push", closed(pushed))
			if r := within(t, "the push's outcome", reply); !r.OK {
				t.Errorf("the push = %+v", r)
			}
		})
	}
}

// TestUnmountGoesOnWithoutAStuckRefresh: a refresh of the secrets that
// doesn't end once it was ended doesn't keep a network home mounted.
func TestUnmountGoesOnWithoutAStuckRefresh(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	e.newToken(t)
	m := agenttest.New(t)
	runs := fakeScripts(t, m, false, false)
	m.Write(mountInfo, homeMountInfo)
	a := e.newAgentOn(t, t.TempDir(), HostSystem{Root: m.Root, Command: m.Run, Kill: m.Kill})
	addr := "https://vault.example"
	nh := testNetworkHome(gen.AgentNetworkHomeUnreachableFail)
	p, _ := json.Marshal(gen.AgentBootstrap{Account: ada(false), NetworkHome: nh, Secrets: &gen.AgentSecrets{
		Stores: []gen.AgentSecretStore{{Name: "vault", Type: secrets.TypeVault, Audience: "vault", Address: &addr, Role: new("r")}},
		Refs:   []gen.AgentSecretRef{{Source: source("npm", "vault", "npm", "", false), Env: new("NPM_TOKEN")}}}})
	e.setPlan(http.StatusOK, string(p))
	asked, free := make(chan struct{}, 8), make(chan struct{})
	a.boot.steps.fetcher.token = func(context.Context, string) (string, error) {
		asked <- struct{}{}
		<-free
		return "", errors.New("no token")
	}
	run(t, a)
	t.Cleanup(func() { close(free) })
	e.tunnelSerial(t, "")
	tn, _ := e.hub.Get(vm1)
	eventually(t, "a refresh that starts", func() bool {
		ans, err := tn.Secrets(t.Context(), 1)
		return err == nil && ans.Started
	})
	within(t, "the refresh", asked)
	unmounted := make(chan error, 1)
	go func() { _, err := tn.Unmount(t.Context(), unmountReq(ada(false), nh)); unmounted <- err }()
	goingOn(t, e.clock, "the unmount script", func() bool { return len(runs()) > 0 })
	if err := within(t, "the unmount", unmounted); err != nil {
		t.Errorf("unmount = %v", err)
	}
}

// TestNetworkHomeLockHasALimit: what waits for a mount script that doesn't
// end gives up with its own limit.
func TestNetworkHomeLockHasALimit(t *testing.T) {
	t.Parallel()
	a := newEnv(t, server.AgentLimits{}).newRunless(t)
	if err := a.homes.op.lock(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer a.homes.op.unlock()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	nh := testNetworkHome(gen.AgentNetworkHomeUnreachableFail)
	p := gen.AgentBootstrap{Account: ada(false), NetworkHome: nh}
	_, mount := a.boot.networkMount(ctx, p)
	_, _, local := a.boot.localHome(ctx, p)
	a.boot.remountHome(ctx, p)
	for what, err := range map[string]error{"mount": mount, "temporary home": local, "writer": a.homeMounted(ctx, nh)} {
		if !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "mount under way") {
			t.Errorf("%s = %v", what, err)
		}
	}
}

// TestTheNextBootstrapGoesOnWithoutAStuckOne: a bootstrap run that doesn't
// end once it was ended keeps the agent neither from the next run nor from
// what it does with its plan besides.
func TestTheNextBootstrapGoesOnWithoutAStuckOne(t *testing.T) {
	t.Parallel()
	b := newBooter(t)
	clk := clock.NewFake(time.Now())
	b.steps.clock = clk
	began, free := make(chan struct{}), make(chan struct{})
	defer close(free)
	b.syncRestore = func(context.Context) (string, error) { close(began); <-free; return "", nil }
	b.plan(t.Context(), testPlan("r1", gen.SyncRestore))
	within(t, "the first run", began)
	planned := make(chan struct{})
	go func() { b.plan(t.Context(), testPlan("r2", gen.Sshd)); close(planned) }()
	goingOn(t, clk, "the next plan", closed(planned))
	if got := result(t, b.wire.waitFor(t, tunnel.MessageBootstrap, 1)[0]); got.Run != "r2" || !got.Ok {
		t.Errorf("the end = %+v", got)
	}
}

// TestHomeWriteIsAskedFirst: home-write is asked to end, so it can remove
// the file it was writing, and what it says it wrote counts.
func TestHomeWriteIsAskedFirst(t *testing.T) {
	t.Parallel()
	me := gen.AgentAccount{Login: "ada", Uid: os.Geteuid(), Gid: os.Getegid()}
	if me.Uid == 0 {
		t.Skip("runs as root: the writer would change its uid")
	}
	dir := t.TempDir()
	ready, self := filepath.Join(dir, "ready"), filepath.Join(dir, "tidepool")
	exectest.Write(t, self, "#!/bin/sh\ntrap 'echo \"{\\\"written\\\":[\\\"a\\\"],\\\"written_count\\\":1}\"; exit 1' TERM\n: > "+ready+
		"\nwhile :; do sleep 0.05; done\n")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	count := make(chan int, 1)
	go func() {
		res, err := execWriter(self)(ctx, me, "/home/ada", false, nil, strings.NewReader(""))
		if err == nil || errors.Is(err, errUnsaid) {
			t.Errorf("the ended write = %v", err)
		}
		count <- res.WrittenCount
	}()
	eventually(t, "the writer", func() bool { _, err := os.Stat(ready); return err == nil })
	cancel()
	if n := within(t, "the write's end", count); n != 1 {
		t.Errorf("it wrote %d files", n)
	}
}

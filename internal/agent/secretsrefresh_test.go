package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/agent/agenttest"
	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/secrets"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/tunnel"
)

// secretsMessages are the secrets messages the agents sent, as status
// and detail, and checks each names the run.
func (e *env) secretsMessages(t *testing.T, run int64) []string {
	t.Helper()
	var out []string
	for _, body := range e.sent(tunnel.MessageSecrets) {
		var m gen.AgentSecretsMessage
		if err := json.Unmarshal([]byte(body), &m); err != nil {
			t.Fatal(err)
		}
		if run != 0 && m.Run != run {
			t.Errorf("message %s isn't of run %d", body, run)
		}
		out = append(out, string(m.Status)+": "+*m.Detail)
	}
	return out
}

// TestAgentRefreshesSecrets: the agent answers a secrets stream at once,
// and reads its plan again and runs the secrets step on its own,
// reporting the end in a secrets message with the run's id. One fetch
// runs at a time, the bootstrap's step among them.
func TestAgentRefreshesSecrets(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	e.newToken(t)
	a := e.newAgent(t, t.TempDir())
	// Before the agent runs, it has no identity to read its plan with,
	// and then no life to refresh on.
	if ans := a.startSecrets(t.Context(), tunnel.Header{Run: 1}); ans.Error != "the agent has no identity yet" {
		t.Errorf("no identity = %+v", ans)
	}
	a.seedID.Store(&Identity{})
	if ans := a.startSecrets(t.Context(), tunnel.Header{Run: 1}); ans.Error != "the agent is stopping" {
		t.Errorf("not running = %+v", ans)
	}
	a.seedID.Store(nil)
	stop := run(t, a)
	e.tunnelSerial(t, "")
	tn, _ := e.hub.Get(vm1)
	plan := func(p gen.AgentBootstrap) {
		b, _ := json.Marshal(p)
		e.setPlan(http.StatusOK, string(b))
	}
	start := func(run int64) {
		t.Helper()
		eventually(t, "a refresh that starts", func() bool {
			ans, err := tn.Secrets(t.Context(), run)
			return err == nil && ans.Started
		})
	}
	ends := func(n int) {
		t.Helper()
		eventually(t, "the refresh's end", func() bool { return len(e.sent(tunnel.MessageSecrets)) == n })
	}
	// A server without a plan, and a plan without the owner's account.
	start(1)
	ends(1)
	plan(gen.AgentBootstrap{})
	start(1)
	ends(2)
	if got := e.secretsMessages(t, 1); got[0] != "failed: the secrets weren't refreshed: the control server has no plan for this server" ||
		got[1] != "failed: the secrets weren't refreshed: the server has no owner's account yet" {
		t.Errorf("messages = %q", got)
	}
	// A plan without secret refs: nothing to fetch, and nothing kept.
	plan(gen.AgentBootstrap{Account: ada(false)})
	start(2)
	ends(3)
	if got := e.secretsMessages(t, 0)[2]; got != "succeeded: the server has no secret refs" {
		t.Errorf("no refs = %q", got)
	}
	// A refresh that waits on its store: a second is refused meanwhile,
	// asked, the agent says one is under way, and an upgrade waits.
	addr := "https://vault.example"
	plan(gen.AgentBootstrap{Account: ada(false), Secrets: &gen.AgentSecrets{
		Stores: []gen.AgentSecretStore{{Name: "vault", Type: secrets.TypeVault, Audience: "vault", Address: &addr, Role: new("r")}},
		Refs:   []gen.AgentSecretRef{{Source: source("npm", "vault", "npm", "", false), Env: new("NPM_TOKEN")}}}})
	asked, release := make(chan struct{}), make(chan struct{})
	a.boot.steps.fetcher.token = func(ctx context.Context, store string) (string, error) {
		asked <- struct{}{}
		<-release
		return "", errors.New("the control server refused " + secretValue)
	}
	a.boot.steps.owner.secretEnv = func(int) []string { return []string{"OLD=" + secretValue} }
	start(3)
	<-asked
	if ans, err := tn.Secrets(t.Context(), 4); err != nil || !ans.Busy {
		t.Errorf("a second refresh = %+v, %v", ans, err)
	}
	if ans, err := tn.Secrets(t.Context(), 0); err != nil || !ans.Busy {
		t.Errorf("asked during a refresh = %+v, %v", ans, err)
	}
	if a.boot.claim() {
		t.Fatal("an upgrade claimed the agent during a refresh")
	}
	claimed := make(chan bool, 1)
	go func() { claimed <- a.boot.claimWhenIdle(t.Context()) }()
	close(release)
	if !<-claimed {
		t.Fatal("no claim after the refresh")
	}
	if ans := a.startSecrets(t.Context(), tunnel.Header{Run: 9}); ans.Error != upgradingError {
		t.Errorf("a refresh during an upgrade = %+v", ans)
	}
	a.boot.release()
	ends(4)
	// The template's ref failed, naming it and masking what a secret
	// would be.
	if got := e.secretsMessages(t, 0)[3]; got != "failed: the secrets weren't refreshed: the secret npm (store vault): getting an identity token: the control server refused ***" {
		t.Errorf("failed = %q", got)
	}
	if ans, err := tn.Secrets(t.Context(), 0); err != nil || ans != (tunnel.DotfilesAnswer{Ended: 3, Status: "failed"}) {
		t.Errorf("asked after the refresh = %+v, %v", ans, err)
	}
	// The end of a refresh that ends while no tunnel is open is kept,
	// asked, the agent says it has one and sends it, and the next
	// tunnel takes it once.
	a.out.use(nil)
	plan(gen.AgentBootstrap{Account: ada(false)})
	start(5)
	var end string
	eventually(t, "the end no tunnel took", func() bool {
		a.secEndMu.Lock()
		defer a.secEndMu.Unlock()
		end = string(a.secEnd)
		return end != ""
	})
	// The end is kept a moment before the refresh is over, and the agent
	// is busy until then.
	a.boot.waitIdle(t.Context())
	probe := tunnel.Header{Type: tunnel.TypeSecrets, Probe: true}
	a.secEndMu.Lock()
	if ans := a.startSecrets(t.Context(), probe); !ans.Busy {
		t.Errorf("asked as an end is being sent = %+v", ans)
	}
	a.secEndMu.Unlock()
	if ans := a.startSecrets(t.Context(), probe); !ans.Busy {
		t.Errorf("asked with an end no tunnel took = %+v", ans)
	}
	w := newWire()
	a.out.use(w)
	a.sendSecretsEnd()
	a.sendSecretsEnd()
	if got := w.of(tunnel.MessageSecrets); len(got) != 1 || got[0] != end || !strings.Contains(end, `"run":5`) {
		t.Errorf("sent on the next tunnel = %q", got)
	}
	if ans := a.startSecrets(t.Context(), probe); ans != (tunnel.DotfilesAnswer{Ended: 5, Status: "succeeded"}) {
		t.Errorf("asked after the end went out = %+v", ans)
	}
	// The bootstrap's secrets step waits for a refresh.
	if !a.boot.steps.owner.secMu.tryLock() {
		t.Error("the last refresh holds the lock on the secrets")
	}
	if ans := a.startSecrets(t.Context(), tunnel.Header{Run: 6}); !ans.Busy {
		t.Errorf("a refresh during the step = %+v", ans)
	}
	a.boot.steps.owner.secMu.unlock()
	stop()
}

// TestStopEndsTheSecretsRefresh: a refresh under way ends before the
// home is unmounted, or pushed for the last time, and none writes into
// a network home that isn't mounted.
func TestStopEndsTheSecretsRefresh(t *testing.T) {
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
	// The store doesn't answer until the refresh is stopped, when
	// nothing may have been unmounted.
	asked := make(chan struct{})
	a.boot.steps.fetcher.token = func(ctx context.Context, _ string) (string, error) {
		asked <- struct{}{}
		<-ctx.Done()
		if len(runs()) != 0 {
			t.Error("the home was unmounted during the refresh")
		}
		return "", ctx.Err()
	}
	run(t, a)
	e.tunnelSerial(t, "")
	tn, _ := e.hub.Get(vm1)
	start := func(run int64) {
		t.Helper()
		eventually(t, "a refresh that starts", func() bool {
			ans, err := tn.Secrets(t.Context(), run)
			return err == nil && ans.Started
		})
	}
	end := func(n int, want string) {
		t.Helper()
		eventually(t, "the refresh's end", func() bool { return len(e.sent(tunnel.MessageSecrets)) == n })
		if got := e.secretsMessages(t, 0)[n-1]; got != "failed: the secrets weren't refreshed: "+want {
			t.Errorf("message %d = %q", n, got)
		}
	}
	// The final push of a sync home. This server has none, so the push
	// itself fails.
	start(1)
	<-asked
	if err := tn.SyncPush(t.Context()); err == nil {
		t.Error("pushed without a sync home")
	}
	end(1, "the server is stopping")
	// The unmount of a network home.
	start(2)
	<-asked
	if out, err := tn.Unmount(t.Context(), unmountReq(ada(false), nh)); err != nil || out != "unmounted /home/ada\n" {
		t.Errorf("unmount = %q, %v", out, err)
	}
	end(2, "the server is stopping")
	// One that comes just after was asked for before the stop, and one
	// that comes later finds no home.
	if ans, err := tn.Secrets(t.Context(), 9); err == nil || ans.Started || !strings.Contains(err.Error(), stoppingError) {
		t.Errorf("a refresh just after the unmount = %+v, %v", ans, err)
	}
	e.clock.Advance(finalPushHold)
	start(3)
	end(3, "the network home isn't mounted")
	m.RemoveAll(mountInfo)
	start(4)
	eventually(t, "the refresh's end", func() bool { return len(e.sent(tunnel.MessageSecrets)) == 4 })
	if got := e.secretsMessages(t, 0)[3:]; len(got) != 1 || !strings.Contains(got[0], "reading the mounts") {
		t.Errorf("without a mount table = %q", got)
	}
	// A wait for a refresh that doesn't end is the stop's own limit.
	stopped, cancel := context.WithCancel(t.Context())
	cancel()
	eventually(t, "a writer that doesn't end", func() bool {
		_, ended, err := a.startWriting(t.Context())
		if err == nil {
			t.Cleanup(ended)
		}
		return err == nil
	})
	a.beginFinalPush(stopped)(errors.New("not unmounted"))
}

// onEnd is a tunnel that calls next with the type of each message that is
// the end of a refresh or a run, before it takes it.
type onEnd struct{ next func(typ string) }

func (o onEnd) Send(typ string, body json.RawMessage) error {
	if !strings.Contains(string(body), `"status":"started"`) {
		o.next(typ)
	}
	return nil
}

// TestTheNextStartsAsTheEndGoesOut: the control server lets the owner ask
// for another refresh, or another run of the dotfiles, as soon as it has
// the end of the last, and the agent takes it.
func TestTheNextStartsAsTheEndGoesOut(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	// The agent doesn't run, since the tunnel it opens would take the
	// place of the test's.
	ctx, a := t.Context(), e.newRunless(t)
	for typ, start := range map[string]func(context.Context, tunnel.Header) tunnel.DotfilesAnswer{
		tunnel.MessageSecrets: a.startSecrets, tunnel.MessageDotfiles: a.startDotfiles} {
		var next []tunnel.DotfilesAnswer
		a.out.use(onEnd{next: func(got string) {
			if got == typ && len(next) == 0 {
				next = append(next, start(ctx, tunnel.Header{Run: 2}))
			}
		}})
		if ans := start(ctx, tunnel.Header{Run: 1}); !ans.Started {
			t.Fatalf("%s: the first = %+v", typ, ans)
		}
		a.boot.waitIdle(ctx)
		if len(next) != 1 || !next[0].Started {
			t.Errorf("%s: the next, asked for as the end goes out = %+v", typ, next)
		}
	}
}

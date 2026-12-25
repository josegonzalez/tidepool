package agent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/agent/agenttest"
	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/tunnel"
)

// wire is a tunnel that keeps the messages sent over it.
type wire struct {
	mu   sync.Mutex
	sent []message
	// arrived is signalled on each message.
	arrived chan struct{}
}

func newWire() *wire { return &wire{arrived: make(chan struct{}, 1000)} }

func (w *wire) Send(typ string, body json.RawMessage) error {
	w.mu.Lock()
	w.sent = append(w.sent, message{typ: typ, body: string(body)})
	w.mu.Unlock()
	w.arrived <- struct{}{}
	return nil
}

// of are the bodies of the messages of type typ.
func (w *wire) of(typ string) []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []string
	for _, m := range w.sent {
		if m.typ == typ {
			out = append(out, m.body)
		}
	}
	return out
}

// waitFor waits until n messages of type typ arrived.
func (w *wire) waitFor(t *testing.T, typ string, n int) []string {
	t.Helper()
	deadline := time.After(10 * time.Second)
	for {
		if got := w.of(typ); len(got) >= n {
			return got
		}
		select {
		case <-w.arrived:
		case <-deadline:
			t.Fatalf("timed out waiting for %d %s messages; have %q", n, typ, w.of(typ))
		}
	}
}

// steps are the step messages as "step status".
func (w *wire) steps() []string {
	var out []string
	for _, b := range w.of(tunnel.MessageStep) {
		var m gen.AgentStepMessage
		_ = json.Unmarshal([]byte(b), &m)
		out = append(out, string(m.Step)+" "+string(m.Status))
	}
	return out
}

type testBooter struct {
	*booter
	m     *agenttest.Machine
	wire  *wire
	waits []time.Duration
	mu    sync.Mutex
}

func newBooter(t *testing.T) *testBooter {
	t.Helper()
	s, m := newSteps(t)
	tb := &testBooter{m: m, wire: newWire()}
	out := &sender{}
	out.use(tb.wire)
	tb.booter = &booter{steps: s, out: out, log: slog.New(slog.DiscardHandler), sleep: func(_ context.Context, d time.Duration) {
		tb.mu.Lock()
		tb.waits = append(tb.waits, d)
		tb.mu.Unlock()
	}}
	t.Cleanup(tb.stop)
	return tb
}

// plan gives the booter a plan read just now.
func (tb *testBooter) plan(ctx context.Context, p gen.AgentBootstrap) {
	tb.booter.plan(ctx, p, tb.epoch())
}

func testPlan(run string, steps ...gen.BootstrapStep) gen.AgentBootstrap {
	return gen.AgentBootstrap{Bootstrap: true, Run: &run, Steps: steps, Account: ada(true), SshCaKey: testCAKey,
		SetupScript: "echo hi", Attempts: 3, BackoffSeconds: 10}
}

func result(t *testing.T, body string) gen.AgentBootstrapMessage {
	t.Helper()
	var m gen.AgentBootstrapMessage
	if err := json.Unmarshal([]byte(body), &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestBooterRunsThePlan(t *testing.T) {
	t.Parallel()
	b := newBooter(t)
	b.plan(t.Context(), testPlan("r1", gen.Sshd, gen.SetupScript, gen.Account))
	res := b.wire.waitFor(t, tunnel.MessageBootstrap, 1)
	if r := result(t, res[0]); !r.Ok || r.Run != "r1" {
		t.Errorf("result = %s", res[0])
	}
	want := []string{"sshd started", "sshd succeeded", "setup_script started", "setup_script succeeded", "account started",
		"account succeeded"}
	if got := b.wire.steps(); !slices.Equal(got, want) {
		t.Errorf("steps = %q", got)
	}
	// The same run's plan sends its end again, as on a new tunnel.
	b.plan(t.Context(), testPlan("r1", gen.Sshd))
	if res := b.wire.waitFor(t, tunnel.MessageBootstrap, 2); res[1] != res[0] {
		t.Errorf("again = %s", res[1])
	}
	// No run: nothing happens.
	b.plan(t.Context(), gen.AgentBootstrap{})
	if n := len(b.wire.of(tunnel.MessageStep)); n != 6 {
		t.Errorf("%d steps after no run", n)
	}
}

func TestBooterRetries(t *testing.T) {
	t.Parallel()
	b := newBooter(t)
	b.m.Fail("useradd", errors.New("exit status 9"), "useradd: busy\n")
	b.plan(t.Context(), testPlan("r1", gen.Account))
	r := result(t, b.wire.waitFor(t, tunnel.MessageBootstrap, 1)[0])
	if r.Ok || r.Step == nil || *r.Step != gen.Account || r.Error == nil || *r.Error != "useradd failed: exit status 9" {
		t.Errorf("result = %+v", r)
	}
	want := []string{"account started", "account retrying", "account retrying", "account failed"}
	if got := b.wire.steps(); !slices.Equal(got, want) {
		t.Errorf("steps = %q", got)
	}
	var m gen.AgentStepMessage
	_ = json.Unmarshal([]byte(b.wire.of(tunnel.MessageStep)[1]), &m)
	if *m.Detail != "attempt 1 of 3 failed: useradd failed: exit status 9\nuseradd: busy\n" {
		t.Errorf("retrying = %q", *m.Detail)
	}
	b.mu.Lock()
	if !slices.Equal(b.waits, []time.Duration{10 * time.Second, 20 * time.Second}) {
		t.Errorf("waits = %v", b.waits)
	}
	b.mu.Unlock()

	// A new run starts over, and a step that passes on a later attempt
	// succeeds.
	b.m.Fail("useradd", nil, "")
	b.m.Fail("groupadd", errors.New("exit status 1"), "")
	tries := 0
	b.steps.sys = HostSystem{Root: b.m.Root, Command: func(ctx context.Context, out io.Writer, name string, args ...string) error {
		if strings.HasSuffix(name, "groupadd") {
			tries++
			if tries == 1 {
				return errors.New("locked")
			}
			return nil
		}
		return b.m.Run(ctx, out, name, args...)
	}}
	b.plan(t.Context(), testPlan("r2", gen.Account))
	res := b.wire.waitFor(t, tunnel.MessageBootstrap, 2)
	if r := result(t, res[1]); !r.Ok || r.Run != "r2" {
		t.Errorf("r2 = %s", res[1])
	}
}

func TestBooterUnknownStepAndOneAttempt(t *testing.T) {
	t.Parallel()
	b := newBooter(t)
	p := testPlan("r1", "later")
	p.Attempts = 0
	b.plan(t.Context(), p)
	r := result(t, b.wire.waitFor(t, tunnel.MessageBootstrap, 1)[0])
	if r.Ok || *r.Error != `the agent doesn't know the step "later"` {
		t.Errorf("result = %+v", r)
	}
}

func TestBooterStops(t *testing.T) {
	t.Parallel()
	b := newBooter(t)
	started := make(chan struct{})
	b.steps.sys = HostSystem{Root: b.m.Root, Command: func(ctx context.Context, _ io.Writer, _ string, _ ...string) error {
		close(started)
		<-ctx.Done()
		return ctx.Err()
	}}
	b.plan(t.Context(), testPlan("r1", gen.SetupScript))
	<-started
	// The server wants no run now: the one under way stops, and sends no
	// end.
	b.plan(t.Context(), gen.AgentBootstrap{})
	if got := b.wire.of(tunnel.MessageBootstrap); len(got) != 0 {
		t.Errorf("a stopped run sent %q", got)
	}
	if got := b.wire.steps(); !slices.Equal(got, []string{"setup_script started"}) {
		t.Errorf("steps = %q", got)
	}
}

func TestBooterRunEndsWithTheAgent(t *testing.T) {
	t.Parallel()
	b := newBooter(t)
	started := make(chan struct{})
	b.steps.sys = HostSystem{Root: b.m.Root, Command: func(ctx context.Context, _ io.Writer, _ string, _ ...string) error {
		close(started)
		<-ctx.Done()
		return ctx.Err()
	}}
	ctx, cancel := context.WithCancel(t.Context())
	b.plan(ctx, testPlan("r1", gen.SetupScript))
	<-started
	cancel()
	b.stop()
	if got := b.wire.of(tunnel.MessageBootstrap); len(got) != 0 {
		t.Errorf("a canceled run sent %q", got)
	}
}

// TestBooterCapsTheWait: the wait between a step's attempts is at most
// maxStepWait, however long the plan's.
func TestBooterCapsTheWait(t *testing.T) {
	t.Parallel()
	for i, c := range []struct {
		backoff int
		want    []time.Duration
	}{
		{int(maxStepWait/time.Second)/2 + 1, []time.Duration{maxStepWait/2 + time.Second, maxStepWait, maxStepWait}},
		{int(2 * maxStepWait / time.Second), []time.Duration{maxStepWait, maxStepWait, maxStepWait}},
	} {
		b := newBooter(t)
		b.m.Fail("useradd", errors.New("exit status 9"), "")
		p := testPlan("r", gen.Account)
		p.Attempts, p.BackoffSeconds = 4, c.backoff
		b.plan(t.Context(), p)
		b.wire.waitFor(t, tunnel.MessageBootstrap, 1)
		b.mu.Lock()
		if !slices.Equal(b.waits, c.want) {
			t.Errorf("%d: waits = %v, want %v", i, b.waits, c.want)
		}
		b.mu.Unlock()
	}
}

func TestFit(t *testing.T) {
	t.Parallel()
	build := func(s string) any { return gen.AgentStepMessage{Detail: &s} }
	// The output's end is kept, after the error's start.
	text := strings.Repeat("\x01", 10000) + "end"
	b := fit(1000, "useradd failed", text, build)
	var m gen.AgentStepMessage
	if len(b) > 1000 || json.Unmarshal(b, &m) != nil || !strings.HasSuffix(*m.Detail, "end") ||
		!strings.HasPrefix(*m.Detail, "useradd failed\n") {
		t.Errorf("fit = %d bytes", len(b))
	}
	// With the output gone, the error keeps its start.
	b = fit(100, "start"+strings.Repeat("\x01", 1000), "", build)
	if len(b) > 100 || json.Unmarshal(b, &m) != nil || !strings.HasPrefix(*m.Detail, "start") {
		t.Errorf("fit = %s", b)
	}
	// Text that can't be made short enough is dropped.
	if b := fit(10, "abc", "def", build); !strings.Contains(string(b), `"detail":""`) {
		t.Errorf("fit = %s", b)
	}
	if keepEnd("abcdef", 3) != "def" || keepEnd("ab", 3) != "ab" || keepEnd("aé", 1) != "" {
		t.Error("keepEnd")
	}
	if keepStart("abcdef", 3) != "abc" || keepStart("ab", 3) != "ab" || keepStart("éa", 1) != "" {
		t.Error("keepStart")
	}
}

func TestSenderWithoutTunnel(t *testing.T) {
	t.Parallel()
	if (&sender{}).sendRaw("x", []byte("{}")) {
		t.Error("sent without a tunnel")
	}
}

// TestAgentBootstrapsOverTheTunnel runs a real agent against the
// listener: it reads its plan, retrying a failure, bootstraps the fake
// machine and sends heartbeats each interval.
func TestAgentBootstrapsOverTheTunnel(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	e.newToken(t)
	m := agenttest.New(t)
	m.Write("/proc/stat", "cpu 1 0 1 8 0 0 0 0 0 0\n")
	e.setPlan(http.StatusInternalServerError, `{"error":{"code":"internal","message":"x"}}`)
	a := e.newAgentOn(t, t.TempDir(), HostSystem{Root: m.Root, Command: m.Run, Kill: m.Kill})
	run(t, a)
	e.tunnelSerial(t, "")
	eventually(t, "a failed plan", func() bool { return strings.Contains(e.agentLg.String(), "reading the plan failed") })
	p := testPlan("r1", gen.Sshd, gen.Account)
	p.Heartbeat = gen.AgentHeartbeatPlan{IntervalSeconds: 30, Signals: []gen.AgentHeartbeatPlanSignals{
		gen.AgentHeartbeatPlanSignalsAgentLoad}, WindowSeconds: 60}
	b, _ := json.Marshal(p)
	e.setPlan(http.StatusOK, string(b))
	e.advanceUntil(t, "the bootstrap", time.Second, func() bool { return len(e.sent(tunnel.MessageBootstrap)) == 1 })
	if r := result(t, e.sent(tunnel.MessageBootstrap)[0]); !r.Ok {
		t.Errorf("result = %+v", r)
	}
	if got := m.Read(PrincipalsDir + "/ada"); got != "tidepool:vm1:ada\n" {
		t.Errorf("principals = %q", got)
	}
	n := len(e.sent(tunnel.MessageHeartbeat))
	if n == 0 {
		t.Fatal("no heartbeat")
	}
	e.advanceUntil(t, "another heartbeat", 10*time.Second, func() bool { return len(e.sent(tunnel.MessageHeartbeat)) > n })
}

// TestBooterCapsTheAttempts: a plan's attempts are at most
// maxStepAttempts.
func TestBooterCapsTheAttempts(t *testing.T) {
	t.Parallel()
	b := newBooter(t)
	b.m.Fail("useradd", errors.New("exit status 9"), "")
	p := testPlan("r", gen.Account)
	p.Attempts, p.BackoffSeconds = 100, 1
	b.plan(t.Context(), p)
	b.wire.waitFor(t, tunnel.MessageBootstrap, 1)
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.waits) != maxStepAttempts-1 {
		t.Errorf("%d waits, want %d", len(b.waits), maxStepAttempts-1)
	}
}

// TestAgentRunsAClaimedPlan: a pool server's agent bootstraps without
// the account; once a create claims the server, the control server's
// refresh makes it read the plan, whose new run makes the owner's
// account (§7.5).
func TestAgentRunsAClaimedPlan(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	e.newToken(t)
	m := agenttest.New(t)
	b, _ := json.Marshal(testPlan("r1", gen.Sshd))
	e.setPlan(http.StatusOK, string(b))
	a := e.newAgentOn(t, t.TempDir(), HostSystem{Root: m.Root, Command: m.Run, Kill: m.Kill})
	run(t, a)
	e.tunnelSerial(t, "")
	e.advanceUntil(t, "the pool bootstrap", time.Second, func() bool { return len(e.sent(tunnel.MessageBootstrap)) == 1 })
	if got := m.Read(PrincipalsDir + "/ada"); got != "" {
		t.Fatalf("a pool server has principals %q", got)
	}
	b, _ = json.Marshal(testPlan("r2", gen.Sshd, gen.Account))
	e.setPlan(http.StatusOK, string(b))
	tunnel.RefreshAll(t.Context(), e.hub, e.clock, slog.Default())
	eventually(t, "the claim's bootstrap", func() bool { return len(e.sent(tunnel.MessageBootstrap)) == 2 })
	if r := result(t, e.sent(tunnel.MessageBootstrap)[1]); !r.Ok || r.Run != "r2" {
		t.Errorf("result = %+v", r)
	}
	if got := m.Read(PrincipalsDir + "/ada"); got != "tidepool:vm1:ada\n" {
		t.Errorf("principals = %q", got)
	}
}

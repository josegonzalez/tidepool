package tunnel

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/agentlimit"
	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/logtest"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/store/storetest"
)

// TestReconnectLoopRefused opens tunnels of one agent in a loop, each
// replacing the one before: past the burst, they are refused before the
// hello, with the wait until the next, and a new certificate of the
// agent doesn't start the limit over.
func TestReconnectLoopRefused(t *testing.T) {
	t.Parallel()
	clk := clock.NewFake(time.Now())
	e := newTEnvWith(t, RegistryOptions{Clock: clk})
	for i := range openBurst {
		e.dial(t, "vm1", int64(10+i))
		e.waitOpened(t)
	}
	_, err := e.tryDial(t, "vm1", 20)
	var se *StatusError
	if !errors.As(err, &se) || se.Status != http.StatusTooManyRequests || se.Code != "tunnel_rate_limited" ||
		se.RetryAfter != openEvery {
		t.Fatalf("a tunnel past the burst = %v", err)
	}
	if !strings.Contains(err.Error(), "The agent opens tunnels faster than it may") {
		t.Errorf("error = %q", err)
	}
	if n := strings.Count(e.logs.String(), "the agent said hello"); n != openBurst {
		t.Errorf("%d hellos read", n)
	}
	// Another agent has its own limit.
	e.dial(t, "vm2", 30)
	e.waitOpened(t)
	// Each openEvery gives one more.
	clk.Advance(openEvery / 2)
	if _, err := e.tryDial(t, "vm1", 21); !errors.As(err, &se) || se.RetryAfter != openEvery/2 {
		t.Errorf("a tunnel half way = %v", err)
	}
	clk.Advance(openEvery / 2)
	e.dial(t, "vm1", 22)
	if got := e.waitOpened(t); got != "vm1" {
		t.Errorf("opened %s", got)
	}
}

// TestMessageBudgetCarriesAcrossTunnels spends most of an agent's
// control messages on one tunnel and reconnects: the new tunnel doesn't
// get a new budget, so the next message past it closes the tunnel.
func TestMessageBudgetCarriesAcrossTunnels(t *testing.T) {
	t.Parallel()
	clk := clock.NewFake(time.Now())
	e := newTEnvWith(t, RegistryOptions{Clock: clk, MessageBurst: 3})
	c := e.dial(t, "vm1", 10)
	first := e.waitTunnel(t, "vm1")
	if err := c.Send("note", json.RawMessage(`1`)); err != nil {
		t.Fatal(err)
	}
	<-e.messages
	// The hello and the note took 2 of 3; the new tunnel's hello takes
	// the third.
	c2 := e.dial(t, "vm1", 10)
	waitDone(t, first.Done(), "the first tunnel")
	second := e.waitTunnel(t, "vm1")
	// The control server closes the tunnel as it reads this message, which
	// may be before Send returns: Send then says the stream is closed.
	_ = c2.Send("note", json.RawMessage(`2`))
	waitDone(t, second.Done(), "the second tunnel")
	eventually(t, func() bool {
		return strings.Contains(e.logs.String(), "the agent sent control messages faster than it may")
	})
	// Two seconds later two more are allowed: the hello and a note.
	clk.Advance(2 * messageEvery)
	c3 := e.dial(t, "vm1", 10)
	third := e.waitTunnel(t, "vm1")
	if err := c3.Send("note", json.RawMessage(`3`)); err != nil {
		t.Fatal(err)
	}
	if got := <-e.messages; got != "vm1 3" {
		t.Errorf("message %q", got)
	}
	if _, ok := e.hub.Get(third.Agent); !ok {
		t.Error("the tunnel closed with a refilled budget")
	}
}

// TestTunnelAuditsHeld lets the agent's tunnels write one audit each
// auditEvery. Audits past it are held, even a replace whose address a
// later tunnel comes from again, and later tunnels record them oldest
// first as the budget allows, each counting those still held.
func TestTunnelAuditsHeld(t *testing.T) {
	t.Parallel()
	start := time.Now().Truncate(time.Second)
	clk := clock.NewFake(start)
	e := newTEnvWith(t, RegistryOptions{Clock: clk, AuditBurst: 1})
	e.mu.Lock()
	e.ips = []string{"192.0.2.1", "198.51.100.2", "198.51.100.3", "198.51.100.3", "198.51.100.3", "198.51.100.3"}
	e.issued = "192.0.2.1"
	e.mu.Unlock()
	opens := 0
	open := func() {
		t.Helper()
		opens++
		e.dial(t, "vm1", 10)
		eventually(t, func() bool { return strings.Count(e.logs.String(), `"tunnel: open"`) >= opens })
	}
	open()
	// From .2: the replace takes the budget, the address change is held.
	open()
	// From .3: both are held.
	open()
	if got := e.audited(t); len(got) != 1 || !strings.HasPrefix(got[0], `agent_tunnel.replace {"agent":"vm:vm1","client_ip":"198.51.100.2"`) {
		t.Fatalf("audits = %v", got)
	}
	if n := e.hub.held.count(pki.Identity{Kind: pki.KindVM, ID: "vm1"}); n != 3 {
		t.Errorf("%d held", n)
	}
	want := []string{
		`agent_tunnel.address_change {"agent":"vm:vm1","client_ip":"198.51.100.2","issued_ip":"192.0.2.1","suppressed":2}`,
		`agent_tunnel.replace {"agent":"vm:vm1","client_ip":"198.51.100.3","previous_ip":"198.51.100.2","replaces":"10","suppressed":1}`,
		`agent_tunnel.address_change {"agent":"vm:vm1","client_ip":"198.51.100.3","issued_ip":"192.0.2.1"}`,
	}
	// Each later tunnel from .3, the pair already seen, records one.
	for i, w := range want {
		clk.Advance(auditEvery)
		open()
		got := e.audited(t)
		if len(got) != i+2 || got[i+1] != w {
			t.Fatalf("audits = %v, want %s", got, w)
		}
	}
	if !strings.Contains(e.logs.String(), "holding one for a later tunnel") {
		t.Error("the held audits aren't logged")
	}
	// Each held audit is recorded at the time it happened, on the hub's
	// clock, before the first one, which the recorder's clock dated.
	var early int
	if err := e.st.ReadDB().QueryRowContext(t.Context(),
		`SELECT count(*) FROM audit_events WHERE at < (SELECT at FROM audit_events ORDER BY id LIMIT 1)`).Scan(&early); err != nil {
		t.Fatal(err)
	}
	if early != len(want) {
		t.Errorf("%d held audits dated when they happened", early)
	}
}

// TestUpgradeFailureAuditHeld reports failed upgrades past the agent's
// audit budget: one is held for a later tunnel, and one that can't be
// held is forgotten, so it is audited again when reported again.
func TestUpgradeFailureAuditHeld(t *testing.T) {
	t.Parallel()
	clk := clock.NewFake(time.Now())
	st := storetest.New(t)
	logs := &logtest.Buffer{}
	log := slog.New(slog.NewJSONHandler(logs, nil))
	rec := audit.New(audit.Options{Store: st, Logger: log})
	o := HandlerOptions{Hub: NewTunnelHub(RegistryOptions{Clock: clk, AuditBurst: 1}), Recorder: rec}
	vm := pki.Identity{Kind: pki.KindVM, ID: "vm1"}
	say := func(msg string) {
		o.helloSaid(t.Context(), vm, "ab", Hello{UpgradeTarget: "2", UpgradeError: msg}, log)
	}
	o.Hub.held = newHeldAudits(1, 1)
	say("first")
	say("second")
	say("third")
	if o.Hub.newFailure("ab", "2", "second") {
		t.Error("the held failure is forgotten")
	}
	if !o.Hub.newFailure("ab", "2", "third") {
		t.Error("the failure that couldn't be held is remembered")
	}
	if !strings.Contains(logs.String(), "as many are held; not recording one") {
		t.Error("the failure that couldn't be held isn't logged")
	}
	clk.Advance(auditEvery)
	o.recordHeld(t.Context(), vm, log)
	if n := o.Hub.held.count(vm); n != 0 {
		t.Errorf("%d still held", n)
	}
	// Without a recorder nothing is recorded.
	HandlerOptions{Hub: o.Hub}.recordHeld(t.Context(), vm, log)
}

// TestHeldAuditsBounded holds each audit once, at most each per agent
// and all in all.
func TestHeldAuditsBounded(t *testing.T) {
	t.Parallel()
	p := newHeldAudits(2, 3)
	vm := func(id string) pki.Identity { return pki.Identity{Kind: pki.KindVM, ID: id} }
	a := func(k string) heldAudit { return heldAudit{key: [3]string{k}} }
	for _, k := range []string{"x", "x", "y"} {
		if !p.hold(vm("a"), a(k)) {
			t.Errorf("%s isn't held", k)
		}
	}
	if p.hold(vm("a"), a("z")) {
		t.Error("an agent holds more than each")
	}
	if !p.hold(vm("b"), a("x")) || p.hold(vm("c"), a("x")) {
		t.Error("the hub holds more than all")
	}
	if p.count(vm("a")) != 2 {
		t.Errorf("a holds %d", p.count(vm("a")))
	}
	yes := func() bool { return true }
	if _, _, ok := p.next(vm("a"), func() bool { return false }); ok {
		t.Error("next without budget took one")
	}
	if h, rest, ok := p.next(vm("a"), yes); !ok || h.key[0] != "x" || rest != 1 {
		t.Errorf("next = %v %d %v", h, rest, ok)
	}
	p.next(vm("a"), yes)
	if _, rest, ok := p.next(vm("a"), yes); ok || rest != 0 {
		t.Error("next took from none")
	}
	if !p.hold(vm("c"), a("x")) {
		t.Error("a taken audit's room isn't given back")
	}
}

// TestRetryAfterBounded reads a refusal's Retry-After: whole seconds,
// at most MaxRetryAfter, and none for one that isn't a positive number.
func TestRetryAfterBounded(t *testing.T) {
	t.Parallel()
	for v, want := range map[string]time.Duration{"7": 7 * time.Second, "99999": MaxRetryAfter, "0": 0, "soon": 0, "": 0} {
		var se *StatusError
		err := statusError(&http.Response{StatusCode: http.StatusTooManyRequests, Header: http.Header{"Retry-After": {v}}})
		if !errors.As(err, &se) || se.RetryAfter != want {
			t.Errorf("Retry-After %q = %v, want %s", v, err, want)
		}
	}
}

// TestHealthyBackoffWithinOpenLimit opens a tunnel at each of the
// agent's reconnects when each tunnel closes at once and each wait is
// as short as its jitter allows (§7.6.2: from 1 second, doubling to 1
// minute, jittered to between half and all): none is refused. The
// agent's own test, TestHealthyReconnectsNotRefused, does it end to end.
func TestHealthyBackoffWithinOpenLimit(t *testing.T) {
	t.Parallel()
	now := time.Unix(0, 0)
	l := agentlimit.New(openBurst, openEvery, maxLimited)
	vm := pki.Identity{Kind: pki.KindVM, ID: "vm1"}
	d := time.Second
	for i := range 50 {
		if ok, _ := l.Take(vm, now); !ok {
			t.Fatalf("open %d, at %s, refused", i+1, now.Sub(time.Unix(0, 0)))
		}
		now = now.Add(d / 2)
		d = min(2*d, time.Minute)
	}
}

// TestMessageBurstFitsARun: an agent that does nothing wrong never
// sends more control messages at once than it may. The most it sends
// with no time between them is the largest plan's run, a dotfiles run
// its owner asks for as the run ends, and the first steps of the run of
// a start right after that. A new bootstrap step or message that no
// longer fits fails here, and not as a tunnel closed in the middle of a
// run.
func TestMessageBurstFitsARun(t *testing.T) {
	t.Parallel()
	spec, err := os.ReadFile("../../api/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?s)\n    BootstrapStep:\n.*?\n      enum: \[([a-z_, ]+)\]\n      x-enum-varnames: \[Mounts,`).FindSubmatch(spec)
	if m == nil {
		t.Fatal("the API description has no BootstrapStep enum")
	}
	steps := strings.Split(string(m[1]), ", ")
	if !strings.Contains(string(m[1]), "network_mount") || !strings.Contains(string(m[1]), "sync_restore") {
		t.Fatalf("steps = %q", steps)
	}
	// A home is a network home or a sync home, so a plan has one of
	// network_mount and sync_restore.
	largest := len(steps) - 1
	const (
		// Each step reports that it started and how it ended.
		perStep = 2
		// A tunnel's hello and first heartbeat, and a run's host keys
		// and result.
		hello, heartbeat, hostKeys, result = 1, 1, 1, 1
		// A dotfiles run: a line for the clone, the install and the
		// setup script, and its end.
		dotfilesRun = 4
		// What comes beside a run: a step's line for a retry, the
		// report of a network home mounted again as the tunnel opens,
		// the next heartbeat, and host keys reported again.
		retrying, home, beat, keysAgain = 1, 1, 1, 1
	)
	run := hello + heartbeat + largest*perStep + hostKeys + result
	// The start's run on a new tunnel: its hello, its first step, and
	// the second step's start.
	next := hello + perStep + 1
	beside := retrying + home + beat + keysAgain
	if total := run + dotfilesRun + next + beside; total > messageBurst {
		t.Errorf("a run of %d steps (%d messages), a dotfiles run (%d), the next run's start (%d) and what comes beside them (%d) are %d messages at once, over the %d an agent may send",
			largest, run, dotfilesRun, next, beside, total, messageBurst)
	}
}

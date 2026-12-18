package tunnel

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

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
		<-e.opened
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
	<-e.opened
	// Each openEvery gives one more.
	clk.Advance(openEvery / 2)
	if _, err := e.tryDial(t, "vm1", 21); !errors.As(err, &se) || se.RetryAfter != openEvery/2 {
		t.Errorf("a tunnel half way = %v", err)
	}
	clk.Advance(openEvery / 2)
	e.dial(t, "vm1", 22)
	if got := <-e.opened; got != "vm1" {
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
	if err := c2.Send("note", json.RawMessage(`2`)); err != nil {
		t.Fatal(err)
	}
	waitDone(t, second.Done(), "the second tunnel")
	eventually(t, func() bool {
		return strings.Contains(e.logs.String(), "the agent sent control messages faster than it may")
	})
	// A second later one more is allowed.
	clk.Advance(messageEvery)
	c3 := e.dial(t, "vm1", 10)
	e.waitTunnel(t, "vm1")
	select {
	case <-c3.Done():
		t.Error("the tunnel closed with a refilled budget")
	case <-time.After(50 * time.Millisecond):
	}
}

// TestTunnelAuditsBudgeted lets the agent's tunnels write one audit
// each auditEvery: a tunnel that would write two writes one, and the
// other, not marked as seen, is written by a later tunnel with the
// count of those left out.
func TestTunnelAuditsBudgeted(t *testing.T) {
	t.Parallel()
	clk := clock.NewFake(time.Now())
	e := newTEnvWith(t, RegistryOptions{Clock: clk, AuditBurst: 1})
	e.mu.Lock()
	e.ips = []string{"192.0.2.1", "198.51.100.2", "198.51.100.2"}
	e.issued = "192.0.2.1"
	e.mu.Unlock()
	opened := func(n int) {
		eventually(t, func() bool { return strings.Count(e.logs.String(), `"tunnel: open"`) >= n })
	}
	e.dial(t, "vm1", 10)
	opened(1)
	e.dial(t, "vm1", 10)
	opened(2)
	got := e.audited(t)
	if len(got) != 1 || !strings.HasPrefix(got[0], "agent_tunnel.replace ") {
		t.Fatalf("audits = %v", got)
	}
	if !strings.Contains(e.logs.String(), "as many audits as they may") {
		t.Error("the audit left out isn't logged")
	}
	clk.Advance(auditEvery)
	e.dial(t, "vm1", 10)
	opened(3)
	got = e.audited(t)
	if len(got) != 2 || got[1] != `agent_tunnel.address_change {"agent":"vm:vm1","client_ip":"198.51.100.2","issued_ip":"192.0.2.1","suppressed":1}` {
		t.Errorf("audits = %v", got)
	}
}

// TestUpgradeFailureAuditBudgeted reports failed upgrades past the
// agent's audit budget: the one left out is forgotten, so it is audited
// once there is budget again.
func TestUpgradeFailureAuditBudgeted(t *testing.T) {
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
	say("first")
	say("second")
	if !o.Hub.newFailure("ab", "2", "second") {
		t.Error("the failure left out is remembered")
	}
	o.Hub.forgetFailure("ab", "2", "second")
	clk.Advance(auditEvery)
	say("second")
	rec.Flush()
	var n int
	if err := st.ReadDB().QueryRowContext(t.Context(), `SELECT count(*) FROM audit_events WHERE action = 'agent.upgrade_failed'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Errorf("%d failures audited", n)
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
	l := newAgentLimits(openBurst, openEvery, maxLimited)
	vm := pki.Identity{Kind: pki.KindVM, ID: "vm1"}
	d := time.Second
	for i := range 50 {
		if ok, _, _ := l.take(vm, now); !ok {
			t.Fatalf("open %d, at %s, refused", i+1, now.Sub(time.Unix(0, 0)))
		}
		now = now.Add(d / 2)
		d = min(2*d, time.Minute)
	}
}

// TestAgentLimitsBounded fills a limit past its agents: the one closest
// to refilled makes room, and agents whose budget has refilled are
// dropped as idle.
func TestAgentLimitsBounded(t *testing.T) {
	t.Parallel()
	now := time.Unix(0, 0)
	l := newAgentLimits(1, time.Second, 3)
	vm := func(id string) pki.Identity { return pki.Identity{Kind: pki.KindVM, ID: id} }
	for i, id := range []string{"a", "b", "c"} {
		l.take(vm(id), now.Add(time.Duration(i)*100*time.Millisecond))
	}
	now = now.Add(300 * time.Millisecond)
	l.take(vm("d"), now)
	if l.len() != 3 {
		t.Fatalf("%d agents held", l.len())
	}
	if _, ok := l.m[vm("a")]; ok {
		t.Error("the agent closest to refilled wasn't the one dropped")
	}
	// b is still empty and refused; a refilled agent is dropped at the
	// next prune, but one refused is kept, for its count of refusals,
	// for skippedFor.
	if ok, wait, _ := l.take(vm("b"), now); ok || wait != time.Second {
		t.Errorf("b = %v, %s", ok, wait)
	}
	now = now.Add(limitPruneTick)
	l.take(vm("e"), now)
	if _, ok := l.m[vm("b")]; !ok || l.len() != 2 {
		t.Errorf("held after they refilled: %v", l.m)
	}
	now = now.Add(skippedFor)
	l.take(vm("f"), now)
	if l.len() != 1 {
		t.Errorf("%d agents held a day later", l.len())
	}
	// A full map with refilled agents drops those rather than another.
	l = newAgentLimits(1, time.Second, 2)
	l.take(vm("a"), now)
	l.take(vm("b"), now.Add(2*time.Second))
	l.take(vm("c"), now.Add(2*time.Second))
	if _, ok := l.m[vm("b")]; !ok || l.len() != 2 {
		t.Errorf("held %v", l.m)
	}
	// A refused agent's count of refusals is returned with its next token.
	l = newAgentLimits(1, time.Second, 2)
	l.take(vm("a"), now)
	l.take(vm("a"), now)
	l.take(vm("a"), now)
	if ok, _, skipped := l.take(vm("a"), now.Add(time.Second)); !ok || skipped != 2 {
		t.Errorf("take = %v, %d skipped", ok, skipped)
	}
}

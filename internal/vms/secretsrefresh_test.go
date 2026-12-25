package vms_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/vms"
)

// secretsLines are the server's secrets step lines, as status: detail.
func (e *env) secretsLines(id string) []string {
	e.t.Helper()
	evs, err := e.svc.Events(e.t.Context(), id)
	if err != nil {
		e.t.Fatal(err)
	}
	var out []string
	for _, ev := range evs {
		if ev.Kind == vms.EventStep && ev.Step == vms.StepSecrets {
			out = append(out, ev.Status+": "+ev.Detail)
		}
	}
	return out
}

// TestRefreshSecrets: a refresh of a running server's secrets is
// audited and in the log before the agent is asked, runs one at a time
// on a server, ends with the agent's report, and is capped per owner.
func TestRefreshSecrets(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.running()
	before := len(e.secretsLines(v.ID))
	lines := func() []string { return e.secretsLines(v.ID)[before:] }
	running := func() int {
		return e.count(`SELECT count(*) FROM vms WHERE id = ? AND secrets_refresh_at IS NOT NULL`, v.ID)
	}
	var cur int64
	report := func(status, detail string) {
		t.Helper()
		if err := e.svc.ReportSecrets(t.Context(), v.ID, vms.SecretsReport{Run: cur, Status: status, Detail: detail}); err != nil {
			t.Fatal(err)
		}
	}
	start := func() {
		t.Helper()
		run, err := e.svc.RefreshSecrets(e.ctx, v.ID)
		if err != nil {
			t.Fatal(err)
		}
		cur = run.EventID
	}
	const asked = "started: the owner asked to fetch the server's secrets again"
	// A report without a refresh under way is dropped.
	report(vms.StatusSucceeded, "nobody asked")
	if got := lines(); len(got) != 0 {
		t.Fatalf("lines before a refresh = %q", got)
	}
	// Without a tunnel the agent can't be asked: the log says so, and
	// the server is free for another.
	if _, err := e.svc.RefreshSecrets(e.ctx, v.ID); !errors.Is(err, vms.ErrNoSecretsRefresh) || !strings.Contains(err.Error(), "no tunnel") {
		t.Errorf("no tunnel = %v", err)
	}
	if got := lines(); !slices.Equal(got, []string{asked, "failed: the server's agent couldn't be asked: vmstest: no tunnel"}) || running() != 0 {
		t.Fatalf("lines without a tunnel = %q, running %d", got, running())
	}
	before += 2
	// The agent is asked once the request is audited and in the log,
	// with the refresh's id: its line's.
	agent := &dotAgent{answer: vms.DotfilesStarted}
	agent.on = func(id string, run int64) {
		evs, _ := e.svc.Events(t.Context(), v.ID)
		if details, _ := e.lastAudit(v.ID, "secrets.refresh"); id != v.ID || details["status"] != "requested" || len(lines()) != 1 ||
			evs[len(evs)-1].ID != run {
			t.Errorf("asked for %s, run %d, with audit %v and lines %q", id, run, details, lines())
		}
	}
	e.SecretsRefresh = agent.run
	start()
	if len(agent.asked) != 1 || agent.asked[0] != cur || running() != 1 || agent.probes != 0 ||
		e.count(`SELECT secrets_refresh_id FROM vms WHERE id = ?`, v.ID) != int(cur) {
		t.Fatalf("run %d, asked %v, running %d", cur, agent.asked, running())
	}
	agent.on = nil
	// One at a time on a server: the agent says it still has it.
	agent.busy = true
	if _, err := e.svc.RefreshSecrets(e.ctx, v.ID); !errors.Is(err, vms.ErrSecretsRefreshing) || len(agent.asked) != 1 || agent.probes != 1 {
		t.Errorf("a second refresh = %v, asked %v, probes %d", err, agent.asked, agent.probes)
	}
	// An agent that can't be asked leaves the refresh under way too.
	agent.busy, agent.probeErr = false, errors.New("no tunnel")
	if _, err := e.svc.RefreshSecrets(e.ctx, v.ID); !errors.Is(err, vms.ErrSecretsRefreshing) || running() != 1 {
		t.Errorf("a second refresh with no agent to ask = %v", err)
	}
	agent.probeErr = nil
	// The agent's report ends it, made printable. A report of another
	// refresh is dropped, and a status that isn't an end is refused.
	if err := e.svc.ReportSecrets(t.Context(), v.ID, vms.SecretsReport{Run: cur - 1, Status: vms.StatusFailed, Detail: "an earlier one's"}); err != nil {
		t.Fatal(err)
	}
	for _, status := range []string{vms.StatusStarted, vms.StatusRetrying} {
		if err := e.svc.ReportSecrets(t.Context(), v.ID, vms.SecretsReport{Run: cur, Status: status}); !errors.Is(err, vms.ErrBadReport) {
			t.Errorf("a %s report = %v", status, err)
		}
	}
	report(vms.StatusSucceeded, "fetched 1 secrets: 1 environment variables, 0 files written\ntoken (store vault)\x07")
	if got := lines(); !slices.Equal(got, []string{asked, "succeeded: fetched 1 secrets: 1 environment variables, 0 files written\ntoken (store vault)"}) ||
		running() != 0 {
		t.Fatalf("lines = %q, running %d", got, running())
	}
	report(vms.StatusFailed, "late")
	if len(lines()) != 2 {
		t.Error("a report after the refresh's end was written")
	}
	if err := e.svc.ReportSecrets(t.Context(), "nope", vms.SecretsReport{Status: vms.StatusFailed}); err != nil {
		t.Errorf("a report for no server = %v", err)
	}
	before += 2

	// An agent with a fetch under way of its own takes no other.
	agent.answer = vms.DotfilesTaken
	if _, err := e.svc.RefreshSecrets(e.ctx, v.ID); !errors.Is(err, vms.ErrSecretsRefreshing) {
		t.Errorf("a busy agent = %v", err)
	}
	if got := lines(); len(got) != 2 || got[1] != "failed: the server's agent has a secrets refresh under way" || running() != 0 {
		t.Errorf("lines with a busy agent = %q", got)
	}
	before += 2
	agent.answer = vms.DotfilesStarted

	// A refresh whose agent says it has none, as one that started
	// again, ended without its report.
	e.clock.Advance(time.Minute)
	start()
	lost := cur
	start()
	if got := lines(); !slices.Equal(got, []string{asked,
		"failed: the refresh ended without a report, as when the server's agent started again", asked}) || running() != 1 || cur == lost {
		t.Fatalf("lines after a lost refresh = %q, running %d", got, running())
	}
	if err := e.svc.ReportSecrets(t.Context(), v.ID, vms.SecretsReport{Run: lost, Status: vms.StatusSucceeded}); err != nil || running() != 1 {
		t.Errorf("the lost refresh's report = %v, running %d", err, running())
	}
	report(vms.StatusSucceeded, "the server has no secret refs")
	before += 4

	// One the agent says ended, whose report is still on its way, ended
	// as the agent says, and never as failed. An older one's end, or one
	// that says nothing of how, isn't its.
	for _, x := range []struct {
		off    int64
		status string
		want   string
	}{{0, vms.StatusSucceeded, "succeeded: it succeeded, as the server's agent says; its report didn't arrive"},
		{0, vms.StatusFailed, "failed: it failed, as the server's agent says; its report didn't arrive"},
		{0, "odd", "failed: the refresh ended without a report, as when the server's agent started again"},
		{-1, vms.StatusSucceeded, "failed: the refresh ended without a report, as when the server's agent started again"}} {
		e.clock.Advance(time.Minute)
		start()
		agent.ended, agent.status = cur+x.off, x.status
		start()
		if got := lines(); !slices.Equal(got, []string{asked, x.want, asked}) {
			t.Errorf("lines after a refresh the agent says ended (%+v) = %q", x, got)
		}
		report(vms.StatusSucceeded, "the server has no secret refs")
		before += 4
	}
	agent.ended, agent.status = 0, ""

	// What the agent says is made safe before it is shown or stored.
	e.clock.Advance(time.Minute)
	agent.err = errors.New("no \x1b[31mway\nin")
	if _, err := e.svc.RefreshSecrets(e.ctx, v.ID); !errors.Is(err, vms.ErrNoSecretsRefresh) || !strings.HasSuffix(err.Error(), ": no [31mway in") {
		t.Errorf("an agent's odd reason = %q", err)
	}
	if got := lines(); len(got) != 2 || got[1] != "failed: the server's agent couldn't be asked: no [31mway in" {
		t.Errorf("lines with an odd reason = %q", got)
	}
	before += 2
	agent.err = nil

	// An answer that was lost leaves the refresh under way: the agent
	// may have started it, and its report is taken.
	agent.err = fmt.Errorf("%w: the stream closed", vms.ErrSecretsUnanswered)
	start()
	agent.err = nil
	if got := lines(); len(got) != 1 || running() != 1 {
		t.Fatalf("lines after a lost answer = %q, running %d", got, running())
	}
	report(vms.StatusFailed, "the secret token (store vault): HTTP 403")
	if got := lines(); len(got) != 2 || running() != 0 {
		t.Errorf("lines after the report of a refresh whose answer was lost = %q", got)
	}

	// A refresh whose end never came is over once the agent's limit
	// and a margin passed, whatever the agent says.
	e.clock.Advance(time.Minute)
	start()
	agent.busy = true
	e.clock.Advance(4*time.Minute - time.Second)
	if _, err := e.svc.RefreshSecrets(e.ctx, v.ID); !errors.Is(err, vms.ErrSecretsRefreshing) {
		t.Errorf("a refresh before the last one is stale = %v", err)
	}
	e.clock.Advance(time.Second)
	probes := agent.probes
	start()
	if agent.probes != probes {
		t.Error("the agent was asked about a stale refresh")
	}
	agent.busy = false
	report(vms.StatusSucceeded, "done")

	// An owner asks for at most MaxSecretsRefreshes in a minute, apart
	// from their dotfiles runs.
	e.clock.Advance(time.Minute)
	for range vms.MaxSecretsRefreshes {
		start()
		report(vms.StatusSucceeded, "done")
	}
	if _, err := e.svc.RefreshSecrets(e.ctx, v.ID); !errors.Is(err, vms.ErrSecretsRefreshBusy) {
		t.Errorf("a refresh past the cap = %v", err)
	}
	e.DotfilesRun = agent.run
	if _, err := e.svc.RunDotfiles(e.ctx, v.ID); err != nil {
		t.Errorf("a dotfiles run past the refreshes' cap = %v", err)
	}
	e.clock.Advance(time.Minute)
	start()

	// A stop ends the refresh. A stopped server can't take one, nor an
	// unknown one.
	e.clock.Advance(time.Minute)
	e.stop(v.ID)
	if running() != 0 {
		t.Error("a stop left the refresh under way")
	}
	if _, err := e.svc.RefreshSecrets(e.ctx, v.ID); !errors.Is(err, vms.ErrNoSecretsRefresh) {
		t.Errorf("stopped = %v", err)
	}
	if _, err := e.svc.RefreshSecrets(e.ctx, "nope"); !errors.Is(err, vms.ErrNotFound) {
		t.Errorf("unknown = %v", err)
	}
}

// TestRefreshSecretsFaults: a refresh whose writes fail is an error,
// and leaves no refresh under way that nothing would end.
func TestRefreshSecretsFaults(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.running()
	agent := &dotAgent{answer: vms.DotfilesStarted}
	e.SecretsRefresh = agent.run
	running := func() int {
		return e.count(`SELECT count(*) FROM vms WHERE id = ? AND secrets_refresh_at IS NOT NULL`, v.ID)
	}
	for _, event := range []string{"UPDATE OF secrets_refresh_at ON vms", "INSERT ON audit_events", "INSERT ON vm_events"} {
		drop := e.fault(event, "")
		if _, err := e.svc.RefreshSecrets(e.ctx, v.ID); err == nil || !strings.Contains(err.Error(), "injected") {
			t.Errorf("a request with a failing %s = %v", event, err)
		}
		drop()
		if running() != 0 || len(agent.asked) != 0 {
			t.Errorf("a failed request left a refresh under way, or asked the agent (%s)", event)
		}
	}
	// A refresh the agent didn't take that can't be ended.
	agent.answer = vms.DotfilesTaken
	drop := e.fault("UPDATE OF secrets_refresh_at ON vms", "NEW.secrets_refresh_at IS NULL")
	run, err := e.svc.RefreshSecrets(e.ctx, v.ID)
	if err == nil || !strings.Contains(err.Error(), "injected") {
		t.Errorf("an end that fails = %v", err)
	}
	cur := int64(e.count(`SELECT secrets_refresh_id FROM vms WHERE id = ?`, v.ID))
	if run.EventID != 0 || cur == 0 || running() != 1 {
		t.Fatalf("the refresh left = %+v, id %d, running %d", run, cur, running())
	}
	// Nor can a refresh the agent no longer has be.
	if _, err := e.svc.RefreshSecrets(e.ctx, v.ID); err == nil || !strings.Contains(err.Error(), "injected") {
		t.Errorf("a lost refresh whose end fails = %v", err)
	}
	// Nor the agent's report.
	if err := e.svc.ReportSecrets(e.ctx, v.ID, vms.SecretsReport{Run: cur, Status: vms.StatusSucceeded}); err == nil {
		t.Error("an end that can't be written succeeded")
	}
	drop()
	drop = e.fault("INSERT ON vm_events", "")
	if err := e.svc.ReportSecrets(e.ctx, v.ID, vms.SecretsReport{Run: cur, Status: vms.StatusSucceeded}); err == nil || running() != 1 {
		t.Errorf("an end whose line can't be written = %v, running %d", err, running())
	}
	drop()
	if err := e.svc.ReportSecrets(e.ctx, v.ID, vms.SecretsReport{Run: cur, Status: vms.StatusSucceeded}); err != nil || running() != 0 {
		t.Errorf("the end = %v, running %d", err, running())
	}
	// A server whose refresh can't be read.
	e.exec(`ALTER TABLE vms RENAME COLUMN secrets_refresh_id TO gone`)
	e.clock.Advance(time.Minute)
	if _, err := e.svc.RefreshSecrets(e.ctx, v.ID); err == nil {
		t.Error("a refresh on a server whose refresh can't be read succeeded")
	}
	if err := e.svc.ReportSecrets(e.ctx, v.ID, vms.SecretsReport{Run: cur, Status: vms.StatusSucceeded}); err == nil {
		t.Error("a report on a server that can't be read succeeded")
	}
}

// TestRefreshSecretsReportDuringProbe: a report that arrives while the
// agent is asked whether it has the refresh ends it as the report says,
// and a server that stops meanwhile takes no other.
func TestRefreshSecretsReportDuringProbe(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.running()
	var cur int64
	during := func() {
		if err := e.svc.ReportSecrets(e.ctx, v.ID, vms.SecretsReport{Run: cur, Status: vms.StatusSucceeded, Detail: "done"}); err != nil {
			t.Error(err)
		}
	}
	e.SecretsRefresh = func(_ context.Context, _ string, run int64) (vms.AgentAnswer, error) {
		if run == 0 {
			during()
			return vms.AgentAnswer{State: vms.DotfilesIdle}, nil
		}
		cur = run
		return vms.AgentAnswer{State: vms.DotfilesStarted}, nil
	}
	for range 2 {
		if _, err := e.svc.RefreshSecrets(e.ctx, v.ID); err != nil {
			t.Fatal(err)
		}
	}
	if n := e.count(`SELECT count(*) FROM vm_events WHERE vm_id = ? AND step = 'secrets' AND status = 'failed'`, v.ID); n != 0 {
		t.Errorf("%d failed lines for a refresh that succeeded", n)
	}
	during = func() { e.stop(v.ID) }
	if _, err := e.svc.RefreshSecrets(e.ctx, v.ID); !errors.Is(err, vms.ErrNoSecretsRefresh) {
		t.Errorf("a server that stops while its agent is asked = %v", err)
	}
}

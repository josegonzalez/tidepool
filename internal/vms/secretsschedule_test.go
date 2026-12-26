package vms_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// scheduled is a running server of a template that refreshes its secrets
// every hour, with an agent that takes refreshes and no random delay.
type scheduled struct {
	*env
	id     string
	agent  *dotAgent
	before int
}

func newScheduled(t *testing.T) *scheduled {
	t.Helper()
	e := newEnv(t)
	e.svc.SetSecretsRandom(func() float64 { return 0 })
	tpl := e.template("hourly", `{"provider":"fake","image":"img","size":"s","secrets":{"refresh_interval":"1h"}}`)
	v, job := e.create(vms.CreateRequest{Template: tpl.ID})
	e.runOK(job)
	if err := e.Bootstrap(v.ID); err != nil {
		t.Fatal(err)
	}
	s := &scheduled{env: e, id: v.ID, agent: &dotAgent{answer: vms.DotfilesStarted}}
	e.SecretsRefresh = s.agent.run
	s.before = len(e.secretsLines(v.ID))
	s.check()
	return s
}

func (s *scheduled) check() {
	s.t.Helper()
	if err := s.svc.CheckSecretsRefreshes(s.t.Context(), false); err != nil {
		s.t.Fatal(err)
	}
}

// due passes the interval and checks; it returns the refresh the agent was
// asked for, 0 for none.
func (s *scheduled) due() int64 {
	s.t.Helper()
	n := len(s.agent.asked)
	s.clock.Advance(time.Hour)
	s.check()
	if len(s.agent.asked) == n {
		return 0
	}
	return s.agent.asked[len(s.agent.asked)-1]
}

func (s *scheduled) report(run int64, status, detail string) {
	s.t.Helper()
	if err := s.svc.ReportSecrets(s.t.Context(), s.id, vms.SecretsReport{Run: run, Status: status, Detail: detail}); err != nil {
		s.t.Fatal(err)
	}
}

// lines are the secrets lines since the last call.
func (s *scheduled) lines() []string {
	all := s.secretsLines(s.id)
	out := all[s.before:]
	s.before = len(all)
	return out
}

func (s *scheduled) health() vms.SecretsHealth {
	s.t.Helper()
	v, err := s.svc.Get(s.t.Context(), s.id)
	if err != nil {
		s.t.Fatal(err)
	}
	return v.Secrets
}

func (s *scheduled) audits() int {
	return s.count(`SELECT count(*) FROM audit_events WHERE target_id = ? AND action = 'secrets.refresh'`, s.id)
}

const fetchedOne = "fetched 1 secrets: 1 environment variables, 0 files written\ntoken (store vault)"

// TestScheduledSecretsRefresh: a refresh is asked for once the interval
// passed, and only the first failure, the recovery and a change in what is
// skipped are written.
func TestScheduledSecretsRefresh(t *testing.T) {
	t.Parallel()
	s := newScheduled(t)
	s.clock.Advance(time.Hour - time.Second)
	s.check()
	if len(s.agent.asked) != 0 {
		t.Fatal("asked before the interval passed")
	}
	s.clock.Advance(time.Second)
	s.check()
	if len(s.agent.asked) != 1 {
		t.Fatalf("asked %v", s.agent.asked)
	}
	// Not again while it is under way, nor before the next is due.
	s.check()
	s.report(s.agent.asked[0], vms.StatusSucceeded, fetchedOne)
	s.check()
	if got := s.lines(); len(got) != 0 || len(s.agent.asked) != 1 || s.audits() != 0 {
		t.Fatalf("a success wrote %q, asked %v, audits %d", got, s.agent.asked, s.audits())
	}
	if h := s.health(); !h.At.Equal(s.clock.Now()) || h.Failures != 0 {
		t.Errorf("health = %+v", h)
	}
	ok := s.health().At

	// Three failures in a row write one line and one audit entry, and warn.
	for i := range vms.SecretsWarnAfter {
		run := s.due()
		if run == 0 {
			t.Fatal("not asked")
		}
		s.report(run, vms.StatusFailed, "the secret token (store vault): HTTP 50"+string(rune('0'+i)))
		h := s.health()
		if h.Failures != i+1 || h.Warn() != (i == 2) || !h.At.Equal(ok) || !strings.HasSuffix(h.Error, "50"+string(rune('0'+i))) ||
			!h.Since.Equal(ok.Add(time.Hour)) {
			t.Errorf("after %d failures: %+v", i+1, h)
		}
		list, err := s.svc.FailingSecrets(t.Context())
		if err != nil || (len(list) == 1) != (i == 2) {
			t.Errorf("failing after %d = %v, %v", i+1, list, err)
		}
	}
	if got := s.lines(); !slices.Equal(got, []string{"failed: a scheduled refresh failed, and the next one tries again: the secret token (store vault): HTTP 500"}) {
		t.Errorf("lines = %q", got)
	}
	if details, actor := s.lastAudit(s.id, "secrets.refresh"); s.audits() != 1 || details["status"] != "failed" || details["scheduled"] != true || actor != "system" {
		t.Errorf("audit = %v by %s, %d entries", details, actor, s.audits())
	}
	// The recovery is written once.
	s.report(s.due(), vms.StatusSucceeded, fetchedOne)
	if got := s.lines(); !slices.Equal(got, []string{"succeeded: the scheduled refresh of the server's secrets works again\n" + fetchedOne}) || s.audits() != 2 {
		t.Errorf("lines = %q, %d audits", got, s.audits())
	}
	if h := s.health(); h.Failures != 0 || h.Error != "" || !h.Since.IsZero() {
		t.Errorf("health after the recovery = %+v", h)
	}

	// A secret the store refuses is named once, whatever the reason, and
	// once when it is fetched again.
	s.report(s.due(), vms.StatusSucceeded, fetchedOne+"\nskipped npm (store vault): HTTP 403")
	s.report(s.due(), vms.StatusSucceeded, fetchedOne+"\nskipped npm (store vault): HTTP 503")
	if got := s.lines(); len(got) != 1 || !strings.HasSuffix(got[0], "\nskipped npm (store vault): HTTP 403") {
		t.Errorf("lines of a refused secret = %q", got)
	}
	s.report(s.due(), vms.StatusSucceeded, fetchedOne)
	if got := s.lines(); !slices.Equal(got, []string{"succeeded: a scheduled refresh fetched the secrets skipped before again"}) {
		t.Errorf("lines of a secret fetched again = %q", got)
	}
}

// TestScheduledSecretsRestartTheInterval: the owner's refresh puts the next
// scheduled one off, isn't kept back by them, and ends a row of failures. A
// start does the first too.
func TestScheduledSecretsRestartTheInterval(t *testing.T) {
	t.Parallel()
	s := newScheduled(t)
	s.report(s.due(), vms.StatusFailed, "no")
	s.clock.Advance(50 * time.Minute)
	run, err := s.svc.RefreshSecrets(s.ctx, s.id)
	if err != nil {
		t.Fatal(err)
	}
	s.report(run.EventID, vms.StatusSucceeded, fetchedOne)
	if h := s.health(); h.Failures != 0 || !h.At.Equal(s.clock.Now()) {
		t.Errorf("health = %+v", h)
	}
	n := len(s.agent.asked)
	s.clock.Advance(59 * time.Minute)
	s.check()
	if len(s.agent.asked) != n {
		t.Error("asked within an hour of the owner's")
	}
	s.clock.Advance(time.Minute)
	s.check()
	if len(s.agent.asked) != n+1 {
		t.Fatal("not asked an hour after the owner's")
	}
	// A stop ends it with nothing written, as nothing said it started.
	s.lines()
	s.stop(s.id)
	if got := s.lines(); len(got) != 0 {
		t.Errorf("lines at a stop = %q", got)
	}
	s.clock.Advance(2 * time.Hour)
	s.check()
	if len(s.agent.asked) != n+1 {
		t.Error("a stopped server was asked")
	}
	s.exec(`UPDATE vms SET state = 'running' WHERE id = ?`, s.id)
	s.check()
	if len(s.agent.asked) != n+1 || s.due() == 0 {
		t.Error("the interval didn't start with the server")
	}
}

// TestScheduledSecretsAgentGone: an agent that can't be asked, or is busy,
// is asked again for five minutes, and one whose report never comes failed.
func TestScheduledSecretsAgentGone(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		err  error
		want string
	}{
		"gone": {errors.New("no tunnel"), "the server's agent couldn't be asked: no tunnel"},
		"busy": {nil, "the server's agent was busy with another refresh or its bootstrap"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newScheduled(t)
			s.agent.err = c.err
			if c.err == nil {
				s.agent.answer = vms.DotfilesTaken
			}
			s.due()
			s.clock.Advance(5*time.Minute - time.Second)
			s.check()
			if h := s.health(); h.Failures != 0 || len(s.lines()) != 0 {
				t.Fatalf("within five minutes: %+v", h)
			}
			s.clock.Advance(time.Second)
			s.check()
			if h := s.health(); h.Failures != 1 || h.Error != c.want {
				t.Errorf("after five minutes: %+v", h)
			}
			// It is tried again only at the next interval.
			s.agent.err, s.agent.answer = nil, vms.DotfilesStarted
			n := len(s.agent.asked)
			s.check()
			if len(s.agent.asked) != n || s.due() == 0 {
				t.Error("not tried again at the next interval only")
			}
			s.clock.Advance(4 * time.Minute)
			s.check()
			if h := s.health(); h.Failures != 2 || h.Error != "the server's agent didn't say how the refresh ended" {
				t.Errorf("without a report: %+v", h)
			}
		})
	}
	// An answer that was lost may be a refresh that runs.
	s := newScheduled(t)
	s.agent.err = vms.ErrSecretsUnanswered
	s.clock.Advance(time.Hour)
	s.check()
	if n := s.count(`SELECT count(*) FROM vms WHERE id = ? AND secrets_refresh_at IS NOT NULL`, s.id); n != 1 {
		t.Error("a lost answer ended the refresh")
	}
}

// TestScheduledSecretsWho: only claimed running servers of users who aren't
// disabled, with an interval, are refreshed; the delay is at most a tenth
// of it, and what came due while the control server was down is spread.
func TestScheduledSecretsWho(t *testing.T) {
	t.Parallel()
	s := newScheduled(t)
	plain, job := s.create(vms.CreateRequest{Template: s.tpl.ID})
	s.runOK(job)
	if err := s.Bootstrap(plain.ID); err != nil {
		t.Fatal(err)
	}
	s.due()
	if len(s.agent.asked) != 1 {
		t.Errorf("asked %v, with %s having no interval", s.agent.asked, plain.ID)
	}
	if d, err := s.svc.SecretsInterval(t.Context(), plain); err != nil || d != 0 {
		t.Errorf("no interval = %v, %v", d, err)
	}
	s.report(s.agent.asked[0], vms.StatusSucceeded, "")
	s.exec(`UPDATE users SET disabled_at = ? WHERE id = ?`, s.clock.Now(), vmstest.Ada)
	if s.due() != 0 {
		t.Error("a disabled user's server was asked")
	}
	s.exec(`UPDATE users SET disabled_at = NULL WHERE id = ?`, vmstest.Ada)
	s.exec(`UPDATE vms SET pool_state = 'unclaimed' WHERE id = ?`, s.id)
	if s.due() != 0 {
		t.Error("a pool server was asked")
	}
	s.exec(`UPDATE vms SET pool_state = NULL WHERE id = ?`, s.id)
	// Long due at a start of the control server.
	s.svc.SetSecretsRandom(func() float64 { return 1 })
	if err := s.svc.CheckSecretsRefreshes(t.Context(), true); err != nil || len(s.agent.asked) != 1 {
		t.Fatalf("asked %v at the start, %v", s.agent.asked, err)
	}
	s.clock.Advance(6*time.Minute - time.Second)
	s.check()
	if len(s.agent.asked) != 1 {
		t.Error("asked before the delay passed")
	}
	s.clock.Advance(time.Second)
	s.check()
	if len(s.agent.asked) != 2 {
		t.Fatal("not asked after the delay")
	}
	s.report(s.agent.asked[1], vms.StatusSucceeded, "")
	s.clock.Advance(66*time.Minute - time.Second)
	s.check()
	if len(s.agent.asked) != 2 {
		t.Error("asked before the interval and its delay passed")
	}
	s.clock.Advance(time.Second)
	s.check()
	if len(s.agent.asked) != 3 {
		t.Error("not asked after the interval and its delay")
	}
}

// TestScheduledSecretsFaults: a check whose reads or writes fail says so,
// or goes on, and leaves no refresh under way.
func TestScheduledSecretsFaults(t *testing.T) {
	t.Parallel()
	s := newScheduled(t)
	drop := s.fault("UPDATE OF secrets_refresh_at ON vms", "")
	if s.due() != 0 {
		t.Error("asked without a record")
	}
	drop()
	run := s.due()
	drop = s.fault("INSERT ON audit_events", "")
	if err := s.svc.ReportSecrets(s.ctx, s.id, vms.SecretsReport{Run: run, Status: vms.StatusFailed}); err == nil {
		t.Error("an end without its audit entry succeeded")
	}
	// Nor can the check end it as failed, which it logs.
	s.clock.Advance(4 * time.Minute)
	s.check()
	if s.health().Failures != 0 {
		t.Error("the failure was counted without its entry")
	}
	drop()
	s.check()
	if s.health().Failures != 1 {
		t.Error("the refresh wasn't ended")
	}
	s.exec(`UPDATE vms SET secrets_refresh_due_at = NULL`)
	drop = s.fault("UPDATE OF secrets_refresh_due_at ON vms", "")
	if err := s.svc.CheckSecretsRefreshes(s.ctx, false); err == nil {
		t.Error("a check that can't set when the next is due succeeded")
	}
	drop()
	ctx, cancel := context.WithCancel(s.ctx)
	cancel()
	if err := s.svc.CheckSecretsRefreshes(ctx, false); err == nil {
		t.Error("a check that was ended succeeded")
	}
	s.exec(`UPDATE vms SET template_version = 99 WHERE id = ?`, s.id)
	s.check()
	v, err := s.svc.Get(s.ctx, s.id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.svc.SecretsInterval(s.ctx, v); err == nil {
		t.Error("the interval of an unknown version was read")
	}
	if _, err := s.svc.RefreshSecrets(s.ctx, s.id); err == nil {
		t.Error("a refresh without its template succeeded")
	}
	s.exec(`ALTER TABLE vms RENAME COLUMN secrets_refresh_scheduled TO gone`)
	if err := s.svc.CheckSecretsRefreshes(s.ctx, false); err == nil {
		t.Error("a check that can't read the schedule succeeded")
	}
	s.exec(`ALTER TABLE vms RENAME COLUMN secrets_failures TO gone2`)
	if _, err := s.svc.FailingSecrets(s.ctx); err == nil {
		t.Error("the failing ones were read without their column")
	}
	if err := s.svc.CheckSecretsRefreshes(s.ctx, false); err == nil {
		t.Error("a check that can't list the servers succeeded")
	}
}

// TestRunSecretsRefreshes: the loop checks at once and every
// SecretsCheckWait until its context ends.
func TestRunSecretsRefreshes(t *testing.T) {
	t.Parallel()
	s := newScheduled(t)
	asked := make(chan int64, 4)
	s.SecretsRefresh = func(_ context.Context, _ string, run int64) (vms.AgentAnswer, error) {
		asked <- run
		return vms.AgentAnswer{State: vms.DotfilesStarted}, nil
	}
	s.clock.Advance(time.Hour)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { s.svc.RunSecretsRefreshes(ctx); close(done) }()
	select {
	case <-asked:
	case <-time.After(30 * time.Second):
		t.Fatal("the loop asked for nothing")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("the loop didn't end")
	}
}

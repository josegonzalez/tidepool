package vms_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/enroll"
	"github.com/josegonzalez/tidepool/internal/jobs"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/providers/providertest"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// stopped makes a running server and stops it.
func (e *env) stopped() vms.VM {
	e.t.Helper()
	v := e.running()
	_, job, err := e.svc.Stop(e.ctx, v.ID)
	if err != nil {
		e.t.Fatal(err)
	}
	e.runOK(job)
	e.wantState(v.ID, vms.StateStopped)
	return v
}

// start starts the stopped server, runs its job and returns the join
// token in the start's user-data.
func (e *env) start(id string) string {
	e.t.Helper()
	_, job, err := e.svc.Start(e.ctx, id)
	if err != nil {
		e.t.Fatal(err)
	}
	e.runOK(job)
	calls := e.fake.Calls()
	last := calls[len(calls)-1]
	if last.Mode != providers.ModeStart {
		e.t.Fatalf("the last call is %s", last.Mode)
	}
	cfg, err := vms.ParseUserData(strings.NewReader(last.UserData))
	if err != nil {
		e.t.Fatalf("the start's user-data: %v", err)
	}
	return cfg.JoinToken
}

// stop stops the server and runs its job.
func (e *env) stop(id string) {
	e.t.Helper()
	_, job, err := e.svc.Stop(e.ctx, id)
	if err != nil {
		e.t.Fatal(err)
	}
	e.runOK(job)
}

// join has an agent join with token, returning its certificate's serial.
func (e *env) join(token string) (string, error) {
	en, err := e.enroll.Join(context.Background(), token, newCSR(e.t))
	return en.Cert.Serial, err
}

func TestStartDeliversAFreshJoinToken(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.stopped()
	serial := e.AgentSerial(v.ID)

	// The agent's certificate is still valid: it keeps it, so its
	// bootstrap is accepted, and the start's token, which it didn't need,
	// stops working once the server runs.
	first := e.start(v.ID)
	if first == "" {
		t.Fatal("the start's user-data has no join token")
	}
	p, err := e.svc.Plan(t.Context(), v.ID, serial)
	if err != nil || !p.Bootstrap {
		t.Fatalf("plan = %+v, %v", p, err)
	}
	if err := e.svc.Bootstrapped(t.Context(), v.ID, vms.Result{Run: p.Run, OK: true}); err != nil {
		t.Fatal(err)
	}
	e.wantState(v.ID, vms.StateRunning)
	if _, err := e.join(first); !errors.Is(err, enroll.ErrTokenInvalid) {
		t.Errorf("the unused start token after the server runs: %v", err)
	}

	// Stopped past the certificate's life, the agent joins again with the
	// newest start's token; an earlier start's is revoked.
	e.stop(v.ID)
	e.clock.Advance(pki.AgentCertLifetime + time.Hour)
	_, job, err := e.svc.Start(e.ctx, v.ID)
	if err != nil {
		t.Fatal(err)
	}
	// A first attempt whose call fails leaves a token behind, which the
	// retry revokes.
	e.fake.FailNext(providers.ModeStart, errors.New("no"))
	if err := e.run(job); err == nil {
		t.Fatal("the failing start succeeded")
	}
	stale := e.lastStartToken()
	e.runOK(job)
	fresh := e.lastStartToken()
	if stale == fresh || fresh == first {
		t.Fatalf("tokens %q, %q, %q aren't fresh", first, stale, fresh)
	}
	if _, err := e.join(stale); !errors.Is(err, enroll.ErrTokenInvalid) {
		t.Errorf("an earlier start's token: %v", err)
	}
	e.wantState(v.ID, vms.StateBootstrapping)
	rejoined, err := e.join(fresh)
	if err != nil {
		t.Fatal(err)
	}
	if live := e.liveCerts(v.ID); len(live) != 1 || live[0] != rejoined {
		t.Errorf("live certificates after the rejoin = %v, want %s", live, rejoined)
	}
	p, err = e.svc.Plan(t.Context(), v.ID, rejoined)
	if err != nil || !p.Bootstrap || strings.Join(p.Steps, ",") != "sshd,account" {
		t.Fatalf("plan = %+v, %v", p, err)
	}
	if err := e.svc.Bootstrapped(t.Context(), v.ID, vms.Result{Run: p.Run, OK: true}); err != nil {
		t.Fatal(err)
	}
	e.wantState(v.ID, vms.StateRunning)
	if _, err := e.join(fresh); !errors.Is(err, enroll.ErrTokenInvalid) {
		t.Errorf("a used start token joined again: %v", err)
	}
}

// lastStartToken is the join token of the Fake's last start call.
func (e *env) lastStartToken() string {
	e.t.Helper()
	data := ""
	for _, c := range e.fake.Calls() {
		if c.Mode == providers.ModeStart {
			data = c.UserData
		}
	}
	cfg, err := vms.ParseUserData(strings.NewReader(data))
	if err != nil {
		e.t.Fatal(err)
	}
	return cfg.JoinToken
}

func TestStartWithoutDelivery(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.fake.NoStartUserData = true

	// Within the certificate's life the agent connects with it.
	v := e.stopped()
	e.start(v.ID)
	e.wantState(v.ID, vms.StateBootstrapping)
	if err := e.Bootstrap(v.ID); err != nil {
		t.Fatal(err)
	}
	e.wantState(v.ID, vms.StateRunning)

	// A certificate that would expire as the agent boots counts as gone:
	// nothing lets the agent connect, and the server says why.
	e.stop(v.ID)
	e.clock.Advance(pki.AgentCertLifetime - 10*time.Minute)
	e.start(v.ID)
	got, _ := e.svc.Get(t.Context(), v.ID)
	if got.State != vms.StateFailed || got.Error != "the agent has no valid certificate and its provider can't deliver a new "+
		"join token on start; terminate the server and create it again" {
		t.Fatalf("after a long stop: %+v", got)
	}

	// A server stopped before its agent ever joined has nothing either.
	w, job := e.create(vms.CreateRequest{})
	e.runOK(job)
	e.stop(w.ID)
	e.start(w.ID)
	e.wantState(w.ID, vms.StateFailed)
}

func TestStartRacesAStop(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.fake.NoStartUserData = true
	v := e.stopped()
	e.clock.Advance(pki.AgentCertLifetime)
	_, job, err := e.svc.Start(e.ctx, v.ID)
	if err != nil {
		t.Fatal(err)
	}
	hang := e.fake.HangNext()
	done := make(chan error, 1)
	go func() { done <- e.run(job) }()
	<-hang.Started
	if _, _, err := e.svc.Stop(e.ctx, v.ID); err != nil {
		t.Fatal(err)
	}
	hang.Release()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	// The stop that came meanwhile wins over the failure: the server is
	// stopped again rather than failed.
	e.wantState(v.ID, vms.StateStopping)
	e.RunAll()
	e.wantState(v.ID, vms.StateStopped)
}

// echoing is the Fake, but its start fails printing its user-data, as a
// careless script might.
type echoing struct{ *providertest.Fake }

func (p echoing) Call(ctx context.Context, req providers.Request) (providers.Response, error) {
	if req.Mode == providers.ModeStart {
		// A response error's text holds the underlying error's.
		return providers.Response{}, &providers.Error{Provider: "fake", Mode: req.Mode, Kind: providers.KindResponse,
			Err: errors.New("bad response " + req.UserData), Stderr: req.UserData}
	}
	return p.Fake.Call(ctx, req)
}

func TestStartKeepsTheTokenOutOfTheLog(t *testing.T) {
	t.Parallel()
	f := &providertest.Fake{Name: "fake"}
	e := newEnvWith(t, echoing{f})
	e.fake = f
	v := e.stopped()
	_, job, err := e.svc.Start(e.ctx, v.ID)
	if err != nil {
		t.Fatal(err)
	}
	e.exec(`UPDATE jobs SET max_attempts = 1 WHERE id = ?`, job.ID)
	e.runQueue()
	waitFor(t, func() bool { return e.state(v.ID) == vms.StateFailed })
	got, _ := e.svc.Get(t.Context(), v.ID)
	if !strings.Contains(got.Error, "bad response") || strings.Contains(got.Error, "tpj_") {
		t.Errorf("after the failed start: %+v", got)
	}
	// The job's stored error and the provider's health leave it out too.
	waitFor(t, func() bool { j, _ := e.queue.Get(t.Context(), job.ID); return j.Error != "" })
	if j, _ := e.queue.Get(t.Context(), job.ID); !strings.Contains(j.Error, "***") || strings.Contains(j.Error, "tpj_") {
		t.Errorf("job error = %q", j.Error)
	}
	infos, err := e.Providers.List(t.Context())
	if err != nil || len(infos) == 0 {
		t.Fatalf("providers = %v, %v", infos, err)
	}
	for _, in := range infos {
		if !strings.Contains(in.LastError, "***") || strings.Contains(in.LastError, "tpj_") {
			t.Errorf("provider %s's last error = %q", in.Name, in.LastError)
		}
	}
	evs, _ := e.svc.Events(t.Context(), v.ID)
	for _, ev := range evs {
		if strings.Contains(ev.Detail, "tpj_") {
			t.Errorf("event holds a token: %q", ev.Detail)
		}
	}
}

func TestStartWithoutItsTemplateVersion(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.stopped()
	_, job, err := e.svc.Start(e.ctx, v.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.DB().Exec(`DELETE FROM template_versions`); err != nil {
		t.Fatal(err)
	}
	if err := e.run(job); !jobs.IsPermanent(err) {
		t.Fatalf("err = %v", err)
	}
	got, _ := e.svc.Get(t.Context(), v.ID)
	if got.State != vms.StateFailed || !strings.Contains(got.Error, "template version") {
		t.Fatalf("%+v", got)
	}
}

func TestStartFaults(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.fake.NoStartUserData = true
	v := e.stopped()
	_, job, err := e.svc.Start(e.ctx, v.ID)
	if err != nil {
		t.Fatal(err)
	}
	// Revoking the earlier tokens, making the new one, and checking the
	// agent's certificate each fail the attempt, which is tried again.
	for _, event := range []string{"UPDATE ON join_tokens", "INSERT ON join_tokens"} {
		if event == "UPDATE ON join_tokens" {
			// A token to revoke.
			if _, _, err := e.enroll.CreateToken(e.ctx, enroll.NewToken{Kind: pki.KindVM, TargetID: v.ID}); err != nil {
				t.Fatal(err)
			}
		}
		drop := e.fault(event, "")
		if err := e.run(job); err == nil {
			t.Errorf("%s: started", event)
		}
		drop()
	}
	e.exec(`ALTER TABLE agent_certs RENAME TO agent_certs_away`)
	if err := e.run(job); err == nil {
		t.Error("started without reading the certificates")
	}
	e.exec(`ALTER TABLE agent_certs_away RENAME TO agent_certs`)
	e.wantState(v.ID, vms.StateBootstrapping)

	// A running server's unused tokens that can't be revoked are logged,
	// and the server runs all the same.
	e.runOK(job)
	drop := e.fault("UPDATE ON join_tokens", "")
	if err := e.Bootstrap(v.ID); err != nil {
		t.Fatal(err)
	}
	drop()
	e.wantState(v.ID, vms.StateRunning)
}

// TestStartFaultsOnTheLastAttempt checks a start whose own steps fail on
// its last attempt fails the server, saying which step failed.
func TestStartFaultsOnTheLastAttempt(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name, want string
		breaks     func(e *env, id string) func()
	}{
		{"revoking tokens", "the start couldn't make the server's join token", func(e *env, id string) func() {
			if _, _, err := e.enroll.CreateToken(e.ctx, enroll.NewToken{Kind: pki.KindVM, TargetID: id}); err != nil {
				e.t.Fatal(err)
			}
			return e.fault("UPDATE ON join_tokens", "")
		}},
		{"making the token", "the start couldn't make the server's join token", func(e *env, _ string) func() {
			return e.fault("INSERT ON join_tokens", "")
		}},
		{"checking the certificate", "the start couldn't check the agent's certificate", func(e *env, _ string) func() {
			e.exec(`ALTER TABLE agent_certs RENAME TO agent_certs_away`)
			return func() { e.exec(`ALTER TABLE agent_certs_away RENAME TO agent_certs`) }
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			e.fake.NoStartUserData = true
			v := e.stopped()
			_, job, err := e.svc.Start(e.ctx, v.ID)
			if err != nil {
				t.Fatal(err)
			}
			restore := c.breaks(e, v.ID)
			j, _ := e.queue.Get(t.Context(), job.ID)
			j.Attempts = j.MaxAttempts
			if err := e.svc.RunJob(t.Context(), j); err == nil {
				t.Fatal("the start succeeded")
			}
			restore()
			got, _ := e.svc.Get(t.Context(), v.ID)
			if got.State != vms.StateFailed || got.Error != c.want {
				t.Errorf("after the last attempt: %s %q", got.State, got.Error)
			}
		})
	}
}

package vms_test

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/enroll"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/templates"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// TestReportsOfOtherStepsAreRefused: a run takes reports of its own steps
// only, and a failure of one of them.
func TestReportsOfOtherStepsAreRefused(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.bootstrapping()
	p := e.plan(v.ID)
	if strings.Join(p.Steps, ",") != "sshd,account" {
		t.Fatalf("steps = %v", p.Steps)
	}
	if err := e.svc.ReportStep(t.Context(), v.ID, vms.StepReport{Run: p.Run, Step: vms.StepSetupScript,
		Status: vms.StatusStarted}); !errors.Is(err, vms.ErrBadReport) {
		t.Errorf("a step of no plan = %v", err)
	}
	if err := e.svc.Bootstrapped(t.Context(), v.ID, vms.Result{Run: p.Run, Step: vms.StepSetupScript}); !errors.Is(err, vms.ErrBadReport) {
		t.Errorf("a failure of a step of no plan = %v", err)
	}
	e.wantState(v.ID, vms.StateBootstrapping)
	// The run keeps its steps when the template changes meanwhile.
	e.exec(`UPDATE vms SET bootstrapped_at = NULL WHERE id = ?`, v.ID)
	if again := e.plan(v.ID); strings.Join(again.Steps, ",") != "sshd,account" {
		t.Errorf("steps = %v", again.Steps)
	}
}

// TestBootstrapErrorKeepsItsStart: the server's error is the start of
// the step's error, which says what failed.
func TestBootstrapErrorKeepsItsStart(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.bootstrapping()
	p := e.plan(v.ID)
	if err := e.svc.Bootstrapped(t.Context(), v.ID, vms.Result{Run: p.Run, Step: vms.StepAccount,
		Error: "useradd failed: exit status 9 " + strings.Repeat("é", 300)}); err != nil {
		t.Fatal(err)
	}
	got, _ := e.svc.Get(t.Context(), v.ID)
	if !strings.HasPrefix(got.Error, "the bootstrap step account failed: useradd failed: exit status 9 é") ||
		!strings.HasSuffix(got.Error, "é") {
		t.Errorf("error = %q", got.Error)
	}
}

// TestCreateRetryStartsTheBootstrapOver has a create retry make a new
// instance after the earlier attempt's agent bootstrapped: the new
// instance bootstraps from the start, and the earlier agent's
// certificates are revoked.
func TestCreateRetryStartsTheBootstrapOver(t *testing.T) {
	t.Parallel()
	e := newEnvKnown(t)
	v, job := e.create(vms.CreateRequest{})
	hang := e.fake.HangNext()
	ran := make(chan error, 1)
	go func() { ran <- e.run(job) }()
	<-hang.Started
	token := e.fake.Calls()[0].UserData
	token = token[strings.Index(token, "tpj_"):]
	token = token[:strings.IndexAny(token, "\\\"")]
	if _, err := e.enroll.Join(t.Context(), token, newCSR(t)); err != nil {
		t.Fatal(err)
	}
	if err := e.Bootstrap(v.ID); err != nil {
		t.Fatal(err)
	}
	hang.Expire()
	if err := <-ran; err == nil {
		t.Fatal("the create succeeded")
	}
	// The retry finds no instance (the Fake made none) and makes one.
	e.runOK(job)
	e.wantState(v.ID, vms.StateBootstrapping)
	if p := e.plan(v.ID); !p.Bootstrap {
		t.Errorf("plan = %+v", p)
	}
	var live int
	if err := e.st.DB().QueryRow(`SELECT count(*) FROM agent_certs WHERE agent_id = ? AND revoked_at IS NULL`, v.ID).
		Scan(&live); err != nil || live != 0 {
		t.Errorf("%d live certificates, %v", live, err)
	}
	var reason string
	if err := e.st.DB().QueryRow(`SELECT revoke_reason FROM agent_certs WHERE agent_id = ?`, v.ID).Scan(&reason); err != nil ||
		reason != "replaced" {
		t.Errorf("revoke reason = %q, %v", reason, err)
	}
	if err := e.Bootstrap(v.ID); err != nil {
		t.Fatal(err)
	}
	e.wantState(v.ID, vms.StateRunning)

	// A create that can't revoke or forget fails its attempt.
	for _, event := range []string{"UPDATE ON agent_certs", "UPDATE OF bootstrapped_at ON vms"} {
		w, wjob := e.create(vms.CreateRequest{})
		e.exec(`UPDATE vms SET state = 'provisioning' WHERE id = ?`, w.ID)
		tok, _, err := e.enroll.CreateToken(e.ctx, enroll.NewToken{Kind: pki.KindVM, TargetID: w.ID})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := e.enroll.Join(t.Context(), tok, newCSR(t)); err != nil {
			t.Fatal(err)
		}
		drop := e.fault(event, "")
		if err := e.run(wjob); err == nil {
			t.Errorf("%s: created", event)
		}
		drop()
	}
}

// joinWith joins the server's agent with the join token in the user-data
// of the provider's last create.
func (e *env) joinWith() enroll.Enrollment {
	e.t.Helper()
	var token string
	for _, c := range e.fake.Calls() {
		if c.Mode == providers.ModeCreate {
			token = c.UserData
		}
	}
	token = token[strings.Index(token, "tpj_"):]
	token = token[:strings.IndexAny(token, "\\\"")]
	en, err := e.enroll.Join(e.ctx, token, newCSR(e.t))
	if err != nil {
		e.t.Fatal(err)
	}
	return en
}

// liveCerts are the server's certificates that aren't revoked.
func (e *env) liveCerts(id string) []string {
	e.t.Helper()
	rows, err := e.st.DB().Query(`SELECT serial FROM agent_certs WHERE agent_id = ? AND revoked_at IS NULL ORDER BY serial`, id)
	if err != nil {
		e.t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var s string
		_ = rows.Scan(&s)
		out = append(out, s)
	}
	return out
}

// TestEarlierInstanceBootstrapsDuringARetry: instance A's agent, whose
// certificate is still valid while the retry's create makes instance B,
// bootstraps the server the create forgot; B is recorded as
// bootstrapping, not running, its agent gets a run, and A's agent is
// revoked.
func TestEarlierInstanceBootstrapsDuringARetry(t *testing.T) {
	t.Parallel()
	e := newEnvKnown(t)
	v, job := e.create(vms.CreateRequest{})
	// Attempt 1 makes A, whose agent joins, and runs out of time.
	hang := e.fake.HangNext()
	ran := make(chan error, 1)
	go func() { ran <- e.run(job) }()
	<-hang.Started
	a := e.joinWith()
	hang.Expire()
	if err := <-ran; err == nil {
		t.Fatal("the create succeeded")
	}
	// Attempt 2 finds no instance and makes B; A's tunnel reopens while
	// B's create runs, and A bootstraps.
	list := e.fake.HangNext()
	go func() { ran <- e.run(job) }()
	<-list.Started
	hang = e.fake.HangNext()
	list.Release()
	<-hang.Started
	p, err := e.svc.Plan(e.ctx, v.ID, a.Cert.Serial)
	if err != nil || !p.Bootstrap {
		t.Fatalf("A's plan = %+v, %v", p, err)
	}
	if err := e.svc.Bootstrapped(e.ctx, v.ID, vms.Result{Run: p.Run, OK: true}); err != nil {
		t.Fatal(err)
	}
	hang.Release()
	if err := <-ran; err != nil {
		t.Fatal(err)
	}
	e.wantState(v.ID, vms.StateBootstrapping)
	if live := e.liveCerts(v.ID); slices.Contains(live, a.Cert.Serial) {
		t.Errorf("A's certificate is live: %q", live)
	}
	// B's agent gets a run of its own, and its success makes the server
	// running.
	b := e.joinWith()
	bp, err := e.svc.Plan(e.ctx, v.ID, b.Cert.Serial)
	if err != nil || !bp.Bootstrap || bp.Run == p.Run || len(bp.Steps) == 0 {
		t.Fatalf("B's plan = %+v, %v", bp, err)
	}
	if err := e.svc.Bootstrapped(e.ctx, v.ID, vms.Result{Run: bp.Run, OK: true}); err != nil {
		t.Fatal(err)
	}
	e.wantState(v.ID, vms.StateRunning)
}

// TestCreateRetryRevokesOnlyOnANewInstance: an attempt whose create
// fails revokes nothing, so a later attempt that adopts the earlier
// instance keeps its agent; one that makes a new instance revokes the
// earlier agent's certificates but not the new one's, renewed or not.
func TestCreateRetryRevokesOnlyOnANewInstance(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v, job := e.create(vms.CreateRequest{})
	// Attempt 1 makes instance A but fails to record it; A's agent joins.
	drop := e.fault("UPDATE OF instance_id ON vms", "")
	if err := e.run(job); err == nil {
		t.Fatal("the create succeeded")
	}
	drop()
	a := e.joinWith()
	// Attempt 2 finds no instance, as when the provider lists it late,
	// and its create fails: A's agent keeps its certificate.
	e.fake.FailNext(providers.ModeList, errors.New("list down"))
	if err := e.run(job); err == nil {
		t.Fatal("the attempt succeeded")
	}
	if live := e.liveCerts(v.ID); len(live) != 1 || live[0] != a.Cert.Serial {
		t.Errorf("after a failed attempt: live %q", live)
	}
	// Attempt 3 adopts A, whose agent still works.
	e.runOK(job)
	e.wantState(v.ID, vms.StateBootstrapping)
	if live := e.liveCerts(v.ID); len(live) != 1 || live[0] != a.Cert.Serial {
		t.Errorf("after adopting: live %q", live)
	}
	if err := e.Bootstrap(v.ID); err != nil {
		t.Fatal(err)
	}
	e.wantState(v.ID, vms.StateRunning)

	// A new instance's agent, joined and renewed while the create ran,
	// keeps its certificate; the earlier instance's agent doesn't.
	w, wjob := e.create(vms.CreateRequest{})
	hang := e.fake.HangNext()
	ran := make(chan error, 1)
	go func() { ran <- e.run(wjob) }()
	<-hang.Started
	old := e.joinWith()
	hang.Expire()
	if err := <-ran; err == nil {
		t.Fatal("the create succeeded")
	}
	// The retry's list goes on, and its create holds.
	list := e.fake.HangNext()
	go func() { ran <- e.run(wjob) }()
	<-list.Started
	hang = e.fake.HangNext()
	list.Release()
	<-hang.Started
	cur := e.joinWith()
	e.clock.Advance(enroll.MinRenewInterval)
	renewed, err := e.enroll.Renew(e.ctx, enroll.Agent{Identity: cur.Identity, Serial: cur.Cert.Serial}, newCSR(t))
	if err != nil {
		t.Fatal(err)
	}
	hang.Release()
	if err := <-ran; err != nil {
		t.Fatal(err)
	}
	if live := e.liveCerts(w.ID); len(live) != 1 || live[0] != renewed.Serial {
		t.Errorf("after a new instance: live %q, want %s (not %s)", live, renewed.Serial, old.Cert.Serial)
	}
}

// TestSudoFollowsTheTemplate: sudo is read from the template's current
// version at each start, while the rest stays as the server was
// created.
func TestSudoFollowsTheTemplate(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	tpl := e.template("sudoers", `{"provider": "fake", "image": "img", "size": "small", "regions": ["local"]}`)
	v, job := e.create(vms.CreateRequest{Template: "sudoers"})
	e.runOK(job)
	if p := e.plan(v.ID); !p.Account.Sudo {
		t.Fatal("no sudo by default")
	}
	if err := e.Bootstrap(v.ID); err != nil {
		t.Fatal(err)
	}
	sp, err := config.ParseTemplateSpec([]byte(`{"provider": "fake", "image": "other", "size": "small", "regions": ["local"],
		"sudo": false}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.tpls.Update(e.ctx, vmstest.Ada, tpl.ID, templates.Change{Spec: &sp}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.svc.Stop(e.ctx, v.ID); err != nil {
		t.Fatal(err)
	}
	e.RunAll()
	_, start, err := e.svc.Start(e.ctx, v.ID)
	if err != nil {
		t.Fatal(err)
	}
	e.runOK(start)
	if p := e.plan(v.ID); p.Account.Sudo {
		t.Error("sudo kept after the template turned it off")
	}
	got, _ := e.svc.Get(t.Context(), v.ID)
	if got.TemplateVersion != 1 {
		t.Errorf("the server moved to version %d", got.TemplateVersion)
	}
	if calls := e.fake.Calls(); calls[0].Template.Image != "img" {
		t.Errorf("image = %q", calls[0].Template.Image)
	}
	// A template that can't be read is an error, not sudo.
	e.exec(`UPDATE templates SET current_version = 99 WHERE id = ?`, tpl.ID)
	if p, err := e.svc.Plan(e.ctx, v.ID, ""); err == nil {
		t.Errorf("planned with a template that can't be read: %+v", p.Account)
	}
}

// TestPlanNeedsTheAgentsToken: a run can't be made when the agent's
// certificates can't be read.
func TestPlanNeedsTheAgentsToken(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.bootstrapping()
	e.exec(`ALTER TABLE agent_certs RENAME TO away`)
	if _, err := e.svc.Plan(e.ctx, v.ID, "serial"); err == nil {
		t.Error("made a run without the certificates")
	}
	e.exec(`ALTER TABLE away RENAME TO agent_certs`)
}

// TestPlanCapsTheAttempts: a template version stored before attempts
// were capped plans at most config.MaxRetryAttempts.
func TestPlanCapsTheAttempts(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.bootstrapping()
	e.exec(`UPDATE template_versions SET spec = json_set(spec, '$.retries', json('{"attempts": 50}'))`)
	if p := e.plan(v.ID); p.Attempts != config.MaxRetryAttempts {
		t.Errorf("attempts = %d", p.Attempts)
	}
}

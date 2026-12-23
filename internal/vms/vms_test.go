package vms_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/enroll"
	"github.com/josegonzalez/tidepool/internal/jobs"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/providers/providertest"
	"github.com/josegonzalez/tidepool/internal/store"
	"github.com/josegonzalez/tidepool/internal/templates"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

var start = time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)

var anyTemplate = permissions.Permissions{Templates: []string{permissions.Any}}

type env struct {
	*vmstest.Env
	t      *testing.T
	st     *store.Store
	clock  *clock.Fake
	cfg    **config.Config
	fake   *providertest.Fake
	queue  *jobs.Queue
	tpls   *templates.Service
	enroll *enroll.Service
	svc    *vms.Service
	ctx    context.Context
	tpl    templates.Template
	ada    vms.Creator
}

func newEnv(t *testing.T) *env { t.Helper(); return newEnvWith(t, nil) }

// newEnvKnown is newEnv whose fake provider answered volume-create
// unsupported before Tidepool restarted, as most tests want: their
// creates make no volume-create call.
func newEnvKnown(t *testing.T) *env {
	t.Helper()
	e := newEnvWith(t, nil)
	e.exec(`INSERT INTO provider_volume_modes (provider, mode, supported, learned_at) VALUES ('fake', 'volume-create', 0, ?)`,
		e.clock.Now().UTC())
	return e
}

// newEnvWith uses p as the provider, or the env's Fake when nil.
func newEnvWith(t *testing.T, p providers.Provider) *env {
	t.Helper()
	v := vmstest.New(t, p)
	return &env{Env: v, t: t, st: v.Store, clock: v.Clock, cfg: &v.Config, fake: v.Fake, queue: v.Queue, tpls: v.Templates,
		enroll: v.Enroll, svc: v.Service, ctx: v.Ctx, tpl: v.Template,
		ada: vms.Creator{UserID: vmstest.Ada, Username: "ada", Perms: anyTemplate}}
}

func (e *env) template(name, spec string) templates.Template {
	e.t.Helper()
	return e.CreateTemplate(name, spec)
}

// create makes a server and returns it with its job.
func (e *env) create(req vms.CreateRequest) (vms.VM, jobs.Job) {
	e.t.Helper()
	v, job, err := e.svc.Create(e.ctx, e.ada, req)
	if err != nil {
		e.t.Fatal(err)
	}
	return v, job
}

func (e *env) run(job jobs.Job) error { e.t.Helper(); return e.Run(job) }

func (e *env) runOK(job jobs.Job) { e.t.Helper(); e.RunOK(job) }

func (e *env) state(id string) vms.State {
	e.t.Helper()
	v, err := e.svc.Get(e.t.Context(), id)
	if err != nil {
		e.t.Fatal(err)
	}
	return v.State
}

func (e *env) wantState(id string, want vms.State) {
	e.t.Helper()
	if got := e.state(id); got != want {
		e.t.Fatalf("state = %s, want %s", got, want)
	}
}

// running makes a server and takes it to running.
func (e *env) running() vms.VM {
	e.t.Helper()
	v, job := e.create(vms.CreateRequest{})
	e.runOK(job)
	if err := e.Bootstrap(v.ID); err != nil {
		e.t.Fatal(err)
	}
	e.wantState(v.ID, vms.StateRunning)
	v, _ = e.svc.Get(e.t.Context(), v.ID)
	return v
}

func (e *env) modes() []providers.Mode {
	var out []providers.Mode
	for _, c := range e.fake.Calls() {
		out = append(out, c.Mode)
	}
	return out
}

func TestCreateProvisions(t *testing.T) {
	t.Parallel()
	e := newEnvKnown(t)
	v, job := e.create(vms.CreateRequest{Name: "brave-otter"})
	if v.State != vms.StatePending || v.Name != "brave-otter" || v.Region != "local" || v.Arch != "amd64" ||
		v.TemplateName != "go-dev" || v.TemplateVersion != 1 || v.ProviderID != "config:fake" || job.Kind != vms.KindCreate || job.VMID != v.ID {
		t.Fatalf("created %+v, job %+v", v, job)
	}
	e.runOK(job)
	got, _ := e.svc.Get(t.Context(), v.ID)
	if got.State != vms.StateBootstrapping || got.InstanceID != "i-1" || !slices.Equal(got.Addresses.Private, []string{"10.0.0.1"}) ||
		got.OwnerName != "ada" {
		t.Fatalf("after create: %+v", got)
	}
	calls := e.fake.Calls()
	if len(calls) != 1 {
		t.Fatalf("calls = %v", e.modes())
	}
	req := calls[0]
	if req.VM == nil || req.VM.ID != v.ID || req.VM.Name != "brave-otter" || req.VM.Owner != "ada" || req.Template == nil ||
		req.Template.Image != "tidepool-go" || req.Template.Size != "small" || req.Template.Arch != "amd64" || req.Region != "local" ||
		req.Labels[vms.LabelVM] != v.ID || req.Labels[vms.LabelInstallation] != e.svc.Installation() ||
		req.Labels[vms.LabelTemplate] != e.tpl.ID || req.Labels[vms.LabelTemplateVersion] != "1" {
		t.Fatalf("create request = %+v", req)
	}
	for _, want := range []string{"#cloud-config", vms.JoinTokenFile, "TIDEPOOL_AGENT_URL=https://tidepool.example.com:8443",
		"https://tidepool.example.com/agent/download?arch=amd64", "BEGIN CERTIFICATE", "tpj_"} {
		if !strings.Contains(req.UserData, want) {
			t.Errorf("user-data lacks %q:\n%s", want, req.UserData)
		}
	}
	evs, err := e.svc.Events(t.Context(), v.ID)
	if err != nil {
		t.Fatal(err)
	}
	var kinds []string
	for _, ev := range evs {
		kinds = append(kinds, ev.Kind+" "+ev.Detail)
	}
	want := []string{"state pending", "state provisioning", "provision instance i-1 created", "state bootstrapping"}
	if !slices.Equal(kinds, want) {
		t.Errorf("events = %q, want %q", kinds, want)
	}
	// The join token in the user-data joins the server.
	token := req.UserData[strings.Index(req.UserData, "tpj_"):]
	token = token[:strings.IndexAny(token, "\\\"")]
	if _, err := e.enroll.Join(t.Context(), token, newCSR(t)); err != nil {
		t.Fatalf("joining with the user-data's token: %v", err)
	}
}

func TestCreateGeneratesNames(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v, _ := e.create(vms.CreateRequest{})
	if !vms.ValidName(v.Name) || strings.Count(v.Name, "-") != 1 {
		t.Fatalf("generated name %q", v.Name)
	}
	for name, want := range map[string]bool{
		"web": true, "a": true, "web-1": true, "web-": false, "-web": false, "Web": false, "web_1": false,
		strings.Repeat("a", 32): true, strings.Repeat("a", 33): false,
		// Shaped like an id: 26 of a-z and 2-7.
		"abcdefghijklmnopqrstuvwxyz": false, "abcdefghijklmnopqrstuvwx27": false,
		"abcdefghijklmnopqrstuvwx18": true, "abcdefghijklmnopqrstuvwxy": true, "abcdefghijklmnopqrstuvwxyza": true,
	} {
		if vms.ValidName(name) != want {
			t.Errorf("ValidName(%q) = %v", name, !want)
		}
	}
	if n := vms.GenerateName(vms.NameTries); strings.Count(n, "-") != 2 || !vms.ValidName(n) {
		t.Errorf("suffixed name %q", n)
	}
}

func TestCreateRefuses(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.create(vms.CreateRequest{Name: "taken"})
	for _, tc := range []struct {
		name  string
		req   vms.CreateRequest
		perms permissions.Permissions
		field string
		err   error
	}{
		{name: "taken name", req: vms.CreateRequest{Name: "taken"}, err: vms.ErrNameTaken},
		{name: "invalid name", req: vms.CreateRequest{Name: "Bad_Name"}, field: "name"},
		{name: "trailing hyphen", req: vms.CreateRequest{Name: "bad-"}, field: "name"},
		{name: "region", req: vms.CreateRequest{Region: "mars"}, field: "region"},
		{name: "template", req: vms.CreateRequest{Template: "nope"}, field: "template"},
		{name: "template not allowed", req: vms.CreateRequest{Template: "go-dev"}, perms: permissions.Permissions{}, field: "template"},
		{name: "no template allowed", req: vms.CreateRequest{}, perms: permissions.Permissions{}, err: vms.ErrNoTemplate},
	} {
		c := e.ada
		if tc.perms.Templates != nil || tc.field == "template" && tc.req.Template == "go-dev" || tc.err == vms.ErrNoTemplate {
			c.Perms = tc.perms
		}
		_, _, err := e.svc.Create(e.ctx, c, tc.req)
		if tc.err != nil {
			if !errors.Is(err, tc.err) {
				t.Errorf("%s: err = %v, want %v", tc.name, err, tc.err)
			}
			continue
		}
		ie, ok := errors.AsType[*vms.InvalidError](err)
		if !ok || ie.Field != tc.field || ie.Error() == "" {
			t.Errorf("%s: err = %v, want an invalid %s", tc.name, err, tc.field)
		}
	}
	// Another owner may use the name.
	bob := vms.Creator{UserID: "u2", Username: "bob", Perms: anyTemplate}
	if _, _, err := e.svc.Create(e.ctx, bob, vms.CreateRequest{Name: "taken"}); err != nil {
		t.Errorf("another owner's name: %v", err)
	}
}

func TestCreateNeedsATemplateWhenSeveralAreAllowed(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.template("py", `{"provider": "fake", "image": "py"}`)
	if _, _, err := e.svc.Create(e.ctx, e.ada, vms.CreateRequest{}); !errors.Is(err, vms.ErrNoTemplate) {
		t.Fatalf("err = %v", err)
	}
	v, _ := e.create(vms.CreateRequest{Template: "py"})
	if v.Region != "" || v.TemplateName != "py" {
		t.Fatalf("created %+v", v)
	}
}

func TestCreateWithAnUnknownProvider(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	next := **e.cfg
	next.Providers = config.Providers{{Name: "other", Type: config.ProviderTypeScript, Script: config.ProviderScript{Path: "/o.sh"}}}
	*e.cfg = &next
	_, _, err := e.svc.Create(e.ctx, e.ada, vms.CreateRequest{Template: e.tpl.ID})
	if ie, ok := errors.AsType[*vms.InvalidError](err); !ok || ie.Field != "template" {
		t.Fatalf("err = %v", err)
	}
}

func TestCreateWithCloudInitNeedsHTTPS(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	next := **e.cfg
	next.Server.PublicURL = "http://tidepool.example.com"
	*e.cfg = &next
	_, _, err := e.svc.Create(e.ctx, e.ada, vms.CreateRequest{Template: e.tpl.ID})
	if ie, ok := errors.AsType[*vms.InvalidError](err); !ok || ie.Field != "template" || !strings.Contains(ie.Problem, "https") {
		t.Fatalf("err = %v", err)
	}
	// A prebaked agent downloads nothing.
	pre := e.template("prebaked", `{"provider":"fake","image":"tidepool-go","size":"small","regions":["local"],"agent_install":"prebaked"}`)
	if _, _, err := e.svc.Create(e.ctx, e.ada, vms.CreateRequest{Template: pre.ID}); err != nil {
		t.Fatal(err)
	}
}

func TestCreateFailsAfterItsAttempts(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v, job := e.create(vms.CreateRequest{})
	e.fake.FailNext(providers.ModeCreate, errors.New("boom"), errors.New("boom"))
	if err := e.run(job); err == nil {
		t.Fatal("the first attempt succeeded")
	}
	e.wantState(v.ID, vms.StateProvisioning)
	// The last attempt fails the server.
	j, _ := e.queue.Get(t.Context(), job.ID)
	j.Attempts = j.MaxAttempts
	if err := e.svc.RunJob(t.Context(), j); err == nil {
		t.Fatal("the last attempt succeeded")
	}
	got, _ := e.svc.Get(t.Context(), v.ID)
	if got.State != vms.StateFailed || !strings.Contains(got.Error, "exited") {
		t.Fatalf("after the last attempt: %+v", got)
	}
	evs, _ := e.svc.Events(t.Context(), v.ID)
	var errs int
	for _, ev := range evs {
		if ev.Kind == "error" {
			errs++
		}
	}
	if errs != 2 {
		t.Errorf("error events = %d", errs)
	}
}

func TestCreateUnsupportedFailsAtOnce(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v, job := e.create(vms.CreateRequest{})
	e.fake.FailNext(providers.ModeCreate, &providers.Error{Provider: "fake", Mode: providers.ModeCreate,
		Kind: providers.KindUnsupported, Err: providers.ErrUnsupported, Stderr: strings.Repeat("x", 5000)})
	err := e.run(job)
	if !jobs.IsPermanent(err) {
		t.Fatalf("err = %v, want permanent", err)
	}
	e.wantState(v.ID, vms.StateFailed)
}

func TestCreateKeepsTheTokenOutOfTheLog(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v, job := e.create(vms.CreateRequest{})
	// A provider that prints its request's user-data.
	e.fake.FailNext(providers.ModeCreate, &providers.Error{Provider: "fake", Mode: providers.ModeCreate, Kind: providers.KindExit,
		Err: errors.New("exit"), Stderr: "will be replaced"})
	_ = e.run(job)
	evs, _ := e.svc.Events(t.Context(), v.ID)
	for _, ev := range evs {
		if strings.Contains(ev.Detail, "tpj_") {
			t.Errorf("event holds a token: %q", ev.Detail)
		}
	}
}

func TestCreateOvertaken(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v, job := e.create(vms.CreateRequest{})
	if _, _, err := e.svc.Terminate(e.ctx, v.ID); err != nil {
		t.Fatal(err)
	}
	// The terminate cancelled the create; run anyway, it does nothing.
	e.runOK(job)
	if len(e.fake.Calls()) != 0 {
		t.Fatalf("calls = %v", e.modes())
	}
}

func TestCreateRecordsAnInstanceTerminatedMeanwhile(t *testing.T) {
	t.Parallel()
	e := newEnvKnown(t)
	v, job := e.create(vms.CreateRequest{})
	hang := e.fake.HangNext()
	done := make(chan error, 1)
	go func() { done <- e.run(job) }()
	<-hang.Started
	_, tjob, err := e.svc.Terminate(e.ctx, v.ID)
	if err != nil {
		t.Fatal(err)
	}
	hang.Release()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	got, _ := e.svc.Get(t.Context(), v.ID)
	if got.State != vms.StateTerminating || got.InstanceID != "i-1" {
		t.Fatalf("after the create: %+v", got)
	}
	e.runOK(tjob)
	e.wantState(v.ID, vms.StateTerminated)
	if m := e.modes(); !slices.Equal(m, []providers.Mode{providers.ModeCreate, providers.ModeList, providers.ModeDestroy, providers.ModeStatus}) {
		t.Errorf("modes = %v", m)
	}
}

func TestCreateWithoutItsTemplateVersion(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v, job := e.create(vms.CreateRequest{})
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

func TestStopAndStart(t *testing.T) {
	t.Parallel()
	e := newEnvKnown(t)
	v := e.running()
	if v.RunningSince.IsZero() {
		t.Error("running_since unset")
	}
	stopped, job, err := e.svc.Stop(e.ctx, v.ID)
	if err != nil || stopped.State != vms.StateStopping || job.Kind != vms.KindStop {
		t.Fatalf("Stop = %+v, %+v, %v", stopped, job, err)
	}
	if _, _, err := e.svc.Stop(e.ctx, v.ID); !errors.Is(err, vms.ErrState) {
		t.Errorf("stopping twice: %v", err)
	}
	e.runOK(job)
	got, _ := e.svc.Get(t.Context(), v.ID)
	if got.State != vms.StateStopped || !got.RunningSince.IsZero() {
		t.Fatalf("after stop: %+v", got)
	}
	started, job, err := e.svc.Start(e.ctx, v.ID)
	if err != nil || started.State != vms.StateBootstrapping {
		t.Fatalf("Start = %+v, %v", started, err)
	}
	e.runOK(job)
	e.wantState(v.ID, vms.StateBootstrapping)
	if err := e.Bootstrap(v.ID); err != nil {
		t.Fatal(err)
	}
	e.wantState(v.ID, vms.StateRunning)
	if m := e.modes(); !slices.Equal(m, []providers.Mode{providers.ModeCreate, providers.ModeStop, providers.ModeStart}) {
		t.Errorf("modes = %v", m)
	}
	// Starting a running server is refused, and the agent connecting
	// again changes nothing.
	if _, _, err := e.svc.Start(e.ctx, v.ID); !errors.Is(err, vms.ErrState) {
		t.Errorf("starting a running server: %v", err)
	}
	if err := e.Bootstrap(v.ID); err != nil {
		t.Error(err)
	}
	if err := e.svc.Bootstrapped(t.Context(), "nope", vms.Result{OK: true}); err != nil {
		t.Error(err)
	}
}

func TestStopAndStartFail(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.running()
	_, job, _ := e.svc.Stop(e.ctx, v.ID)
	e.fake.FailNext(providers.ModeStop, errors.New("no"))
	j, _ := e.queue.Get(t.Context(), job.ID)
	j.Attempts = j.MaxAttempts
	if err := e.svc.RunJob(t.Context(), j); err == nil {
		t.Fatal("stop succeeded")
	}
	e.wantState(v.ID, vms.StateFailed)

	w := e.running()
	_, job, _ = e.svc.Stop(e.ctx, w.ID)
	e.runOK(job)
	_, job, _ = e.svc.Start(e.ctx, w.ID)
	e.fake.FailNext(providers.ModeStart, errors.New("no"))
	j, _ = e.queue.Get(t.Context(), job.ID)
	j.Attempts = j.MaxAttempts
	if err := e.svc.RunJob(t.Context(), j); err == nil {
		t.Fatal("start succeeded")
	}
	e.wantState(w.ID, vms.StateFailed)
}

func TestJobsOvertakenDoNothing(t *testing.T) {
	t.Parallel()
	e := newEnvKnown(t)
	v := e.running()
	_, stop, _ := e.svc.Stop(e.ctx, v.ID)
	e.runOK(stop)
	_, start, _ := e.svc.Start(e.ctx, v.ID)
	_, stop2, _ := e.svc.Stop(e.ctx, v.ID)
	// The start finds the server stopping and leaves it.
	e.runOK(start)
	e.runOK(stop2)
	e.wantState(v.ID, vms.StateStopped)
	if m := e.modes(); !slices.Equal(m, []providers.Mode{providers.ModeCreate, providers.ModeStop, providers.ModeStop}) {
		t.Errorf("modes = %v", m)
	}
	// A terminate that finds the server terminated does nothing either.
	_, term, _ := e.svc.Terminate(e.ctx, v.ID)
	e.runOK(term)
	e.runOK(term)
}

func TestTerminate(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.running()
	// The agent's certificate and an unused token.
	if _, _, err := e.enroll.CreateToken(e.ctx, enroll.NewToken{Kind: pki.KindVM, TargetID: v.ID}); err != nil {
		t.Fatal(err)
	}
	got, job, err := e.svc.Terminate(e.ctx, v.ID)
	if err != nil || got.State != vms.StateTerminating || job.Kind != vms.KindTerminate || job.MaxAttempts != 0 {
		t.Fatalf("Terminate = %+v, %+v, %v", got, job, err)
	}
	var usable int
	_ = e.st.DB().QueryRow(`SELECT count(*) FROM join_tokens WHERE target_id = ? AND used_at IS NULL AND revoked_at IS NULL`, v.ID).Scan(&usable)
	if usable != 0 {
		t.Errorf("%d tokens still usable", usable)
	}
	if _, _, err := e.svc.Terminate(e.ctx, v.ID); !errors.Is(err, vms.ErrState) {
		t.Errorf("terminating twice: %v", err)
	}
	// Terminating servers get no identity token.
	if _, err := e.svc.Lookup(t.Context(), v.ID); !errors.Is(err, vms.ErrUnknown) {
		t.Errorf("Lookup = %v", err)
	}
	e.runOK(job)
	got, _ = e.svc.Get(t.Context(), v.ID)
	if got.State != vms.StateTerminated || got.TerminatedAt.IsZero() {
		t.Fatalf("after terminate: %+v", got)
	}
	// The name is free again, and the list leaves terminated servers out.
	if _, _, err := e.svc.Create(e.ctx, e.ada, vms.CreateRequest{Name: v.Name}); err != nil {
		t.Errorf("reusing the name: %v", err)
	}
	list, _ := e.svc.List(t.Context(), vms.Filter{OwnerID: "u1"})
	if len(list) != 1 || list[0].ID == v.ID {
		t.Errorf("list = %+v", list)
	}
	all, _ := e.svc.List(t.Context(), vms.Filter{OwnerID: "u1", Terminated: true})
	if len(all) != 2 {
		t.Errorf("with terminated = %d", len(all))
	}
}

func TestTerminateRetries(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.running()
	_, job, _ := e.svc.Terminate(e.ctx, v.ID)
	e.fake.FailNext(providers.ModeDestroy, errors.New("no"))
	if err := e.run(job); err == nil {
		t.Fatal("destroy failure ignored")
	}
	e.fake.FailNext(providers.ModeStatus, errors.New("no"))
	if err := e.run(job); err == nil {
		t.Fatal("status failure ignored")
	}
	e.wantState(v.ID, vms.StateTerminating)
	e.runOK(job)
	e.wantState(v.ID, vms.StateTerminated)
}

// lingering is a provider whose instances stay after destroy.
type lingering struct{ *providertest.Fake }

func (l lingering) Call(ctx context.Context, req providers.Request) (providers.Response, error) {
	if req.Mode == providers.ModeStatus {
		return providers.Response{Result: []byte(`{"state":"running"}`)}, nil
	}
	if req.Mode == providers.ModeDestroy {
		return providers.Response{}, nil
	}
	return l.Fake.Call(ctx, req)
}

func TestTerminateWaitsUntilGone(t *testing.T) {
	t.Parallel()
	e := newEnvWith(t, lingering{&providertest.Fake{Name: "fake"}})
	w := e.running()
	_, job, _ := e.svc.Terminate(e.ctx, w.ID)
	if err := e.run(job); err == nil || !strings.Contains(err.Error(), "still reports") {
		t.Fatalf("err = %v", err)
	}
	e.wantState(w.ID, vms.StateTerminating)
}

func TestTerminateWaitsForRunningJobs(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v, create := e.create(vms.CreateRequest{})
	// The create is running elsewhere: claimed, but not by this test.
	if _, err := e.st.DB().Exec(`UPDATE jobs SET state = 'running' WHERE id = ?`, create.ID); err != nil {
		t.Fatal(err)
	}
	_, job, err := e.svc.Terminate(e.ctx, v.ID)
	if err != nil {
		t.Fatal(err)
	}
	// A running create isn't cancelled: the terminate waits for it.
	if err := e.run(job); err == nil || !strings.Contains(err.Error(), "waiting for the server's other jobs") {
		t.Fatalf("err = %v", err)
	}
	if got, err := e.queue.Get(e.ctx, create.ID); err != nil || got.State != jobs.StateRunning {
		t.Fatalf("create = %+v, %v", got, err)
	}
	if _, err := e.st.DB().Exec(`UPDATE jobs SET state = 'succeeded' WHERE id = ?`, create.ID); err != nil {
		t.Fatal(err)
	}
	// It made no instance, which list confirms.
	e.runOK(job)
	e.wantState(v.ID, vms.StateTerminated)
	if got := fmt.Sprint(e.modes()); got != "[list]" {
		t.Errorf("calls = %s", got)
	}
}

func TestLookup(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.running()
	o, err := e.svc.Lookup(t.Context(), v.ID)
	if err != nil || o.Username != "ada" || o.Template != "go-dev" {
		t.Fatalf("Lookup = %+v, %v", o, err)
	}
	if _, err := e.svc.Lookup(t.Context(), "nope"); !errors.Is(err, vms.ErrUnknown) {
		t.Errorf("unknown: %v", err)
	}
	if _, err := e.st.DB().Exec(`UPDATE users SET disabled_at = ? WHERE id = 'u1'`, start); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Lookup(t.Context(), v.ID); !errors.Is(err, vms.ErrUnknown) {
		t.Errorf("disabled owner: %v", err)
	}
}

func TestListFilters(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	a := e.running()
	e.clock.Advance(time.Second)
	py := e.template("py", `{"provider": "fake", "image": "py"}`)
	b, _ := e.create(vms.CreateRequest{Template: "py"})
	for _, tc := range []struct {
		f    vms.Filter
		want []string
	}{
		{vms.Filter{}, []string{b.ID, a.ID}},
		{vms.Filter{State: vms.StateRunning}, []string{a.ID}},
		{vms.Filter{TemplateID: py.ID}, []string{b.ID}},
		{vms.Filter{OwnerID: "u2"}, nil},
		{vms.Filter{IDs: []string{a.ID}}, []string{a.ID}},
		{vms.Filter{IDs: []string{}}, nil},
	} {
		list, err := e.svc.List(t.Context(), tc.f)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, v := range list {
			got = append(got, v.ID)
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("List(%+v) = %v, want %v", tc.f, got, tc.want)
		}
	}
}

func TestStates(t *testing.T) {
	t.Parallel()
	for _, s := range vms.States {
		if !s.Valid() {
			t.Errorf("%s invalid", s)
		}
	}
	if vms.State("nope").Valid() {
		t.Error("nope valid")
	}
}

func TestGetUnknown(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	if _, err := e.svc.Get(t.Context(), "nope"); !errors.Is(err, vms.ErrNotFound) {
		t.Fatalf("err = %v", err)
	}
	if _, _, err := e.svc.Stop(e.ctx, "nope"); !errors.Is(err, vms.ErrNotFound) {
		t.Fatalf("stop: %v", err)
	}
}

func TestInstallationIsKept(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	again, err := vms.New(t.Context(), vms.Options{Store: e.st, Queue: jobs.New(e.st, jobs.Options{Clock: e.clock}), Config: func() *config.Config { return *e.cfg }})
	if err != nil {
		t.Fatal(err)
	}
	if again.Installation() != e.svc.Installation() || e.svc.Installation() == "" {
		t.Fatalf("installations %q and %q", again.Installation(), e.svc.Installation())
	}
}

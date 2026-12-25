package vms_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/dotfiles"
	"github.com/josegonzalez/tidepool/internal/homeseed"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// setDotfiles gives ada dotfiles settings.
func (e *env) setDotfiles(s dotfiles.Settings) {
	e.t.Helper()
	if _, err := e.Dotfiles.Set(e.ctx, vmstest.Ada, s); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) stepOK(id, run, step string) {
	e.t.Helper()
	if err := e.svc.ReportStep(e.t.Context(), id, vms.StepReport{Run: run, Step: step, Status: vms.StatusSucceeded}); err != nil {
		e.t.Fatal(err)
	}
}

// TestDotfilesPlan: the dotfiles step runs once per new home, after
// home_seed, for an owner with dotfiles settings.
func TestDotfilesPlan(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	if p := e.plan(e.bootstrapping().ID); p.Dotfiles != nil || slices.Contains(p.Steps, vms.StepDotfiles) {
		t.Errorf("plan without dotfiles = %+v", p)
	}
	e.setDotfiles(dotfiles.Settings{Script: "true\n"})
	e.template("seeded", seededSpec)
	v, job := e.create(vms.CreateRequest{Template: "seeded"})
	e.runOK(job)
	p := e.plan(v.ID)
	if strings.Join(p.Steps, ",") != "sshd,account,home_seed,dotfiles" || p.Dotfiles == nil || p.Dotfiles.OnlyIfNew {
		t.Fatalf("plan = %+v, steps %v", p.Dotfiles, p.Steps)
	}
	seeded := func(id string) int {
		return e.count(`SELECT count(*) FROM vms WHERE id = ? AND home_seeded_at IS NOT NULL`, id)
	}
	// With a dotfiles step after it, home_seed's success doesn't mark
	// the home seeded: a run that ends between them runs both again.
	e.stepOK(v.ID, p.Run, vms.StepHomeSeed)
	if seeded(v.ID) != 0 {
		t.Error("home_seed marked the home seeded before the dotfiles ran")
	}
	e.stepOK(v.ID, p.Run, vms.StepDotfiles)
	if seeded(v.ID) != 1 {
		t.Error("the dotfiles step didn't mark the home seeded")
	}
	if p := e.plan(v.ID); p.Dotfiles != nil || p.HomeSeed != nil {
		t.Errorf("plan after the dotfiles ran = %+v, %+v", p.Dotfiles, p.HomeSeed)
	}
	// A run keeps the steps it was made with.
	if got := e.plan(v.ID).Steps; !slices.Contains(got, vms.StepDotfiles) {
		t.Errorf("the run's steps = %v", got)
	}

	// Without home files there is no home_seed step, and the dotfiles
	// still run.
	w := e.bootstrapping()
	pw := e.plan(w.ID)
	if pw.HomeSeed != nil || pw.Dotfiles == nil || pw.Steps[len(pw.Steps)-1] != vms.StepDotfiles {
		t.Fatalf("plan = %v", pw.Steps)
	}
	// A run that finishes makes the home not new: a start doesn't run
	// them again.
	if err := e.svc.Bootstrapped(t.Context(), w.ID, vms.Result{Run: pw.Run, OK: true}); err != nil {
		t.Fatal(err)
	}
	e.stop(w.ID)
	e.start(w.ID)
	if p := e.plan(w.ID); p.Dotfiles != nil || slices.Contains(p.Steps, vms.StepDotfiles) {
		t.Errorf("plan after a start = %v", p.Steps)
	}

	// Volume mode has no home_seed step, and a new home still gets the
	// dotfiles.
	e.template("volumed", `{"provider": "fake", "image": "img", "size": "small", "regions": ["local"],
		"home_seed": {"mode": "volume", "user_snapshots": true}}`)
	u, job := e.create(vms.CreateRequest{Template: "volumed"})
	e.runOK(job)
	if p := e.plan(u.ID); p.HomeSeed != nil || p.Dotfiles == nil {
		t.Errorf("volume plan = %+v, %+v", p.HomeSeed, p.Dotfiles)
	}

	// Bob has none.
	b, job, err := e.svc.Create(e.ctx, e.bob(), vms.CreateRequest{Template: "go-dev"})
	if err != nil {
		t.Fatal(err)
	}
	e.runOK(job)
	if p := e.plan(b.ID); p.Dotfiles != nil {
		t.Errorf("bob's plan = %+v", p.Dotfiles)
	}
}

// TestDotfilesPlanSeedSnapshot: a home made from the template's seed
// snapshot holds the template's files, and is new still for its owner's
// dotfiles. One restored from a snapshot of the owner's own home isn't:
// their dotfiles ran in it.
func TestDotfilesPlanSeedSnapshot(t *testing.T) {
	t.Parallel()
	e := snapEnv(t)
	v, _ := e.withData()
	home := e.volumesOf(v.ID)[vms.VolumeHome]
	n := e.snapshot(home.ID)
	tpl := e.template("homeseed", `{"provider": "fake", "image": "x", "size": "small", "regions": ["local"],
		"home_seed": {"mode": "volume", "snapshot": "`+n.ID+`"}}`)
	if _, err := e.Dotfiles.Set(e.ctx, vmstest.Bob, dotfiles.Settings{Script: "true\n"}); err != nil {
		t.Fatal(err)
	}
	e.setDotfiles(dotfiles.Settings{Script: "true\n"})
	bv, job, err := e.svc.Create(e.ctx, vms.Creator{UserID: vmstest.Bob, Username: "bob", Perms: anyTemplate}, vms.CreateRequest{Template: tpl.ID})
	if err != nil {
		t.Fatal(err)
	}
	e.runOK(job)
	vol := e.volumesOf(bv.ID)[vms.VolumeHome]
	seeded := func(id string) int {
		return e.count(`SELECT count(*) FROM volumes WHERE id = ? AND seeded_at IS NOT NULL`, id)
	}
	p := e.plan(bv.ID)
	if vol.SourceSnapshotID != n.ID || seeded(vol.ID) != 0 || p.HomeSeed != nil || p.Dotfiles == nil || p.Dotfiles.OnlyIfNew ||
		p.Steps[len(p.Steps)-1] != vms.StepDotfiles {
		t.Fatalf("seeded home: volume %+v, seeded %d, plan %+v, steps %v", vol, seeded(vol.ID), p.Dotfiles, p.Steps)
	}
	// Once they ran, the home isn't new.
	e.stepOK(bv.ID, p.Run, vms.StepDotfiles)
	if seeded(vol.ID) != 1 || e.plan(bv.ID).Dotfiles != nil {
		t.Error("the dotfiles step didn't mark the seeded home")
	}

	// Ada's home, restored from her own snapshot of it.
	e.terminated(v.ID)
	if _, err := e.svc.DeleteVolume(e.ctx, home.ID); err != nil {
		t.Fatal(err)
	}
	e.runKind(vms.KindVolumeDelete)
	restored, err := e.svc.RestoreSnapshot(e.ctx, n.ID, vms.RestoreRequest{Kind: vms.VolumeHome})
	if err != nil {
		t.Fatal(err)
	}
	e.runKind(vms.KindVolumeRestore)
	w, job := e.create(vms.CreateRequest{Template: e.tpl.ID})
	e.runOK(job)
	if got := e.volumesOf(w.ID)[vms.VolumeHome]; got.ID != restored.ID || seeded(got.ID) != 1 {
		t.Fatalf("restored home = %+v, seeded %d", got, seeded(got.ID))
	}
	if p := e.plan(w.ID); p.Dotfiles != nil || slices.Contains(p.Steps, vms.StepDotfiles) {
		t.Errorf("plan of a restored home = %+v, steps %v", p.Dotfiles, p.Steps)
	}
}

// TestDotfilesPlanJob: a job's server never runs its owner's dotfiles,
// whatever home it has.
func TestDotfilesPlanJob(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.setDotfiles(dotfiles.Settings{Script: "true\n"})
	e.template("attached", `{"provider": "fake", "image": "img", "size": "small", "regions": ["local"],
		"jobs": {"attach_volumes": true}}`)
	for _, tpl := range []string{"attached", "go-dev"} {
		v, job, err := e.svc.CreateJob(e.ctx, e.ada, vms.CreateRequest{Template: tpl}, nil)
		if err != nil {
			t.Fatal(err)
		}
		e.runOK(job)
		if p := e.plan(v.ID); p.Dotfiles != nil || slices.Contains(p.Steps, vms.StepDotfiles) || p.Repo != nil {
			t.Errorf("the plan of a job on %s = %+v, steps %v", tpl, p.Dotfiles, p.Steps)
		}
		e.terminated(v.ID)
	}
	// A server of the same template that isn't a job's runs them.
	v, job := e.create(vms.CreateRequest{Template: "attached"})
	e.runOK(job)
	if p := e.plan(v.ID); p.Dotfiles == nil {
		t.Errorf("plan = %v", p.Steps)
	}
}

// TestDotfilesPlanSync: in sync mode the agent decides whether the home
// is new.
func TestDotfilesPlanSync(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	e.setDotfiles(dotfiles.Settings{Repo: "https://example.com/ada/dotfiles.git"})
	if _, err := e.Homes.CreateFile(t.Context(), vmstest.Ada, homeseed.File{Path: ".profile", Content: "x"}); err != nil {
		t.Fatal(err)
	}
	s := e.server()
	p := e.plan(s.ID)
	if p.Dotfiles == nil || !p.Dotfiles.OnlyIfNew || slices.Index(p.Steps, vms.StepDotfiles) != slices.Index(p.Steps, vms.StepHomeSeed)+1 {
		t.Errorf("sync plan = %+v, steps %v", p.Dotfiles, p.Steps)
	}
}

// TestRepoPlan: a server created with a repository gets the repo step
// on every run, and the devcontainer step when its template supports
// devcontainers.
func TestRepoPlan(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v, job := e.create(vms.CreateRequest{Template: "go-dev", Repo: "git@github.com:acme/api.git", Branch: "feat/x"})
	if v.Repo != "git@github.com:acme/api.git" || v.Branch != "feat/x" {
		t.Errorf("created = %q %q", v.Repo, v.Branch)
	}
	e.runOK(job)
	got, err := e.svc.Get(t.Context(), v.ID)
	if err != nil || got.Repo != v.Repo || got.Branch != "feat/x" {
		t.Errorf("read = %q %q, %v", got.Repo, got.Branch, err)
	}
	if details, _ := e.lastAudit(v.ID, "vm.create"); details["repo"] != v.Repo || details["branch"] != "feat/x" {
		t.Errorf("audited %v", details)
	}
	p := e.plan(v.ID)
	// Without a data volume the repository goes into the home.
	if p.Repo == nil || *p.Repo != (vms.RepoPlan{URL: v.Repo, Branch: "feat/x", Dir: "/home/ada/api"}) || p.Devcontainer ||
		p.Steps[len(p.Steps)-1] != vms.StepRepo {
		t.Fatalf("plan = %+v, steps %v", p.Repo, p.Steps)
	}
	// A start's run has the step again: the agent leaves a folder that
	// is there.
	if err := e.svc.Bootstrapped(t.Context(), v.ID, vms.Result{Run: p.Run, OK: true}); err != nil {
		t.Fatal(err)
	}
	e.stop(v.ID)
	e.start(v.ID)
	if p := e.plan(v.ID); !slices.Contains(p.Steps, vms.StepRepo) {
		t.Errorf("steps after a start = %v", p.Steps)
	}

	// A template with devcontainers builds the repository's.
	e.template("contained", `{"provider": "fake", "image": "img", "size": "small", "regions": ["local"], "devcontainers": true}`)
	w, job := e.create(vms.CreateRequest{Template: "contained", Repo: "https://example.com/acme/web", Session: true})
	e.runOK(job)
	pw := e.plan(w.ID)
	if pw.Repo == nil || pw.Repo.Dir != "/home/ada/web" || pw.Repo.Branch != "" || !pw.Devcontainer ||
		!strings.HasSuffix(strings.Join(pw.Steps, ","), "repo,devcontainer") {
		t.Fatalf("plan = %+v, steps %v", pw.Repo, pw.Steps)
	}
	if details, _ := e.lastAudit(w.ID, "vm.create"); details["repo"] != "https://example.com/acme/web" || details["branch"] != nil {
		t.Errorf("audited %v", details)
	}
	// Without a repository there is no devcontainer to build.
	x, job := e.create(vms.CreateRequest{Template: "contained"})
	e.runOK(job)
	if p := e.plan(x.ID); p.Repo != nil || p.Devcontainer || slices.Contains(p.Steps, vms.StepDevcontainer) {
		t.Errorf("plan without a repo = %v", p.Steps)
	}

	// What a create refuses.
	for field, req := range map[string]vms.CreateRequest{
		"repo":   {Template: "go-dev", Repo: "https://ada:pw@example.com/x.git"},
		"branch": {Template: "go-dev", Branch: "main"},
	} {
		_, _, err := e.svc.Create(e.ctx, e.ada, req)
		if ie, ok := errors.AsType[*vms.InvalidError](err); !ok || ie.Field != field {
			t.Errorf("create with a bad %s = %v", field, err)
		}
	}
	if _, _, err := e.svc.Create(e.ctx, e.ada, vms.CreateRequest{Template: "go-dev", Repo: "https://example.com/x.git", Branch: "-x"}); err == nil {
		t.Error("create took a bad branch")
	}
	for _, repo := range []string{"file:///x", "ext::sh", "https://ada@example.com/x.git", "https://example.com/acme/.github",
		"ssh://-oProxyCommand=id@example.com/x.git"} {
		if _, _, err := e.svc.Create(e.ctx, e.ada, vms.CreateRequest{Template: "go-dev", Repo: repo}); err == nil {
			t.Errorf("create took %q", repo)
		}
	}
	// A repository on a template with devcontainers runs the
	// repository's own configuration as the owner, so an API token
	// can't ask for one; it can on a template without them, and without
	// a repository.
	// A caller that doesn't say it is a browser session is taken for a
	// token.
	if _, _, err := e.svc.Create(e.ctx, e.ada, vms.CreateRequest{Template: "contained", Repo: "https://example.com/acme/web"}); !errors.Is(err, vms.ErrRepoNeedsSession) {
		t.Errorf("a token's create with a repo on a devcontainer template = %v", err)
	}
	for _, req := range []vms.CreateRequest{{Template: "contained", Name: "no-repo"},
		{Template: "go-dev", Name: "no-devcontainers", Repo: "https://example.com/acme/web"}} {
		if _, _, err := e.svc.Create(e.ctx, e.ada, req); err != nil {
			t.Errorf("a token's create of %s = %v", req.Name, err)
		}
	}
	// A stored URL without a name, as a rule that changed leaves,
	// clones nothing.
	e.exec(`UPDATE vms SET repo = 'https://example.com/' WHERE id = ?`, x.ID)
	if p := e.plan(x.ID); p.Repo != nil {
		t.Errorf("plan of a nameless repo = %+v", p.Repo)
	}
}

// TestRepoPlanClaim: a create that claims a pool server records its
// repository, and the claim's run clones it.
func TestRepoPlanClaim(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	tpl := e.warm(`{"mode": "fixed", "size": 1}`)
	e.fill(tpl.ID)
	e.beatPool(tpl.ID)
	v, job := e.create(vms.CreateRequest{Template: tpl.Name, Repo: "https://example.com/acme/api.git"})
	if v.Pool != vms.PoolClaimed || v.Repo == "" {
		t.Fatalf("claimed = %+v", v)
	}
	e.runOK(job)
	if p := e.plan(v.ID); p.Repo == nil || !slices.Contains(p.Steps, vms.StepRepo) {
		t.Errorf("claim plan = %+v, steps %v", p.Repo, p.Steps)
	}
	if details, _ := e.lastAudit(v.ID, "vm.create"); details["repo"] != v.Repo || details["from_pool"] != true {
		t.Errorf("audited %v", details)
	}
}

// TestDotfilesPlanClaim: a pool server has no owner until a create
// claims it, so its own run has no dotfiles step; the claim's run makes
// the owner's home and runs their dotfiles in it.
func TestDotfilesPlanClaim(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.setDotfiles(dotfiles.Settings{Script: "true\n"})
	tpl := e.warm(`{"mode": "fixed", "size": 1}`)
	pool := e.fill(tpl.ID)
	if p := e.plan(pool[0].ID); p.Dotfiles != nil || slices.Contains(p.Steps, vms.StepDotfiles) {
		t.Fatalf("an unclaimed pool server's plan = %+v, steps %v", p.Dotfiles, p.Steps)
	}
	e.beatPool(tpl.ID)
	v, job := e.create(vms.CreateRequest{Template: tpl.Name})
	if v.Pool != vms.PoolClaimed || v.ID != pool[0].ID {
		t.Fatalf("claimed = %+v", v)
	}
	e.runOK(job)
	p := e.plan(v.ID)
	if p.Dotfiles == nil || p.Steps[len(p.Steps)-1] != vms.StepDotfiles {
		t.Fatalf("the claim's plan = %+v, steps %v", p.Dotfiles, p.Steps)
	}
	// Once they ran the home isn't new, as on any server.
	e.stepOK(v.ID, p.Run, vms.StepDotfiles)
	if e.plan(v.ID).Dotfiles != nil {
		t.Error("the dotfiles are planned again after they ran")
	}
}

// TestOwnerStepsDeadline: the owner's steps of the run under way count
// on top of the template's bootstrap deadline.
func TestOwnerStepsDeadline(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.setDotfiles(dotfiles.Settings{Script: "true\n"})
	v, job := e.create(vms.CreateRequest{Repo: "https://example.com/acme/api.git"})
	e.runOK(job)
	if err := e.svc.AgentConnected(t.Context(), v.ID, "1.0"); err != nil {
		t.Fatal(err)
	}
	if p := e.plan(v.ID); !slices.Contains(p.Steps, vms.StepDotfiles) || !slices.Contains(p.Steps, vms.StepRepo) {
		t.Fatalf("steps = %v", p.Steps)
	}
	check := func() {
		t.Helper()
		if err := e.svc.CheckFailures(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	// Past the template's own deadline the server still has the
	// dotfiles' 10 minutes and the clone's 15.
	e.clock.Advance(vms.BootstrapDeadline(e.tpl.Settings, true) + 25*time.Minute - time.Second)
	check()
	e.wantState(v.ID, vms.StateBootstrapping)
	e.clock.Advance(time.Second)
	check()
	e.wantState(v.ID, vms.StateFailed)
}

func TestServerDotfiles(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.running()
	if got, err := e.svc.Dotfiles(t.Context(), v.ID); err != nil || !got.Empty() {
		t.Errorf("none = %+v, %v", got, err)
	}
	e.setDotfiles(dotfiles.Settings{Repo: "https://example.com/ada/dotfiles.git", Command: "make"})
	if got, err := e.svc.Dotfiles(t.Context(), v.ID); err != nil || got.Command != "make" {
		t.Errorf("settings = %+v, %v", got, err)
	}
	if _, err := e.svc.Dotfiles(t.Context(), "nope"); !errors.Is(err, vms.ErrUnknown) {
		t.Errorf("unknown = %v", err)
	}
	// An unclaimed pool server has no owner, and a terminated one no
	// agent.
	tpl := e.warm(`{"mode": "fixed", "size": 1}`)
	pool := e.fill(tpl.ID)
	if _, err := e.svc.Dotfiles(t.Context(), pool[0].ID); !errors.Is(err, vms.ErrUnknown) {
		t.Errorf("pool server = %v", err)
	}
	e.exec(`UPDATE vms SET state = 'terminated' WHERE id = ?`, v.ID)
	if _, err := e.svc.Dotfiles(t.Context(), v.ID); !errors.Is(err, vms.ErrUnknown) {
		t.Errorf("terminated = %v", err)
	}
	e.exec(`DROP TABLE user_dotfiles`)
	x, job := e.create(vms.CreateRequest{Template: "go-dev"})
	e.runOK(job)
	if _, err := e.svc.Dotfiles(t.Context(), x.ID); err == nil || errors.Is(err, vms.ErrUnknown) {
		t.Errorf("a store fault = %v", err)
	}
	// The plan fails too, rather than leave the step out.
	if _, err := e.svc.Plan(t.Context(), x.ID, ""); err == nil {
		t.Error("the plan read past a store fault")
	}
}

// dotfilesLines are the server's dotfiles step lines, as status and
// detail.
func (e *env) dotfilesLines(id string) []string {
	e.t.Helper()
	evs, err := e.svc.Events(e.t.Context(), id)
	if err != nil {
		e.t.Fatal(err)
	}
	var out []string
	for _, ev := range evs {
		if ev.Kind == vms.EventStep && ev.Step == vms.StepDotfiles {
			out = append(out, ev.Status+": "+ev.Detail)
		}
	}
	return out
}

// dotAgent is a server's agent, for dotfiles runs: it keeps the runs it
// was asked to start, and answers them and what it is asked about a run
// under way as the test says.
type dotAgent struct {
	// asked are the ids of the runs it was asked to start, and probes
	// how often it was asked whether one is under way.
	asked  []int64
	probes int
	// answer is its answer to a run, and err its failure; busy what it
	// says of a run under way, and probeErr that it can't be asked.
	answer   vms.DotfilesState
	err      error
	busy     bool
	probeErr error
	// ended and status are the last run it says ended, and how.
	ended  int64
	status string
	// on runs before it answers a run.
	on func(id string, run int64)
}

func (a *dotAgent) run(_ context.Context, id string, run int64) (vms.AgentAnswer, error) {
	if run == 0 {
		a.probes++
		if a.busy {
			return vms.AgentAnswer{State: vms.DotfilesTaken}, a.probeErr
		}
		return vms.AgentAnswer{State: vms.DotfilesIdle, Ended: a.ended, Status: a.status}, a.probeErr
	}
	a.asked = append(a.asked, run)
	if a.on != nil {
		a.on(id, run)
	}
	return vms.AgentAnswer{State: a.answer}, a.err
}

// TestRunDotfiles: a run of the owner's dotfiles on a running server
// is started, not waited for: the request is audited and written to the
// progress log before the agent is asked, and the agent's reports of
// that run become its lines.
func TestRunDotfiles(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.running()
	before := len(e.dotfilesLines(v.ID))
	lines := func() []string { return e.dotfilesLines(v.ID)[before:] }
	running := func() int {
		return e.count(`SELECT count(*) FROM vms WHERE id = ? AND dotfiles_run_at IS NOT NULL`, v.ID)
	}
	var cur int64
	report := func(status, detail string) {
		t.Helper()
		if err := e.svc.ReportDotfiles(t.Context(), v.ID, vms.DotfilesReport{Run: cur, Status: status, Detail: detail}); err != nil {
			t.Fatal(err)
		}
	}
	start := func() {
		t.Helper()
		run, err := e.svc.RunDotfiles(e.ctx, v.ID)
		if err != nil {
			t.Fatal(err)
		}
		cur = run.EventID
	}
	// A report without a run under way is dropped.
	report(vms.StatusSucceeded, "nobody asked")
	if got := lines(); len(got) != 0 {
		t.Fatalf("lines before a run = %q", got)
	}
	// Without a tunnel the agent can't be asked: the log says so, and
	// the server is free for another run.
	if _, err := e.svc.RunDotfiles(e.ctx, v.ID); !errors.Is(err, vms.ErrNoDotfilesRun) || !strings.Contains(err.Error(), "no tunnel") {
		t.Errorf("no tunnel = %v", err)
	}
	if got := lines(); !slices.Equal(got, []string{"started: the owner asked to run their dotfiles again",
		"failed: the server's agent couldn't be asked: vmstest: no tunnel"}) || running() != 0 {
		t.Fatalf("lines without a tunnel = %q, running %d", got, running())
	}
	before += 2
	// The agent is asked once the request is audited and in the log,
	// with the run's id: its first line's.
	agent := &dotAgent{answer: vms.DotfilesStarted}
	agent.on = func(id string, run int64) {
		evs, _ := e.svc.Events(t.Context(), v.ID)
		if details, _ := e.lastAudit(v.ID, "dotfiles.run"); id != v.ID || details["status"] != "requested" || len(lines()) != 1 ||
			evs[len(evs)-1].ID != run {
			t.Errorf("asked for %s, run %d, with audit %v and lines %q", id, run, details, lines())
		}
	}
	e.DotfilesRun = agent.run
	start()
	if len(agent.asked) != 1 || agent.asked[0] != cur || running() != 1 || agent.probes != 0 ||
		e.count(`SELECT dotfiles_run_id FROM vms WHERE id = ?`, v.ID) != int(cur) {
		t.Fatalf("run %d, asked %v, running %d", cur, agent.asked, running())
	}
	agent.on = nil
	// One run at a time on a server: the agent says it still has it.
	agent.busy = true
	if _, err := e.svc.RunDotfiles(e.ctx, v.ID); !errors.Is(err, vms.ErrDotfilesRunning) || len(agent.asked) != 1 || agent.probes != 1 {
		t.Errorf("a second run = %v, asked %v, probes %d", err, agent.asked, agent.probes)
	}
	// An agent that can't be asked leaves the run under way too.
	agent.busy, agent.probeErr = false, errors.New("no tunnel")
	if _, err := e.svc.RunDotfiles(e.ctx, v.ID); !errors.Is(err, vms.ErrDotfilesRunning) || running() != 1 {
		t.Errorf("a second run with no agent to ask = %v", err)
	}
	agent.probeErr = nil
	// The agent's reports are the run's lines, made printable, and its
	// end frees the server. A report of another run is dropped, and a
	// status that isn't a run's is refused.
	report(vms.StatusStarted, "the setup script\x1b[2J")
	if err := e.svc.ReportDotfiles(t.Context(), v.ID, vms.DotfilesReport{Run: cur - 1, Status: vms.StatusFailed, Detail: "an earlier run's"}); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.ReportDotfiles(t.Context(), v.ID, vms.DotfilesReport{Run: cur, Status: vms.StatusRetrying}); !errors.Is(err, vms.ErrBadReport) {
		t.Errorf("a retrying report = %v", err)
	}
	report(vms.StatusSucceeded, "the setup script\nhi\x07")
	if got := lines(); !slices.Equal(got, []string{"started: the owner asked to run their dotfiles again", "started: the setup script[2J",
		"succeeded: the setup script\nhi"}) || running() != 0 {
		t.Fatalf("lines = %q, running %d", got, running())
	}
	report(vms.StatusFailed, "late")
	if len(lines()) != 3 {
		t.Error("a report after the run's end was written")
	}
	if err := e.svc.ReportDotfiles(t.Context(), "nope", vms.DotfilesReport{Status: vms.StatusStarted}); err != nil {
		t.Errorf("a report for no server = %v", err)
	}
	before += 3

	// A run writes at most MaxDotfilesLines lines before its end.
	start()
	for range vms.MaxDotfilesLines + 3 {
		report(vms.StatusStarted, "again")
	}
	report(vms.StatusFailed, "install.sh failed: exit status 1")
	if got := lines(); len(got) != vms.MaxDotfilesLines+2 || got[len(got)-1] != "failed: install.sh failed: exit status 1" || running() != 0 {
		t.Fatalf("%d lines, running %d", len(got), running())
	}
	before += vms.MaxDotfilesLines + 2

	// An agent with a run under way of its own, as its bootstrap's
	// step, takes no other.
	agent.answer = vms.DotfilesTaken
	if _, err := e.svc.RunDotfiles(e.ctx, v.ID); !errors.Is(err, vms.ErrDotfilesRunning) {
		t.Errorf("a busy agent = %v", err)
	}
	if got := lines(); len(got) != 2 || got[1] != "failed: the server's agent has a dotfiles run under way" || running() != 0 {
		t.Errorf("lines with a busy agent = %q", got)
	}
	before += 2
	agent.answer = vms.DotfilesStarted

	// A run whose agent says it has none, as one that started again,
	// ended without its report: the log says so, and the next run
	// starts. The lost run's late report is another run's now.
	e.clock.Advance(time.Minute)
	start()
	lost := cur
	start()
	if got := lines(); !slices.Equal(got, []string{"started: the owner asked to run their dotfiles again",
		"failed: the run ended without a report, as when the server's agent started again",
		"started: the owner asked to run their dotfiles again"}) || running() != 1 || cur == lost {
		t.Fatalf("lines after a lost run = %q, running %d", got, running())
	}
	if err := e.svc.ReportDotfiles(t.Context(), v.ID, vms.DotfilesReport{Run: lost, Status: vms.StatusSucceeded}); err != nil || running() != 1 {
		t.Errorf("the lost run's report = %v, running %d", err, running())
	}
	report(vms.StatusSucceeded, "there was nothing to run")
	before += 4

	// One the agent says succeeded, whose report is still on its way,
	// didn't fail.
	e.clock.Advance(time.Minute)
	start()
	agent.ended, agent.status = cur, vms.StatusSucceeded
	start()
	if got := lines(); len(got) != 3 || got[1] != "succeeded: it succeeded, as the server's agent says; its report didn't arrive" {
		t.Errorf("lines after a run the agent says ended = %q", got)
	}
	agent.ended, agent.status = 0, ""
	report(vms.StatusSucceeded, "there was nothing to run")
	before += 4

	// An answer that was lost leaves the run under way: the agent may
	// have started it, and its reports are taken.
	agent.err = fmt.Errorf("%w: the stream closed", vms.ErrDotfilesUnanswered)
	start()
	agent.err = nil
	if got := lines(); len(got) != 1 || running() != 1 {
		t.Fatalf("lines after a lost answer = %q, running %d", got, running())
	}
	report(vms.StatusSucceeded, "the setup script")
	if got := lines(); len(got) != 2 || running() != 0 {
		t.Errorf("lines after the report of a run whose answer was lost = %q", got)
	}

	// A run whose end never came is over once the agent's limit passed,
	// whatever the agent says.
	e.clock.Advance(time.Minute)
	start()
	agent.busy = true
	e.clock.Advance(12*time.Minute - time.Second)
	if _, err := e.svc.RunDotfiles(e.ctx, v.ID); !errors.Is(err, vms.ErrDotfilesRunning) {
		t.Errorf("a run before the last one is stale = %v", err)
	}
	e.clock.Advance(time.Second)
	probes := agent.probes
	start()
	if agent.probes != probes {
		t.Error("the agent was asked about a stale run")
	}
	agent.busy = false
	report(vms.StatusSucceeded, "there was nothing to run")

	// An owner asks for at most MaxDotfilesRuns runs in a minute.
	e.clock.Advance(time.Minute)
	for range vms.MaxDotfilesRuns {
		start()
		report(vms.StatusSucceeded, "there was nothing to run")
	}
	if _, err := e.svc.RunDotfiles(e.ctx, v.ID); !errors.Is(err, vms.ErrDotfilesBusy) {
		t.Errorf("a run past the cap = %v", err)
	}
	e.clock.Advance(time.Minute)
	start()

	// A stop ends the run: it isn't under way on the server that
	// starts again. A stopped server can't take one, nor an unknown one.
	e.clock.Advance(time.Minute)
	e.stop(v.ID)
	if running() != 0 {
		t.Error("a stop left the run under way")
	}
	if _, err := e.svc.RunDotfiles(e.ctx, v.ID); !errors.Is(err, vms.ErrNoDotfilesRun) {
		t.Errorf("stopped = %v", err)
	}
	if _, err := e.svc.RunDotfiles(e.ctx, "nope"); !errors.Is(err, vms.ErrNotFound) {
		t.Errorf("unknown = %v", err)
	}
}

// TestRepoPlanDataVolume: a server with a data volume gets its
// repository there.
func TestRepoPlanDataVolume(t *testing.T) {
	t.Parallel()
	e := volEnv(t, false)
	v, job := e.create(vms.CreateRequest{Repo: "https://example.com/acme/api.git"})
	e.runOK(job)
	if p := e.plan(v.ID); p.Repo == nil || p.Repo.Dir != "/workspace/api" {
		t.Errorf("plan = %+v", p.Repo)
	}
}

// TestRunDotfilesFaults: a run again whose writes fail is an error, and
// leaves no run under way that nothing would end.
func TestRunDotfilesFaults(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.running()
	agent := &dotAgent{answer: vms.DotfilesStarted}
	e.DotfilesRun = agent.run
	running := func() int {
		return e.count(`SELECT count(*) FROM vms WHERE id = ? AND dotfiles_run_at IS NOT NULL`, v.ID)
	}
	for _, step := range []string{vms.StepDotfiles, vms.StepRepo, vms.StepDevcontainer} {
		if d := vms.OwnerStepTime(step); d < 10*time.Minute {
			t.Errorf("the %s step's limit = %s", step, d)
		}
	}
	if vms.OwnerStepTime(vms.StepAccount) != 0 {
		t.Error("the account step has an owner step's limit")
	}
	// The request: marking the run, auditing it, and its line.
	for _, event := range []string{"UPDATE OF dotfiles_run_at ON vms", "INSERT ON audit_events", "INSERT ON vm_events"} {
		drop := e.fault(event, "")
		if _, err := e.svc.RunDotfiles(e.ctx, v.ID); err == nil || !strings.Contains(err.Error(), "injected") {
			t.Errorf("a request with a failing %s = %v", event, err)
		}
		drop()
		if running() != 0 || len(agent.asked) != 0 {
			t.Errorf("a failed request left a run under way, or asked the agent (%s)", event)
		}
	}
	// A run the agent didn't take that can't be ended.
	agent.answer = vms.DotfilesTaken
	drop := e.fault("UPDATE OF dotfiles_run_at ON vms", "NEW.dotfiles_run_at IS NULL")
	run, err := e.svc.RunDotfiles(e.ctx, v.ID)
	if err == nil || !strings.Contains(err.Error(), "injected") {
		t.Errorf("an end that fails = %v", err)
	}
	cur := int64(e.count(`SELECT dotfiles_run_id FROM vms WHERE id = ?`, v.ID))
	if run.EventID != 0 || cur == 0 || running() != 1 {
		t.Fatalf("the run left = %+v, id %d, running %d", run, cur, running())
	}
	// Nor can a run the agent no longer has be.
	if _, err := e.svc.RunDotfiles(e.ctx, v.ID); err == nil || !strings.Contains(err.Error(), "injected") {
		t.Errorf("a lost run whose end fails = %v", err)
	}
	// The agent's reports: an end that can't be written, and a line
	// that can't be counted.
	if err := e.svc.ReportDotfiles(e.ctx, v.ID, vms.DotfilesReport{Run: cur, Status: vms.StatusSucceeded}); err == nil {
		t.Error("an end that can't be written succeeded")
	}
	drop()
	drop = e.fault("UPDATE OF dotfiles_run_lines ON vms", "NEW.dotfiles_run_lines > 0")
	if err := e.svc.ReportDotfiles(e.ctx, v.ID, vms.DotfilesReport{Run: cur, Status: vms.StatusStarted}); err == nil {
		t.Error("a line that can't be counted succeeded")
	}
	drop()
	if err := e.svc.ReportDotfiles(e.ctx, v.ID, vms.DotfilesReport{Run: cur, Status: vms.StatusSucceeded}); err != nil || running() != 0 {
		t.Errorf("the end = %v, running %d", err, running())
	}
	// A server that can't be read.
	e.exec(`ALTER TABLE vms RENAME COLUMN dotfiles_run_lines TO gone`)
	if err := e.svc.ReportDotfiles(e.ctx, v.ID, vms.DotfilesReport{Run: cur, Status: vms.StatusSucceeded}); err == nil {
		t.Error("a report on a server that can't be read succeeded")
	}
	e.exec(`ALTER TABLE vms RENAME COLUMN gone TO dotfiles_run_lines`)
	e.exec(`ALTER TABLE vms RENAME COLUMN dotfiles_run_id TO gone`)
	e.clock.Advance(time.Minute)
	if _, err := e.svc.RunDotfiles(e.ctx, v.ID); err == nil {
		t.Error("a run on a server whose run can't be read succeeded")
	}
}

// TestDotfilesPendingHome: a home that outlives its servers, and that
// only a server can tell is new, waits for its owner's dotfiles on the
// control server from the step that found it new until a dotfiles step
// ran on it, so that the home's next server runs them when the first
// one's run ended before it did.
func TestDotfilesPendingHome(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.setDotfiles(dotfiles.Settings{Script: "true\n"})
	e.template("net", networkSpec("local"))
	waiting := func() int {
		return e.count(`SELECT count(*) FROM home_dotfiles_pending WHERE user_id = ?`, vmstest.Ada)
	}
	seeded := func(id string) int {
		return e.count(`SELECT count(*) FROM vms WHERE id = ? AND home_seeded_at IS NOT NULL`, id)
	}
	server := func() (vms.VM, vms.Plan) {
		t.Helper()
		v, job := e.create(vms.CreateRequest{Template: "net"})
		e.runOK(job)
		return v, e.plan(v.ID)
	}
	found := func(id, run, step, home string) error {
		return e.svc.ReportStep(t.Context(), id, vms.StepReport{Run: run, Step: step, Status: vms.StatusSucceeded, Home: home, DotfilesPending: true})
	}
	a, pa := server()
	if pa.Dotfiles == nil || !pa.Dotfiles.OnlyIfNew {
		t.Fatalf("the first server's plan = %+v, steps %v", pa.Dotfiles, pa.Steps)
	}
	// Only a restore, a mount and the dotfiles step say it, on success.
	if err := found(a.ID, pa.Run, vms.StepAccount, ""); !errors.Is(err, vms.ErrBadReport) {
		t.Errorf("pending dotfiles on the account step = %v", err)
	}
	if err := e.svc.ReportStep(t.Context(), a.ID, vms.StepReport{Run: pa.Run, Step: vms.StepNetworkMount, Status: vms.StatusStarted,
		DotfilesPending: true}); !errors.Is(err, vms.ErrBadReport) {
		t.Errorf("pending dotfiles on a step's start = %v", err)
	}
	// A temporary local home isn't the network home.
	if err := found(a.ID, pa.Run, vms.StepNetworkMount, vms.HomeLocal); err != nil || waiting() != 0 {
		t.Fatalf("a temporary home found new = %v, waiting %d", err, waiting())
	}
	// The mount found the network home new: it waits for the dotfiles.
	if err := found(a.ID, pa.Run, vms.StepNetworkMount, vms.HomeNetwork); err != nil || waiting() != 1 {
		t.Fatalf("a home found new = %v, waiting %d", err, waiting())
	}
	if err := found(a.ID, pa.Run, vms.StepNetworkMount, vms.HomeNetwork); err != nil || waiting() != 1 {
		t.Fatalf("a home found new again = %v, waiting %d", err, waiting())
	}
	// The run ends before its dotfiles step: the server is gone, and
	// the home, which is new no longer, still waits. Its next server
	// runs them whatever its mount finds.
	e.terminated(a.ID)
	b, pb := server()
	if pb.Dotfiles == nil || pb.Dotfiles.OnlyIfNew || waiting() != 1 {
		t.Fatalf("the next server's plan = %+v, waiting %d", pb.Dotfiles, waiting())
	}
	e.stepOK(b.ID, pb.Run, vms.StepNetworkMount)
	// Settings that couldn't be read leave the home waiting, and new:
	// the run's end doesn't mark it seeded.
	if err := found(b.ID, pb.Run, vms.StepDotfiles, ""); err != nil || waiting() != 1 || seeded(b.ID) != 0 {
		t.Fatalf("dotfiles that couldn't be read = %v, waiting %d, seeded %d", err, waiting(), seeded(b.ID))
	}
	if err := e.svc.Bootstrapped(t.Context(), b.ID, vms.Result{Run: pb.Run, OK: true}); err != nil {
		t.Fatal(err)
	}
	if seeded(b.ID) != 0 {
		t.Error("a run whose dotfiles couldn't be read marked the home seeded")
	}
	// The server's next run tries again, and its success ends the wait.
	e.stop(b.ID)
	e.start(b.ID)
	pb = e.plan(b.ID)
	if pb.Dotfiles == nil || pb.Dotfiles.OnlyIfNew {
		t.Fatalf("the plan after a start = %+v, steps %v", pb.Dotfiles, pb.Steps)
	}
	e.stepOK(b.ID, pb.Run, vms.StepDotfiles)
	if waiting() != 0 || seeded(b.ID) != 1 {
		t.Errorf("after the dotfiles ran: waiting %d, seeded %d", waiting(), seeded(b.ID))
	}
	// A server on the home after that asks its own mount again.
	if _, pc := server(); pc.Dotfiles == nil || !pc.Dotfiles.OnlyIfNew {
		t.Errorf("a later server's plan = %+v", pc.Dotfiles)
	}

	// A run without dotfiles to run leaves nothing waiting, and nor
	// does the home of a volume or a server, whose own rows say.
	if _, err := e.Dotfiles.Set(e.ctx, vmstest.Ada, dotfiles.Settings{}); err != nil {
		t.Fatal(err)
	}
	d, pd := server()
	if err := found(d.ID, pd.Run, vms.StepNetworkMount, vms.HomeNetwork); err != nil || waiting() != 0 || pd.Dotfiles != nil {
		t.Errorf("a home found new without dotfiles = %v, waiting %d", err, waiting())
	}
	e.setDotfiles(dotfiles.Settings{Script: "true\n"})
	own := e.bootstrapping()
	po := e.plan(own.ID)
	if err := found(own.ID, po.Run, vms.StepDotfiles, ""); err != nil || waiting() != 0 || seeded(own.ID) != 0 {
		t.Errorf("a server's own home whose dotfiles couldn't be read = %v, waiting %d, seeded %d", err, waiting(), seeded(own.ID))
	}
	// A report that can't be written.
	drop := e.fault("UPDATE OF dotfiles_pending ON vms", "")
	if err := found(own.ID, po.Run, vms.StepDotfiles, ""); err == nil {
		t.Error("a report whose write fails succeeded")
	}
	drop()
	e.exec(`DROP TABLE home_dotfiles_pending`)
	if _, err := e.svc.Plan(t.Context(), own.ID, ""); err == nil {
		t.Error("a plan that can't read the homes that wait succeeded")
	}
}

// TestDotfilesPendingSync: a sync home waits as a network home does,
// by its owner, and a reader's run neither makes it wait nor ends it.
func TestDotfilesPendingSync(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	e.setDotfiles(dotfiles.Settings{Script: "true\n"})
	waiting := func() int {
		return e.count(`SELECT count(*) FROM home_dotfiles_pending WHERE user_id = ? AND home = 'sync'`, vmstest.Ada)
	}
	s := e.server()
	p := e.plan(s.ID)
	pending := vms.StepReport{Run: p.Run, Step: vms.StepSyncRestore, Status: vms.StatusSucceeded, DotfilesPending: true}
	if err := e.svc.ReportStep(t.Context(), s.ID, pending); err != nil || waiting() != 1 {
		t.Fatalf("a sync home found new = %v, waiting %d", err, waiting())
	}
	// A reader's dotfiles step doesn't end the home's wait, and its
	// plan doesn't run them for it.
	e.exec(`UPDATE vms SET sync_role = ? WHERE id = ?`, vms.SyncReader, s.ID)
	e.stepOK(s.ID, p.Run, vms.StepDotfiles)
	if waiting() != 1 {
		t.Error("a reader's dotfiles step ended the home's wait")
	}
	e.exec(`UPDATE vms SET home_seeded_at = ? WHERE id = ?`, e.clock.Now(), s.ID)
	if d, err := e.svc.Plan(t.Context(), s.ID, ""); err != nil || !slices.Contains(d.Steps, vms.StepDotfiles) {
		t.Fatalf("the run keeps its steps: %v, %v", d.Steps, err)
	}
	// A server whose home isn't the sync home doesn't run them for it:
	// one with a home of its own that is seeded has no dotfiles step,
	// whatever waits for the sync home or for a network home of the
	// template.
	own, job := e.create(vms.CreateRequest{Template: "go-dev"})
	e.runOK(job)
	if err := e.Bootstrap(own.ID); err != nil {
		t.Fatal(err)
	}
	e.stop(own.ID)
	e.start(own.ID)
	e.exec(`INSERT INTO home_dotfiles_pending (user_id, home, since) SELECT owner_id, 'network:' || template_id, ? FROM vms WHERE id = ?`,
		e.clock.Now(), own.ID)
	if po := e.plan(own.ID); po.Dotfiles != nil || slices.Contains(po.Steps, vms.StepDotfiles) || waiting() != 1 {
		t.Errorf("the plan of a server with a home of its own = %+v, steps %v, waiting %d", po.Dotfiles, po.Steps, waiting())
	}
	e.exec(`UPDATE vms SET sync_role = '' WHERE id = ?`, s.ID)
	e.stepOK(s.ID, p.Run, vms.StepDotfiles)
	if waiting() != 0 {
		t.Error("the writer's dotfiles step left the home waiting")
	}
}

// TestJobLeavesHomeNew: a job's server runs no dotfiles, so the home
// volume it used is new still for its owner's first server of their own.
func TestJobLeavesHomeNew(t *testing.T) {
	t.Parallel()
	e := volEnv(t, false)
	e.setDotfiles(dotfiles.Settings{Script: "true\n"})
	e.template("attached", `{"provider": "fake", "image": "img", "size": "small", "regions": ["local"], "home": {"mode": "block"},
		"jobs": {"attach_volumes": true}}`)
	j, job, err := e.svc.CreateJob(e.ctx, e.ada, vms.CreateRequest{Template: "attached"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	e.runOK(job)
	pj := e.plan(j.ID)
	if pj.Dotfiles != nil {
		t.Fatalf("the job's plan = %v", pj.Steps)
	}
	if err := e.svc.Bootstrapped(t.Context(), j.ID, vms.Result{Run: pj.Run, OK: true}); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM volumes WHERE kind = 'home' AND seeded_at IS NOT NULL`); n != 0 {
		t.Errorf("the job marked %d home volumes seeded", n)
	}
	e.terminated(j.ID)
	v, job2 := e.create(vms.CreateRequest{Template: "attached"})
	e.runOK(job2)
	p := e.plan(v.ID)
	if p.Dotfiles == nil {
		t.Fatalf("the plan of the first server on the home = %v", p.Steps)
	}
	if err := e.svc.Bootstrapped(t.Context(), v.ID, vms.Result{Run: p.Run, OK: true}); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM volumes WHERE kind = 'home' AND seeded_at IS NOT NULL`); n != 1 {
		t.Errorf("the server marked %d home volumes seeded", n)
	}
}

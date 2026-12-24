package vms_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

func TestLoginAndPrincipal(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]string{
		"ada": "ada", "ada_lovelace": "ada_lovelace", "_svc": "_svc", "a-b": "a-b",
		"Ada": "u10000", "ada.l": "u10000", "ada@example.com": "u10000", "root": "u10000", "ubuntu": "u10000",
		"u10001": "u10000", "u10000": "u10000", "9lives": "u10000", strings.Repeat("a", 33): "u10000",
		strings.Repeat("a", 32): strings.Repeat("a", 32), "jose_d-2": "jose_d-2", "u2b": "u2b",
	} {
		if got := vms.Login(name, 10000); got != want {
			t.Errorf("Login(%q) = %q, want %q", name, got, want)
		}
	}
	// A username shaped like another user's fallback never takes it: the
	// user named u10005 and the user with uid 10005 get different logins.
	named, numbered := vms.Login("u10005", 10000), vms.Login("Ada.L", 10005)
	if named != "u10000" || numbered != "u10005" {
		t.Errorf("logins = %q and %q", named, numbered)
	}
	if got := vms.Principal("vm1", "ada"); got != "tidepool:vm1:ada" {
		t.Errorf("Principal = %q", got)
	}
}

func TestPrintable(t *testing.T) {
	t.Parallel()
	if got := vms.Printable("a\x1b[2Jb\r\nc\td\u202ee\xff", 100); got != "a[2Jb\nc\tde\uFFFD" {
		t.Errorf("Printable = %q", got)
	}
	// The end is kept, at a rune's start.
	if got := vms.Printable("ééé", 3); got != "é" {
		t.Errorf("Printable(cut) = %q", got)
	}
}

// bootstrapping makes a server and takes it to bootstrapping.
func (e *env) bootstrapping() vms.VM {
	e.t.Helper()
	v, job := e.create(vms.CreateRequest{Template: "go-dev"})
	e.runOK(job)
	e.wantState(v.ID, vms.StateBootstrapping)
	return v
}

func (e *env) plan(id string) vms.Plan {
	e.t.Helper()
	p, err := e.svc.Plan(e.t.Context(), id, "")
	if err != nil {
		e.t.Fatal(err)
	}
	return p
}

func TestPlan(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.template("scripted", `{"provider": "fake", "image": "img", "size": "small", "regions": ["local"], "setup_script": "echo hi",
		"sudo": false, "retries": {"attempts": 3, "initial_backoff": "10s"}, "activity_signals": ["sessions"],
		"agent_load": {"processes": ["make"]}}`)
	v, job := e.create(vms.CreateRequest{Template: "scripted"})
	// A pending server's agent gets no run and no steps.
	if p := e.plan(v.ID); p.Bootstrap || p.Steps != nil || p.Account.Login != "ada" {
		t.Fatalf("pending plan = %+v", p)
	}
	e.runOK(job)
	p := e.plan(v.ID)
	if !p.Bootstrap || p.Run == "" || strings.Join(p.Steps, ",") != "sshd,setup_script,account" ||
		p.Account != (vms.Account{Login: "ada", UID: 10000, GID: 10000, Principal: "tidepool:" + v.ID + ":ada"}) ||
		!strings.HasPrefix(p.CAKey, "ssh-ed25519 ") || p.SetupScript != "echo hi" || p.Attempts != 3 || p.Backoff != 10*time.Second ||
		p.Heartbeat.Interval != vms.HeartbeatInterval || strings.Join(p.Heartbeat.Signals, ",") != "sessions" ||
		strings.Join(p.Heartbeat.Processes, ",") != "make" || p.Heartbeat.CPUPercent != 10 || p.Heartbeat.Window != 5*time.Minute {
		t.Fatalf("plan = %+v", p)
	}
	// The run is kept while the server bootstraps, and the log notes it
	// once.
	if again := e.plan(v.ID); again.Run != p.Run {
		t.Errorf("a second plan's run = %q, want %q", again.Run, p.Run)
	}
	if n := strings.Count(e.eventLog(v.ID), "is bootstrapping the server"); n != 1 {
		t.Errorf("the log notes the run %d times", n)
	}
	// The default template has no setup script, and gives sudo.
	w := e.bootstrapping()
	if p := e.plan(w.ID); strings.Join(p.Steps, ",") != "sshd,account" || !p.Account.Sudo || p.Account.Shell != "" {
		t.Errorf("default plan = %+v", p)
	}
	// The owner's login shell (§7.9.2), while the configuration offers
	// it; the default once it doesn't.
	e.st.DB().Exec(`UPDATE users SET login_shell = 'zsh'`) //nolint:errcheck
	if p := e.plan(w.ID); p.Account.Shell != "zsh" {
		t.Errorf("login shell = %q", p.Account.Shell)
	}
	orig := *e.cfg
	next := *orig
	next.Users.LoginShells = []string{"bash", "fish"}
	*e.cfg = &next
	if p := e.plan(w.ID); p.Account.Shell != "" {
		t.Errorf("login shell no longer offered = %q", p.Account.Shell)
	}
	*e.cfg = orig
	e.st.DB().Exec(`UPDATE users SET login_shell = ''`) //nolint:errcheck

	// Stopping ends the run; starting makes a new one.
	if _, _, err := e.svc.Stop(e.ctx, v.ID); err != nil {
		t.Fatal(err)
	}
	if p := e.plan(v.ID); p.Bootstrap || p.Run != "" {
		t.Errorf("stopping plan = %+v", p)
	}
	e.RunAll()
	_, start, err := e.svc.Start(e.ctx, v.ID)
	if err != nil {
		t.Fatal(err)
	}
	e.runOK(start)
	// The setup script ran before, so a start runs the other steps.
	if err := e.svc.Bootstrapped(t.Context(), v.ID, vms.Result{Run: e.plan(v.ID).Run, OK: true}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.svc.Stop(e.ctx, v.ID); err != nil {
		t.Fatal(err)
	}
	e.RunAll()
	_, start, err = e.svc.Start(e.ctx, v.ID)
	if err != nil {
		t.Fatal(err)
	}
	e.runOK(start)
	if next := e.plan(v.ID); !next.Bootstrap || next.Run == p.Run || strings.Join(next.Steps, ",") != "sshd,account" {
		t.Errorf("after a start the run is %q, was %q", next.Run, p.Run)
	}

	// Terminated and unknown servers have no plan.
	if _, err := e.svc.Plan(t.Context(), "nope", ""); !errors.Is(err, vms.ErrUnknown) {
		t.Errorf("unknown: %v", err)
	}
	if _, _, err := e.svc.Terminate(e.ctx, w.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Plan(t.Context(), w.ID, ""); !errors.Is(err, vms.ErrUnknown) {
		t.Errorf("terminating: %v", err)
	}
}

func TestPlanDirectKeys(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.template("direct", `{"provider": "fake", "image": "img", "size": "small", "regions": ["local"],
		"network": {"direct_access": true}, "recording": "output_input"}`)
	for i, k := range []string{"ssh-ed25519 AAAAfirst", "ssh-ed25519 AAAAsecond"} {
		if _, err := e.Store.DB().Exec(`INSERT INTO ssh_keys (id, user_id, public_key, fingerprint, created_at) VALUES (?, ?, ?, ?, ?)`,
			fmt.Sprint("k", i), vmstest.Ada, k, fmt.Sprint("SHA256:", i), e.Clock.Now().Add(time.Duration(i)*time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	v, job := e.create(vms.CreateRequest{Template: "direct"})
	e.runOK(job)
	p := e.plan(v.ID)
	if strings.Join(p.DirectKeys, ",") != "ssh-ed25519 AAAAfirst,ssh-ed25519 AAAAsecond" || p.Recording != "output_input" ||
		p.OwnerID != vmstest.Ada {
		t.Errorf("plan = %+v", p)
	}
	w := e.bootstrapping()
	// A disabled owner's keys don't log in.
	if _, err := e.Store.DB().Exec(`UPDATE users SET disabled_at = ? WHERE id = ?`, e.Clock.Now(), vmstest.Ada); err != nil {
		t.Fatal(err)
	}
	if p := e.plan(v.ID); p.DirectKeys != nil {
		t.Errorf("disabled = %v", p.DirectKeys)
	}
	// Without direct access, no keys.
	if p := e.plan(w.ID); p.DirectKeys != nil {
		t.Errorf("no direct access = %v", p.DirectKeys)
	}
}

func TestPlanFailures(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.bootstrapping()
	// A run can't be recorded.
	drop := e.fault("UPDATE ON vms", "")
	if _, err := e.svc.Plan(t.Context(), v.ID, ""); err == nil {
		t.Error("planned without recording the run")
	}
	drop()
	drop = e.fault("INSERT ON vm_events", "")
	if _, err := e.svc.Plan(t.Context(), v.ID, ""); err == nil {
		t.Error("planned without the log's line")
	}
	drop()
	// A template version that's gone fails the plan.
	e.exec(`UPDATE vms SET template_version = 99 WHERE id = ?`, v.ID)
	if _, err := e.svc.Plan(t.Context(), v.ID, ""); err == nil {
		t.Error("planned without the template")
	}
	e.exec(`ALTER TABLE vms RENAME TO vms_away`)
	if _, err := e.svc.Plan(t.Context(), v.ID, ""); err == nil || errors.Is(err, vms.ErrUnknown) {
		t.Errorf("planned without a vms table: %v", err)
	}
	e.exec(`ALTER TABLE vms_away RENAME TO vms`)
}

func (e *env) steps(id string) []vms.Event {
	e.t.Helper()
	evs, err := e.svc.Events(e.t.Context(), id)
	if err != nil {
		e.t.Fatal(err)
	}
	var out []vms.Event
	for _, ev := range evs {
		if ev.Kind == vms.EventStep {
			out = append(out, ev)
		}
	}
	return out
}

func TestReportStep(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.bootstrapping()
	run := e.plan(v.ID).Run
	report := func(r vms.StepReport) error { return e.svc.ReportStep(t.Context(), v.ID, r) }
	if err := report(vms.StepReport{Run: run, Step: vms.StepSSHD, Status: vms.StatusStarted}); err != nil {
		t.Fatal(err)
	}
	long := "\x1b[31m" + strings.Repeat("x", vms.MaxDetail) + "end"
	if err := report(vms.StepReport{Run: run, Step: vms.StepSSHD, Status: vms.StatusFailed, Detail: long}); err != nil {
		t.Fatal(err)
	}
	got := e.steps(v.ID)
	if len(got) != 2 || got[0].Step != vms.StepSSHD || got[0].Status != vms.StatusStarted || got[1].Status != vms.StatusFailed ||
		len(got[1].Detail) != vms.MaxDetail || !strings.HasSuffix(got[1].Detail, "xend") || strings.Contains(got[1].Detail, "\x1b") {
		t.Fatalf("steps = %+v", got)
	}
	// Unknown steps and statuses break the rules.
	for _, r := range []vms.StepReport{{Run: run, Step: "rm -rf", Status: vms.StatusStarted}, {Run: run, Step: vms.StepAccount, Status: "done"}} {
		if err := report(r); !errors.Is(err, vms.ErrBadReport) {
			t.Errorf("%+v = %v", r, err)
		}
	}
	// Another run's report, and an unknown server's, are dropped.
	if err := report(vms.StepReport{Run: "old", Step: vms.StepSSHD, Status: vms.StatusStarted}); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.ReportStep(t.Context(), "nope", vms.StepReport{Run: run, Step: vms.StepSSHD, Status: vms.StatusStarted}); err != nil {
		t.Fatal(err)
	}
	if n := len(e.steps(v.ID)); n != 2 {
		t.Errorf("%d steps after dropped reports", n)
	}
	// A run writes at most MaxRunLines lines, then one saying so.
	for range vms.MaxRunLines + 5 {
		if err := report(vms.StepReport{Run: run, Step: vms.StepAccount, Status: vms.StatusRetrying}); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(e.steps(v.ID)); n != vms.MaxRunLines {
		t.Errorf("%d step lines, want %d", n, vms.MaxRunLines)
	}
	if n := strings.Count(e.eventLog(v.ID), "too many lines"); n != 1 {
		t.Errorf("the log says the rest are dropped %d times", n)
	}
	// A failure to write is the caller's.
	w := e.bootstrapping()
	wrun := e.plan(w.ID).Run
	drop := e.fault("INSERT ON vm_events", "")
	if err := e.svc.ReportStep(t.Context(), w.ID, vms.StepReport{Run: wrun, Step: vms.StepSSHD, Status: vms.StatusStarted}); err == nil {
		t.Error("reported without the log")
	}
	drop()
	e.exec(`ALTER TABLE vms RENAME TO vms_away`)
	if err := e.svc.ReportStep(t.Context(), w.ID, vms.StepReport{Run: wrun, Step: vms.StepSSHD, Status: vms.StatusStarted}); err == nil {
		t.Error("reported without a vms table")
	}
	e.exec(`ALTER TABLE vms_away RENAME TO vms`)
}

func TestBootstrapped(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.bootstrapping()
	run := e.plan(v.ID).Run
	// Another run's result is dropped.
	if err := e.svc.Bootstrapped(t.Context(), v.ID, vms.Result{Run: "old", OK: true}); err != nil {
		t.Fatal(err)
	}
	e.wantState(v.ID, vms.StateBootstrapping)
	if err := e.svc.Bootstrapped(t.Context(), v.ID, vms.Result{Run: run, OK: true}); err != nil {
		t.Fatal(err)
	}
	e.wantState(v.ID, vms.StateRunning)
	if !strings.Contains(e.eventLog(v.ID), "bootstrap the bootstrap succeeded") {
		t.Errorf("log:\n%s", e.eventLog(v.ID))
	}

	// A failed run fails the server, naming the step and a printable,
	// short error.
	w := e.bootstrapping()
	wrun := e.plan(w.ID).Run
	if err := e.svc.Bootstrapped(t.Context(), w.ID, vms.Result{Run: wrun, Step: "nope"}); !errors.Is(err, vms.ErrBadReport) {
		t.Errorf("unknown step: %v", err)
	}
	if err := e.svc.Bootstrapped(t.Context(), w.ID, vms.Result{Run: wrun, Step: vms.StepAccount,
		Error: "useradd failed\nexit 1\x1b" + strings.Repeat("y", 400)}); err != nil {
		t.Fatal(err)
	}
	got, _ := e.svc.Get(t.Context(), w.ID)
	if got.State != vms.StateFailed || !strings.HasPrefix(got.Error, "the bootstrap step account failed: ") ||
		strings.ContainsAny(got.Error, "\n\x1b") || len(got.Error) > 300 {
		t.Errorf("failed = %q %q", got.State, got.Error)
	}
	x := e.bootstrapping()
	xrun := e.plan(x.ID).Run
	if err := e.svc.Bootstrapped(t.Context(), x.ID, vms.Result{Run: xrun, Step: vms.StepSSHD}); err != nil {
		t.Fatal(err)
	}
	if got, _ := e.svc.Get(t.Context(), x.ID); got.Error != "the bootstrap step sshd failed" {
		t.Errorf("error = %q", got.Error)
	}

	// Write failures are the caller's.
	y := e.bootstrapping()
	yrun := e.plan(y.ID).Run
	for _, event := range []string{"UPDATE ON vms", "INSERT ON vm_events", "INSERT ON activity_events"} {
		drop := e.fault(event, "")
		if err := e.svc.Bootstrapped(t.Context(), y.ID, vms.Result{Run: yrun, OK: true}); err == nil {
			t.Errorf("%s: bootstrapped", event)
		}
		if err := e.svc.Bootstrapped(t.Context(), y.ID, vms.Result{Run: yrun, Step: vms.StepSSHD}); err == nil {
			t.Errorf("%s: failed", event)
		}
		drop()
	}
	e.svc.SetAgentRead(func() { e.exec(`ALTER TABLE vms RENAME TO vms_away`) })
	if err := e.svc.Bootstrapped(t.Context(), y.ID, vms.Result{Run: yrun, OK: true}); err == nil {
		t.Error("bootstrapped without a vms table")
	}
	e.svc.SetAgentRead(nil)
	e.exec(`ALTER TABLE vms_away RENAME TO vms`)
	e.exec(`ALTER TABLE vms RENAME TO vms_away`)
	if err := e.svc.Bootstrapped(t.Context(), y.ID, vms.Result{Run: yrun, OK: true}); err == nil {
		t.Error("read without a vms table")
	}
	e.exec(`ALTER TABLE vms_away RENAME TO vms`)
}

func TestBootstrappedWhileTheCreateRuns(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v, job := e.create(vms.CreateRequest{})
	e.fake.FailNext("create", errors.New("boom"))
	if err := e.run(job); err == nil {
		t.Fatal("the create succeeded")
	}
	e.wantState(v.ID, vms.StateProvisioning)
	// A failed run while provisioning fails the server; the create's
	// retry then leaves it.
	run := e.plan(v.ID).Run
	if err := e.svc.Bootstrapped(t.Context(), v.ID, vms.Result{Run: run, Step: vms.StepSSHD, Error: "no"}); err != nil {
		t.Fatal(err)
	}
	e.wantState(v.ID, vms.StateFailed)
	if err := e.run(job); err != nil {
		t.Fatal(err)
	}
	e.wantState(v.ID, vms.StateFailed)
}

func TestHeartbeat(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.template("load", `{"provider": "fake", "image": "img", "size": "small", "regions": ["local"],
		"activity_signals": ["sessions", "input", "agent_load", "previews"], "agent_load": {"processes": ["make"], "cpu_percent": 50}}`)
	v, job := e.create(vms.CreateRequest{Template: "load"})
	e.runOK(job)
	seen := func() (time.Time, time.Time) {
		got, err := e.svc.Get(t.Context(), v.ID)
		if err != nil {
			t.Fatal(err)
		}
		return got.AgentLastSeenAt, got.LastActivityAt
	}
	beat := func(hb vms.Heartbeat) {
		t.Helper()
		e.clock.Advance(15 * time.Second)
		if err := e.svc.Heartbeat(t.Context(), v.ID, hb); err != nil {
			t.Fatal(err)
		}
	}
	// Idle: seen, not active.
	beat(vms.Heartbeat{CPUPercent: 50})
	s, a := seen()
	if !s.Equal(e.clock.Now()) || !a.IsZero() {
		t.Fatalf("idle: seen %v, active %v", s, a)
	}
	// A heartbeat sooner than 10 seconds after the last is dropped.
	if err := e.svc.Heartbeat(t.Context(), v.ID, vms.Heartbeat{Sessions: 1}); err != nil {
		t.Fatal(err)
	}
	if _, a := seen(); !a.IsZero() {
		t.Error("a heartbeat too soon was recorded")
	}
	for name, hb := range map[string]vms.Heartbeat{
		"sessions":  {Sessions: 1},
		"cpu":       {CPUPercent: 51},
		"processes": {Processes: []string{"make"}},
	} {
		e.exec(`UPDATE vms SET last_activity_at = NULL WHERE id = ?`, v.ID)
		beat(hb)
		if _, a := seen(); !a.Equal(e.clock.Now()) {
			t.Errorf("%s: not active", name)
		}
	}
	// Input counts from when it happened, not from the heartbeat, and
	// never from the future.
	e.exec(`UPDATE vms SET last_activity_at = NULL WHERE id = ?`, v.ID)
	typed := e.clock.Now()
	beat(vms.Heartbeat{InputAt: typed})
	if _, a := seen(); !a.Equal(typed) {
		t.Errorf("input: active %v, want %v", a, typed)
	}
	beat(vms.Heartbeat{InputAt: e.clock.Now().Add(time.Hour)})
	if _, a := seen(); !a.Equal(e.clock.Now()) {
		t.Errorf("future input: active %v, want now %v", a, e.clock.Now())
	}
	// An older input doesn't move the last activity back.
	later := e.clock.Now()
	beat(vms.Heartbeat{InputAt: typed})
	if _, a := seen(); !a.Equal(later) {
		t.Errorf("older input: active %v, want %v", a, later)
	}
	// Old input and other processes aren't activity.
	e.exec(`UPDATE vms SET last_activity_at = NULL WHERE id = ?`, v.ID)
	beat(vms.Heartbeat{InputAt: e.clock.Now().Add(-2 * time.Hour), Processes: []string{"vim"}})
	if _, a := seen(); !a.IsZero() {
		t.Error("old input was activity")
	}
	w, wjob := e.create(vms.CreateRequest{Template: "go-dev"})
	e.runOK(wjob)
	// Unknown and terminated servers are left; a broken store is the
	// caller's.
	if err := e.svc.Heartbeat(t.Context(), "nope", vms.Heartbeat{}); err != nil {
		t.Error(err)
	}
	e.exec(`UPDATE vms SET state = 'terminated' WHERE id = ?`, w.ID)
	if err := e.svc.Heartbeat(t.Context(), w.ID, vms.Heartbeat{Sessions: 1}); err != nil {
		t.Error(err)
	}
	e.clock.Advance(time.Minute)
	drop := e.fault("UPDATE ON vms", "")
	if err := e.svc.Heartbeat(t.Context(), v.ID, vms.Heartbeat{}); err == nil {
		t.Error("recorded without the write")
	}
	drop()
	e.clock.Advance(time.Minute)
	e.exec(`ALTER TABLE vms RENAME TO vms_away`)
	if err := e.svc.Heartbeat(t.Context(), v.ID, vms.Heartbeat{}); err == nil {
		t.Error("recorded without a vms table")
	}
	e.exec(`ALTER TABLE vms_away RENAME TO vms`)
}

func TestAgentConnected(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.bootstrapping()
	if err := e.svc.AgentConnected(t.Context(), v.ID, "1.2.3-rc.1+g1a2b_c"); err != nil {
		t.Fatal(err)
	}
	got, _ := e.svc.Get(t.Context(), v.ID)
	if !got.AgentLastSeenAt.Equal(e.clock.Now()) || got.AgentVersion != "1.2.3-rc.1+g1a2b_c" || got.State != vms.StateBootstrapping {
		t.Errorf("after the agent: %+v", got)
	}
	// A version that isn't shaped like one, as one that would forge
	// lines in `tidepool info`, is stored as none.
	for _, bad := range []string{"1.2.3\n  state  running", "1.2.3\t", "1.2.3\x1b", strings.Repeat("9", 65), ""} {
		if err := e.svc.AgentConnected(t.Context(), v.ID, bad); err != nil {
			t.Fatal(err)
		}
		if got, _ := e.svc.Get(t.Context(), v.ID); got.AgentVersion != "" {
			t.Errorf("%q stored as %q", bad, got.AgentVersion)
		}
	}
	if err := e.svc.AgentConnected(t.Context(), "nope", "1"); err != nil {
		t.Error(err)
	}
	e.exec(`ALTER TABLE vms RENAME TO vms_away`)
	if err := e.svc.AgentConnected(t.Context(), v.ID, "1"); err == nil {
		t.Error("recorded without a vms table")
	}
	e.exec(`ALTER TABLE vms_away RENAME TO vms`)
}

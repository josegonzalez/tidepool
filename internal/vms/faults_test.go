package vms_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/enroll"
	"github.com/josegonzalez/tidepool/internal/jobs"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// fault makes the statements a trigger names fail, as BEFORE <event>
// [WHEN cond], until the returned function drops it.
func (e *env) fault(event, when string) func() {
	e.t.Helper()
	q := "CREATE TRIGGER fault BEFORE " + event
	if when != "" {
		q += " WHEN " + when
	}
	e.exec(q + " BEGIN SELECT RAISE(ABORT, 'injected'); END")
	return func() { e.exec(`DROP TRIGGER fault`) }
}

func (e *env) exec(q string, args ...any) {
	e.t.Helper()
	if _, err := e.st.DB().Exec(q, args...); err != nil {
		e.t.Fatal(err)
	}
}

func TestCreateFaults(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	for _, event := range []string{"INSERT ON vms", "INSERT ON vm_events", "INSERT ON audit_events", "INSERT ON activity_events", "INSERT ON jobs"} {
		drop := e.fault(event, "")
		if _, _, err := e.svc.Create(e.ctx, e.ada, vms.CreateRequest{}); err == nil {
			t.Errorf("%s: created", event)
		}
		drop()
	}
	e.exec(`ALTER TABLE vms RENAME TO vms_away`)
	for _, name := range []string{"", "named"} {
		if _, _, err := e.svc.Create(e.ctx, e.ada, vms.CreateRequest{Name: name}); err == nil {
			t.Errorf("%q: created without a vms table", name)
		}
	}
	e.exec(`ALTER TABLE vms_away RENAME TO vms`)
	e.exec(`ALTER TABLE templates RENAME TO templates_away`)
	if _, _, err := e.svc.Create(e.ctx, e.ada, vms.CreateRequest{}); err == nil {
		t.Error("created without a templates table")
	}
}

func TestTransitionFaults(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.running()
	for _, event := range []string{"UPDATE ON vms", "INSERT ON vm_events", "INSERT ON audit_events", "INSERT ON activity_events"} {
		drop := e.fault(event, "")
		if _, _, err := e.svc.Stop(e.ctx, v.ID); err == nil {
			t.Errorf("%s: stopped", event)
		}
		drop()
	}
	e.wantState(v.ID, vms.StateRunning)

	// Terminate goes ahead when its cancels or revokes fail; its job
	// revokes again.
	pending, _ := e.create(vms.CreateRequest{})
	drop := e.fault("UPDATE ON jobs", "NEW.state = 'cancelled'")
	if _, _, err := e.svc.Terminate(e.ctx, pending.ID); err != nil {
		t.Fatal(err)
	}
	drop()
	drop = e.fault("UPDATE ON join_tokens", "")
	if _, _, err := e.svc.Terminate(e.ctx, v.ID); err != nil {
		t.Fatal(err)
	}
	drop()
	e.wantState(v.ID, vms.StateTerminating)
}

func TestHandlerFaults(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	if err := e.svc.RunJob(ctx, jobs.Job{Kind: "other"}); err == nil {
		t.Error("ran another kind")
	}
	if err := e.svc.RunJob(ctx, jobs.Job{Kind: vms.KindCreate, Payload: json.RawMessage(`[`)}); !jobs.IsPermanent(err) {
		t.Errorf("a bad payload = %v", err)
	}
	if err := e.svc.RunJob(ctx, jobs.Job{Kind: vms.KindCreate, Payload: json.RawMessage(`{"vm_id":"nope"}`)}); !jobs.IsPermanent(err) {
		t.Errorf("a missing server = %v", err)
	}

	// A server whose provider is gone.
	v, job := e.create(vms.CreateRequest{})
	e.exec(`UPDATE vms SET provider_id = 'nope' WHERE id = ?`, v.ID)
	if err := e.run(job); err == nil {
		t.Error("created on a missing provider")
	}
	e.exec(`ALTER TABLE vms RENAME TO vms_away`)
	if err := e.run(job); err == nil || jobs.IsPermanent(err) {
		t.Errorf("without a vms table = %v", err)
	}
	e.exec(`ALTER TABLE vms_away RENAME TO vms`)
}

func TestCreateJobFaults(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v, job := e.create(vms.CreateRequest{})
	drop := e.fault("UPDATE ON vms", "")
	if err := e.run(job); err == nil {
		t.Error("provisioned without updating the server")
	}
	drop()
	// A first attempt that fails leaves the server provisioning with a
	// token.
	e.fake.FailNext(providers.ModeCreate, errors.New("boom"))
	if err := e.run(job); err == nil {
		t.Fatal("the create succeeded")
	}
	e.wantState(v.ID, vms.StateProvisioning)
	for _, f := range []struct{ event, when string }{
		{"UPDATE ON join_tokens", ""},
		{"INSERT ON join_tokens", ""},
		{"UPDATE ON vms", "NEW.instance_id IS NOT OLD.instance_id"},
		{"INSERT ON vm_events", "NEW.kind = 'provision'"},
		{"UPDATE ON vms", "NEW.state = 'bootstrapping'"},
	} {
		drop := e.fault(f.event, f.when)
		if err := e.run(job); err == nil {
			t.Errorf("%s %s: provisioned", f.event, f.when)
		}
		drop()
		e.wantState(v.ID, vms.StateProvisioning)
	}
	e.runOK(job)
	e.wantState(v.ID, vms.StateBootstrapping)
	// The instance the first failed attempt made was adopted, not made
	// again.
	creates := 0
	for _, m := range e.modes() {
		if m == providers.ModeCreate {
			creates++
		}
	}
	if creates != 2 {
		t.Errorf("calls = %v", e.modes())
	}
	got, _ := e.svc.Get(e.ctx, v.ID)
	if got.InstanceID != "i-1" {
		t.Errorf("instance = %q, want the first attempt's", got.InstanceID)
	}
}

func TestStopJobFaults(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.running()
	_, job, err := e.svc.Stop(e.ctx, v.ID)
	if err != nil {
		t.Fatal(err)
	}
	// The progress log can't be written: the failure is logged.
	drop := e.fault("INSERT ON vm_events", "")
	e.fake.FailNext(providers.ModeStop, errors.New("boom"))
	if err := e.run(job); err == nil {
		t.Error("stopped")
	}
	drop()
	// The stop succeeds but the state can't be written.
	drop = e.fault("UPDATE ON vms", "")
	if err := e.run(job); err == nil {
		t.Error("stopped without updating the server")
	}
	// A permanent failure can't mark the server failed: it is logged.
	e.fake.FailNext(providers.ModeStop, &providers.Error{Provider: "fake", Mode: providers.ModeStop,
		Kind: providers.KindUnsupported, Err: providers.ErrUnsupported})
	if err := e.run(job); !jobs.IsPermanent(err) {
		t.Errorf("unsupported = %v", err)
	}
	drop()
	e.wantState(v.ID, vms.StateStopping)

	// A call cut short, as at shutdown, isn't the last attempt.
	hang := e.fake.HangNext()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		j, _ := e.queue.Get(t.Context(), job.ID)
		j.Attempts = j.MaxAttempts
		done <- e.svc.RunJob(ctx, j)
	}()
	<-hang.Started
	cancel()
	if err := <-done; err == nil {
		t.Error("a cancelled stop succeeded")
	}
	e.wantState(v.ID, vms.StateStopping)

	// A stop whose server moved on does nothing.
	if _, _, err := e.svc.Terminate(e.ctx, v.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.RunJob(t.Context(), job); err != nil {
		t.Errorf("a stale stop = %v", err)
	}
}

func TestTerminateJobFaults(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.running()
	_, job, err := e.svc.Terminate(e.ctx, v.ID)
	if err != nil {
		t.Fatal(err)
	}
	full, err := e.queue.Get(t.Context(), job.ID)
	if err != nil {
		t.Fatal(err)
	}
	// Its jobs can't be listed.
	e.exec(`ALTER TABLE jobs RENAME TO jobs_away`)
	if err := e.svc.RunJob(t.Context(), full); err == nil {
		t.Error("terminated without a jobs table")
	}
	e.exec(`ALTER TABLE jobs_away RENAME TO jobs`)
	// The provider's state can't be written.
	drop := e.fault("DELETE ON provider_state", "")
	if err := e.run(job); err == nil {
		t.Error("terminated without deleting the provider's state")
	}
	drop()

	// A token made since can't be revoked.
	other := e.running()
	_, job, err = e.svc.Terminate(e.ctx, other.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.enroll.CreateToken(e.ctx, enroll.NewToken{Kind: pki.KindVM, TargetID: other.ID}); err != nil {
		t.Fatal(err)
	}
	drop = e.fault("UPDATE ON join_tokens", "")
	if err := e.run(job); err == nil {
		t.Error("terminated without revoking the token")
	}
	drop()
	e.wantState(other.ID, vms.StateTerminating)
}

func TestReadFaults(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v, _ := e.create(vms.CreateRequest{})
	e.exec(`ALTER TABLE vm_events RENAME TO vm_events_away`)
	if _, err := e.svc.Events(t.Context(), v.ID); err == nil {
		t.Error("read the events without a table")
	}
	e.exec(`ALTER TABLE vms RENAME TO vms_away`)
	if _, err := e.svc.Get(t.Context(), v.ID); err == nil {
		t.Error("read a server without a table")
	}
	if _, err := e.svc.List(t.Context(), vms.Filter{}); err == nil {
		t.Error("listed without a table")
	}
	if _, err := e.svc.Lookup(t.Context(), v.ID); err == nil || errors.Is(err, vms.ErrUnknown) {
		t.Errorf("looked up without a table: %v", err)
	}
	e.exec(`DROP TABLE installation`)
	if _, err := vms.New(t.Context(), vms.Options{Store: e.st, Queue: jobs.New(e.st, jobs.Options{Clock: e.clock}),
		Config: func() *config.Config { return *e.cfg }}); err == nil {
		t.Error("started without an installation table")
	}
}

func TestListPages(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	var made []vms.VM
	for range 3 {
		v, _ := e.create(vms.CreateRequest{})
		made = append(made, v)
	}
	page, err := e.svc.List(t.Context(), vms.Filter{Owner: "ada", Limit: 2})
	if err != nil || len(page) != 2 || page[0].ID != made[2].ID {
		t.Fatalf("first page = %v, %v", page, err)
	}
	rest, err := e.svc.List(t.Context(), vms.Filter{Owner: vmstest.Ada, Before: page[1].Seq})
	if err != nil || len(rest) != 1 || rest[0].ID != made[0].ID {
		t.Fatalf("next page = %v, %v", rest, err)
	}
	if none, _ := e.svc.List(t.Context(), vms.Filter{Owner: "bob"}); len(none) != 0 {
		t.Errorf("bob's = %v", none)
	}
}

// TestCreateRetryOfAnUnfinishedCreate: what a create left that failed
// before it had an instance, which OpenTofu lists without an id, is no
// instance to adopt, nor is one that is gone: the retry creates it.
func TestCreateRetryOfAnUnfinishedCreate(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.fake.Unfinished = true
	v, job := e.create(vms.CreateRequest{})
	e.fake.FailNext(providers.ModeCreate, errors.New("busy"))
	if err := e.run(job); err == nil {
		t.Fatal("the create succeeded")
	}
	e.runOK(job)
	e.wantState(v.ID, vms.StateBootstrapping)
	if got, _ := e.svc.Get(e.ctx, v.ID); got.InstanceID != "i-1" {
		t.Errorf("instance = %q", got.InstanceID)
	}

	// Listed as live, and gone when its status is asked, whatever became of
	// its token.
	w, job := e.create(vms.CreateRequest{})
	drop := e.fault("UPDATE OF instance_id ON vms", "")
	if err := e.run(job); err == nil {
		t.Fatal("the create was recorded")
	}
	drop()
	if _, err := e.enroll.RevokeTokensFor(e.ctx, "vm", w.ID); err != nil {
		t.Fatal(err)
	}
	e.fake.Gone = map[string]bool{"i-2": true}
	// It counts only when it is said twice in a row, and the wait doesn't
	// fail the server on its last attempt.
	e.exec(`UPDATE jobs SET max_attempts = 2 WHERE id = ?`, job.ID)
	if err := e.run(job); err == nil || !strings.Contains(err.Error(), "looking again") {
		t.Errorf("an instance listed as live, but gone = %v", err)
	}
	e.wantState(w.ID, vms.StateProvisioning)
	e.exec(`UPDATE jobs SET attempts = 1 WHERE id = ?`, job.ID)
	e.runOK(job)
	if got, _ := e.svc.Get(e.ctx, w.ID); got.InstanceID != "i-3" || got.State != vms.StateBootstrapping {
		t.Errorf("instance %q, %s", got.InstanceID, got.State)
	}
}

// TestCreateRetryOfALaggingStatus: an instance that status says is gone
// once, and then not, is adopted, not made a second time.
func TestCreateRetryOfALaggingStatus(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v, job := e.create(vms.CreateRequest{})
	drop := e.fault("UPDATE OF instance_id ON vms", "")
	if err := e.run(job); err == nil {
		t.Fatal("the create was recorded")
	}
	drop()
	e.fake.Gone = map[string]bool{"i-1": true}
	if err := e.run(job); err == nil {
		t.Fatal("made another instance")
	}
	e.fake.Gone = nil
	e.runOK(job)
	if got, _ := e.svc.Get(e.ctx, v.ID); got.InstanceID != "i-1" || got.State != vms.StateBootstrapping {
		t.Errorf("instance %q, %s", got.InstanceID, got.State)
	}
}

// TestTerminateAnUnfinishedCreate: a terminate, and the cleanup of a failed
// server, destroy what a create left that failed before it had an instance.
func TestTerminateAnUnfinishedCreate(t *testing.T) {
	t.Parallel()
	for _, failed := range []bool{false, true} {
		t.Run(fmt.Sprintf("failed %v", failed), func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			e.fake.Unfinished = true
			v, job := e.create(vms.CreateRequest{})
			e.fake.FailNext(providers.ModeCreate, errors.New("busy"))
			if failed {
				e.exec(`UPDATE jobs SET max_attempts = 1 WHERE id = ?`, job.ID)
			}
			if err := e.run(job); err == nil {
				t.Fatal("the create succeeded")
			}
			if failed {
				e.wantState(v.ID, vms.StateFailed)
				// As the queue records it.
				e.exec(`UPDATE jobs SET state = 'failed' WHERE id = ?`, job.ID)
				e.runKind(vms.KindCleanup)
			} else {
				_, end, err := e.svc.Terminate(e.ctx, v.ID)
				if err != nil {
					t.Fatal(err)
				}
				e.runOK(end)
				e.wantState(v.ID, vms.StateTerminated)
			}
			resp, err := e.fake.Call(e.ctx, providers.Request{Mode: providers.ModeList})
			var list providers.ListResult
			if derr := resp.Decode(&list); err != nil || derr != nil || len(list.Instances) != 0 {
				t.Errorf("left: %+v, %v, %v", list.Instances, err, derr)
			}
			if log := e.eventLog(v.ID); !strings.Contains(log, "what an unfinished create left destroyed") {
				t.Errorf("events: %s", log)
			}
		})
	}
}

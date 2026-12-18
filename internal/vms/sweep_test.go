package vms_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/jobs"
	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/providers/providertest"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// TestAgentConnectsAsTheCreateReturns has the create return between
// AgentConnected's read, which sees the server provisioning, and its
// write: the write transaction sees bootstrapping and marks it running.
func TestAgentConnectsAsTheCreateReturns(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v, job := e.create(vms.CreateRequest{})
	e.fake.FailNext(providers.ModeCreate, errors.New("boom"))
	if err := e.run(job); err == nil {
		t.Fatal("the create succeeded")
	}
	e.wantState(v.ID, vms.StateProvisioning)
	e.svc.SetAgentRead(func() { e.runOK(job) })
	if err := e.svc.AgentConnected(t.Context(), v.ID); err != nil {
		t.Fatal(err)
	}
	e.svc.SetAgentRead(nil)
	e.wantState(v.ID, vms.StateRunning)

	// A server that moves on to a state the tunnel doesn't change is left.
	w, wjob := e.create(vms.CreateRequest{})
	e.runOK(wjob)
	e.svc.SetAgentRead(func() {
		if _, _, err := e.svc.Stop(e.ctx, w.ID); err != nil {
			t.Fatal(err)
		}
	})
	if err := e.svc.AgentConnected(t.Context(), w.ID); err != nil {
		t.Fatal(err)
	}
	e.svc.SetAgentRead(nil)
	e.wantState(w.ID, vms.StateStopping)
	// Nor is a running server written to.
	x := e.running()
	before := e.eventLog(x.ID)
	if err := e.svc.AgentConnected(t.Context(), x.ID); err != nil || e.eventLog(x.ID) != before {
		t.Errorf("a running server = %v:\n%s", err, e.eventLog(x.ID))
	}
	// The write transaction fails as a whole.
	y, yjob := e.create(vms.CreateRequest{})
	e.runOK(yjob)
	e.svc.SetAgentRead(func() { e.exec(`ALTER TABLE vms RENAME TO vms_away`) })
	if err := e.svc.AgentConnected(t.Context(), y.ID); err == nil {
		t.Error("connected without a vms table")
	}
	e.svc.SetAgentRead(nil)
	e.exec(`ALTER TABLE vms_away RENAME TO vms`)
	drop := e.fault("UPDATE ON vms", "")
	if err := e.svc.AgentConnected(t.Context(), y.ID); err == nil {
		t.Error("marked running without the write")
	}
	drop()
}

func TestCreateStopsWhenTheServerMovedOn(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v, job := e.create(vms.CreateRequest{})
	// The job read the server pending, and a terminate came before it
	// moved it on.
	if _, _, err := e.svc.Terminate(e.ctx, v.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.RunCreate(e.ctx, v, job); err != nil {
		t.Fatal(err)
	}
	e.wantState(v.ID, vms.StateTerminating)
	if calls := e.fake.Calls(); len(calls) != 0 {
		t.Errorf("calls = %v", e.modes())
	}
	drop := e.fault("UPDATE ON vms", "")
	w, wjob := e.create(vms.CreateRequest{})
	if err := e.svc.RunCreate(e.ctx, w, wjob); err == nil {
		t.Error("provisioned without moving the server on")
	}
	drop()
}

func TestSweep(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	// lastJob makes the server's last job of kind, in state.
	lastJob := func(id, kind, state string) {
		t.Helper()
		e.exec(`UPDATE jobs SET state = 'succeeded' WHERE vm_id = ?`, id)
		j, _, err := e.queue.Enqueue(e.ctx, kind, map[string]string{"vm_id": id}, jobs.ForVM(id))
		if err != nil {
			t.Fatal(err)
		}
		e.exec(`UPDATE jobs SET state = ?, error = 'the worker stopped during an attempt and its lease expired' WHERE id = ?`, state, j.ID)
	}
	at := func(state vms.State) vms.VM {
		t.Helper()
		v, _ := e.create(vms.CreateRequest{})
		e.exec(`UPDATE vms SET state = ? WHERE id = ?`, string(state), v.ID)
		return v
	}
	creating := at(vms.StateProvisioning)
	lastJob(creating.ID, vms.KindCreate, "failed")
	stopping := at(vms.StateStopping)
	lastJob(stopping.ID, vms.KindStop, "failed")
	starting := at(vms.StateBootstrapping)
	lastJob(starting.ID, vms.KindStart, "failed")
	// Left as they are: a job still to run, a job that succeeded, and a
	// failed job of another kind.
	retrying := at(vms.StateProvisioning)
	bootstrapping := at(vms.StateBootstrapping)
	lastJob(bootstrapping.ID, vms.KindCreate, "succeeded")
	other := at(vms.StateStopping)
	lastJob(other.ID, vms.KindStart, "failed")

	n, err := e.svc.Sweep(e.ctx)
	if err != nil || n != 3 {
		t.Fatalf("Sweep = %d, %v", n, err)
	}
	for _, v := range []vms.VM{creating, stopping, starting} {
		got, _ := e.svc.Get(e.ctx, v.ID)
		if got.State != vms.StateFailed || !strings.Contains(got.Error, "job failed: the worker stopped") {
			t.Errorf("%s: %s %q", v.Name, got.State, got.Error)
		}
	}
	e.wantState(retrying.ID, vms.StateProvisioning)
	e.wantState(bootstrapping.ID, vms.StateBootstrapping)
	e.wantState(other.ID, vms.StateStopping)
	if n, err := e.svc.Sweep(e.ctx); err != nil || n != 0 {
		t.Errorf("again = %d, %v", n, err)
	}

	// Failures: the server can't be marked, or the jobs can't be read.
	again := at(vms.StateProvisioning)
	lastJob(again.ID, vms.KindCreate, "failed")
	drop := e.fault("UPDATE ON vms", "")
	if _, err := e.svc.Sweep(e.ctx); err == nil {
		t.Error("swept without marking")
	}
	e.svc.SweepLogged(e.ctx)
	drop()
	e.exec(`ALTER TABLE jobs RENAME TO jobs_away`)
	if _, err := e.svc.Sweep(e.ctx); err == nil {
		t.Error("swept without a jobs table")
	}
	e.exec(`ALTER TABLE jobs_away RENAME TO jobs`)
	e.svc.SweepLogged(e.ctx)
	e.wantState(again.ID, vms.StateFailed)
}

// several is the Fake, but list reports extra instances for every server
// besides the Fake's, which destroy and status take as gone.
type several struct {
	*providertest.Fake
	extra []string
	calls []providers.Request
}

func (s *several) Call(ctx context.Context, req providers.Request) (providers.Response, error) {
	s.calls = append(s.calls, req)
	for _, id := range s.extra {
		if req.InstanceID == id {
			if req.Mode == providers.ModeStatus {
				return providers.Response{Result: []byte(`{"state":"gone"}`)}, nil
			}
			return providers.Response{Result: []byte(`{}`)}, nil
		}
	}
	resp, err := s.Fake.Call(ctx, req)
	if req.Mode != providers.ModeList || err != nil {
		return resp, err
	}
	var list providers.ListResult
	_ = resp.Decode(&list)
	for _, id := range s.extra {
		list.Instances = append(list.Instances, providers.Instance{InstanceID: id, State: "running", Labels: req.Labels})
	}
	// A gone instance and another server's are ignored.
	list.Instances = append(list.Instances, providers.Instance{InstanceID: "i-gone", State: providers.StateGone, Labels: req.Labels},
		providers.Instance{InstanceID: "i-other", State: "running", Labels: map[string]string{vms.LabelVM: "other"}})
	b, _ := json.Marshal(list)
	return providers.Response{Result: b}, nil
}

func TestTerminateDestroysEveryInstance(t *testing.T) {
	t.Parallel()
	p := &several{Fake: &providertest.Fake{Name: "fake"}, extra: []string{"i-x", "i-y"}}
	e := newEnvWith(t, p)
	v := e.running()
	_, term, _ := e.svc.Terminate(e.ctx, v.ID)
	e.runOK(term)
	e.wantState(v.ID, vms.StateTerminated)
	log := e.eventLog(v.ID)
	for _, id := range []string{"i-1", "i-x", "i-y"} {
		if !strings.Contains(log, "instance "+id+" destroyed") {
			t.Errorf("%s not destroyed:\n%s", id, log)
		}
	}
	if strings.Contains(log, "i-gone") || strings.Contains(log, "i-other") {
		t.Errorf("destroyed another:\n%s", log)
	}
}

func TestAdoptRefusesSeveral(t *testing.T) {
	t.Parallel()
	p := &several{Fake: &providertest.Fake{Name: "fake"}, extra: []string{"i-x"}}
	e := newEnvWith(t, p)
	v, job := e.create(vms.CreateRequest{})
	drop := e.fault("UPDATE ON vms", "NEW.instance_id IS NOT OLD.instance_id")
	if err := e.run(job); err == nil {
		t.Fatal("recorded the instance")
	}
	drop()
	// i-1 and i-x: which to keep is terminate's to sort out.
	if err := e.run(job); err == nil || !strings.Contains(err.Error(), "several instances") {
		t.Fatalf("err = %v", err)
	}
	if log := e.eventLog(v.ID); !strings.Contains(log, "lists instances i-1, i-x") {
		t.Errorf("progress log:\n%s", log)
	}
	e.wantState(v.ID, vms.StateProvisioning)
}

func TestAdoptPrefersTheRecordedInstance(t *testing.T) {
	t.Parallel()
	p := &several{Fake: &providertest.Fake{Name: "fake"}, extra: []string{"i-x"}}
	e := newEnvWith(t, p)
	v, job := e.create(vms.CreateRequest{})
	e.runOK(job)
	// Recorded, but still provisioning, as a retry would find it.
	e.exec(`UPDATE vms SET state = 'provisioning' WHERE id = ?`, v.ID)
	p.calls = nil
	e.runOK(job)
	got, _ := e.svc.Get(e.ctx, v.ID)
	if got.InstanceID != "i-1" || got.State != vms.StateBootstrapping {
		t.Errorf("server = %+v", got)
	}
	for _, c := range p.calls {
		if c.Mode == providers.ModeList || c.Mode == providers.ModeCreate {
			t.Errorf("called %s", c.Mode)
		}
	}
}

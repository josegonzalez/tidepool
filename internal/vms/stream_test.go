package vms_test

import (
	"testing"

	"github.com/josegonzalez/tidepool/internal/activity"
	"github.com/josegonzalez/tidepool/internal/events"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// subscribe returns the server stream's events published from now on.
func (e *env) subscribe() *events.Subscription {
	e.t.Helper()
	sub, err := e.Feed.Hub().Subscribe(events.SubscribeOptions{Filter: func(ev events.Event) bool {
		_, ok := vms.StreamVM(ev)
		return ok
	}})
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(sub.Close)
	return sub
}

// published returns the events waiting on sub.
func published(sub *events.Subscription) []events.Event {
	var out []events.Event
	for {
		select {
		case ev := <-sub.C():
			out = append(out, ev)
		default:
			return out
		}
	}
}

func TestSessionsChangedIsPublished(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	sub, err := e.Feed.Hub().Subscribe(events.SubscribeOptions{Filter: func(ev events.Event) bool {
		_, ok := vms.StreamSessionsVM(ev)
		return ok
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sub.Close)
	e.svc.SessionsChanged("vm-1")
	evs := published(sub)
	if len(evs) != 1 || evs[0].Type != vms.StreamSessions || evs[0].Data != (vms.SessionsEvent{VMID: "vm-1"}) {
		t.Errorf("published %+v", evs)
	}
	if _, ok := vms.StreamVM(evs[0]); ok {
		t.Error("a sessions event is taken as a state, progress or warning event")
	}
	if _, ok := vms.StreamSessionsVM(events.Event{Type: vms.StreamState, Data: vms.SessionsEvent{}}); ok {
		t.Error("another type taken as a sessions event")
	}
}

func TestProgressIsPublished(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	sub := e.subscribe()
	v := e.bootstrapping()
	run := e.plan(v.ID).Run
	if err := e.svc.ReportStep(t.Context(), v.ID, vms.StepReport{Run: run, Step: vms.StepSSHD, Status: vms.StatusStarted, Detail: "go"}); err != nil {
		t.Fatal(err)
	}
	evs, err := e.svc.Events(t.Context(), v.ID)
	if err != nil {
		t.Fatal(err)
	}
	// Every line of the log is published once, in order, as written,
	// and each state change after the create publishes the server.
	var lines []vms.Event
	var states []vms.State
	for _, ev := range published(sub) {
		id, _ := vms.StreamVM(ev)
		if id != v.ID {
			t.Errorf("an event about %q", id)
		}
		switch d := ev.Data.(type) {
		case vms.Line:
			lines = append(lines, d.Event)
		case vms.VM:
			states = append(states, d.State)
		}
	}
	if len(lines) != len(evs) {
		t.Fatalf("published %d lines, the log has %d", len(lines), len(evs))
	}
	for i := range evs {
		if lines[i] != evs[i] {
			t.Errorf("line %d = %+v, stored %+v", i, lines[i], evs[i])
		}
	}
	last := lines[len(lines)-1]
	if last.Kind != vms.EventStep || last.Step != vms.StepSSHD || last.Status != vms.StatusStarted || last.Detail != "go" {
		t.Errorf("the step's line = %+v", last)
	}
	want := []vms.State{vms.StateProvisioning, vms.StateBootstrapping}
	if len(states) != len(want) {
		t.Fatalf("states = %v, want %v", states, want)
	}
	for i := range want {
		if states[i] != want[i] {
			t.Errorf("states = %v, want %v", states, want)
		}
	}
}

func TestProgressOfARolledBackWriteIsNotPublished(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.bootstrapping()
	run := e.plan(v.ID).Run
	sub := e.subscribe()
	// The step's line is written, then its transaction fails.
	drop := e.fault("UPDATE ON vms", "")
	if err := e.svc.ReportStep(t.Context(), v.ID, vms.StepReport{Run: run, Step: vms.StepSSHD, Status: vms.StatusStarted}); err == nil {
		t.Fatal("reported without the update")
	}
	drop()
	if got := published(sub); len(got) != 0 {
		t.Errorf("published %+v", got)
	}
}

func TestStreamVM(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		ev events.Event
		id string
		ok bool
	}{
		{events.Event{Type: vms.StreamProgress, Data: vms.Line{VMID: "v1"}}, "v1", true},
		{events.Event{Type: vms.StreamState, Data: vms.VM{ID: "v2"}}, "v2", true},
		{events.Event{Type: vms.StreamState, Data: vms.Line{VMID: "v3"}}, "v3", false},
		{events.Event{Type: activity.EventType, Data: activity.Entry{TargetID: "v4"}}, "", false},
	} {
		id, ok := vms.StreamVM(tc.ev)
		if id != tc.id || ok != tc.ok {
			t.Errorf("StreamVM(%+v) = %q %v", tc.ev, id, ok)
		}
	}
}

package vms_test

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/jobs"
	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/providers/providertest"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// slowCreate is the Fake, but its create makes the instance and then
// waits to be released, honouring its context: cancelled before then, it
// returns the context's error, and the instance it made is left behind.
type slowCreate struct {
	*providertest.Fake
	started, release chan struct{}
}

func (s *slowCreate) Call(ctx context.Context, req providers.Request) (providers.Response, error) {
	if req.Mode != providers.ModeCreate {
		return s.Fake.Call(ctx, req)
	}
	resp, err := s.Fake.Call(ctx, req)
	close(s.started)
	select {
	case <-s.release:
		return resp, err
	case <-ctx.Done():
		return providers.Response{}, ctx.Err()
	}
}

// TestTerminateWaitsForAnInFlightCreate runs the job queue: a server is
// terminated while its create is still in the provider. The terminate
// leaves the running create alone and waits until it returns, so it
// destroys the instance the create recorded.
func TestTerminateWaitsForAnInFlightCreate(t *testing.T) {
	t.Parallel()
	p := &slowCreate{Fake: &providertest.Fake{Name: "fake"}, started: make(chan struct{}), release: make(chan struct{})}
	e := newEnvWith(t, p)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- e.queue.Run(ctx) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()

	v, create := e.create(vms.CreateRequest{})
	<-p.started
	if _, _, err := e.svc.Terminate(e.ctx, v.ID); err != nil {
		t.Fatal(err)
	}
	// The terminate's first attempt finds the create's handler still
	// running and tries again later, without using up an attempt.
	waitFor(t, func() bool {
		return e.terminateDeferred(v.ID)
	})
	close(p.release)
	waitFor(t, func() bool {
		got, _ := e.svc.Get(t.Context(), v.ID)
		return got.InstanceID != ""
	})
	// Once the create's handler returns, the terminate's retry destroys
	// the instance.
	waitFor(t, func() bool {
		active, _ := e.queue.ActiveForVM(t.Context(), v.ID)
		return len(active) == 1
	})
	if got, err := e.queue.Get(t.Context(), create.ID); err != nil || got.State != jobs.StateSucceeded {
		t.Errorf("create = %+v, %v", got, err)
	}
	e.clock.Advance(time.Minute)
	waitFor(t, func() bool { return e.state(v.ID) == vms.StateTerminated })
	var modes []providers.Mode
	for _, c := range p.Calls() {
		modes = append(modes, c.Mode)
	}
	if m := modes; !slices.Equal(m, []providers.Mode{providers.ModeVolumeCreate, providers.ModeCreate, providers.ModeList, providers.ModeDestroy, providers.ModeStatus}) {
		t.Errorf("modes = %v", m)
	}
}

// terminateDeferred reports whether the server's terminate job waits for
// its other jobs, having used up no attempt.
func (e *env) terminateDeferred(id string) bool {
	var n int
	_ = e.st.ReadDB().QueryRow(`SELECT count(*) FROM jobs WHERE vm_id = ? AND kind = ? AND attempts = 0 AND state = 'pending'
		AND error = 'waiting for the server''s other jobs to finish'`, id, vms.KindTerminate).Scan(&n)
	return n > 0
}

// waitFor waits, in real time, for the queue's goroutines to make cond
// true.
func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); !cond(); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
	}
}

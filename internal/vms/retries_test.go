package vms_test

import (
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/jobs"
	"github.com/josegonzalez/tidepool/internal/vms"
)

func TestTemplateRetries(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.template("retrying", `{"provider": "fake", "image": "img", "size": "small", "regions": ["local"],
		"retries": {"attempts": 3, "initial_backoff": "5s"}}`)
	v, job := e.create(vms.CreateRequest{Template: "retrying"})
	want := func(name string, j jobs.Job, attempts int) {
		t.Helper()
		if j.MaxAttempts != attempts || j.InitialBackoff != 5*time.Second {
			t.Errorf("%s job: %d attempts, backoff %v; want %d, 5s", name, j.MaxAttempts, j.InitialBackoff, attempts)
		}
	}
	want("create", job, 3)
	e.runOK(job)
	if err := e.Bootstrap(v.ID); err != nil {
		t.Fatal(err)
	}
	_, stop, err := e.svc.Stop(t.Context(), v.ID)
	if err != nil {
		t.Fatal(err)
	}
	want("stop", stop, 3)
	e.runOK(stop)
	_, start, err := e.svc.Start(t.Context(), v.ID)
	if err != nil {
		t.Fatal(err)
	}
	want("start", start, 3)
	e.runOK(start)
	_, term, err := e.svc.Terminate(t.Context(), v.ID)
	if err != nil {
		t.Fatal(err)
	}
	// Terminate retries until it succeeds, with the template's backoff.
	want("terminate", term, 0)
}

func TestTemplateRetriesDefaults(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.running()
	_, job, err := e.svc.StopFor(t.Context(), v.ID, "test")
	if err != nil {
		t.Fatal(err)
	}
	// go-dev takes the defaults: 5 attempts from 15 seconds.
	if job.MaxAttempts != 5 || job.InitialBackoff != 15*time.Second {
		t.Errorf("stop job: %d attempts, backoff %v", job.MaxAttempts, job.InitialBackoff)
	}
}

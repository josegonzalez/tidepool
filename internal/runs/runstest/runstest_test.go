package runstest_test

import (
	"testing"

	"github.com/josegonzalez/tidepool/internal/runs"
	"github.com/josegonzalez/tidepool/internal/runs/runstest"
)

func TestEnv(t *testing.T) {
	t.Parallel()
	e := runstest.New(t)
	j := e.Start(runs.StartRequest{})
	if j.Command != "make test" || j.State != runs.StateStarting {
		t.Fatalf("Start() = %+v", j)
	}
	c := e.Run(j)
	if c.JobID() != j.ID || c.Request.Server != j.VMID {
		t.Errorf("the session is of job %q on %q", c.JobID(), c.Request.Server)
	}
	c.End(e.Result(j.ID, 0), 0)
	if got := e.Await(j.ID, func(j runs.Job) bool { return j.State.Final() }); got.State != runs.StatePassed {
		t.Errorf("the job ended %s", got.State)
	}

	// Finish runs a job to its end, with output, and one with artifacts
	// has none read.
	j = e.Finish(e.Start(runs.StartRequest{Command: "false", ArtifactPath: "dist"}), "boom\n", 2)
	if j.State != runs.StateFailed || j.OutputBytes != 5 || j.Artifacts.State != runs.ArtifactsFailed {
		t.Errorf("Finish() = %+v", j)
	}
	// The session that reads artifacts is no job's command.
	j = e.Start(runs.StartRequest{ArtifactPath: "dist"})
	e.Run(j).End(e.Result(j.ID, 0), 0)
	c = e.Next()
	if c.JobID() != "" || !c.Request.Artifacts {
		t.Errorf("the artifacts session = %+v", c.Request)
	}
	c.End("", 1)
	e.Await(j.ID, func(j runs.Job) bool { return j.State.Final() })
}

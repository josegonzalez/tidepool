package runs

import (
	"archive/tar"
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/gateway"
	"github.com/josegonzalez/tidepool/internal/jobrun"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// lost is the stderr of a session whose server no longer has the job's
// command.
const lost = jobrun.ResultPrefix + `{"state":"lost"}` + "\n"

// starts reports whether the session's line may start the job's command.
func starts(c *call) bool { return strings.Contains(c.req.Command, " --start ") }

// A job's command is sent to be started once. Every session after that
// one only follows it, so a server that lost the command, as one that
// rebooted, ends the job errored and never runs the command again.
func TestCommandStartsOnce(t *testing.T) {
	t.Parallel()
	e := newEnv(t)

	// Lost before any output came: the next session follows from 0.
	j, c := e.running(StartRequest{})
	if !starts(c) {
		t.Fatalf("the first session runs %q", c.req.Command)
	}
	c.drop()
	c = e.next()
	if want := Executable + " job-run --id " + j.ID + " --offset 0"; c.req.Command != want {
		t.Errorf("the second session runs %q, want %q", c.req.Command, want)
	}
	c.end(lost, 0)
	if j = e.done(j.ID); j.State != StateErrored || !strings.Contains(j.Error, "was lost on its server") {
		t.Errorf("the job ended as %+v", j)
	}
	if n := len(e.calls); n != 0 {
		t.Errorf("%d more sessions were opened", n)
	}

	// Lost after some output, across a restart of the control server.
	j, c = e.running(StartRequest{})
	c.write("out\n")
	e.await(j.ID, func(j Job) bool { return j.OutputBytes == 4 })
	e.svc = e.service()
	e.check(e.svc.Recover(t.Context()))
	c = e.next()
	if want := Executable + " job-run --id " + j.ID + " --offset 4"; c.req.Command != want {
		t.Errorf("after the restart the session runs %q, want %q", c.req.Command, want)
	}
	c.end(lost, 0)
	j = e.done(j.ID)
	if out, _ := e.svc.ReadOutput(j.ID, 0, 10); j.State != StateErrored || string(out) != "out\n" {
		t.Errorf("the job ended as %+v with %q", j, out)
	}
	if sent, _ := c.sess.sent(); sent != "" {
		t.Errorf("a session that follows was sent %q", sent)
	}

	// A session that couldn't be opened sent nothing: the next one starts
	// the command.
	j = e.start(StartRequest{})
	e.failOpens(errors.New("no route"))
	e.boot(j)
	if c = e.next(); !starts(c) {
		t.Errorf("after an open that failed the session runs %q", c.req.Command)
	}
	j = e.await(j.ID, func(j Job) bool { return j.State == StateRunning })
	c.end(result(j, jobrun.StateExited, 0), 0)
	if j = e.done(j.ID); j.State != StatePassed {
		t.Errorf("the job ended as %+v", j)
	}

	// A control server that stopped between recording the send and
	// opening the session doesn't send it again.
	j = e.start(StartRequest{})
	e.exec(`UPDATE run_jobs SET attached = 1 WHERE id = ?`, j.ID)
	e.boot(j)
	if c = e.next(); starts(c) {
		t.Errorf("a job whose command was sent runs %q", c.req.Command)
	}
	c.end(lost, 0)
	if j = e.done(j.ID); j.State != StateErrored {
		t.Errorf("the job ended as %+v", j)
	}
}

// The send can't be recorded, or taken back.
func TestCommandSendNotRecorded(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	j := e.start(StartRequest{})
	e.exec(`CREATE TRIGGER fault BEFORE UPDATE OF attached ON run_jobs WHEN new.attached = 1
		BEGIN SELECT RAISE(ABORT, 'injected'); END`)
	e.boot(j)
	e.await(j.ID, func(j Job) bool { return j.State == StateRunning })
	e.check(e.Logs.WaitFor(t.Context(), "trying again"))
	if n := len(e.calls); n != 0 {
		t.Errorf("%d sessions were opened without the send recorded", n)
	}
	e.exec(`DROP TRIGGER fault`)
	// Taking it back fails: the job is followed, never started.
	e.exec(`CREATE TRIGGER fault BEFORE UPDATE OF attached ON run_jobs WHEN new.attached = 0
		BEGIN SELECT RAISE(ABORT, 'injected'); END`)
	e.failOpens(errors.New("no route"))
	c := e.next()
	if starts(c) || !strings.Contains(e.Logs.String(), "it won't be started") {
		t.Errorf("the session runs %q; logs: %s", c.req.Command, e.Logs.String())
	}
	c.end(lost, 0)
	if j = e.done(j.ID); j.State != StateErrored {
		t.Errorf("the job ended as %+v", j)
	}
}

// Failures to follow a job count only in a row: a session that brought
// output or stayed up starts the count again, and a server whose agent
// isn't connected, as after a restart of the control server, is waited
// for.
func TestAttachBudget(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	repeat := func(n int, err error) []error {
		out := make([]error, n)
		for i := range out {
			out[i] = err
		}
		return out
	}
	offline := &gateway.Refusal{Code: gateway.CodeAgentOffline, Message: "server \"job\" is not connected to Tidepool right now"}
	j := e.start(StartRequest{})
	e.failOpens(repeat(3*MaxAttachFailures, offline)...)
	e.boot(j)
	c := e.next()
	if n := strings.Count(e.Logs.String(), "waiting for its agent"); n != 1 || !starts(c) {
		t.Errorf("the wait was logged %d times; the session runs %q", n, c.req.Command)
	}

	// Output came: the failures after it, the session's own end among
	// them, start from none.
	c.write("x")
	e.await(j.ID, func(j Job) bool { return j.OutputBytes == 1 })
	e.failOpens(repeat(MaxAttachFailures-2, errors.New("no route"))...)
	c.drop()
	c = e.next()
	// The session stayed up: again.
	e.Clock.Advance(AttachSettled)
	e.failOpens(repeat(MaxAttachFailures-2, errors.New("no route"))...)
	c.drop()
	c = e.next()
	// An agent that went away in between doesn't count either.
	c.write("y")
	e.await(j.ID, func(j Job) bool { return j.OutputBytes == 2 })
	e.failOpens(repeat(MaxAttachFailures-2, errors.New("no route"))...)
	e.failOpens(repeat(MaxAttachFailures, offline)...)
	c.drop()
	c = e.next()
	j, err := e.svc.get(t.Context(), j.ID)
	e.check(err)
	c.end(result(j, jobrun.StateExited, 0), 0)
	if j = e.done(j.ID); j.State != StatePassed {
		t.Errorf("the job ended as %+v", j)
	}
}

// A failed job that asked to keep its server doesn't when one of the
// owner's server quotas refuses one more server: the server is
// terminated, and the job says why.
func TestKeepRefusedByAQuota(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.Config.Quotas.ConcurrentVMs = config.CountQuota{Limit: 0, Action: "block"}
	j, c := e.running(StartRequest{KeepOnFailure: true})
	c.end(result(j, jobrun.StateExited, 1), 0)
	j = e.done(j.ID)
	if j.State != StateFailed || j.ServerKept || !strings.Contains(j.KeepRefused, "concurrent servers") {
		t.Errorf("the job ended as %+v", j)
	}
	if v := e.vm(j.VMID); v.State != vms.StateTerminating || !v.Job {
		t.Errorf("the job's server = %+v", v)
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE action = 'job.end' AND target_id = ?
		AND details LIKE '%"keep_refused":"you have%' AND details LIKE '%"server_kept":false%'`, j.ID); n != 1 {
		t.Errorf("%d job.end entries say why the server wasn't kept", n)
	}

	// A server that is no longer a job's isn't kept, and the job ends.
	e.Config.Quotas.ConcurrentVMs = config.CountQuota{Limit: 3, Action: "block"}
	j, c = e.running(StartRequest{KeepOnFailure: true})
	e.exec(`UPDATE vms SET is_job = 0 WHERE id = ?`, j.VMID)
	c.end(result(j, jobrun.StateExited, 1), 0)
	if j = e.done(j.ID); j.State != StateFailed || j.ServerKept || j.KeepRefused != "" {
		t.Errorf("the job ended as %+v", j)
	}

	// Nor is one that is being terminated: the job doesn't point its
	// owner to a server that goes away.
	j, c = e.running(StartRequest{KeepOnFailure: true})
	if _, _, err := e.Service.TerminateFor(e.Ctx, j.VMID, "test"); err != nil {
		t.Fatal(err)
	}
	c.end(result(j, jobrun.StateExited, 1), 0)
	if j = e.done(j.ID); j.State != StateFailed || j.ServerKept || j.KeepRefused != "" || !e.vm(j.VMID).Job {
		t.Errorf("the job ended as %+v", j)
	}

	// An end that finds the job ended keeps nothing.
	j, c = e.running(StartRequest{KeepOnFailure: true})
	e.exec(`UPDATE run_jobs SET state = 'canceled' WHERE id = ?`, j.ID)
	if err := e.svc.finish(t.Context(), j, StateFailed, ""); err != nil {
		t.Errorf("finish of a job that ended = %v", err)
	}
	if v := e.vm(j.VMID); !v.Job {
		t.Errorf("the server of a job that had ended was kept: %+v", v)
	}
	c.drop()
}

// long is a tar of n files whose names are size bytes long.
func long(n, size int) []byte {
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for i := range n {
		name := strings.Repeat(string(rune('a'+i%26)), size)
		_ = w.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o644, Size: 1, Format: tar.FormatPAX})
		_, _ = io.WriteString(w, "x")
	}
	_ = w.Close()
	return b.Bytes()
}

// What is kept of a job's artifacts is bounded: the names its tar gives
// its files, the room on the control server's disk, and what one user's
// bundles take together.
func TestArtifactLimits(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()

	// A tar names files as it likes: each listed path is cut, and the
	// list ends at its size.
	j, c := e.collecting(0)
	c.write(string(long(80, MaxFilePath+500)))
	c.end("", 0)
	j = e.done(j.ID)
	files, err := e.svc.Files(ctx, j.ID)
	e.check(err)
	total := 0
	for _, f := range files {
		if len(f.Path) > MaxFilePath {
			t.Fatalf("a listed path has %d bytes", len(f.Path))
		}
		total += len(f.Path)
	}
	if j.Artifacts.State != ArtifactsCollected || j.Artifacts.Files != 80 || len(files) != MaxFilePaths/MaxFilePath || total > MaxFilePaths {
		t.Errorf("the job ended with artifacts %+v, %d files listed in %d bytes", j.Artifacts, len(files), total)
	}
	first := j.Artifacts.Bytes

	// The disk is below its reserve before the read, or falls below it
	// while it goes on.
	bundle := tarOf(map[string]string{"app": "binary"}, "app")
	for name, low := range map[string][]bool{"before": {true}, "during": {false, true}} {
		e.mu.Lock()
		e.diskLow = low
		e.mu.Unlock()
		if name == "before" {
			j, c = e.running(StartRequest{ArtifactPath: "dist"})
			c.end(result(j, jobrun.StateExited, 0), 0)
		} else {
			j, c = e.collecting(0)
			c.write(string(bundle))
			c.end("", 0)
		}
		if j = e.done(j.ID); j.State != StatePassed || j.Artifacts.State != ArtifactsFailed || j.Artifacts.Error != diskLowError {
			t.Errorf("%s: the job ended %s with artifacts %+v", name, j.State, j.Artifacts)
		}
	}
	if n := len(e.calls); n != 0 {
		t.Errorf("%d sessions read artifacts onto a full disk", n)
	}

	// The user's bundles are at their total, or this one would take them
	// past it.
	for name, total := range map[string]int64{"at the total": first, "past the total": first + 10} {
		e.Config.JobStorage.ArtifactsMaxTotal = config.Size(total)
		if name == "at the total" {
			j, c = e.running(StartRequest{ArtifactPath: "dist"})
			c.end(result(j, jobrun.StateExited, 0), 0)
		} else {
			j, c = e.collecting(0)
			c.write(string(bundle))
			c.end("", 0)
		}
		if j = e.done(j.ID); j.State != StatePassed || j.Artifacts.State != ArtifactsTooLarge ||
			!strings.Contains(j.Artifacts.Error, "of artifacts kept for one user") {
			t.Errorf("%s: the job ended %s with artifacts %+v", name, j.State, j.Artifacts)
		}
	}
}

package runs

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/jobrun"
	"github.com/josegonzalez/tidepool/internal/quotas"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

func readFile(path string) ([]byte, error) {
	return os.ReadFile(path) // #nosec G304 -- a test's own file.
}

// A job makes a job server, runs its command through a session of the
// user's, keeps the output, and terminates the server when the command
// ends.
func TestJobPasses(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	j := e.start(StartRequest{Command: "make test", ClientIP: "203.0.113.9"})
	if j.State != StateStarting || j.VMName != "job-"+j.ID[:8] || j.MaxRuntime != 2*time.Hour || j.Seq != 1 || j.UserID != vmstest.Bob ||
		j.TemplateName != "go-dev" || j.Label() != "job "+j.ID[:4] {
		t.Errorf("Start() = %+v", j)
	}
	if v := e.vm(j.VMID); !v.Job || !v.Bare || v.OwnerID != vmstest.Bob {
		t.Errorf("the job's server = %+v", v)
	}
	e.boot(j)
	c := e.next()
	j = e.await(j.ID, func(j Job) bool { return j.State == StateRunning })
	if c.req.User.ID != vmstest.Bob || c.req.ClientIP != "203.0.113.9" || c.req.Server != j.VMID || c.req.Artifacts ||
		c.req.Command != Executable+" job-run --id "+j.ID+" --offset 0 --start --max-runtime 7200s --command-b64 bWFrZSB0ZXN0" {
		t.Errorf("the session's request = %+v", c.req)
	}
	if j.StartedAt.IsZero() {
		t.Error("a running job has no start")
	}
	c.write("hello\n")
	e.await(j.ID, func(j Job) bool { return j.OutputBytes == 6 })
	if sent, closed := c.sess.sent(); sent != j.token+"\n" || !closed {
		t.Errorf("the session was sent %q, closed %v", sent, closed)
	}
	if out, err := e.svc.ReadOutput(j.ID, 2, 2); err != nil || string(out) != "ll" {
		t.Errorf("ReadOutput = %q, %v", out, err)
	}
	e.Clock.Advance(6 * time.Minute)
	c.write("bye\n")
	c.end(result(j, jobrun.StateExited, 0), 0)
	j = e.done(j.ID)
	if j.State != StatePassed || j.ExitCode == nil || *j.ExitCode != 0 || j.OutputBytes != 10 || j.OutputTruncated || j.ServerKept ||
		j.Error != "" || j.Artifacts.State != ArtifactsNone || !j.EndedAt.Equal(e.Clock.Now()) ||
		!j.KeepUntil.Equal(j.EndedAt.Add(30*24*time.Hour)) || j.OutputExpired || len(j.Sessions) != 0 {
		t.Errorf("the job ended as %+v", j)
	}
	if out, _ := e.svc.ReadOutput(j.ID, 0, 100); string(out) != "hello\nbye\n" {
		t.Errorf("output = %q", out)
	}
	if v := e.vm(j.VMID); v.State != vms.StateTerminating {
		t.Errorf("the job's server is %s", v.State)
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE action IN ('job.create', 'job.end') AND target_id = ?`, j.ID); n != 2 {
		t.Errorf("%d audit entries", n)
	}
	var summary string
	e.check(e.Store.DB().QueryRow(`SELECT summary FROM activity_events WHERE kind = 'job' AND action = 'job.passed'
		AND target_id = ?`, j.ID).Scan(&summary))
	if summary != "make test  passed in 6m" {
		t.Errorf("the feed says %q", summary)
	}
	if _, _, err := e.svc.OpenArtifacts(t.Context(), j.ID); !errors.Is(err, ErrNoArtifacts) {
		t.Errorf("OpenArtifacts = %v", err)
	}
	// Its sessions are the job sessions on its server, but for the read
	// of its artifacts.
	for i, command := range []string{CommandLine(Executable, j, 0, true), TarLine(Executable, j)} {
		e.exec(`INSERT INTO sessions (id, seq, target_kind, target_id, user_id, kind, path, command, started_at)
			VALUES (?, ?, 'vm', ?, ?, 'job', 'gateway', ?, ?)`, []string{"run", "tar"}[i], i+1, j.VMID, vmstest.Bob, command, e.Clock.Now())
	}
	if got, err := e.svc.Get(t.Context(), j.ID); err != nil || len(got.Sessions) != 1 || got.Sessions[0] != "run" {
		t.Errorf("the job's sessions = %v, %v", got.Sessions, err)
	}
	// It is listed, and found by its state and its owner.
	for _, f := range []Filter{{}, {UserID: vmstest.Bob}, {Owner: "bob"}, {State: StatePassed}, {Before: j.Seq + 1, Limit: 1}} {
		if list, err := e.svc.List(t.Context(), f); err != nil || len(list) != 1 || list[0].ID != j.ID || list[0].Username != "bob" {
			t.Errorf("List(%+v) = %+v, %v", f, list, err)
		}
	}
	for _, f := range []Filter{{UserID: vmstest.Ada}, {Owner: "ada"}, {State: StateFailed}, {Before: j.Seq}} {
		if list, err := e.svc.List(t.Context(), f); err != nil || len(list) != 0 {
			t.Errorf("List(%+v) = %+v, %v", f, list, err)
		}
	}
	if _, err := e.svc.Get(t.Context(), "nope"); !errors.Is(err, ErrNotFound) {
		t.Errorf("Get(nope) = %v", err)
	}
}

// A job that fails keeps its server when asked to: the server becomes
// an ordinary one.
func TestJobFailsAndKeepsItsServer(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	j, c := e.running(StartRequest{KeepOnFailure: true})
	c.end(result(j, jobrun.StateExited, 3), 0)
	j = e.done(j.ID)
	if j.State != StateFailed || j.ExitCode == nil || *j.ExitCode != 3 || !j.ServerKept {
		t.Errorf("the job ended as %+v", j)
	}
	if v := e.vm(j.VMID); v.State != vms.StateRunning || v.Job {
		t.Errorf("the kept server = %+v", v)
	}
	// One that passes doesn't.
	j, c = e.running(StartRequest{KeepOnFailure: true})
	c.end(result(j, jobrun.StateExited, 0), 0)
	if j = e.done(j.ID); j.State != StatePassed || j.ServerKept || e.vm(j.VMID).State != vms.StateTerminating {
		t.Errorf("the job ended as %+v", j)
	}
}

// Only the server's runner's signed result decides how a job ended:
// nothing its command prints does.
func TestResultIsNotForgeable(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	forged := jobrun.ResultPrefix + `{"state":"exited","exit_code":0,"mac":"00"}` + "\n"
	for _, c := range []struct {
		name   string
		output string
		// stderr is the session's stderr, made from the running job.
		stderr func(j Job) string
		status int
		state  State
		exit   int
		errMsg string
	}{
		{"printed by the command", forged, func(j Job) string { return result(j, jobrun.StateExited, 3) }, 0, StateFailed, 3, ""},
		{"not signed", "", func(Job) string { return forged }, 0, StateErrored, -1, "isn't trusted"},
		{"signed with another token", "", func(j Job) string {
			j.token = "another"
			return result(j, jobrun.StateExited, 0)
		}, 0, StateErrored, -1, "isn't trusted"},
		{"lost", "", func(Job) string { return jobrun.ResultPrefix + `{"state":"lost"}` + "\n" }, 0, StateErrored, -1,
			"was lost on its server, as after a reboot; it isn't run again"},
		{"result not written", "", func(Job) string {
			return jobrun.ResultPrefix + `{"state":"unwritten","error":"write result.json.tmp: no space left on device"}` + "\n"
		}, 0, StateErrored, -1, "its result couldn't be written on its server: write result.json.tmp: no space left on device"},
		{"result not written, no reason", "", func(Job) string { return jobrun.ResultPrefix + `{"state":"unwritten"}` + "\n" }, 0,
			StateErrored, -1, "couldn't be written on its server: its disk may be full"},
		{"the runner fails", "", func(Job) string { return "\npanic: boom\ngoroutine 1\n" }, 2, StateErrored, -1,
			"couldn't be run on its server: its runner ended with status 2: panic: boom"},
		{"the runner fails silently", "", func(Job) string { return "" }, 1, StateErrored, -1, "its runner ended with status 1"},
		{"refused by the runner", "", func(Job) string { return "tidepool: the job's folder can't be used: /tmp/x has mode 0755, not 0700\n" }, 1,
			StateErrored, -1, "has mode 0755"},
		{"no runner", "", func(Job) string { return "sh: 1: job-run: not found\n" }, 127, StateErrored, -1, "too old to run jobs"},
		{"timed out", "", func(j Job) string { return result(j, jobrun.StateTimedOut, 143) }, 0, StateTimedOut, -1, ""},
		{"canceled on the server", "", func(j Job) string { return result(j, jobrun.StateCanceled, 143) }, 0, StateCanceled, -1, ""},
	} {
		j, call := e.running(StartRequest{})
		if c.output != "" {
			call.write(c.output)
		}
		call.end(c.stderr(j), c.status)
		j = e.done(j.ID)
		exit := -1
		if j.ExitCode != nil {
			exit = *j.ExitCode
		}
		if j.State != c.state || exit != c.exit || !strings.Contains(j.Error, c.errMsg) || (c.errMsg == "") != (j.Error == "") {
			t.Errorf("%s: the job ended %s, exit %d, error %q", c.name, j.State, exit, j.Error)
		}
		if v := e.vm(j.VMID); v.State != vms.StateTerminating {
			t.Errorf("%s: the job's server is %s", c.name, v.State)
		}
	}
}

// A job outlives its sessions and the control server: a runner whose
// session ends early opens another from the output it has, and a
// service that starts follows the jobs the last one left.
func TestReattach(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	j, c := e.running(StartRequest{})
	c.write("one\n")
	e.await(j.ID, func(j Job) bool { return j.OutputBytes == 4 })
	c.drop()
	c = e.next()
	if want := Executable + " job-run --id " + j.ID + " --offset 4"; c.req.Command != want {
		t.Errorf("the second session runs %q, want %q", c.req.Command, want)
	}
	c.write("two\n")
	e.await(j.ID, func(j Job) bool { return j.OutputBytes == 8 })

	// The control server restarts.
	e.svc = e.service()
	if got, err := e.svc.get(t.Context(), j.ID); err != nil || got.State != StateRunning || got.OutputBytes != 8 {
		t.Fatalf("after the restart the job is %+v, %v", got, err)
	}
	e.check(e.svc.Recover(t.Context()))
	c = e.next()
	if want := CommandLine(Executable, j, 8, false); c.req.Command != want {
		t.Errorf("after the restart the session runs %q, want %q", c.req.Command, want)
	}
	c.write("three\n")
	e.await(j.ID, func(j Job) bool { return j.OutputBytes == 14 })
	// Only the session that started the command got the token.
	if sent, closed := c.sess.sent(); sent != "" || !closed {
		t.Errorf("a session that follows was sent %q, closed %v", sent, closed)
	}
	res := jobrun.Result{State: jobrun.StateExited, Truncated: true}
	res.MAC = res.Sign(j.token)
	c.end(jobrun.ResultPrefix+`{"state":"exited","exit_code":0,"truncated":true,"started_at":"0001-01-01T00:00:00Z","ended_at":"0001-01-01T00:00:00Z","mac":"`+res.MAC+`"}`+"\n", 0)
	j = e.done(j.ID)
	if out, _ := e.svc.ReadOutput(j.ID, 0, 100); j.State != StatePassed || string(out) != "one\ntwo\nthree\n" || !j.OutputTruncated {
		t.Errorf("the job ended as %+v with %q", j, out)
	}

	// Output past the most that is kept is dropped, and the job says so.
	j, c = e.running(StartRequest{})
	c.drop()
	c = e.next()
	e.check(os.Truncate(filepath.Join(e.svc.dir(j.ID), outputName), jobrun.MaxOutput-2))
	c.drop()
	c = e.next()
	c.write("12345")
	c.write("678")
	c.end(result(j, jobrun.StateExited, 0), 0)
	if j = e.done(j.ID); j.OutputBytes != jobrun.MaxOutput || !j.OutputTruncated {
		t.Errorf("the job ended as %+v", j)
	}
	if out, _ := e.svc.ReadOutput(j.ID, jobrun.MaxOutput-2, 10); string(out) != "12" {
		t.Errorf("the last output kept = %q", out)
	}

	// A server that can't be reached, time after time, ends the job.
	j = e.start(StartRequest{})
	var errs []error
	for range MaxAttachFailures {
		errs = append(errs, errors.New("no route"))
	}
	e.failOpens(errs...)
	e.boot(j)
	if j = e.done(j.ID); j.State != StateErrored || !strings.Contains(j.Error, "couldn't be followed on its server: no route") {
		t.Errorf("the job ended as %+v", j)
	}
}

// A command the server's runner doesn't end at its longest runtime is
// ended from here.
func TestTimeoutBackstop(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	j, _ := e.running(StartRequest{})
	e.check(e.Clock.BlockUntil(t.Context(), 1))
	e.Clock.Advance(j.MaxRuntime + BackstopGrace)
	if j = e.done(j.ID); j.State != StateTimedOut || j.ExitCode != nil || e.vm(j.VMID).State != vms.StateTerminating {
		t.Errorf("the job ended as %+v", j)
	}
}

func TestCancel(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := e.Ctx

	// Before its server runs.
	j := e.start(StartRequest{})
	got, err := e.svc.Cancel(ctx, j.ID)
	if err != nil || (!got.CancelRequested && got.State != StateCanceled) {
		t.Fatalf("Cancel() = %+v, %v", got, err)
	}
	if j = e.done(j.ID); j.State != StateCanceled || j.CancelRequested || e.vm(j.VMID).State != vms.StateTerminating {
		t.Errorf("the job ended as %+v", j)
	}
	if _, err := e.svc.Cancel(ctx, j.ID); !errors.Is(err, ErrFinished) {
		t.Errorf("Cancel() of a job that ended = %v", err)
	}
	if _, err := e.svc.Cancel(ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Errorf("Cancel(nope) = %v", err)
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE action = 'job.cancel'`); n != 1 {
		t.Errorf("%d job.cancel entries", n)
	}

	// While its command runs: the server's runner is asked to stop it.
	j, _ = e.running(StartRequest{KeepOnFailure: true})
	if _, err := e.svc.Cancel(ctx, j.ID); err != nil {
		t.Fatal(err)
	}
	stop := e.next()
	if want := Executable + " job-run --mode stop --id " + j.ID; stop.req.Command != want {
		t.Errorf("the stop session runs %q, want %q", stop.req.Command, want)
	}
	stop.end("", 0)
	if j = e.done(j.ID); j.State != StateCanceled || j.ServerKept || e.vm(j.VMID).State != vms.StateTerminating {
		t.Errorf("the job ended as %+v", j)
	}

	// A cap that stops a user's jobs cancels them all, and an ask that
	// isn't answered doesn't hold the cancel up.
	j, _ = e.running(StartRequest{})
	other := e.start(StartRequest{})
	if n, err := e.svc.CancelUser(t.Context(), vmstest.Bob); err != nil || n != 2 {
		t.Fatalf("CancelUser() = %d, %v", n, err)
	}
	e.next()
	e.Clock.Advance(StopTimeout)
	if j = e.done(j.ID); j.State != StateCanceled {
		t.Errorf("the job ended as %+v", j)
	}
	if other = e.done(other.ID); other.State != StateCanceled {
		t.Errorf("the other job ended as %+v", other)
	}
	if n, err := e.svc.CancelUser(t.Context(), vmstest.Bob); err != nil || n != 0 {
		t.Errorf("CancelUser() again = %d, %v", n, err)
	}

	// While its artifacts are read.
	j, c := e.running(StartRequest{ArtifactPath: "dist"})
	c.end(result(j, jobrun.StateExited, 0), 0)
	e.next()
	if _, err := e.svc.Cancel(ctx, j.ID); err != nil {
		t.Fatal(err)
	}
	if j = e.done(j.ID); j.State != StateCanceled || j.Artifacts.State != ArtifactsFailed {
		t.Errorf("the job ended as %+v", j)
	}
}

// collecting starts a job with artifacts, ends its command with the
// exit status, and returns it with the session that reads its artifacts.
func (e *env) collecting(exit int) (Job, *call) {
	e.t.Helper()
	j, c := e.running(StartRequest{ArtifactPath: "it's dist"})
	c.end(result(j, jobrun.StateExited, exit), 0)
	c = e.next()
	if !c.req.Artifacts || c.req.Command != Executable+" job-run --mode tar --path-b64 aXQncyBkaXN0" {
		e.t.Errorf("the artifacts session's request = %+v", c.req)
	}
	return j, c
}

func gunzip(t *testing.T, r io.Reader) []byte {
	t.Helper()
	zr, err := gzip.NewReader(r)
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestArtifacts(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	bundle := tarOf(map[string]string{"app": "binary", "notes/readme.txt": "hi"}, "app", "notes/readme.txt")

	// Collected, also when the command failed, and kept on the disk
	// without an archive backend.
	j, c := e.collecting(2)
	if got := e.await(j.ID, func(j Job) bool { return j.State == StateCollecting }); got.outcome != StateFailed {
		t.Errorf("a collecting job = %+v", got)
	}
	c.write(string(bundle))
	c.end("", 0)
	j = e.done(j.ID)
	if j.State != StateFailed || j.Artifacts.State != ArtifactsCollected || j.Artifacts.Files != 2 || j.Artifacts.Bytes == 0 || j.Artifacts.ref != "" {
		t.Errorf("the job ended as %+v", j)
	}
	if files, err := e.svc.Files(ctx, j.ID); err != nil || len(files) != 2 || files[0] != (File{Path: "app", Size: 6}) ||
		files[1] != (File{Path: "notes/readme.txt", Size: 2}) {
		t.Errorf("Files() = %+v, %v", files, err)
	}
	rc, size, err := e.svc.OpenArtifacts(ctx, j.ID)
	e.check(err)
	if got := gunzip(t, rc); !bytes.Equal(got, bundle) || size != j.Artifacts.Bytes {
		t.Errorf("the bundle holds %d bytes of %d, size %d", len(got), len(bundle), size)
	}
	_ = rc.Close()
	e.check(e.svc.AuditDownload(e.Ctx, j))
	// A bundle that left the disk.
	e.check(os.Remove(filepath.Join(e.svc.dir(j.ID), artifactsName)))
	if _, _, err := e.svc.OpenArtifacts(ctx, j.ID); !errors.Is(err, ErrNoArtifacts) {
		t.Errorf("OpenArtifacts without its file = %v", err)
	}

	// What can go wrong is recorded with the job, which ends as its
	// command did.
	for _, c := range []struct {
		name  string
		serve func(c *call)
		state string
		want  string
	}{
		{"tar fails", func(c *call) {
			c.end("tar: dist: Cannot open: No such file or directory\ntar: Error is not recoverable\n", 2)
		},
			ArtifactsFailed, "tar: dist: Cannot open: No such file or directory"},
		{"not a tar", func(c *call) { c.write(strings.Repeat("x", 600)); c.end("", 0) }, ArtifactsFailed, "ended early"},
		{"cut off", func(c *call) { c.write(string(bundle[:700])); c.drop() }, ArtifactsFailed, "ended early"},
		{"too slow", func(*call) { e.Clock.Advance(CollectTimeout) }, ArtifactsFailed, "took longer than 5m"},
		{"too large", func(c *call) {
			c.write(string(tarOf(map[string]string{"big": strings.Repeat("x", 4<<10)}, "big")))
			c.end("", 0)
		}, ArtifactsTooLarge, "larger than 2K"},
	} {
		if c.state == ArtifactsTooLarge {
			e.Config.JobStorage.ArtifactsMaxSize = 2 << 10
		}
		j, call := e.collecting(0)
		c.serve(call)
		j = e.done(j.ID)
		if j.State != StatePassed || j.Artifacts.State != c.state || !strings.Contains(j.Artifacts.Error, c.want) || j.Artifacts.Files != 0 {
			t.Errorf("%s: the job ended %s with artifacts %+v", c.name, j.State, j.Artifacts)
		}
		if _, err := os.Stat(filepath.Join(e.svc.dir(j.ID), artifactsName)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s: a bundle is left: %v", c.name, err)
		}
	}
	e.Config.JobStorage.ArtifactsMaxSize = 1 << 30

	// The session can't be opened.
	j, c = e.running(StartRequest{ArtifactPath: "dist"})
	e.failOpens(errors.New("no route"))
	c.end(result(j, jobrun.StateExited, 0), 0)
	if j = e.done(j.ID); j.State != StatePassed || !strings.Contains(j.Artifacts.Error, "couldn't be reached: no route") {
		t.Errorf("the job ended as %+v", j)
	}

	// With an archive backend the bundle goes there.
	backend := &memBackend{}
	e.mu.Lock()
	e.backend = backend
	e.mu.Unlock()
	j, c = e.collecting(0)
	c.write(string(bundle))
	c.end("", 0)
	j = e.done(j.ID)
	want := "s3:jobs/" + e.Clock.Now().UTC().Format("2006/01/02") + "/" + j.ID + ".tar.gz"
	if j.Artifacts.State != ArtifactsCollected || j.Artifacts.ref != want || !backend.has(want) {
		t.Errorf("the job ended with artifacts %+v, want the ref %s", j.Artifacts, want)
	}
	if _, err := os.Stat(filepath.Join(e.svc.dir(j.ID), artifactsName)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the archived bundle is left on the disk: %v", err)
	}
	rc, _, err = e.svc.OpenArtifacts(ctx, j.ID)
	e.check(err)
	if got := gunzip(t, rc); !bytes.Equal(got, bundle) {
		t.Errorf("the archived bundle holds %d bytes", len(got))
	}
	// A backend that fails leaves it on the disk.
	backend.putErr = errors.New("bucket gone")
	j, c = e.collecting(0)
	c.write(string(bundle))
	c.end("", 0)
	if j = e.done(j.ID); j.Artifacts.State != ArtifactsCollected || j.Artifacts.ref != "" {
		t.Errorf("the job ended with artifacts %+v", j.Artifacts)
	}
	if rc, _, err = e.svc.OpenArtifacts(ctx, j.ID); err != nil {
		t.Errorf("OpenArtifacts from the disk = %v", err)
	} else {
		_ = rc.Close()
	}
}

// A job errors when its server can't run it.
func TestServerProblems(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	for _, c := range []struct {
		name   string
		change string
		want   string
	}{
		{"failed", `UPDATE vms SET state = 'failed', error = 'boom' WHERE id = ?`, "the job's server failed: boom"},
		{"stopped", `UPDATE vms SET state = 'stopped' WHERE id = ?`, "the job's server didn't start: it is stopped"},
		{"gone", `UPDATE run_jobs SET vm_id = 'missing' WHERE vm_id = ?`, "the job's server is gone"},
	} {
		j := e.start(StartRequest{})
		e.exec(c.change, j.VMID)
		if j = e.done(j.ID); j.State != StateErrored || j.Error != c.want {
			t.Errorf("%s: the job ended %s, %q", c.name, j.State, j.Error)
		}
	}
	// While the command runs: its agent stops answering.
	j, c := e.running(StartRequest{})
	e.exec(`UPDATE vms SET agent_missing_at = ? WHERE id = ?`, e.Clock.Now(), j.VMID)
	c.drop()
	if j = e.done(j.ID); j.State != StateErrored || j.Error != "the agent of the job's server stopped answering" {
		t.Errorf("the job ended %s, %q", j.State, j.Error)
	}
	// While its artifacts wait to be read, across a restart.
	j, c = e.running(StartRequest{ArtifactPath: "dist"})
	e.svc = e.service()
	e.exec(`UPDATE run_jobs SET state = 'collecting', outcome = 'passed' WHERE id = ?`, j.ID)
	e.exec(`UPDATE vms SET agent_missing_at = ? WHERE id = ?`, e.Clock.Now(), j.VMID)
	e.check(e.svc.Recover(t.Context()))
	if j = e.done(j.ID); j.State != StatePassed || j.Artifacts.State != ArtifactsFailed ||
		j.Artifacts.Error != "the agent of the job's server stopped answering" {
		t.Errorf("the job ended as %+v", j)
	}
	_ = c
}

func TestStartRefused(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	for field, req := range map[string]StartRequest{
		"command":       {Command: "  "},
		"artifact_path": {Command: "true", ArtifactPath: "a\nb"},
	} {
		_, err := e.svc.Start(e.Ctx, bob, req)
		if ie, ok := errors.AsType[*InvalidError](err); !ok || ie.Field != field || !strings.Contains(err.Error(), field) {
			t.Errorf("Start(%+v) = %v", req, err)
		}
	}
	for _, req := range []StartRequest{{Command: strings.Repeat("x", MaxCommand+1)}, {Command: "a\x00b"}, {Command: "a\nb"},
		{Command: "a\rb"},
		{Command: "true", ArtifactPath: strings.Repeat("x", MaxArtifactPath+1)}} {
		if _, err := e.svc.Start(e.Ctx, bob, req); err == nil {
			t.Errorf("Start(%.20q...) is no error", req.Command)
		}
	}
	_, err := e.svc.Start(e.Ctx, bob, StartRequest{Command: "true", Template: "nope"})
	if ie, ok := errors.AsType[*vms.InvalidError](err); !ok || ie.Field != "template" {
		t.Errorf("Start with a template that isn't = %v", err)
	}
	if _, err := e.svc.Start(e.Ctx, bob, StartRequest{Command: "true", Region: "mars"}); err == nil {
		t.Error("Start in a region the template doesn't allow is no error")
	}
	// The job quotas are checked with the server's create.
	e.Config.Quotas.ConcurrentJobs = config.CountQuota{Limit: 1, Action: "block"}
	e.start(StartRequest{})
	_, err = e.svc.Start(e.Ctx, bob, StartRequest{Command: "true"})
	if qe, ok := errors.AsType[*quotas.ExceededError](err); !ok || qe.Quota.Name != quotas.ConcurrentJobs {
		t.Errorf("Start over the quota = %v", err)
	}
	if n := e.count(`SELECT count(*) FROM run_jobs`); n != 1 {
		t.Errorf("%d jobs", n)
	}
}

// Output and artifacts are deleted at their retention, and the server
// of a job that ended is terminated if it is still there.
func TestSweepAndReap(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	backend := &memBackend{}
	e.mu.Lock()
	e.backend = backend
	e.mu.Unlock()
	bundle := tarOf(map[string]string{"app": "binary"}, "app")
	archived, c := e.collecting(0)
	c.write(string(bundle))
	c.end("", 0)
	archived = e.done(archived.ID)
	plain, c := e.running(StartRequest{})
	c.write("output\n")
	c.end(result(plain, jobrun.StateExited, 0), 0)
	plain = e.done(plain.ID)

	if n, err := e.svc.Sweep(ctx); err != nil || n != 0 {
		t.Errorf("Sweep() before the retention = %d, %v", n, err)
	}
	e.Clock.Advance(30*24*time.Hour + time.Second)
	// An archive that can't be reached keeps the job for the next sweep.
	backend.delErr = errors.New("bucket gone")
	if n, err := e.svc.Sweep(ctx); err != nil || n != 1 {
		t.Errorf("Sweep() with a failing archive = %d, %v", n, err)
	}
	backend.delErr = nil
	// Run sweeps at once and every SweepInterval, until its context ends.
	stopped, cancel := context.WithCancel(ctx)
	ran := make(chan struct{})
	go func() { e.svc.Run(stopped); close(ran) }()
	e.check(e.Clock.BlockUntil(ctx, 1))
	if n := e.count(`SELECT count(*) FROM run_jobs WHERE keep_until IS NOT NULL`); n != 0 {
		t.Errorf("%d jobs are left to sweep", n)
	}
	e.Clock.Advance(SweepInterval)
	e.check(e.Clock.BlockUntil(ctx, 1))
	cancel()
	<-ran
	if n, err := e.svc.Sweep(ctx); err != nil || n != 0 {
		t.Errorf("Sweep() again = %d, %v", n, err)
	}
	for _, id := range []string{archived.ID, plain.ID} {
		j, err := e.svc.Get(ctx, id)
		e.check(err)
		if !j.OutputExpired || j.OutputBytes != 0 || !j.KeepUntil.IsZero() || j.Artifacts.ref != "" {
			t.Errorf("after its retention the job is %+v", j)
		}
		if _, err := os.Stat(e.svc.dir(id)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("the job's folder is left: %v", err)
		}
		if out, err := e.svc.ReadOutput(id, 0, 10); err != nil || out != nil {
			t.Errorf("ReadOutput = %q, %v", out, err)
		}
	}
	j, _ := e.svc.Get(ctx, archived.ID)
	if files, _ := e.svc.Files(ctx, j.ID); j.Artifacts.State != ArtifactsExpired || len(files) != 0 || backend.has(archived.Artifacts.ref) {
		t.Errorf("the archived job's artifacts = %+v, files %v", j.Artifacts, files)
	}
	if _, _, err := e.svc.OpenArtifacts(ctx, j.ID); !errors.Is(err, ErrNoArtifacts) {
		t.Errorf("OpenArtifacts after the retention = %v", err)
	}

	// A server whose terminate didn't go through is terminated again.
	e.RunAll()
	e.exec(`UPDATE vms SET state = 'running' WHERE id = ?`, plain.VMID)
	e.svc.reap(ctx)
	if v := e.vm(plain.VMID); v.State != vms.StateTerminating {
		t.Errorf("the ended job's server is %s", v.State)
	}
}

func TestSmallParts(t *testing.T) {
	t.Parallel()
	for _, s := range States {
		if !s.Valid() || s.Final() == (s == StateStarting || s == StateRunning || s == StateCollecting) {
			t.Errorf("%s: valid %v, final %v", s, s.Valid(), s.Final())
		}
	}
	if State("nope").Valid() {
		t.Error("nope is a state")
	}
	// A session's line is the same whatever shell runs it: fish reads
	// quotes and backslashes unlike a POSIX shell, so the command and the
	// artifact path travel as words that neither changes.
	hostile := Job{ID: "j1", Command: `printf '%s\n' "it's" \\ $HOME; echo (date) | cat`, ArtifactPath: `my 'dist' \(x)`, MaxRuntime: time.Hour}
	for _, line := range []string{CommandLine("tidepool", hostile, 0, true), CommandLine("tidepool", hostile, 7, false),
		TarLine("tidepool", hostile), StopLine("tidepool", hostile)} {
		if strings.ContainsAny(line, "'\"\\$()|;&<>*?[]{}~#!`\n") {
			t.Errorf("a session's line has characters a shell reads: %q", line)
		}
	}
	words := strings.Fields(CommandLine("tidepool", hostile, 0, true))
	if got, err := base64.RawURLEncoding.DecodeString(words[len(words)-1]); err != nil || string(got) != hostile.Command {
		t.Errorf("the command arrives as %q, %v", got, err)
	}
	words = strings.Fields(TarLine("tidepool", hostile))
	if got, err := base64.RawURLEncoding.DecodeString(words[len(words)-1]); err != nil || string(got) != hostile.ArtifactPath {
		t.Errorf("the artifact path arrives as %q, %v", got, err)
	}
	for status, want := range map[int]string{127: "too old to run jobs", 1: "its runner ended with status 1"} {
		if got := runnerFailure(status, ""); !strings.Contains(got, want) {
			t.Errorf("runnerFailure(%d) = %q", status, got)
		}
	}
	if got := runnerFailure(127, "tidepool: why\n"); got != "why" {
		t.Errorf("runnerFailure with a message = %q", got)
	}
	if got := brief("make   test\n" + strings.Repeat("x", 80)); len(got) != 60 || !strings.HasPrefix(got, "make test x") || !strings.HasSuffix(got, "...") {
		t.Errorf("brief = %q", got)
	}
	if got := message("noise\n tidepool: why \n"); got != "why" {
		t.Errorf("message = %q", got)
	}
	b := &capBuffer{max: 4}
	_, _ = b.Write([]byte("abc"))
	_, _ = b.Write([]byte("def"))
	_, _ = b.Write([]byte("ghi"))
	if b.String() != "abcd" {
		t.Errorf("capBuffer = %q", b.String())
	}
	l := &limited{r: strings.NewReader("abcdef"), left: 3}
	if _, err := io.ReadAll(l); !errors.Is(err, errTooLarge) {
		t.Errorf("limited = %v", err)
	}
	if _, err := l.Read(make([]byte, 1)); !errors.Is(err, errTooLarge) {
		t.Errorf("limited again = %v", err)
	}
	j := Job{Command: "true", StartedAt: vmstest.Start}
	if got := summary(j, StateCanceled, vmstest.Start.Add(time.Hour)); got != "true  canceled" {
		t.Errorf("summary = %q", got)
	}
	if got := summary(j, StateTimedOut, vmstest.Start.Add(2*time.Hour)); got != "true  timed out in 2h" {
		t.Errorf("summary = %q", got)
	}
}

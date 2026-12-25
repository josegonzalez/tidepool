package runs

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/gateway"
	"github.com/josegonzalez/tidepool/internal/jobrun"
	"github.com/josegonzalez/tidepool/internal/vms"
)

var (
	oneFile  = string(tarOf(map[string]string{"app": "binary"}, "app"))
	errRoute = errors.New("no route")
	// errDisabled is how the gateway refuses a disabled user's job.
	errDisabled = &gateway.Refusal{Code: gateway.CodeUserDisabled, Message: "the job's owner is disabled"}
)

// ended checks that a job whose command passed ended once, with its
// server terminated and no bundle on the disk unless one was collected.
func (e *env) ended(name string, j Job) {
	e.t.Helper()
	if n := e.count(`SELECT count(*) FROM audit_events WHERE action = 'job.end' AND target_id = ?`, j.ID); n != 1 {
		e.t.Errorf("%s: %d job.end entries", name, n)
	}
	if n := e.count(`SELECT count(*) FROM activity_events WHERE action = ? AND target_id = ?`, "job."+string(j.State), j.ID); n != 1 {
		e.t.Errorf("%s: %d entries of the job's end in the feed", name, n)
	}
	if v := e.vm(j.VMID); v.State != vms.StateTerminating {
		e.t.Errorf("%s: the job's server is %s", name, v.State)
	}
	_, err := os.Stat(filepath.Join(e.svc.dir(j.ID), artifactsName))
	if kept := j.Artifacts.State == ArtifactsCollected; kept != (err == nil) {
		e.t.Errorf("%s: artifacts %s, and the bundle on the disk: %v", name, j.Artifacts.State, err)
	}
	if n := len(e.calls); n != 0 {
		e.t.Errorf("%s: %d more sessions were opened", name, n)
	}
}

// canceling cancels a job as the session that reads its artifacts opens,
// and has the open fail once its context ends, as the gateway's does.
func canceling(e *env, open func(context.Context, gateway.JobRequest) (Session, error)) func(context.Context, gateway.JobRequest) (Session, error) {
	return func(ctx context.Context, r gateway.JobRequest) (Session, error) {
		if !r.Artifacts {
			return open(ctx, r)
		}
		if _, err := e.svc.CancelUser(e.t.Context(), bob.UserID); err != nil {
			e.t.Error(err)
		}
		<-ctx.Done()
		return nil, ctx.Err()
	}
}

// A session that reads a job's artifacts and fails says nothing about
// them: another one reads them, from the start, and what the failed one
// left isn't kept or counted.
func TestArtifactsReadAgain(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	var first Job
	for _, c := range []struct {
		name string
		fail func(c *call)
	}{
		{"read at once", func(c *call) { c.write(oneFile); c.end("", 0) }},
		{"cut off", func(c *call) { c.write(oneFile[:700]); c.drop() }},
		{"complete, without a status", func(c *call) { c.write(oneFile); c.drop() }},
		{"nothing read", func(c *call) { c.drop() }},
		{"too many sessions", func(c *call) { c.refuse(gateway.CodeTooManySessions, "you have 20 sessions open") }},
	} {
		j, call := e.collecting(2)
		c.fail(call)
		if first.ID != "" {
			call = e.next()
			if !call.req.Artifacts {
				t.Fatalf("%s: the next session runs %q", c.name, call.req.Command)
			}
			call.write(oneFile)
			call.end("", 0)
		}
		j = e.done(j.ID)
		if first.ID == "" {
			first = j
			// Room for this bundle and one more, and no more than that.
			e.Config.JobStorage.ArtifactsMaxSize = config.Size(len(oneFile))
			e.Config.JobStorage.ArtifactsMaxTotal = config.Size(2 * j.Artifacts.Bytes)
		} else {
			e.exec(`UPDATE run_jobs SET artifacts_state = 'expired' WHERE id = ?`, j.ID)
		}
		if j.State != StateFailed || j.Artifacts != first.Artifacts || j.Artifacts.State != ArtifactsCollected || j.Artifacts.Files != 1 {
			t.Errorf("%s: the job ended %s with artifacts %+v, want %+v", c.name, j.State, j.Artifacts, first.Artifacts)
		}
		if files, err := e.svc.Files(t.Context(), j.ID); err != nil || len(files) != 1 {
			t.Errorf("%s: Files() = %v, %v", c.name, files, err)
		}
		e.ended(c.name, j)
	}
	// The session couldn't be opened at first.
	j := e.start(StartRequest{ArtifactPath: "dist"})
	e.boot(j)
	c := e.next()
	c.started()
	j = e.await(j.ID, func(j Job) bool { return j.attached == attachStarted })
	e.failOpens(errRoute, errRoute)
	c.end(result(j, "exited", 0), 0)
	c = e.next()
	c.write(oneFile)
	c.end("", 0)
	if j = e.done(j.ID); j.State != StatePassed || j.Artifacts.State != ArtifactsCollected {
		t.Errorf("the job ended %s with artifacts %+v", j.State, j.Artifacts)
	}
	e.ended("not opened", j)
}

// The artifacts are given up after as many failures in a row as
// following a command is, with the same waits.
func TestArtifactsGivenUp(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		opens bool
		want  string
	}{
		"not opened": {true, "the job's server couldn't be reached: no route"},
		"cut off":    {false, "the read of the artifacts ended early"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			j, call := e.collecting(0)
			from := e.Clock.Now()
			if c.opens {
				for range MaxAttachFailures - 1 {
					e.failOpens(errRoute)
				}
				call.drop()
			} else {
				for range MaxAttachFailures - 1 {
					call.write(oneFile[:700])
					call.drop()
					call = e.next()
				}
				call.drop()
			}
			j = e.done(j.ID)
			if j.State != StatePassed || j.Artifacts.State != ArtifactsFailed || j.Artifacts.Error != c.want {
				t.Errorf("the job ended %s with artifacts %+v", j.State, j.Artifacts)
			}
			// 5 to 30 seconds after each failure but the last.
			if took := e.Clock.Now().Sub(from); took != 195*time.Second {
				t.Errorf("the artifacts were given up after %s", took)
			}
			e.ended(name, j)
		})
	}
}

// CollectTimeout covers every try and the waits between them, so the
// server doesn't stay up longer for the tries.
func TestArtifactsShareOneTimeout(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	// A read that hangs is cut when the time left runs out.
	j, c := e.collecting(0)
	from := e.Clock.Now()
	e.Clock.Advance(4 * time.Minute)
	c.drop()
	e.next()
	e.Clock.Advance(from.Add(CollectTimeout).Sub(e.Clock.Now()))
	if j = e.done(j.ID); j.State != StatePassed || j.Artifacts.State != ArtifactsFailed ||
		j.Artifacts.Error != "reading the artifacts took longer than 5m" || e.Clock.Now().Sub(from) != CollectTimeout {
		t.Errorf("the job ended %s with artifacts %+v after %s", j.State, j.Artifacts, e.Clock.Now().Sub(from))
	}
	e.ended("hangs", j)

	// No wait goes past it, for an agent that is away either.
	for name, fail := range map[string]func(c *call){
		"cut off":  func(c *call) { c.drop() },
		"no agent": func(c *call) { c.refuse(gateway.CodeAgentOffline, offlineMsg) },
	} {
		j, c = e.collecting(0)
		e.Clock.Advance(CollectTimeout - PollInterval)
		fail(c)
		if j = e.done(j.ID); j.State != StatePassed || j.Artifacts.State != ArtifactsFailed {
			t.Errorf("%s: the job ended %s with artifacts %+v", name, j.State, j.Artifacts)
		}
		e.ended(name, j)
	}
}

// What happens to the job, its server or its owner between two tries
// ends them.
func TestArtifactsTriesEnd(t *testing.T) {
	t.Parallel()
	// waiting returns a job that waits to read its artifacts again.
	waiting := func(e *env) Job {
		j, c := e.collecting(0)
		c.write(oneFile[:700])
		c.drop()
		e.logged("trying again")
		return j
	}
	t.Run("canceled", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		j := waiting(e)
		if _, err := e.svc.Cancel(e.Ctx, j.ID); err != nil {
			t.Fatal(err)
		}
		if j = e.done(j.ID); j.State != StateCanceled {
			t.Errorf("the job ended as %+v", j)
		}
		e.ended("canceled", j)
	})
	t.Run("canceled while a session opens", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		e.svc.o.Open = canceling(e, e.svc.o.Open)
		j, c := e.running(StartRequest{ArtifactPath: "dist"})
		c.end(result(j, "exited", 0), 0)
		if j = e.done(j.ID); j.State != StateCanceled {
			t.Errorf("the job ended as %+v", j)
		}
		e.ended("canceled", j)
	})
	t.Run("server gone", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		j := waiting(e)
		if _, _, err := e.Service.TerminateFor(e.Ctx, j.VMID, "test"); err != nil {
			t.Fatal(err)
		}
		if j = e.done(j.ID); j.State != StatePassed || j.Artifacts.Error != "the job's server is terminating" {
			t.Errorf("the job ended %s with artifacts %+v", j.State, j.Artifacts)
		}
		e.ended("server gone", j)
	})
	t.Run("owner disabled", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		j := waiting(e)
		e.failOpens(errDisabled)
		if j = e.done(j.ID); j.State != StatePassed || j.Artifacts.Error != disabledMessage {
			t.Errorf("the job ended %s with artifacts %+v", j.State, j.Artifacts)
		}
		e.ended("owner disabled", j)
	})
	t.Run("restart", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		j := waiting(e)
		e.svc = e.service()
		// What a control server that was killed leaves.
		e.check(os.WriteFile(filepath.Join(e.svc.dir(j.ID), artifactsName), []byte("partly read"), 0o600))
		e.failOpens(errRoute)
		e.check(e.svc.Recover(t.Context()))
		c := e.next()
		c.write(oneFile)
		c.end("", 0)
		if j = e.done(j.ID); j.State != StatePassed || j.Artifacts.State != ArtifactsCollected {
			t.Errorf("the job ended %s with artifacts %+v", j.State, j.Artifacts)
		}
		e.ended("restart", j)
	})
	t.Run("restart, and the server gone", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		j := waiting(e)
		e.svc = e.service()
		e.check(os.WriteFile(filepath.Join(e.svc.dir(j.ID), artifactsName), []byte("partly read"), 0o600))
		if _, _, err := e.Service.TerminateFor(e.Ctx, j.VMID, "test"); err != nil {
			t.Fatal(err)
		}
		e.check(e.svc.Recover(t.Context()))
		if j = e.done(j.ID); j.State != StatePassed || j.Artifacts.State != ArtifactsFailed {
			t.Errorf("the job ended %s with artifacts %+v", j.State, j.Artifacts)
		}
		e.ended("restart, and the server gone", j)
	})
}

// A disabled user's job opens no session to follow its command either.
func TestDisabledOwner(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	j, c := e.running(StartRequest{})
	e.failOpens(errDisabled)
	c.drop()
	if j = e.done(j.ID); j.State != StateErrored || !strings.Contains(j.Error, disabledMessage) {
		t.Errorf("the job ended as %+v", j)
	}
	e.ended("disabled", j)
}

// A job whose artifacts are recorded and whose end wasn't, as when the
// control server stopped in between, only ends: its bundle isn't read
// again, whatever became of its server.
func TestCollectedOnce(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		archived bool
		before   func(e *env, j Job)
		want     State
	}{
		"on the disk": {want: StatePassed},
		"archived":    {archived: true, want: StatePassed},
		"canceled": {before: func(e *env, j Job) {
			e.exec(`UPDATE run_jobs SET cancel_requested = 1 WHERE id = ?`, j.ID)
		}, want: StateCanceled},
		"server gone": {before: func(e *env, j Job) {
			_, _, err := e.Service.TerminateFor(e.Ctx, j.VMID, "test")
			e.check(err)
		}, want: StatePassed},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			if c.archived {
				e.backend = &memBackend{}
			}
			j, call := e.collecting(0)
			e.exec(`CREATE TRIGGER fault BEFORE UPDATE OF ended_at ON run_jobs BEGIN SELECT RAISE(ABORT, 'injected'); END`)
			call.write(oneFile)
			call.end("", 0)
			e.idle(j.ID)
			e.exec(`DROP TRIGGER fault`)
			before, err := e.svc.get(t.Context(), j.ID)
			e.check(err)
			if before.State != StateCollecting || before.Artifacts.State != ArtifactsCollected {
				t.Fatalf("the job whose end failed is %s with artifacts %+v", before.State, before.Artifacts)
			}
			if c.before != nil {
				c.before(e, j)
			}
			e.svc = e.service()
			e.check(e.svc.Recover(t.Context()))
			j = e.done(j.ID)
			if j.State != c.want || j.Artifacts != before.Artifacts {
				t.Errorf("the job ended %s with artifacts %+v, want %s with %+v", j.State, j.Artifacts, c.want, before.Artifacts)
			}
			if n := len(e.calls); n != 0 {
				t.Errorf("%d more sessions were opened", n)
			}
			if v := e.vm(j.VMID); v.State != vms.StateTerminating {
				t.Errorf("the job's server is %s", v.State)
			}
			rc, _, err := e.svc.OpenArtifacts(t.Context(), j.ID)
			e.check(err)
			defer func() { _ = rc.Close() }()
			if got := gunzip(t, rc); string(got) != oneFile {
				t.Errorf("the bundle holds %d bytes of %d", len(got), len(oneFile))
			}
		})
	}
}

// stopping stops the service once a bundle is in the archive.
type stopping struct {
	*memBackend
	stop func()
}

func (s stopping) Put(ctx context.Context, rel, file string, size int64, sum string) (string, error) {
	ref, err := s.memBackend.Put(ctx, rel, file, size, sum)
	s.stop()
	return ref, err
}

// A bundle that reached the archive as the service stopped is recorded:
// nothing is left there that no job points at.
func TestArchivedAsTheServiceStops(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	backend := &memBackend{}
	e.backend = stopping{backend, e.stop}
	j, c := e.collecting(0)
	c.write(oneFile)
	c.end("", 0)
	e.svc.Wait()
	got, err := e.svc.get(t.Context(), j.ID)
	e.check(err)
	if got.State != StateCollecting || got.Artifacts.State != ArtifactsCollected || !backend.has(got.Artifacts.ref) {
		t.Errorf("the job is %s with artifacts %+v", got.State, got.Artifacts)
	}
}

// What the server says of a failure is cut and cleaned before it is
// logged, stored and shown: its owner decides what it is.
func TestServerTextIsCleaned(t *testing.T) {
	t.Parallel()
	long := "\x1b[31mtar\x07:\t" + strings.Repeat("\xff\u00e9\u202e", 20<<10)
	if got := serverText(long); len(got) > maxServerText+3 || !utf8.ValidString(got) || !strings.HasPrefix(got, "[31mtar: ") ||
		!strings.HasSuffix(got, "...") || strings.ContainsAny(got, "\x1b\x07\t\u202e") {
		t.Errorf("serverText() = %d bytes, %q", len(got), got)
	}
	e := newEnv(t)
	j, c := e.collecting(0)
	for i := range MaxAttachFailures {
		if i > 0 {
			c = e.next()
		}
		_, _ = c.req.Stderr.Write([]byte(long))
		c.drop()
	}
	j = e.done(j.ID)
	if want := serverText(long); j.Artifacts.State != ArtifactsFailed || j.Artifacts.Error != want {
		t.Errorf("the job ended with artifacts %s, %q", j.Artifacts.State, j.Artifacts.Error)
	}
	if n := len(e.Logs.String()); n > 32<<10 {
		t.Errorf("the logs hold %d bytes", n)
	}
	// The same for a session that couldn't be opened, whose reason may be
	// the server's, and for one that follows the command.
	j, c = e.running(StartRequest{})
	for range MaxAttachFailures - 1 {
		e.failOpens(errors.New(long))
	}
	c.drop()
	if j = e.done(j.ID); j.State != StateErrored || len(j.Error) > 2*maxServerText || strings.Contains(j.Error, "\x1b") {
		t.Errorf("the job ended %s: %d bytes, %q", j.State, len(j.Error), j.Error)
	}
	if got := runnerFailure(1, "tidepool: "+long); got != serverText(long) {
		t.Errorf("runnerFailure() = %q", got)
	}

	// A runner that failed without a message of its own, a result that
	// couldn't be written, and the signal a result names.
	hostile := func(what, text string) {
		t.Helper()
		if text == "" || len(text) > 2*maxServerText || strings.ContainsAny(text, "\x1b\x07\t\u202e") {
			t.Errorf("%s: %d bytes, %q", what, len(text), text)
		}
	}
	for what, answer := range map[string]func(j Job, c *call){
		"no message": func(_ Job, c *call) { c.end(long+"\n", 3) },
		"unwritten": func(j Job, c *call) {
			c.end(signed(j, jobrun.Result{State: jobrun.StateUnwritten, Error: long[:20<<10]}), 0)
		},
		"signal": func(j Job, c *call) {
			c.end(signed(j, jobrun.Result{State: jobrun.StateExited, ExitCode: 143, Signal: strings.ToValidUTF8(long[:20<<10], "?")}), 0)
		},
	} {
		j, c = e.running(StartRequest{})
		answer(j, c)
		j = e.done(j.ID)
		if what == "signal" {
			if j.State != StateFailed {
				t.Errorf("%s: the job ended %s (%s)", what, j.State, j.Error)
			}
			hostile(what, j.Signal)
			continue
		}
		if j.State != StateErrored {
			t.Errorf("%s: the job ended %s", what, j.State)
		}
		hostile(what, j.Error)
		var details string
		e.check(e.Store.DB().QueryRow(`SELECT details FROM audit_events WHERE action = 'job.end' AND target_id = ?`, j.ID).Scan(&details))
		if strings.Contains(details, `\u001b`) || strings.Contains(details, `\u0007`) || len(details) > 4*maxServerText {
			t.Errorf("%s: the job.end entry holds %q", what, details)
		}
	}

	// The names of artifact files.
	name := "a\x1b[31m\x07\n\t\u202eb"
	j, c = e.collecting(0)
	c.write(string(tarOf(map[string]string{name: "x", "\x07": "y"}, name, "\x07")))
	c.end("", 0)
	e.done(j.ID)
	files, err := e.svc.Files(t.Context(), j.ID)
	if err != nil || len(files) != 2 || files[0].Path != "a[31m??b" || files[1].Path != "?" {
		t.Errorf("Files() = %+v, %v", files, err)
	}
}

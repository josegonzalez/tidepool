package runs

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/gateway"
	"github.com/josegonzalez/tidepool/internal/jobrun"
	"github.com/josegonzalez/tidepool/internal/vms"
)

const (
	offlineMsg = `server "job" is not connected to Tidepool right now; try again in a moment`
	hopMsg     = "the server couldn't be reached; try again in a moment"
)

// A session the gateway refuses ran nothing: it ends with a message on
// its stderr and status 1, as a command that failed does, and is no end
// of the job. The job waits for an agent that isn't connected, and tries
// again after any other refusal, a few times in a row.
func TestRefusedSessions(t *testing.T) {
	t.Parallel()
	t.Run("the starting session", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		j := e.start(StartRequest{})
		e.boot(j)
		// The agent isn't connected yet, however long: nothing counts.
		for range 2 * MaxAttachFailures {
			c := e.next()
			if !starts(c) {
				t.Fatalf("a session after a refused start runs %q", c.req.Command)
			}
			c.refuse(gateway.CodeAgentOffline, offlineMsg)
		}
		// Then the hop fails, less often than the job gives up at.
		for range MaxAttachFailures - 1 {
			c := e.next()
			if !starts(c) {
				t.Fatalf("a session after a refused start runs %q", c.req.Command)
			}
			c.refuse(gateway.CodeHopFailed, hopMsg)
		}
		c := e.next()
		if !starts(c) {
			t.Fatalf("the session that gets through runs %q", c.req.Command)
		}
		c.started()
		j = e.await(j.ID, func(j Job) bool { return j.attached == attachStarted })
		c.end(result(j, jobrun.StateExited, 0), 0)
		if j = e.done(j.ID); j.State != StatePassed {
			t.Errorf("the job ended as %+v", j)
		}
		// The runner writes the token after it opens the session, so what
		// was sent is known once the session has ended.
		if sent, closed := c.sess.sent(); sent != j.token+"\n" || !closed {
			t.Errorf("the session that gets through was sent %q, closed %v", sent, closed)
		}
		if n := strings.Count(e.Logs.String(), "waiting for its agent"); n != 1 {
			t.Errorf("the wait for the agent was logged %d times", n)
		}
	})
	t.Run("after a restart, with the agent late", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		j, c := e.running(StartRequest{})
		c.write("out\n")
		e.await(j.ID, func(j Job) bool { return j.OutputBytes == 4 })
		e.svc = e.service()
		e.check(e.svc.Recover(t.Context()))
		// No agent is connected when the control server comes back.
		for range 3 * MaxAttachFailures {
			c = e.next()
			if starts(c) {
				t.Fatalf("a session after the restart runs %q", c.req.Command)
			}
			c.refuse(gateway.CodeAgentOffline, offlineMsg)
		}
		c = e.next()
		if want := CommandLine(Executable, j, 4, false); c.req.Command != want {
			t.Errorf("the session that gets through runs %q, want %q", c.req.Command, want)
		}
		c.write("more\n")
		c.end(result(j, jobrun.StateExited, 0), 0)
		j = e.done(j.ID)
		if out, _ := e.svc.ReadOutput(j.ID, 0, 100); j.State != StatePassed || string(out) != "out\nmore\n" {
			t.Errorf("the job ended as %+v with %q", j, out)
		}
		if v := e.vm(j.VMID); !v.Job {
			t.Errorf("the job's server = %+v", v)
		}
	})
	t.Run("too often", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		j, c := e.running(StartRequest{})
		for range MaxAttachFailures - 1 {
			c.refuse(gateway.CodeHopFailed, hopMsg)
			c = e.next()
		}
		c.refuse(gateway.CodeHopFailed, hopMsg)
		j = e.done(j.ID)
		if j.State != StateErrored || j.Error != "the job couldn't be followed on its server: gateway: "+hopMsg {
			t.Errorf("the job ended as %+v", j)
		}
	})
	t.Run("the artifacts' session, after a restart", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		j, _ := e.collecting(0)
		// The control server restarts while the artifacts are read, and
		// the agent connects after it did; then the hop fails a few times.
		e.svc = e.service()
		e.check(e.svc.Recover(t.Context()))
		for range 2 * MaxAttachFailures {
			e.next().refuse(gateway.CodeAgentOffline, offlineMsg)
		}
		for range MaxAttachFailures - 1 {
			e.next().refuse(gateway.CodeHopFailed, hopMsg)
		}
		c := e.next()
		if !c.req.Artifacts {
			t.Fatalf("the session that gets through runs %q", c.req.Command)
		}
		c.write(string(tarOf(map[string]string{"app": "binary"}, "app")))
		c.end("", 0)
		j = e.done(j.ID)
		if j.State != StatePassed || j.Artifacts.State != ArtifactsCollected || j.Artifacts.Files != 1 {
			t.Errorf("the job ended %s with artifacts %+v", j.State, j.Artifacts)
		}
		if v := e.vm(j.VMID); v.State != vms.StateTerminating {
			t.Errorf("the job's server = %+v", v)
		}
	})
	t.Run("the artifacts' session, too often", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		j, c := e.collecting(0)
		for range MaxAttachFailures - 1 {
			c.refuse(gateway.CodeHopFailed, hopMsg)
			c = e.next()
		}
		c.refuse(gateway.CodeHopFailed, hopMsg)
		if j = e.done(j.ID); j.State != StatePassed || j.Artifacts.State != ArtifactsFailed ||
			j.Artifacts.Error != "the job's server couldn't be reached: "+hopMsg {
			t.Errorf("the job ended %s with artifacts %+v", j.State, j.Artifacts)
		}
	})
	t.Run("the artifacts' session, canceled while it waits", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		j, c := e.collecting(0)
		c.refuse(gateway.CodeAgentOffline, offlineMsg)
		e.until("waiting for its agent")
		if _, err := e.svc.Cancel(e.Ctx, j.ID); err != nil {
			t.Fatal(err)
		}
		if j = e.done(j.ID); j.State != StateCanceled {
			t.Errorf("the job ended as %+v", j)
		}
	})
}

// A job whose owner's sign-in through the auth proxy lapsed can't be
// followed until they sign in, which no other session brings about: it
// ends at once, and says why.
func TestSignInLapsed(t *testing.T) {
	t.Parallel()
	const stale = "your account hasn't signed in through the auth proxy recently"
	e := newEnv(t)
	j, c := e.running(StartRequest{})
	c.refuse(gateway.CodeProxyStale, stale)
	j = e.done(j.ID)
	if j.State != StateErrored || !strings.Contains(j.Error, "its owner's sign-in through the auth proxy lapsed") {
		t.Errorf("the job ended as %+v", j)
	}
	if n := len(e.calls); n != 0 || strings.Contains(e.Logs.String(), "trying again") {
		t.Errorf("%d more sessions were opened; logs: %s", n, e.Logs.String())
	}

	// The same while the artifacts are read: the job keeps its result.
	j, c = e.collecting(0)
	c.refuse(gateway.CodeProxyStale, stale)
	if j = e.done(j.ID); j.State != StatePassed || j.Artifacts.State != ArtifactsFailed || j.Artifacts.Error != lapsedMessage {
		t.Errorf("the job ended %s with artifacts %+v", j.State, j.Artifacts)
	}
}

// A bundle that was archived and then couldn't be recorded isn't left in
// the archive with nothing pointing at it.
func TestUnrecordedBundleIsDeleted(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	backend := &memBackend{}
	e.mu.Lock()
	e.backend = backend
	e.mu.Unlock()
	j, c := e.collecting(0)
	e.exec(`CREATE TRIGGER fault BEFORE INSERT ON run_job_files BEGIN SELECT RAISE(ABORT, 'injected'); END`)
	c.write(string(tarOf(map[string]string{"app": "binary"}, "app")))
	c.end("", 0)
	j = e.done(j.ID)
	if j.State != StatePassed || j.Artifacts.State != ArtifactsFailed || j.Artifacts.Error != "the artifacts were read, but couldn't be recorded" {
		t.Errorf("the job ended %s with artifacts %+v", j.State, j.Artifacts)
	}
	backend.mu.Lock()
	n := len(backend.objects)
	backend.mu.Unlock()
	if n != 0 || e.count(`SELECT count(*) FROM run_jobs WHERE id = ? AND artifacts_ref IS NOT NULL`, j.ID) != 0 {
		t.Errorf("the archive holds %d bundles of a job that records none", n)
	}

	// The archive can't delete it either: that is logged.
	backend.mu.Lock()
	backend.delErr = errors.New("archive down")
	backend.mu.Unlock()
	j, c = e.collecting(0)
	c.write(string(tarOf(map[string]string{"app": "binary"}, "app")))
	c.end("", 0)
	if j = e.done(j.ID); j.Artifacts.State != ArtifactsFailed || !strings.Contains(e.Logs.String(), "artifacts that weren't recorded") {
		t.Errorf("the job ended with artifacts %+v; logs: %s", j.Artifacts, e.Logs.String())
	}
}

// A command that was sent and never known to have started isn't sent
// again, and its job says which of the two happened.
func TestLostBeforeItStarted(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	j := e.start(StartRequest{})
	e.boot(j)
	c := e.next()
	// The session ends before the server's runner said anything.
	c.drop()
	c = e.next()
	if starts(c) {
		t.Fatalf("the second session runs %q", c.req.Command)
	}
	c.end(lost, 0)
	if j = e.done(j.ID); j.State != StateErrored || !strings.Contains(j.Error, "couldn't be told to start its command") {
		t.Errorf("the job ended as %+v", j)
	}

	// That the command started can't be recorded: the session goes on.
	j = e.start(StartRequest{})
	e.exec(`CREATE TRIGGER fault BEFORE UPDATE OF attached ON run_jobs WHEN new.attached = 2
		BEGIN SELECT RAISE(ABORT, 'injected'); END`)
	e.boot(j)
	c = e.next()
	c.started()
	e.check(e.Logs.WaitFor(t.Context(), "recording that a job's command started"))
	j, err := e.svc.get(t.Context(), j.ID)
	e.check(err)
	c.end(result(j, jobrun.StateExited, 0), 0)
	if j = e.done(j.ID); j.State != StatePassed {
		t.Errorf("the job ended as %+v", j)
	}
}

// Two jobs of one user that collect at once can't both take the room
// that is left for one: the total is counted again when a bundle is
// recorded.
func TestArtifactsTotalIsCountedAgain(t *testing.T) {
	t.Parallel()
	for _, archived := range []bool{false, true} {
		e := newEnv(t)
		backend := &memBackend{}
		if archived {
			e.mu.Lock()
			e.backend = backend
			e.mu.Unlock()
		}
		other, c := e.collecting(0)
		c.write(string(tarOf(map[string]string{"app": "binary"}, "app")))
		c.end("", 0)
		other = e.done(other.ID)
		if other.Artifacts.State != ArtifactsCollected {
			t.Fatalf("the first job's artifacts = %+v", other.Artifacts)
		}
		// There is room for one more bundle of that size, which the read
		// starts with; then another job's bundle takes it.
		e.Config.JobStorage.ArtifactsMaxTotal = config.Size(2 * other.Artifacts.Bytes)
		j, c := e.collecting(0)
		e.exec(`UPDATE run_jobs SET artifacts_bytes = artifacts_bytes + 1 WHERE id = ?`, other.ID)
		c.write(string(tarOf(map[string]string{"app": "binary"}, "app")))
		c.end("", 0)
		j = e.done(j.ID)
		if j.State != StatePassed || j.Artifacts.State != ArtifactsTooLarge || j.Artifacts.Bytes != 0 ||
			!strings.Contains(j.Artifacts.Error, "of artifacts kept for one user") {
			t.Errorf("archived %v: the job ended %s with artifacts %+v", archived, j.State, j.Artifacts)
		}
		if _, err := os.Stat(filepath.Join(e.svc.dir(j.ID), artifactsName)); !os.IsNotExist(err) {
			t.Errorf("archived %v: the bundle is still on the disk: %v", archived, err)
		}
		if files, err := e.svc.Files(t.Context(), j.ID); err != nil || len(files) != 0 {
			t.Errorf("archived %v: the job lists %v, %v", archived, files, err)
		}
		if n := e.count(`SELECT count(*) FROM run_jobs WHERE id = ? AND artifacts_ref IS NOT NULL`, j.ID); n != 0 {
			t.Errorf("archived %v: the job keeps a bundle in the archive", archived)
		}
		if archived {
			backend.mu.Lock()
			n := len(backend.objects)
			backend.mu.Unlock()
			if n != 1 {
				t.Errorf("the archive holds %d bundles, want the first job's", n)
			}
		}
	}
}

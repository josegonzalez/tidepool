package commands

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/runs"
	"github.com/josegonzalez/tidepool/internal/runs/runsapi"
	"github.com/josegonzalez/tidepool/internal/runs/runstest"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// jobsAPI is the jobs API on a runstest env, for the CLI: each request
// runs the pending provider jobs and lets the job servers' agents report
// their bootstraps, so a job a command started gets to its session.
type jobsAPI struct {
	*runstest.Env
	url string
}

func newJobsAPI(t *testing.T) *jobsAPI {
	t.Helper()
	s := &jobsAPI{Env: runstest.New(t)}
	signIn := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p := &auth.Principal{User: auth.User{ID: vmstest.Bob, Username: "bob"}, Role: auth.RoleDeveloper, Method: auth.MethodToken,
				Scope: auth.ScopeVMControl}
			_ = s.Drain()
			rows, err := s.Store.DB().QueryContext(r.Context(), `SELECT id FROM vms WHERE is_job = 1 AND state = 'bootstrapping'`)
			var ids []string
			for err == nil && rows.Next() {
				var id string
				_ = rows.Scan(&id)
				ids = append(ids, id)
			}
			if err == nil {
				_ = rows.Close()
			}
			for _, id := range ids {
				_ = s.Bootstrap(id)
			}
			next.ServeHTTP(w, r.WithContext(audit.WithActor(auth.WithPrincipal(r.Context(), p), p.Actor())))
		})
	}
	routes := runsapi.New(runsapi.Options{Service: s.Jobs, Clock: s.Clock, ClientIP: func(*http.Request) string { return "203.0.113.9" },
		Permissions: func(context.Context, string) (permissions.Permissions, error) {
			return permissions.Permissions{Templates: []string{permissions.Any}}, nil
		}})
	srv := server.New(server.Options{Config: func() *config.Config { return s.Config }, Logger: slog.New(slog.DiscardHandler), Clock: s.Clock,
		Registry: prometheus.NewRegistry(), Middleware: []func(http.Handler) http.Handler{signIn},
		Mount: routes.Mount, MountStreams: routes.MountStreams})
	hs := httptest.NewServer(srv.Handler())
	t.Cleanup(hs.Close)
	s.url = hs.URL
	file := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(file, []byte("bob"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TIDEPOOL_SERVER", s.url)
	t.Setenv("TIDEPOOL_TOKEN_FILE", file)
	return s
}

// serve answers the next job's command in the background: it writes the
// output and exits with the status, and then the session that reads the
// job's artifacts, when artifacts isn't nil, gets them.
func (s *jobsAPI) serve(output string, exit int, artifacts []byte) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		c := s.Next()
		c.Write(output)
		c.End(s.Result(c.JobID(), exit), 0)
		if artifacts != nil {
			c = s.Next()
			c.Write(string(artifacts))
			c.End("", 0)
		}
	}()
	return done
}

// TestJobsCLI runs the job commands against the jobs API. It sets the
// environment and swaps stdout, so it isn't parallel.
func TestJobsCLI(t *testing.T) {
	s := newJobsAPI(t)

	// run follows the job and exits with the command's exit status.
	done := s.serve("hello\n", 0, nil)
	r := runCLI(t, "run", "--template", "go-dev", "--region", "remote", "--", "make", "test")
	<-done
	if r.code != 0 || r.stdout != "hello\n" || !strings.Contains(r.stderr, "starting server job-") || !strings.Contains(r.stderr, "passed") {
		t.Fatalf("run = %d %q %q", r.code, r.stdout, r.stderr)
	}
	var bundle bytes.Buffer
	tw := tar.NewWriter(&bundle)
	_ = tw.WriteHeader(&tar.Header{Name: "./app", Typeflag: tar.TypeReg, Mode: 0o644, Size: 3})
	_, _ = tw.Write([]byte("bin"))
	_ = tw.Close()
	done = s.serve("boom\n", 3, bundle.Bytes())
	r = runCLI(t, "run", "--artifacts", "dist", "--keep-on-failure", "--json", "--", "false")
	<-done
	var failed gen.RunJob
	if err := json.Unmarshal([]byte(strings.TrimPrefix(r.stdout, "boom\n")), &failed); r.code != 3 || err != nil ||
		failed.State != gen.RunJobStateFailed || !failed.ServerKept || failed.Artifacts.Files != 1 {
		t.Fatalf("a failing run = %d %q %q: %v", r.code, r.stdout, r.stderr, err)
	}
	if out := fail(t, "run", "--template", "nope", "--", "true"); !strings.Contains(out, "template") {
		t.Errorf("run with a template that isn't = %q", out)
	}
	fail(t, "run")

	// --detach returns at once.
	var live gen.RunJob
	if err := json.Unmarshal([]byte(ok(t, "run", "--detach", "--json", "--", "sleep", "61")), &live); err != nil || live.Id == "" {
		t.Fatalf("run --detach --json: %v", err)
	}

	out := ok(t, "jobs", "list")
	for _, want := range []string{failed.Id, "failed", "3", "bob", "go-dev", "make test", "sleep 61"} {
		if !strings.Contains(out, want) {
			t.Errorf("jobs list lacks %q: %q", want, out)
		}
	}
	if out := ok(t, "jobs", "list", "--state", "failed", "--owner", "bob", "--json"); strings.Count(out, `"id"`) != 1 ||
		!strings.Contains(out, failed.Id) {
		t.Errorf("jobs list --state failed = %q", out)
	}
	fail(t, "jobs", "list", "--state", "nope")

	out = ok(t, "jobs", "show", failed.Id)
	for _, want := range []string{"State:       failed", "Exit status: 3", ", kept", "Artifacts:   1 files", "from dist", "Files:", "app (3 bytes)",
		"Output:      5 bytes"} {
		if !strings.Contains(out, want) {
			t.Errorf("jobs show lacks %q: %q", want, out)
		}
	}
	if out := ok(t, "jobs", "show", failed.Id, "--json"); !strings.Contains(out, `"exit_code": 3`) {
		t.Errorf("jobs show --json = %q", out)
	}
	fail(t, "jobs", "show", "nope")

	// logs prints the output a job has, and follows one that runs.
	if out := ok(t, "jobs", "logs", failed.Id); out != "boom\n" {
		t.Errorf("jobs logs = %q", out)
	}
	done = s.serve("one\ntwo\n", 0, nil)
	if r := runCLI(t, "jobs", "logs", "--follow", live.Id); r.code != 0 || r.stdout != "one\ntwo\n" {
		t.Errorf("jobs logs --follow = %d %q %q", r.code, r.stdout, r.stderr)
	}
	<-done
	fail(t, "jobs", "logs", "nope")

	// download writes the bundle.
	file := filepath.Join(t.TempDir(), "a.tar.gz")
	if out := ok(t, "jobs", "download", failed.Id, "--output", file); !strings.Contains(out, "Wrote the artifacts of job "+failed.Id) {
		t.Errorf("jobs download = %q", out)
	}
	b, err := os.ReadFile(file) // #nosec G304 -- the test's own file.
	if err != nil || len(b) == 0 {
		t.Fatalf("the downloaded bundle: %d bytes, %v", len(b), err)
	}
	if out := ok(t, "jobs", "download", failed.Id, "-o", "-"); out != string(b) {
		t.Errorf("jobs download to stdout wrote %d bytes, want %d", len(out), len(b))
	}
	t.Chdir(t.TempDir())
	ok(t, "jobs", "download", failed.Id)
	if _, err := os.Stat("job-" + failed.Id + "-artifacts.tar.gz"); err != nil {
		t.Errorf("the bundle under its own name: %v", err)
	}
	fail(t, "jobs", "download", failed.Id, "--output", filepath.Join(file, "x"))
	if out := fail(t, "jobs", "download", live.Id); !strings.Contains(out, "no artifacts") {
		t.Errorf("jobs download without artifacts = %q", out)
	}

	// cancel ends a job, and a job that ended can't be canceled.
	out = ok(t, "run", "--detach", "--", "sleep", "60")
	if !strings.Contains(out, "Started job ") || !strings.Contains(out, "on server job-") {
		t.Errorf("run --detach = %q", out)
	}
	jobs, err := s.Jobs.List(t.Context(), runs.Filter{State: runs.StateStarting})
	if err != nil || len(jobs) != 1 {
		t.Fatalf("the starting jobs = %+v, %v", jobs, err)
	}
	if out := ok(t, "jobs", "cancel", jobs[0].ID); !strings.Contains(out, "Canceling job "+jobs[0].ID) {
		t.Errorf("jobs cancel = %q", out)
	}
	s.Await(jobs[0].ID, func(j runs.Job) bool { return j.State == runs.StateCanceled })
	if out := fail(t, "jobs", "cancel", jobs[0].ID); !strings.Contains(out, "has ended") {
		t.Errorf("jobs cancel of an ended job = %q", out)
	}
	if out := ok(t, "jobs", "show", jobs[0].ID); !strings.Contains(out, "State:       canceled") {
		t.Errorf("jobs show of a canceled job = %q", out)
	}
}

func TestJobRunCLI(t *testing.T) {
	if out := fail(t, "job-run", "--mode", "nope"); !strings.Contains(out, "--mode must be run, supervise, stop or tar") {
		t.Errorf("job-run --mode nope = %q", out)
	}
	// There is nothing to stop where no job ran.
	r := runCLI(t, "job-run", "--mode", "stop", "--id", "n4zbomimwwo5juq5htuhobc3ax", "--base", t.TempDir())
	if r.code != 1 || !strings.Contains(r.stderr, "the job's folder can't be used") {
		t.Errorf("job-run --mode stop = %d %q %q", r.code, r.stdout, r.stderr)
	}
}

func TestJobText(t *testing.T) {
	t.Parallel()
	exit, msg, sig := 143, "the job's server failed: boom", "terminated"
	at := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	sessions := []string{"s1", "s2"}
	for _, c := range []struct {
		j    gen.RunJob
		code int
		line string
	}{
		{gen.RunJob{State: gen.RunJobStatePassed, ExitCode: new(0)}, 0, "Job j1 passed"},
		{gen.RunJob{State: gen.RunJobStateFailed, ExitCode: &exit, ServerKept: true}, 143,
			"Job j1 failed (exit status 143); its server job-j1 was kept"},
		{gen.RunJob{State: gen.RunJobStateFailed, ExitCode: &exit, KeepOnFailure: true, KeepRefused: &msg}, 143,
			"Job j1 failed (exit status 143); its server wasn't kept: " + msg},
		{gen.RunJob{State: gen.RunJobStateTimedOut}, exitJobTimedOut, "Job j1 timed out"},
		{gen.RunJob{State: gen.RunJobStateCanceled}, exitJobCanceled, "Job j1 canceled"},
		// A cancel while the artifacts were read: the command's own status
		// isn't the job's.
		{gen.RunJob{State: gen.RunJobStateCanceled, ExitCode: new(0)}, exitJobCanceled, "Job j1 canceled"},
		{gen.RunJob{State: gen.RunJobStateTimedOut, ExitCode: &exit}, exitJobTimedOut, "Job j1 timed out"},
		{gen.RunJob{State: gen.RunJobStateErrored, ExitCode: new(0)}, exitJobErrored, "Job j1 errored"},
		{gen.RunJob{State: gen.RunJobStateErrored, Error: &msg}, exitJobErrored, "Job j1 errored: " + msg},
		{gen.RunJob{State: gen.RunJobStatePassed, ExitCode: new(0), Artifacts: gen.RunJobArtifacts{State: "collected", Files: 2, Bytes: 2048}},
			0, "Job j1 passed; 2 artifact files (2K)"},
	} {
		c.j.Id, c.j.VmName = "j1", "job-j1"
		if got := jobExit(c.j); got != c.code {
			t.Errorf("jobExit(%s) = %d, want %d", c.j.State, got, c.code)
		}
		if got := jobLine(c.j); got != c.line {
			t.Errorf("jobLine(%s) = %q, want %q", c.j.State, got, c.line)
		}
	}
	text := jobText(gen.RunJob{Id: "j1", State: gen.RunJobStateRunning, CancelRequested: true, Signal: &sig, StartedAt: &at, EndedAt: &at,
		KeepUntil: &at, OutputExpired: true, Sessions: &sessions, Error: &msg, ArtifactPath: &sig, KeepRefused: &msg,
		Artifacts: gen.RunJobArtifacts{State: "too_large", Error: &msg}})
	for _, want := range []string{"running (canceling)", "Signal:      terminated", "Started:     2026-12-17T12:00:00Z", "Ended:", "Kept until:",
		"deleted at its retention", "Sessions:    s1, s2", "Error:       " + msg, "too large: " + msg, "Not kept:    " + msg} {
		if !strings.Contains(text, want) {
			t.Errorf("jobText lacks %q: %q", want, text)
		}
	}
	if text := jobText(gen.RunJob{OutputBytes: 10, OutputTruncated: true, Artifacts: gen.RunJobArtifacts{State: "none"}}); !strings.Contains(text,
		"(truncated)") {
		t.Errorf("jobText = %q", text)
	}
}

package ui

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/activity"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/runs"
	"github.com/josegonzalez/tidepool/internal/runs/runstest"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// jobSite serves the UI's jobs pages over a runstest.Env, signed in as
// the user the X-Test-User header names: ada, an admin, cat, a
// developer without jobs, or bob (the default), whose jobs they are.
type jobSite struct {
	*runstest.Env
	t *testing.T
	h http.Handler

	mu    sync.Mutex
	perms permissions.Permissions
}

func newJobSite(t *testing.T) *jobSite {
	t.Helper()
	s := &jobSite{Env: runstest.New(t), t: t, perms: permissions.Permissions{Templates: []string{permissions.Any}}}
	viewer := func(r *http.Request) (activity.Viewer, error) {
		p := auth.FromContext(r.Context())
		return activity.Viewer{ID: p.User.ID, Admin: p.ActsAsAdmin()}, nil
	}
	u, err := New(Options{Logger: slog.New(slog.DiscardHandler), Feed: s.Feed, Viewer: viewer, Clock: s.Clock, Templates: s.Templates,
		Providers: s.Providers, VMs: s.Service, Quotas: s.Quotas, Jobs: s.Jobs,
		Permissions: func(context.Context, string) (permissions.Permissions, error) {
			s.mu.Lock()
			defer s.mu.Unlock()
			return s.perms, nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	r := chi.NewRouter()
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p := &auth.Principal{User: auth.User{ID: vmstest.Bob, Username: "bob"}, Role: auth.RoleDeveloper, Method: auth.MethodSession}
			switch r.Header.Get("X-Test-User") {
			case "ada":
				p.User, p.Role = auth.User{ID: vmstest.Ada, Username: "ada"}, auth.RoleAdmin
			case "cat":
				p.User = auth.User{ID: "u9", Username: "cat"}
			case "limited":
				p.Method, p.Scope, p.Servers = auth.MethodToken, auth.ScopeVMControl, []string{"vm1"}
			}
			next.ServeHTTP(w, r.WithContext(auth.WithPrincipal(r.Context(), p)))
		})
	})
	u.Mount(r)
	s.h = r
	return s
}

func (s *jobSite) send(user, method, target string, form url.Values) *httptest.ResponseRecorder {
	s.t.Helper()
	var req *http.Request
	if form != nil {
		req = httptest.NewRequest(method, target, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	} else {
		req = httptest.NewRequest(method, target, nil)
	}
	req.Header.Set("X-Test-User", user)
	w := httptest.NewRecorder()
	s.h.ServeHTTP(w, req)
	return w
}

// page gets target as user and returns the page, which must have the
// status and each of the strings wanted.
func (s *jobSite) page(user, target string, status int, want ...string) *httptest.ResponseRecorder {
	s.t.Helper()
	w := s.send(user, http.MethodGet, target, nil)
	if w.Code != status {
		s.t.Fatalf("GET %s as %s = %d, want %d: %s", target, user, w.Code, status, w.Body.String())
	}
	for _, x := range want {
		if !strings.Contains(w.Body.String(), x) {
			s.t.Errorf("GET %s as %s lacks %q", target, user, x)
		}
	}
	return w
}

func TestJobsPages(t *testing.T) {
	t.Parallel()
	s := newJobSite(t)

	// Nothing yet: the list says what a job is, and the bar links to it.
	s.page("bob", "/jobs", http.StatusOK, `data-empty="jobs"`, `href="/jobs/new"`, `<a href="/jobs" class="active" aria-current="page"`, "/static/jobs/jobs.")
	// The form offers a region only for a template with more than one.
	w := s.page("bob", "/jobs/new", http.StatusOK, `name="command"`, `name="artifact_path"`, `name="keep_on_failure"`,
		`id="job_region"`, `<option value="local" selected>`)
	lacks(t, w, "/static/jobs/jobs.")
	s.CreateTemplate("one-region", `{"provider": "fake", "image": "img", "size": "small", "regions": ["local"]}`)
	lacks(t, s.page("bob", "/jobs/new?template=one-region", http.StatusOK, `id="job-template-rows"`), `id="job_region"`)

	// A start that is refused shows why, with what was typed.
	w = s.send("bob", http.MethodPost, "/jobs", url.Values{"template": {"go-dev"}, "command": {" "}, "artifact_path": {"dist"},
		"keep_on_failure": {"1"}})
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "The command is not valid") ||
		!strings.Contains(w.Body.String(), `value="dist"`) || !strings.Contains(w.Body.String(), ` checked`) {
		t.Errorf("a start without a command = %d: %s", w.Code, w.Body.String())
	}
	for form, want := range map[string]string{
		"template=nope&command=true":             "The template is not valid",
		"template=go-dev&region=mars&command=ls": "The region is not valid",
	} {
		v, _ := url.ParseQuery(form)
		if w := s.send("bob", http.MethodPost, "/jobs", v); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), want) {
			t.Errorf("a start with %s = %d, lacking %q", form, w.Code, want)
		}
	}
	if w := s.send("bob", http.MethodPost, "/jobs", url.Values{"command": {"true"}}); w.Code != http.StatusBadRequest ||
		!strings.Contains(w.Body.String(), "Choose a template.") {
		t.Errorf("a start without a template = %d", w.Code)
	}
	if w := s.send("limited", http.MethodPost, "/jobs", url.Values{"template": {"go-dev"}, "command": {"true"}}); w.Code != http.StatusForbidden {
		t.Errorf("a start by a token limited to servers = %d", w.Code)
	}

	// A start goes to the job's page, which follows the job while it
	// runs.
	w = s.send("bob", http.MethodPost, "/jobs", url.Values{"template": {"go-dev"}, "region": {"remote"}, "command": {"make <test>"},
		"artifact_path": {"dist"}})
	if w.Code != http.StatusSeeOther || !strings.HasPrefix(w.Header().Get("Location"), "/jobs/") {
		t.Fatalf("a start = %d to %q: %s", w.Code, w.Header().Get("Location"), w.Body.String())
	}
	href := w.Header().Get("Location")
	id := strings.TrimPrefix(href, "/jobs/")
	s.page("bob", href, http.StatusOK, `data-state="starting"`, "make &lt;test&gt;", `id="job-cancel"`, "Not collected yet", `<script src="/static/jobs/jobs.`,
		`data-job-stream="/api/jobs/`+id+`/output?offset=0"`, "terminate the server")
	s.page("bob", "/jobs?state=starting", http.StatusOK, `data-job="`+id+`"`, "make &lt;test&gt;", "go-dev")
	s.page("bob", "/jobs?state=passed", http.StatusOK, "No job matches the filter.")

	// Ended, with its output, artifacts and exit status.
	j, err := s.Jobs.Get(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	c := s.Run(j)
	c.Write("building\n<b>done</b>\n")
	s.Clock.Advance(90 * time.Second)
	c.End(s.Result(id, 0), 0)
	var bundle bytes.Buffer
	tw := tar.NewWriter(&bundle)
	_ = tw.WriteHeader(&tar.Header{Name: "./app", Typeflag: tar.TypeReg, Mode: 0o644, Size: 3})
	_, _ = tw.Write([]byte("bin"))
	_ = tw.Close()
	c = s.Next()
	c.Write(bundle.String())
	c.End("", 0)
	s.Await(id, func(j runs.Job) bool { return j.State.Final() })
	w = s.page("bob", href, http.StatusOK, `data-state="passed"`, "building\n&lt;b&gt;done&lt;/b&gt;\n", `<dd data-exit>0</dd>`,
		`data-artifacts="collected"`, `href="/api/jobs/`+id+`/artifacts"`, `<span class="mono job-file">app</span>`, "1m 30s", "Kept until")
	lacks(t, w, `id="job-cancel"`, "data-job-stream")
	s.page("bob", "/jobs", http.StatusOK, `data-job="`+id+`"`, "passed")

	// A cancel that comes too late says so; one in time goes back to the
	// page.
	if w := s.send("bob", http.MethodPost, href+"/cancel", url.Values{}); w.Code != http.StatusConflict ||
		!strings.Contains(w.Body.String(), "had ended already") {
		t.Errorf("a late cancel = %d", w.Code)
	}
	live := s.Start(runs.StartRequest{Template: "go-dev", Command: "sleep 60", KeepOnFailure: true})
	if w := s.send("ada", http.MethodPost, "/jobs/"+live.ID+"/cancel", url.Values{}); w.Code != http.StatusSeeOther ||
		w.Header().Get("Location") != "/jobs/"+live.ID {
		t.Errorf("a cancel = %d to %q", w.Code, w.Header().Get("Location"))
	}
	s.Await(live.ID, func(j runs.Job) bool { return j.State == runs.StateCanceled })
	s.page("bob", "/jobs/"+live.ID, http.StatusOK, `data-state="canceled"`, "keep the server")

	// A job is its user's and the admins'.
	s.page("ada", "/jobs", http.StatusOK, `data-empty="jobs"`, `id="jobs-who"`)
	s.page("ada", "/jobs?who=all", http.StatusOK, `data-job="`+id+`"`, `data-label="Owner">bob`)
	s.page("ada", href, http.StatusOK, `data-state="passed"`)
	for _, user := range []string{"cat", "limited"} {
		s.page(user, href, http.StatusNotFound, "No such job")
		lacks(t, s.page(user, "/jobs", http.StatusOK, `data-empty="jobs"`), `data-job=`)
		if w := s.send(user, http.MethodPost, href+"/cancel", url.Values{}); w.Code != http.StatusNotFound {
			t.Errorf("a cancel by %s = %d", user, w.Code)
		}
	}
	s.page("bob", "/jobs/nope", http.StatusNotFound, "No such job")

	// A user who may use no template can't start one.
	s.mu.Lock()
	s.perms = permissions.Permissions{}
	s.mu.Unlock()
	s.page("bob", "/jobs/new", http.StatusOK, "You can't run a job")
}

// The pages of jobs in the states the first test doesn't reach.
func TestJobPageStates(t *testing.T) {
	t.Parallel()
	s := newJobSite(t)
	s.Config.Quotas.ConcurrentJobs = config.CountQuota{Limit: 1, Action: "warn"}
	first := s.Start(runs.StartRequest{Command: "false", KeepOnFailure: true})
	// A start past a warn quota shows the warning on the job's page.
	w := s.send("bob", http.MethodPost, "/jobs", url.Values{"template": {"go-dev"}, "command": {"true"}, "artifact_path": {"dist"}})
	if w.Code != http.StatusSeeOther || !strings.Contains(w.Header().Get("Location"), "?warned=1") {
		t.Fatalf("a start past a warn quota = %d to %q", w.Code, w.Header().Get("Location"))
	}
	s.page("bob", w.Header().Get("Location"), http.StatusOK, "data-quota-warning", "concurrent jobs")
	second := strings.TrimSuffix(strings.TrimPrefix(w.Header().Get("Location"), "/jobs/"), "?warned=1")
	s.Config.Quotas.ConcurrentJobs = config.CountQuota{Limit: 1, Action: "block"}
	if w := s.send("bob", http.MethodPost, "/jobs", url.Values{"template": {"go-dev"}, "command": {"true"}}); w.Code != http.StatusConflict ||
		!strings.Contains(w.Body.String(), "Over quota: you have 2 of your 1 concurrent jobs") {
		t.Errorf("a start past a block quota = %d: %s", w.Code, w.Body.String())
	}

	// Nor does one start while a job that attaches volumes waits for the home.
	if code, field, msg := startError(&vms.VolumeStateError{Problem: "your home volume is resizing; try again once it is done"}); code != http.StatusConflict ||
		field != "" || msg != "That isn't possible now: your home volume is resizing; try again once it is done." {
		t.Errorf("a start while the home is busy = %d %q %q", code, field, msg)
	}

	// Failed with its server kept, and its artifacts not read.
	s.Finish(first, "boom\n", 2)
	s.page("bob", "/jobs/"+first.ID, http.StatusOK, `data-state="failed"`, "data-server-kept", `<dd data-exit>2</dd>`, "boom\n")
	j, err := s.Jobs.Get(t.Context(), second)
	if err != nil {
		t.Fatal(err)
	}
	s.Finish(j, "", 0)
	s.page("bob", "/jobs/"+second, http.StatusOK, `data-artifacts="failed"`, "Not collected", "tar: no such folder")

	// Errored, canceling, truncated, and past its retention.
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := s.Store.DB().Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`UPDATE run_jobs SET state = 'errored', error = 'the job''s server is gone', exit_code = NULL, signal = 'terminated',
		output_truncated = 1, artifacts_state = 'too_large', artifacts_error = 'larger than 1G' WHERE id = ?`, second)
	s.page("bob", "/jobs/"+second, http.StatusOK, "Errored: the job&#39;s server is gone", "Too large to collect", "larger than 1G.", ", truncated",
		"<dt>Signal</dt><dd>terminated</dd>")
	// Failed without keeping its server, as a server quota refused.
	exec(`UPDATE run_jobs SET state = 'failed', keep_refused = 'you have 3 of your 3 concurrent servers' WHERE id = ?`, second)
	s.page("bob", "/jobs/"+second, http.StatusOK, "data-keep-refused", "server wasn't kept: you have 3 of your 3 concurrent servers.")
	exec(`UPDATE run_jobs SET artifacts_state = 'collected', artifacts_files = 0 WHERE id = ?`, second)
	s.page("bob", "/jobs/"+second, http.StatusOK, "held no files")
	exec(`UPDATE run_jobs SET artifacts_state = 'none', state = 'canceled' WHERE id = ?`, second)
	s.page("bob", "/jobs/"+second, http.StatusOK, "None collected")
	exec(`UPDATE run_jobs SET artifacts_state = 'expired', keep_until = NULL, output_bytes = 0, vm_id = 'gone' WHERE id = ?`, second)
	s.page("bob", "/jobs/"+second, http.StatusOK, `data-empty="output"`, "Artifacts deleted", "a deleted server")
	// A job that waits for its server ends once it sees the cancel; one
	// whose command runs stays as it is until its session ends.
	live := s.Start(runs.StartRequest{})
	s.Run(live)
	exec(`UPDATE run_jobs SET cancel_requested = 1 WHERE id = ?`, live.ID)
	lacks(t, s.page("bob", "/jobs/"+live.ID, http.StatusOK, "data-canceling"), `id="job-cancel"`)

	// More jobs than a page lists.
	for i := range jobsPageSize + 1 {
		exec(`INSERT INTO run_jobs (id, seq, user_id, vm_id, template_id, command, max_runtime_seconds, token, state, created_at)
			VALUES (?, ?, ?, 'v', 't', 'true', 60, 'k', 'passed', ?)`, "manyjobs"+strings.Repeat("0", 3)+string(rune('a'+i%26))+string(rune('a'+i/26)),
			100+i, vmstest.Bob, vmstest.Start)
	}
	w = s.page("bob", "/jobs?state=passed&before=x", http.StatusOK, `id="jobs-more"`, "/jobs?before=101&amp;state=passed")
	if n := strings.Count(w.Body.String(), "data-job="); n != jobsPageSize {
		t.Errorf("the first page lists %d jobs", n)
	}
	lacks(t, s.page("bob", "/jobs?state=nope&before=101", http.StatusOK, "data-job="), `id="jobs-more"`)

	// A store that fails.
	exec(`ALTER TABLE run_job_files RENAME TO gone`)
	exec(`UPDATE run_jobs SET artifacts_state = 'collected' WHERE id = ?`, second)
	s.page("bob", "/jobs/"+second, http.StatusInternalServerError)
	exec(`ALTER TABLE run_jobs RENAME TO gone_too`)
	s.page("bob", "/jobs", http.StatusInternalServerError)
	s.page("bob", "/jobs/"+second, http.StatusInternalServerError)
	if w := s.send("bob", http.MethodPost, "/jobs/"+second+"/cancel", url.Values{}); w.Code != http.StatusInternalServerError {
		t.Errorf("a cancel without the table = %d", w.Code)
	}
	if w := s.send("bob", http.MethodPost, "/jobs", url.Values{"template": {"go-dev"}, "command": {"true"}}); w.Code != http.StatusInternalServerError {
		t.Errorf("a start without the table = %d", w.Code)
	}
}

func TestStartError(t *testing.T) {
	t.Parallel()
	if status, _, _ := startError(errors.New("boom")); status != 0 {
		t.Errorf("an unknown failure = %d", status)
	}
}

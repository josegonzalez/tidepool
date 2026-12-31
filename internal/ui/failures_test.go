package ui

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/jobs"
	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// degrade marks the site's fake provider degraded.
func (s *vmSite) degrade() {
	s.t.Helper()
	for range providers.DefaultDegradeAfter {
		s.Fake.FailNext(providers.ModeRegions, errors.New("down"))
		_, _ = s.Providers.Call(s.Ctx, "fake", "", providers.Request{Mode: providers.ModeRegions})
	}
}

func TestCreateWhileDegraded(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	w := s.send(http.MethodGet, "/vms/new", nil)
	lacks(t, w, "data-degraded")
	s.degrade()
	expectPage(t, s.send(http.MethodGet, "/vms/new", nil), http.StatusOK, `data-degraded="fake"`,
		"The provider fake is degraded", `name="queue"`, "Queue the server until the provider recovers")
	expectPage(t, s.send(http.MethodPost, "/vms", url.Values{"name": {"later"}, "template": {s.Template.ID}}),
		http.StatusConflict, "Tick the box to queue the server", `aria-describedby="degraded_hint new-server-error" aria-invalid="true"`)
	w = s.send(http.MethodPost, "/vms", url.Values{"name": {"later"}, "template": {s.Template.ID}, "queue": {"1"}})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("a queued create = %d: %s", w.Code, w.Body)
	}
	_ = s.Drain()
	expectPage(t, s.send(http.MethodGet, w.Header().Get("Location"), nil), http.StatusOK,
		"data-waiting-for-provider", "waiting for provider", "waiting for the provider fake to recover")
	expectPage(t, s.send(http.MethodGet, "/vms", nil), http.StatusOK, "data-waiting-for-provider")
	expectPage(t, s.send(http.MethodGet, "/admin/fleet", nil, "X-Test-User", "ada"), http.StatusOK, "data-waiting-for-provider")
	expectPage(t, s.send(http.MethodGet, "/admin/needs-attention", nil, "X-Test-User", "ada"), http.StatusOK,
		"data-degraded-providers", "Degraded provider:</strong> fake.")
}

func TestAgentMissingFlag(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	v := s.create("bob", "one")
	s.running(v)
	if _, err := s.Store.DB().Exec(`UPDATE vms SET agent_missing_at = ? WHERE id = ?`, s.Clock.Now(), v.ID); err != nil {
		t.Fatal(err)
	}
	expectPage(t, s.send(http.MethodGet, "/vms/"+v.ID, nil), http.StatusOK, "data-agent-missing", "agent missing")
	expectPage(t, s.send(http.MethodGet, "/", nil), http.StatusOK, "data-agent-missing")
}

func TestStuckCleanups(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	v := s.create("bob", "one")
	s.running(v)
	_, term, err := s.Service.Terminate(s.Ctx, v.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Store.DB().Exec(`UPDATE jobs SET attempts = 5, stuck_at = ?, error = 'the API is down' WHERE id = ?`,
		s.Clock.Now(), term.ID); err != nil {
		t.Fatal(err)
	}
	expectPage(t, s.send(http.MethodGet, "/admin/needs-attention", nil, "X-Test-User", "ada"), http.StatusOK,
		"Stuck cleanups", `data-stuck-job="`+term.ID+`"`, "<code>vm.terminate</code>", "the API is down", "next try",
		`action="/admin/needs-attention/jobs/`+term.ID+`/retry"`, "Retry now")
	expectRedirect(t, s.send(http.MethodPost, "/admin/needs-attention/jobs/"+term.ID+"/retry", url.Values{}, "X-Test-User", "ada"),
		"/admin/needs-attention?done=retried")
	expectPage(t, s.send(http.MethodGet, "/admin/needs-attention?done=retried", nil, "X-Test-User", "ada"), http.StatusOK,
		"The job runs again now.")
	if _, err := s.Store.DB().Exec(`UPDATE jobs SET stuck_at = NULL WHERE id = ?`, term.ID); err != nil {
		t.Fatal(err)
	}
	expectPage(t, s.send(http.MethodPost, "/admin/needs-attention/jobs/"+term.ID+"/retry", url.Values{}, "X-Test-User", "ada"),
		http.StatusConflict, "no longer stuck")
	// One held by its provider says so.
	if _, err := s.Store.DB().Exec(`UPDATE jobs SET stuck_at = ?, held_by = 'fake' WHERE id = ?`, s.Clock.Now(), term.ID); err != nil {
		t.Fatal(err)
	}
	expectPage(t, s.send(http.MethodGet, "/admin/needs-attention", nil, "X-Test-User", "ada"), http.StatusOK,
		"waiting for the provider fake to recover")
}

// A removed server says why it is terminating, and its stuck terminate
// offers the forced one, which ordinary terminates don't.
func TestStuckRemoval(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	v := s.create("bob", "one")
	s.running(v)
	const force = "Force terminate"
	if _, err := s.Store.DB().Exec(`UPDATE vms SET state = 'terminating', error = 'removed: x' WHERE id = ?`, v.ID); err != nil {
		t.Fatal(err)
	}
	job, _, err := s.Queue.Enqueue(s.Ctx, vms.KindTerminate, map[string]string{"vm_id": v.ID}, jobs.ForVM(v.ID), jobs.RetryForever())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Store.DB().Exec(`UPDATE jobs SET attempts = 5, stuck_at = ? WHERE id = ?`, s.Clock.Now(), job.ID); err != nil {
		t.Fatal(err)
	}
	expectPage(t, s.send(http.MethodGet, "/vms/"+v.ID, nil, "X-Test-User", "bob"), http.StatusOK, "data-removing", "An admin removed this server",
		"a temporary copy of a home is deleted with its changes")
	expectPage(t, s.send(http.MethodGet, "/admin/needs-attention", nil, "X-Test-User", "ada"), http.StatusOK, force)
	expectRedirect(t, s.send(http.MethodPost, "/admin/needs-attention/servers/"+v.ID+"/terminate", url.Values{}, "X-Test-User", "ada"),
		"/admin/needs-attention?done=forced")
	if w := s.send(http.MethodGet, "/admin/needs-attention", nil, "X-Test-User", "ada"); strings.Contains(w.Body.String(), force) {
		t.Error("an ordinary terminate offers a forced one")
	}
}

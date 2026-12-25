package ui

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/recording"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// TestSessionsHoldBySearch places and lifts the holds of a search's
// recordings from the sessions page, after confirming their count.
func TestSessionsHoldBySearch(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	v := s.create("bob", "brave-otter")
	s.addSession("s1", vmstest.Bob, v.ID, time.Minute, recording.StateLocal, false)
	s.addSession("s2", vmstest.Bob, v.ID, time.Minute, recording.StateLocal, false)
	s.addSession("s3", vmstest.Bob, v.ID, time.Second, "", false)
	admin := []string{"X-Test-User", "ada"}
	post := func(vals url.Values, headers ...string) *httptest.ResponseRecorder {
		t.Helper()
		return s.send(http.MethodPost, "/sessions/holds", vals, headers...)
	}

	// Only an admin's search has the card.
	lacks(t, s.send(http.MethodGet, "/sessions?q=kind:ssh", nil), `id="sessions-hold"`)
	lacks(t, s.send(http.MethodGet, "/sessions", nil, admin...), `id="sessions-hold"`)
	expectPage(t, s.send(http.MethodGet, "/sessions?q=kind:ssh", nil, admin...), http.StatusOK, `id="sessions-hold"`, "Hold all")
	if w := post(url.Values{"q": {"kind:ssh"}, "reason": {"x"}}); w.Code != http.StatusBadRequest {
		t.Errorf("a developer's post = %d", w.Code)
	}
	for _, q := range []string{"", "   ", "()"} {
		if w := post(url.Values{"q": {q}, "reason": {"x"}}, admin...); w.Code != http.StatusBadRequest {
			t.Errorf("a post with the search %q = %d", q, w.Code)
		}
	}

	// A reason is needed before counting.
	expectPage(t, post(url.Values{"q": {"kind:ssh"}, "action": {"place"}}, admin...), http.StatusOK, "data-hold-error",
		"Give a reason")
	// The count is confirmed, then changes the holds.
	expectPage(t, post(url.Values{"q": {"kind:ssh"}, "action": {"place"}, "reason": {"case 4411"}}, admin...), http.StatusOK,
		"data-hold-confirm", "the 2 recordings this search selects", `name="expected_count" value="2"`, "Hold 2 recordings")
	w := post(url.Values{"q": {"kind:ssh"}, "action": {"place"}, "reason": {"case 4411"}, "expected_count": {"5"}}, admin...)
	expectPage(t, w, http.StatusOK, "data-hold-error", "selects 2 recordings now, not 5", `name="expected_count" value="2"`)
	w = post(url.Values{"q": {"kind:ssh"}, "action": {"place"}, "reason": {"case 4411"}, "expected_count": {"2"}}, admin...)
	loc := w.Header().Get("Location")
	if w.Code != http.StatusSeeOther || !strings.Contains(loc, "done=place") || !strings.Contains(loc, "changed=2") {
		t.Fatalf("hold = %d %q", w.Code, loc)
	}
	page := s.send(http.MethodGet, loc, nil, admin...)
	expectPage(t, page, http.StatusOK, "Placed 2 recordings under legal hold.")
	if n := strings.Count(page.Body.String(), "data-held "); n != 2 {
		t.Errorf("%d sessions marked held, want 2", n)
	}
	// The session's user learns of no hold, and can't search for one.
	lacks(t, s.send(http.MethodGet, "/sessions?q=kind:ssh", nil), "data-held ")
	lacks(t, s.send(http.MethodGet, "/sessions/s1", nil), "kept until the hold is lifted")
	expectPage(t, s.send(http.MethodGet, "/sessions?q=held:true", nil), http.StatusBadRequest, "held field")
	expectPage(t, s.send(http.MethodGet, "/sessions/s1", nil, admin...), http.StatusOK, "kept until the hold is lifted")
	// Nothing left to hold.
	expectPage(t, post(url.Values{"q": {"kind:ssh"}, "action": {"place"}, "reason": {"case 4411"}}, admin...), http.StatusOK,
		"No recordings to change")

	expectPage(t, post(url.Values{"q": {"kind:ssh"}, "action": {"lift"}, "reason": {"settled"}}, admin...), http.StatusOK,
		"Lift the legal hold of the 2 recordings", "Lift 2 holds")
	w = post(url.Values{"q": {"kind:ssh"}, "action": {"lift"}, "reason": {"settled"}, "expected_count": {"2"}}, admin...)
	expectPage(t, s.send(http.MethodGet, w.Header().Get("Location"), nil, admin...), http.StatusOK,
		"Lifted the legal hold of 2 recordings.")
	expectPage(t, s.send(http.MethodGet, "/sessions?q=kind:ssh&done=lift&changed=1", nil, admin...), http.StatusOK,
		"Lifted the legal hold of 1 recording.")

	// A search that isn't valid says so.
	expectPage(t, post(url.Values{"q": {"("}, "reason": {"x"}}, admin...), http.StatusBadRequest, "The search isn")
}

// TestSessionsHoldBySearchFails covers the database failing while
// holds change by search.
func TestSessionsHoldBySearchFails(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	v := s.create("bob", "brave-otter")
	s.addSession("s1", vmstest.Bob, v.ID, time.Minute, recording.StateLocal, false)
	if _, err := s.Store.DB().Exec(`CREATE TRIGGER fail BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT, 'broken'); END`); err != nil {
		t.Fatal(err)
	}
	w := s.send(http.MethodPost, "/sessions/holds", url.Values{"q": {"kind:ssh"}, "reason": {"x"}, "expected_count": {"1"}},
		"X-Test-User", "ada")
	if w.Code != http.StatusInternalServerError {
		t.Errorf("a failing hold = %d", w.Code)
	}
}

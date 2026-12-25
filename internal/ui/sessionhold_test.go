package ui

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/recording"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

func TestSessionHoldCard(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	v := s.create("bob", "brave-otter")
	s.addSession("s1", vmstest.Bob, v.ID, time.Minute, recording.StateLocal, false)
	s.addSession("s2", vmstest.Bob, v.ID, time.Second, "", false)
	admin := []string{"X-Test-User", "ada"}
	hx := []string{"X-Test-User", "ada", "HX-Request", "true"}

	// Developers see no card, and can't post to it; they can export.
	page := s.send(http.MethodGet, "/sessions/s1", nil)
	expectPage(t, page, http.StatusOK, `id="session-export"`, `href="/api/recordings/r-s1/export"`)
	lacks(t, page, `id="session-hold"`)
	if w := s.send(http.MethodPost, "/sessions/s1/hold", url.Values{"reason": {"x"}}); w.Code != http.StatusNotFound {
		t.Errorf("a developer's post = %d", w.Code)
	}
	expectPage(t, s.send(http.MethodGet, "/sessions/s1", nil, admin...), http.StatusOK, `id="session-hold"`, `data-held="false"`,
		"Not held", "Place hold", `name="action" value="place"`)
	// A session without a recording has no card.
	lacks(t, s.send(http.MethodGet, "/sessions/s2", nil, admin...), `id="session-hold"`)
	if w := s.send(http.MethodPost, "/sessions/s2/hold", url.Values{"reason": {"x"}}, admin...); w.Code != http.StatusNotFound {
		t.Errorf("a post for a session without a recording = %d", w.Code)
	}

	// A hold without a reason is refused, keeping the card.
	w := s.send(http.MethodPost, "/sessions/s1/hold", url.Values{"action": {"place"}, "reason": {" "}}, hx...)
	expectPage(t, w, http.StatusOK, "data-hold-error", "Give a reason", `data-held="false"`)
	w = s.send(http.MethodPost, "/sessions/s1/hold", url.Values{"action": {"place"}, "reason": {"case 4411"}}, hx...)
	expectPage(t, w, http.StatusOK, `data-held="true"`, "Held by ada", "case 4411", "Lift hold", `name="action" value="lift"`)
	// The archive card says so too, and shows no deletion date.
	page = s.send(http.MethodGet, "/sessions/s1", nil, admin...)
	expectPage(t, page, http.StatusOK, "kept until the hold is lifted")
	lacks(t, page, "data-archive-delete-at")

	// Lifting it needs a reason too.
	w = s.send(http.MethodPost, "/sessions/s1/hold", url.Values{"action": {"lift"}}, hx...)
	expectPage(t, w, http.StatusOK, "data-hold-error", "Give a reason", `data-held="true"`)
	// Without JavaScript the form comes back to the page.
	w = s.send(http.MethodPost, "/sessions/s1/hold", url.Values{"action": {"lift"}, "reason": {"settled"}}, admin...)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/sessions/s1" {
		t.Fatalf("plain post = %d %q", w.Code, w.Header().Get("Location"))
	}
	w = s.send(http.MethodPost, "/sessions/s1/hold", url.Values{"action": {"lift"}, "reason": {"settled"}}, hx...)
	expectPage(t, w, http.StatusOK, "data-hold-error", "isn&#39;t under legal hold", `data-held="false"`)

	// A recording being deleted can't be held.
	if _, err := s.Store.DB().Exec(`UPDATE recordings SET state = 'archived', deleting_at = ? WHERE session_id = 's1'`,
		vmstest.Start); err != nil {
		t.Fatal(err)
	}
	w = s.send(http.MethodGet, "/sessions/s1", nil, admin...)
	expectPage(t, w, http.StatusOK, "so it can't be held")
	lacks(t, w, "session-hold-submit")
	w = s.send(http.MethodPost, "/sessions/s1/hold", url.Values{"reason": {"x"}}, hx...)
	expectPage(t, w, http.StatusOK, "deletion from the archive has begun")
	if w := s.send(http.MethodPost, "/sessions/nope/hold", url.Values{"reason": {"x"}}, admin...); w.Code != http.StatusNotFound {
		t.Errorf("a missing session = %d", w.Code)
	}
	if strings.Contains(w.Body.String(), "case 4411") {
		t.Error("the old reason stayed")
	}
}

// TestSessionHoldFails covers the database failing while a hold changes.
func TestSessionHoldFails(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	v := s.create("bob", "brave-otter")
	s.addSession("s1", vmstest.Bob, v.ID, time.Minute, recording.StateLocal, false)
	if _, err := s.Store.DB().Exec(`CREATE TRIGGER fail BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT, 'broken'); END`); err != nil {
		t.Fatal(err)
	}
	w := s.send(http.MethodPost, "/sessions/s1/hold", url.Values{"reason": {"x"}}, "X-Test-User", "ada", "HX-Request", "true")
	if w.Code != http.StatusInternalServerError {
		t.Errorf("a failing hold = %d", w.Code)
	}
}

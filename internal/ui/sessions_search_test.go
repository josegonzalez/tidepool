package ui

import (
	"context"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/recording"
	"github.com/josegonzalez/tidepool/internal/recording/search"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// indexSession adds an ended session with a local recording of body's
// events and indexes it.
func (s *vmSite) indexSession(id, user, serverID, events string) {
	s.t.Helper()
	s.addSession(id, user, serverID, time.Minute, recording.StateLocal, false)
	body := "{\"version\":2,\"width\":80,\"height\":24}\n" + events
	if err := os.WriteFile(filepath.Join(s.dataDir, recording.Dir, id+".cast"), []byte(body), 0o600); err != nil {
		s.t.Fatal(err)
	}
	if err := s.search.Index(context.Background(), "r-"+id); err != nil {
		s.t.Fatal(err)
	}
}

func TestSessionsSearchPage(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	v := s.create("bob", "brave-otter")
	other := s.create("ada", "calm-heron")
	expectPage(t, s.send(http.MethodGet, "/sessions", nil), http.StatusOK, "<title>Sessions · Tidepool</title>",
		`data-empty="sessions"`, `aria-current="page"`)

	s.indexSession("s1", vmstest.Bob, v.ID, `[75.5, "o", "$ kubectl apply -f deploy.yaml\r\n"]`+"\n"+`[80, "i", "make test\r"]`+"\n")
	s.indexSession("s2", vmstest.Ada, other.ID, `[1, "o", "panic: secret <b>bold</b>\r\n"]`+"\n")
	s.addSession("s3", vmstest.Bob, v.ID, 0, recording.StateRecording, false)

	w := s.send(http.MethodGet, "/sessions", nil)
	expectPage(t, w, http.StatusOK, `data-session="s1"`, `data-session="s3"`, "Latest sessions")
	lacks(t, w, `data-session="s2"`, "data-match")

	w = s.send(http.MethodGet, "/sessions?q="+url.QueryEscape("kubectl OR cmd:make OR server:brave-otter"), nil)
	expectPage(t, w, http.StatusOK, "Results", `href="/sessions/s1?q=kubectl&#43;OR&#43;cmd%3Amake&#43;OR&#43;server%3Abrave-otter&amp;t=75.5"`,
		"1:15", "1:20", "<mark>kubectl</mark>", "<mark>make</mark>", ">typed<", `data-not-indexed`)
	lacks(t, w, `data-session="s2"`)

	// Ada's session is found only by someone who may search all.
	lacks(t, s.send(http.MethodGet, "/sessions?q=panic", nil), `data-session="s2"`)
	expectPage(t, s.send(http.MethodGet, "/sessions?q=panic", nil), http.StatusOK, `data-empty="results"`)
	s.mu.Lock()
	s.perms.Recordings.Search = permissions.RecordingsAll
	s.mu.Unlock()
	w = s.send(http.MethodGet, "/sessions?q=panic", nil)
	expectPage(t, w, http.StatusOK, `data-session="s2"`, "<mark>panic</mark>: secret &lt;b&gt;bold&lt;/b&gt;")
	expectPage(t, s.send(http.MethodGet, "/sessions?q=panic", nil, "X-Test-User", "ada"), http.StatusOK, `data-session="s2"`)

	expectPage(t, s.send(http.MethodGet, "/sessions?q="+url.QueryEscape("k*b"), nil), http.StatusBadRequest,
		"The search isn&#39;t valid: column 1", `data-error`)
	expectPage(t, s.send(http.MethodGet, "/sessions?q="+url.QueryEscape("k*"), nil), http.StatusBadRequest,
		"needs at least 2 letters or digits", `data-error`)

	s.mu.Lock()
	s.permsErr = context.Canceled
	s.mu.Unlock()
	expectPage(t, s.send(http.MethodGet, "/sessions?q=panic", nil), http.StatusInternalServerError, "could not be rendered")
	s.mu.Lock()
	s.permsErr = nil
	s.mu.Unlock()

	// The player opened from a match has the search filled in and starts
	// at its time.
	w = s.send(http.MethodGet, "/sessions/s1?q=kubectl&t=75.5", nil)
	expectPage(t, w, http.StatusOK, `data-start="75.5"`, `value="kubectl"`, `data-matches="/api/sessions/s1/matches"`,
		"Search in session")
	lacks(t, s.send(http.MethodGet, "/sessions/s1?t=-1", nil), "data-start")

	if _, err := s.Store.DB().Exec(`DROP TABLE recording_text`); err != nil {
		t.Fatal(err)
	}
	expectPage(t, s.send(http.MethodGet, "/sessions?q=panic", nil), http.StatusInternalServerError, "could not be rendered")
	if _, err := s.Store.DB().Exec(`DROP TABLE recordings`); err != nil {
		t.Fatal(err)
	}
	expectPage(t, s.send(http.MethodGet, "/sessions", nil), http.StatusInternalServerError, "could not be rendered")
}

func TestSessionsSearchTimeout(t *testing.T) {
	t.Parallel()
	s := newVMSiteOn(t, nil, func(o *search.Options) { o.Timeout = time.Nanosecond })
	v := s.create("bob", "brave-otter")
	s.indexSession("s1", vmstest.Bob, v.ID, `[1, "o", "kubectl\r\n"]`+"\n")
	expectPage(t, s.send(http.MethodGet, "/sessions?q=kubectl", nil), http.StatusServiceUnavailable,
		"The search took longer than 10 seconds and was stopped.", `data-error`)
	expectPage(t, s.send(http.MethodGet, "/sessions", nil), http.StatusOK, `data-session="s1"`)
}

func TestSessionsPages(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	v := s.create("bob", "brave-otter")
	for i := range sessionsPageSize + 2 {
		s.addSession("s"+strconv.Itoa(i), vmstest.Bob, v.ID, time.Second, "", false)
	}
	w := s.send(http.MethodGet, "/sessions?q=kind:ssh", nil)
	expectPage(t, w, http.StatusOK, `href="/sessions?before=3&amp;q=kind%3Assh">Older sessions`)
	lacks(t, w, "Newest sessions", `data-session="s1"`)
	w = s.send(http.MethodGet, "/sessions?before=3&q=kind:ssh", nil)
	expectPage(t, w, http.StatusOK, `data-session="s1"`, `data-session="s0"`, `href="/sessions?q=kind%3Assh">Newest sessions`)
	lacks(t, w, "Older sessions")
	expectPage(t, s.send(http.MethodGet, "/sessions?before=3", nil), http.StatusOK, `href="/sessions">Newest sessions`)
}

func TestClockTime(t *testing.T) {
	t.Parallel()
	for at, want := range map[float64]string{0: "0:00", 75.5: "1:15", 3600*2 + 61: "2:01:01"} {
		if got := clockTime(at); got != want {
			t.Errorf("clockTime(%v) = %q, want %q", at, got, want)
		}
	}
}

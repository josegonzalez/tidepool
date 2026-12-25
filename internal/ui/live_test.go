package ui

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/gateway"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/recording"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// fakeLive is the gateway's live sessions as the test sets them.
type fakeLive struct {
	mu       sync.Mutex
	sessions map[string]gateway.LiveInfo
	asks     []gateway.JoinAsk
	// write lists who may join read-write, and watch who may watch, by
	// user id.
	watch, write map[string]bool
	answers      []string
	answerErr    error
}

func newFakeLive() *fakeLive {
	return &fakeLive{sessions: map[string]gateway.LiveInfo{}, watch: map[string]bool{}, write: map[string]bool{}}
}

func (f *fakeLive) Live(id string) (gateway.LiveInfo, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s, ok := f.sessions[id]
	return s, ok
}

func (f *fakeLive) LiveOn(serverID string) []gateway.LiveInfo {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []gateway.LiveInfo
	for _, s := range f.sessions {
		if s.Target.Agent.ID == serverID {
			out = append(out, s)
		}
	}
	return out
}

func (f *fakeLive) JoinAsks(userID, serverID string) []gateway.JoinAsk {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []gateway.JoinAsk
	for _, a := range f.asks {
		s := f.sessions[a.SessionID]
		if s.UserID == userID && s.Target.Agent.ID == serverID {
			out = append(out, a)
		}
	}
	return out
}

func (f *fakeLive) Answer(userID, sessionID, askID string, accept bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.answerErr != nil {
		return f.answerErr
	}
	for i, a := range f.asks {
		if a.ID == askID && a.SessionID == sessionID && f.sessions[sessionID].UserID == userID {
			f.asks = slices.Delete(f.asks, i, i+1)
			f.answers = append(f.answers, askID+" "+map[bool]string{true: "accept", false: "decline"}[accept])
			return nil
		}
	}
	return gateway.ErrNoJoinAsk
}

func (f *fakeLive) CanJoin(_ context.Context, u auth.User, id string, write bool) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.sessions[id]; !ok {
		return false
	}
	if write {
		return f.write[u.ID]
	}
	return f.watch[u.ID]
}

func (f *fakeLive) set(fn func(*fakeLive)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn(f)
}

func TestLiveSessionButtons(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	v := s.create("bob", "brave-otter")
	s.addSession("s1", vmstest.Bob, v.ID, 0, recording.StateRecording, false)
	s.addSession("s2", vmstest.Bob, v.ID, time.Second, recording.StateLocal, false)
	page := "/vms/" + v.ID
	// A live session the gateway doesn't carry (a direct one) offers
	// neither.
	w := s.send(http.MethodGet, page, nil)
	lacks(t, w, "data-watch", "data-join", `id="joins-heading"`)
	s.live.set(func(f *fakeLive) {
		f.sessions["s1"] = gateway.LiveInfo{ID: "s1", UserID: vmstest.Bob, Target: gateway.Target{Agent: pki.Identity{Kind: pki.KindVM, ID: v.ID}}}
		f.watch[vmstest.Bob] = true
	})
	w = s.send(http.MethodGet, page, nil)
	// The card reloads with the panel, on the stream's sessions events,
	// rather than polling.
	expectPage(t, w, http.StatusOK, `href="/sessions/s1/live" data-watch>Watch`, `<div id="join-requests">`)
	lacks(t, w, "data-join>", `id="joins-heading"`, "/joins")
	s.live.set(func(f *fakeLive) { f.write[vmstest.Bob] = true })
	expectPage(t, s.send(http.MethodGet, "/sessions/s1", nil), http.StatusOK, "data-live-actions",
		`href="/sessions/s1/live" data-watch>Watch`, `href="/sessions/s1/live?mode=write" data-join>Join`)
	lacks(t, s.send(http.MethodGet, "/sessions/s2", nil), "data-live-actions")
}

func TestJoinRequestsCard(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	v := s.create("bob", "brave-otter")
	s.addSession("s1", vmstest.Bob, v.ID, 0, recording.StateRecording, false)
	s.live.set(func(f *fakeLive) {
		f.sessions["s1"] = gateway.LiveInfo{ID: "s1", UserID: vmstest.Bob, Target: gateway.Target{Agent: pki.Identity{Kind: pki.KindVM, ID: v.ID}}}
		f.asks = []gateway.JoinAsk{{ID: "a1", SessionID: "s1", Username: "ada", Write: true}, {ID: "a2", SessionID: "s1", Username: "cy"}}
	})
	w := s.send(http.MethodGet, "/vms/"+v.ID, nil)
	expectPage(t, w, http.StatusOK, `<h2 id="joins-heading">Join requests</h2>`, "<strong>ada</strong> wants to join your session read-write.",
		"<strong>cy</strong> wants to join your session view-only.", `action="/sessions/s1/joins/a1"`, "Ctrl-] then y")
	// Accept goes back to the server's page.
	w = s.send(http.MethodPost, "/sessions/s1/joins/a1", url.Values{"decision": {"accept"}})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/vms/"+v.ID {
		t.Errorf("accept: %d %q", w.Code, w.Header().Get("Location"))
	}
	w = s.send(http.MethodPost, "/sessions/s1/joins/a2", url.Values{"decision": {"decline"}})
	if w.Code != http.StatusSeeOther {
		t.Errorf("decline: %d", w.Code)
	}
	s.live.mu.Lock()
	answers := slices.Clone(s.live.answers)
	s.live.mu.Unlock()
	if !slices.Equal(answers, []string{"a1 accept", "a2 decline"}) {
		t.Errorf("answers %q", answers)
	}
	// One that's gone changes nothing; another user's session goes back
	// to its page.
	w = s.send(http.MethodPost, "/sessions/s1/joins/a1", url.Values{"decision": {"accept"}}, "X-Test-User", "ada")
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/sessions/s1" {
		t.Errorf("gone: %d %q", w.Code, w.Header().Get("Location"))
	}
	if w := s.send(http.MethodPost, "/sessions/s1/joins/a1", nil); w.Code != http.StatusUnsupportedMediaType {
		t.Errorf("no form: %d", w.Code)
	}
	s.live.set(func(f *fakeLive) { f.answerErr = errors.New("boom") })
	expectPage(t, s.send(http.MethodPost, "/sessions/s1/joins/a1", url.Values{"decision": {"accept"}}),
		http.StatusInternalServerError, "could not be rendered")
}

func TestLivePage(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	v := s.create("bob", "brave-otter")
	s.addSession("s1", vmstest.Bob, v.ID, 0, recording.StateRecording, false)
	w := s.send(http.MethodGet, "/sessions/s1/live", nil)
	expectPage(t, w, http.StatusOK, `data-empty="live"`, "isn&#39;t live")
	lacks(t, w, "terminal/live.")
	s.live.set(func(f *fakeLive) { f.sessions["s1"] = gateway.LiveInfo{ID: "s1", UserID: vmstest.Bob} })
	w = s.send(http.MethodGet, "/sessions/s1/live", nil)
	expectPage(t, w, http.StatusOK, "<title>Watching bob on brave-otter · Tidepool</title>", `data-socket="/api/sessions/s1/live"`,
		`data-write="false"`, "terminal/live.", "vendor/xterm.", "view-only")
	if got := w.Header().Get("Content-Security-Policy"); got != TerminalContentSecurityPolicy {
		t.Errorf("policy %q", got)
	}
	expectPage(t, s.send(http.MethodGet, "/sessions/s1/live?mode=write", nil), http.StatusOK, "Joining bob",
		`data-socket="/api/sessions/s1/live?mode=write"`, `data-write="true"`, "read-write")
	expectPage(t, s.send(http.MethodGet, "/sessions/nope/live", nil), http.StatusNotFound, "No such session")
	if _, err := s.Store.DB().Exec(`DROP TABLE recordings`); err != nil {
		t.Fatal(err)
	}
	expectPage(t, s.send(http.MethodGet, "/sessions/s1/live", nil), http.StatusInternalServerError, "could not be rendered")
}

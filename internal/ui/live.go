package ui

import (
	"context"
	"errors"
	"net/http"
	"net/url"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/gateway"
	"github.com/josegonzalez/tidepool/internal/recording"
	"github.com/josegonzalez/tidepool/internal/recording/recordingapi"
)

// Live view in the UI (PRD §7.17.2, §14.3, §14.4): a live session's
// Watch and Join buttons, on its server's page and its own, as the
// viewer may; the live page, xterm.js over internal/terminal's live
// WebSocket, read-only for a watcher; and the join requests waiting for
// the viewer's answer on their server's page, with Accept and Decline,
// which the server's stream reloads as they change (a `sessions` event).

// Live is the gateway's live sessions (gateway.Server).
type Live interface {
	Live(id string) (gateway.LiveInfo, bool)
	LiveOn(serverID string) []gateway.LiveInfo
	JoinAsks(userID, serverID string) []gateway.JoinAsk
	Answer(userID, sessionID, askID string, accept bool) error
	CanJoin(ctx context.Context, u auth.User, id string, write bool) bool
}

// liveHref is the live page of session id, read-write with write.
func liveHref(id string, write bool) string {
	h := sessionsPage + "/" + url.PathEscape(id) + "/live"
	if write {
		h += "?mode=write"
	}
	return h
}

// liveLinks sets a live session's Watch and Join links, as the viewer
// may use them.
func (u *UI) liveLinks(r *http.Request, v *sessionView) {
	if u.live == nil || !v.Live {
		return
	}
	if _, ok := u.live.Live(v.ID); !ok {
		return
	}
	p := auth.FromContext(r.Context())
	if u.live.CanJoin(r.Context(), p.User, v.ID, false) {
		v.WatchHref = liveHref(v.ID, false)
	}
	if u.live.CanJoin(r.Context(), p.User, v.ID, true) {
		v.JoinHref = liveHref(v.ID, true)
	}
}

// joinAskView is a join request as the server's page lists it.
type joinAskView struct {
	ID, Username, Mode string
	// Action is where Accept and Decline post.
	Action string
}

// joinsView is the join requests card of a server's page.
type joinsView struct {
	Asks []joinAskView
}

// joins is the join requests card of the server id for the viewer, nil
// when live view isn't served.
func (u *UI) joins(r *http.Request, serverID string) *joinsView {
	if u.live == nil {
		return nil
	}
	p := auth.FromContext(r.Context())
	d := &joinsView{}
	for _, a := range u.live.JoinAsks(p.User.ID, serverID) {
		mode := gateway.ModeView
		if a.Write {
			mode = gateway.ModeWrite
		}
		d.Asks = append(d.Asks, joinAskView{ID: a.ID, Username: a.Username, Mode: mode,
			Action: sessionsPage + "/" + url.PathEscape(a.SessionID) + "/joins/" + url.PathEscape(a.ID)})
	}
	return d
}

// answerJoin accepts or declines a join request on one of the viewer's
// sessions, then goes back to the session's server page. A request that
// is gone meanwhile changes nothing.
func (u *UI) answerJoin(w http.ResponseWriter, r *http.Request) {
	if fp := parseForm(w, r, maxFormBody); fp != nil {
		http.Error(w, fp.msg, fp.status)
		return
	}
	p := auth.FromContext(r.Context())
	id := chi.URLParam(r, "id")
	back := sessionsPage + "/" + url.PathEscape(id)
	if info, ok := u.live.Live(id); ok && info.UserID == p.User.ID {
		back = serversPage + "/" + url.PathEscape(info.Target.Agent.ID)
	}
	accept := r.PostForm.Get("decision") == "accept"
	if err := u.live.Answer(p.User.ID, id, chi.URLParam(r, "join"), accept); err != nil && !errors.Is(err, gateway.ErrNoJoinAsk) {
		u.sessionPageFailed(w, r, err)
		return
	}
	http.Redirect(w, r, back, http.StatusSeeOther)
}

// liveView is the live page.
type liveView struct {
	Session sessionView
	// SocketPath is the live WebSocket's path, with its mode.
	SocketPath string
	Write      bool
	// Gone says why there is nothing to watch: the session ended, or
	// isn't one live view shows.
	Gone string
}

func (u *UI) livePage(w http.ResponseWriter, r *http.Request) {
	s, err := recordingapi.Visible(r.Context(), u.sessions, auth.FromContext(r.Context()), chi.URLParam(r, "id"))
	if errors.Is(err, recording.ErrNotFound) {
		u.renderStatus(w, r, http.StatusNotFound, "session-missing", pageData{Title: "No such session", Nav: nav("Servers")})
		return
	}
	if err != nil {
		u.sessionPageFailed(w, r, err)
		return
	}
	write := r.URL.Query().Get("mode") == "write"
	d := &liveView{Session: viewSession(s, u.clock.Now()), Write: write}
	if _, ok := u.live.Live(s.ID); !ok {
		d.Gone = "This session isn't live: it ended, or it is one live view doesn't show (a file transfer, a command " +
			"without a terminal, or a direct session)."
	} else {
		d.SocketPath = "/api/sessions/" + url.PathEscape(s.ID) + "/live"
		if write {
			d.SocketPath += "?mode=write"
		}
	}
	title := "Watching "
	if write {
		title = "Joining "
	}
	w.Header().Set("Content-Security-Policy", TerminalContentSecurityPolicy)
	u.renderPage(w, r, "live", pageData{Title: title + d.Session.User + " on " + d.Session.Target, Nav: nav("Servers"), Page: d})
}

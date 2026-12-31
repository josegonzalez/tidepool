package ui

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"time"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/recording"
	"github.com/josegonzalez/tidepool/internal/recording/recordingapi"
	"github.com/josegonzalez/tidepool/internal/recording/search"
	"github.com/josegonzalez/tidepool/internal/visible"
)

// The sessions page (PRD §7.30.1, §14.4): the sessions the viewer sees,
// newest first, searched with the session search language through
// recordingapi's own parsing and access rules, so it finds what
// GET /api/sessions?q= finds. A session found by its recorded text shows
// where it matched, each match linking to the player at that moment with
// the search filled in.

// sessionsPageSize is how many sessions the page lists at once.
const sessionsPageSize = 50

// pageMatches is how many matches each listed session shows.
const pageMatches = 3

// sessionsListView is the sessions page.
type sessionsListView struct {
	Query string
	// Error says why the search didn't run.
	Error    string
	Searched bool
	Sessions []foundView
	// Next and Newest page through the list.
	Next, Newest string
	// Hold is the legal hold card of an admin's search (sessionsholds.go).
	Hold *bulkHoldView
}

// foundView is a listed session, with where a search matched it.
type foundView struct {
	sessionView
	// NotIndexed is set when the search had text terms and the
	// recording's text isn't indexed yet; Truncated when only its start
	// is.
	NotIndexed, Truncated bool
	Matches               []matchView
	// Held says its recording is under legal hold (§7.30.4).
	Held bool
}

// matchView is one place a search matched in a recording.
type matchView struct {
	// At is the time in the recording, as the page says it; Href plays
	// from there.
	At, Href string
	Source   string
	Parts    []search.Part
}

// matchHref is the player at a match: the search filled in and the
// recording started at its time.
func matchHref(sessionHref, q string, at float64) string {
	v := url.Values{"q": {q}, "t": {strconv.FormatFloat(at, 'f', -1, 64)}}
	return sessionHref + "?" + v.Encode()
}

// clockTime says a time in a recording as m:ss or h:mm:ss.
func clockTime(at float64) string {
	d := time.Duration(at) * time.Second
	h, m, s := int(d.Hours()), int(d.Minutes())%60, int(d.Seconds())%60
	if h > 0 {
		return strconv.Itoa(h) + ":" + pad2(m) + ":" + pad2(s)
	}
	return strconv.Itoa(m) + ":" + pad2(s)
}

func pad2(n int) string {
	if n < 10 {
		return "0" + strconv.Itoa(n)
	}
	return strconv.Itoa(n)
}

func (u *UI) sessionsList(w http.ResponseWriter, r *http.Request) {
	vals := r.URL.Query()
	before, _ := strconv.ParseInt(vals.Get("before"), 10, 64)
	u.renderSessions(w, r, vals.Get("q"), before, nil)
}

// renderSessions renders the sessions page of the search q, older than
// before when it is set, with the legal hold card bulk, or the default
// one when it is nil.
func (u *UI) renderSessions(w http.ResponseWriter, r *http.Request, q string, before int64, bulk *bulkHoldView) {
	v := &sessionsListView{Query: q}
	hctx := recordingapi.WithHolds(r.Context(), recordingapi.Perms(u.perms))
	srch, err := recordingapi.ParseSearchAs(hctx, v.Query)
	if err != nil {
		v.Error = "The search isn't valid: " + err.Error() + "."
		u.renderStatus(w, r, http.StatusBadRequest, "sessions", pageData{Title: "Sessions", Nav: nav("Sessions"), Page: v})
		return
	}
	v.Searched = v.Query != ""
	f := recording.Filter{Where: srch.Where, Args: srch.Args, Limit: sessionsPageSize + 1}
	if before > 0 {
		f.Before = before
	}
	p := auth.FromContext(r.Context())
	all := false
	ctx := r.Context()
	if v.Searched {
		if all, err = recordingapi.SearchesAll(ctx, u.perms, p); err != nil {
			u.sessionPageFailed(w, r, err)
			return
		}
		var cancel context.CancelFunc
		ctx, cancel = u.search.Bound(ctx)
		defer cancel()
	}
	what := recordingapi.LevelSee
	if v.Searched {
		what = recordingapi.LevelSearch
	}
	if err := recordingapi.NarrowShared(ctx, p, all, what, &f); err != nil {
		u.sessionPageFailed(w, r, err)
		return
	}
	list, err := u.sessions.List(ctx, f)
	if err != nil {
		u.searchFailed(w, r, v, search.TimedOut(ctx, err))
		return
	}
	more := len(list) > sessionsPageSize
	list = list[:min(len(list), sessionsPageSize)]
	found, err := recordingapi.Snippets(ctx, u.search, list, srch.Highlights, pageMatches)
	if err != nil {
		u.searchFailed(w, r, v, search.TimedOut(ctx, err))
		return
	}
	now := u.clock.Now()
	for _, s := range list {
		fv := foundView{sessionView: viewSession(s, now), Held: s.Recording != nil && s.Recording.LegalHold && recordingapi.SeesHolds(hctx)}
		if found != nil && s.Recording != nil {
			res, ok := found[s.Recording.ID]
			fv.NotIndexed, fv.Truncated = !ok, res.Truncated
			for _, m := range res.Matches {
				fv.Matches = append(fv.Matches, matchView{At: clockTime(m.At), Href: matchHref(fv.Href, v.Query, m.At),
					Source: m.Source, Parts: shownParts(m)})
			}
		}
		v.Sessions = append(v.Sessions, fv)
	}
	base := url.Values{}
	if v.Query != "" {
		base.Set("q", v.Query)
	}
	if more {
		next := url.Values{"before": {strconv.FormatInt(list[len(list)-1].Seq, 10)}}
		if v.Query != "" {
			next.Set("q", v.Query)
		}
		v.Next = sessionsPage + "?" + next.Encode()
	}
	if f.Before > 0 {
		v.Newest = sessionsPage
		if len(base) > 0 {
			v.Newest += "?" + base.Encode()
		}
	}
	if bulk == nil {
		bulk = bulkHoldOf(r, v.Query)
	}
	v.Hold = bulk
	u.renderPage(w, r, "sessions", pageData{Title: "Sessions", Nav: nav("Sessions"), Page: v})
}

// searchFailed answers a search that failed: one stopped at its timeout
// says so on the page, with 503.
func (u *UI) searchFailed(w http.ResponseWriter, r *http.Request, v *sessionsListView, err error) {
	if !errors.Is(err, search.ErrTimeout) {
		u.sessionPageFailed(w, r, err)
		return
	}
	v.Error = search.TimeoutMessage
	u.renderStatus(w, r, http.StatusServiceUnavailable, "sessions", pageData{Title: "Sessions", Nav: nav("Sessions"), Page: v})
}

// shownParts is a match around what was found as people read it. A
// recording's output stays as it is.
func shownParts(m search.Match) []search.Part {
	if m.Source != "commands" {
		return m.Parts
	}
	texts := make([]string, len(m.Parts))
	for i, p := range m.Parts {
		texts[i] = p.Text
	}
	out := slices.Clone(m.Parts)
	for i, text := range visible.Parts(texts) {
		out[i].Text = text
	}
	return out
}

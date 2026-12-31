package ui

import (
	"bytes"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/josegonzalez/tidepool/internal/activity"
	"github.com/josegonzalez/tidepool/internal/events"
	"github.com/josegonzalez/tidepool/internal/visible"
)

// The activity feed on the home page (PRD §14.2): server-rendered entries
// newest first, the whose-activity and kind filters as htmx requests that
// replace the feed, "Load more" pages of activity.DefaultLimit, and live
// entries over SSE (the htmx sse extension) from /ui/activity/stream.

// feedTarget is the id of the feed's section; an htmx request for "/"
// that targets it gets the section alone.
const feedTarget = "activity"

// kindLabels names the kind filter's options.
var kindLabels = map[string]string{
	activity.KindSession:   "Sessions",
	activity.KindLifecycle: "Lifecycle",
	activity.KindJob:       "Jobs",
}

// option is a <select> option.
type option struct {
	Value, Label       string
	Selected, Disabled bool
}

// feedView is what the feed's templates get.
type feedView struct {
	// SignedOut shows the sign-in prompt in place of the feed.
	SignedOut bool
	Entries   []entryView
	WhoOpts   []option
	KindOpts  []option
	// MoreURL loads the next page, or is "" on the last one.
	MoreURL string
	// StreamURL is the live stream, from the point the page was read.
	StreamURL string
	// ReloadURL reloads the feed after the stream reset.
	ReloadURL string
}

// entryView is one entry as the feed shows it.
type entryView struct {
	DOMID string
	// Time is the hour and minute in UTC, with the day when it isn't
	// today; app.js shows it in the browser's time zone.
	Time    string
	ISO     string
	Kind    string
	Target  string
	Summary string
	// By names the actor when it isn't the owner.
	By string
}

// feedFilter reads the filter from the query for viewer v. A signed-in
// user sees their own activity unless they ask for all; before sign-in
// exists, everything is shown.
func feedFilter(r *http.Request, v activity.Viewer) (activity.Filter, error) {
	q := r.URL.Query()
	f := activity.Filter{Viewer: v, Who: q.Get("who"), Kind: q.Get("kind")}
	if err := f.Validate(); err != nil {
		return f, err
	}
	if !f.Viewer.SignedIn() {
		f.Who = activity.WhoAll
	} else if f.Who == "" {
		f.Who = activity.WhoMine
	}
	return f, nil
}

// feedRequest returns the viewer and filter of a fragment or stream
// request, or answers it: 404 without a feed, 401 or 500 when the viewer
// is refused, 400 for an invalid filter.
func (u *UI) feedRequest(w http.ResponseWriter, r *http.Request) (activity.Viewer, activity.Filter, bool) {
	if u.feed == nil {
		http.NotFound(w, r)
		return activity.Viewer{}, activity.Filter{}, false
	}
	v, err := u.viewerFn(r)
	if err != nil {
		u.viewerRefused(w, err)
		return v, activity.Filter{}, false
	}
	f, err := feedFilter(r, v)
	if err != nil {
		badRequest(w)
		return v, f, false
	}
	return v, f, true
}

// viewerRefused answers a request the viewer hook refused: 401 when
// nobody is signed in, 500 when it failed.
func (u *UI) viewerRefused(w http.ResponseWriter, err error) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	if errors.Is(err, activity.ErrUnauthenticated) {
		http.Error(w, "Sign in to see activity.", http.StatusUnauthorized)
		return
	}
	u.logger.Error("finding who is signed in", slog.String("error", err.Error()))
	http.Error(w, "The server failed.", http.StatusInternalServerError)
}

// filterQuery returns the query that selects f, plus extra.
func filterQuery(f activity.Filter, extra url.Values) string {
	v := url.Values{}
	v.Set("who", f.Who)
	if f.Kind != "" {
		v.Set("kind", f.Kind)
	}
	for k, vs := range extra {
		v[k] = vs
	}
	return v.Encode()
}

// loadFeed reads the first page of the feed for f, for the home page.
func (u *UI) loadFeed(r *http.Request, f activity.Filter) (*feedView, error) {
	// The cursor is read before the entries, so the stream replays
	// anything recorded meanwhile; app.js drops entries already shown.
	cursor := u.feed.Hub().Cursor()
	page, err := u.feed.List(r.Context(), activity.Query{Filter: f})
	if err != nil {
		return nil, err
	}
	v := u.feedPage(f, page)
	v.setOptions(f)
	v.StreamURL = "/ui/activity/stream?" + filterQuery(f, url.Values{events.AfterParam: {cursor}})
	v.ReloadURL = "/?" + filterQuery(f, nil)
	return v, nil
}

// setOptions fills in the filters' options, with f's selected.
func (v *feedView) setOptions(f activity.Filter) {
	v.WhoOpts = []option{
		{Value: activity.WhoMine, Label: "Mine", Selected: f.Who == activity.WhoMine, Disabled: !f.Viewer.SignedIn()},
		{Value: activity.WhoAll, Label: "All", Selected: f.Who == activity.WhoAll},
	}
	v.KindOpts = []option{{Value: "", Label: "All events", Selected: f.Kind == ""}}
	for _, k := range activity.Kinds {
		v.KindOpts = append(v.KindOpts, option{Value: k, Label: kindLabels[k], Selected: f.Kind == k})
	}
}

// feedPage turns a page of entries into the view.
func (u *UI) feedPage(f activity.Filter, page activity.Page) *feedView {
	v := &feedView{}
	now := u.clock.Now().UTC()
	for _, e := range page.Entries {
		v.Entries = append(v.Entries, viewEntry(e, now))
	}
	if page.NextBefore > 0 {
		v.MoreURL = "/ui/activity?" + filterQuery(f, url.Values{"before": {strconv.FormatInt(page.NextBefore, 10)}})
	}
	return v
}

// viewEntry returns e as the feed shows it on the day now.
func viewEntry(e activity.Entry, now time.Time) entryView {
	at := e.At.UTC()
	t := at.Format("15:04")
	if y, m, d := at.Date(); y != now.Year() || m != now.Month() || d != now.Day() {
		t = at.Format("Jan 2 15:04")
	}
	v := entryView{
		DOMID:   "activity-entry-" + strconv.FormatInt(e.ID, 10),
		Time:    t,
		ISO:     at.Format(time.RFC3339),
		Kind:    e.Kind,
		Target:  e.TargetName,
		Summary: shownSummary(e),
	}
	if e.ActorID != "" && e.ActorID != e.OwnerID {
		v.By = e.ActorName
	}
	return v
}

// shownSummary is e's line as people read it. A break-glass line has its
// texts quoted and escaped already (hosts.BreakGlass), so only what is still
// hidden is escaped there.
func shownSummary(e activity.Entry) string {
	if e.TargetType == "access_grant" {
		return visible.Rest(e.Summary)
	}
	return visible.Text(e.Summary)
}

// moreActivity serves GET /ui/activity: the next page of entries, and
// the button for the one after.
func (u *UI) moreActivity(w http.ResponseWriter, r *http.Request) {
	_, f, ok := u.feedRequest(w, r)
	if !ok {
		return
	}
	before, err := strconv.ParseInt(r.URL.Query().Get("before"), 10, 64)
	if err != nil || before <= 0 {
		badRequest(w)
		return
	}
	page, err := u.feed.List(r.Context(), activity.Query{Filter: f, Before: before})
	if err != nil {
		u.fragmentFailed(w, err)
		return
	}
	u.renderFragment(w, "activity-page", u.feedPage(f, page))
}

// activityStream serves GET /ui/activity/stream: each new entry the
// filter selects, as the <li> the feed shows, over SSE.
func (u *UI) activityStream(w http.ResponseWriter, r *http.Request) {
	v, f, ok := u.feedRequest(w, r)
	if !ok {
		return
	}
	u.feed.Hub().Serve(w, r, events.StreamOptions{
		Key:    activity.StreamKey(v, u.clientIP(r)),
		Filter: f.MatchesEvent,
		Render: func(ev events.Event) ([]byte, error) {
			var buf bytes.Buffer
			err := u.pages.renderPartial(&buf, "activity-entry", viewEntry(ev.Data.(activity.Entry), u.clock.Now().UTC()))
			return buf.Bytes(), err
		},
	})
}

// renderFragment writes a partial template as an HTML fragment.
func (u *UI) renderFragment(w http.ResponseWriter, name string, data any) {
	var buf bytes.Buffer
	if err := u.pages.renderPartial(&buf, name, data); err != nil {
		u.fragmentFailed(w, err)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	_, _ = buf.WriteTo(w)
}

// fragmentFailed logs err and answers a plain 500.
func (u *UI) fragmentFailed(w http.ResponseWriter, err error) {
	u.logger.Error("rendering a fragment", slog.String("error", err.Error()))
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	http.Error(w, "The server failed.", http.StatusInternalServerError)
}

// badRequest answers a fragment request with an invalid query.
func badRequest(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	http.Error(w, "Invalid filter.", http.StatusBadRequest)
}

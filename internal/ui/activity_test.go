package ui

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/activity"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/events"
	"github.com/josegonzalez/tidepool/internal/store"
	"github.com/josegonzalez/tidepool/internal/store/storetest"
)

var feedNow = time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)

type feedHarness struct {
	t    *testing.T
	u    *UI
	feed *activity.Feed
	hub  *events.Hub
	h    http.Handler
	logs *bytes.Buffer
}

func newFeedHarness(t *testing.T, st *store.Store, viewer activity.ViewerFunc) *feedHarness {
	t.Helper()
	if st == nil {
		st = storetest.New(t)
	}
	fc := clock.NewFake(feedNow)
	hub := events.New(events.Options{Clock: fc})
	feed := activity.New(activity.Options{Store: st, Hub: hub, Clock: fc})
	var logs bytes.Buffer
	u, err := New(Options{Logger: slog.New(slog.NewTextHandler(&logs, nil)), Feed: feed, Viewer: viewer, Clock: fc})
	if err != nil {
		t.Fatal(err)
	}
	r := chi.NewRouter()
	u.Mount(r)
	u.MountStreams(r)
	return &feedHarness{t: t, u: u, feed: feed, hub: hub, h: r, logs: &logs}
}

func (h *feedHarness) record(e activity.Entry) activity.Entry {
	h.t.Helper()
	if e.Kind == "" {
		e.Kind = activity.KindLifecycle
	}
	if e.Action == "" {
		e.Action = "vm.test"
	}
	e, err := h.feed.Record(context.Background(), e)
	if err != nil {
		h.t.Fatal(err)
	}
	return e
}

// adminViewer reads as an admin, who sees every entry under All.
func adminViewer(*http.Request) (activity.Viewer, error) {
	return activity.Viewer{ID: "u-admin", Admin: true}, nil
}

func signedIn(id string) activity.ViewerFunc {
	return func(*http.Request) (activity.Viewer, error) { return activity.Viewer{ID: id}, nil }
}

func htmxFor(target string) func(*http.Request) {
	return func(r *http.Request) {
		r.Header.Set("HX-Request", "true")
		r.Header.Set("HX-Target", target)
	}
}

func TestHomeShowsTheFeed(t *testing.T) {
	t.Parallel()
	h := newFeedHarness(t, nil, adminViewer)
	h.record(activity.Entry{TargetName: "calm-heron", Summary: "paused until 18:00", OwnerID: "u1", ActorID: "u2", ActorName: "ana"})
	h.record(activity.Entry{TargetName: "brave-otter", Summary: "running  go-dev v7", At: feedNow.Add(-24 * time.Hour)})
	rec := get(t, h.h, "/?who=all")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / = %d", rec.Code)
	}
	if got := rec.Header().Get("Vary"); got != "HX-Request, HX-Target" {
		t.Errorf("Vary = %q", got)
	}
	body := rec.Body.String()
	for _, want := range []string{
		`<section id="activity" class="card activity"`,
		`hx-ext="sse" sse-connect="/ui/activity/stream?after=` + h.hub.Cursor() + `&amp;who=all"`,
		`sse-swap="activity" hx-swap="afterbegin"`,
		`hx-get="/?who=all" hx-trigger="sse:reset"`,
		`<option value="mine">Mine</option>`,
		`<option value="all" selected>All</option>`,
		`<option value="" selected>All events</option>`,
		`<option value="job">Jobs</option>`,
		`id="activity-entry-1" data-kind="lifecycle"`,
		`<time class="feed-time" datetime="2026-12-16T12:00:00Z" data-local>12:00</time>`,
		`<span class="feed-target">calm-heron</span>`,
		`paused until 18:00 <span class="muted">by ana</span>`,
		`>Dec 15 12:00</time>`,
		`data-empty="activity"`,
		`/static/vendor/htmx-ext-sse.min.`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the home page lacks %s", want)
		}
	}
	if strings.Contains(body, "Load more") {
		t.Error("a single page has a Load more button")
	}
	// Newest first.
	if strings.Index(body, "activity-entry-2") > strings.Index(body, "activity-entry-1") {
		t.Error("entries aren't newest first")
	}
}

func TestHomeSignedIn(t *testing.T) {
	t.Parallel()
	h := newFeedHarness(t, nil, signedIn("u1"))
	h.record(activity.Entry{TargetName: "mine", Summary: "a", OwnerID: "u1"})
	h.record(activity.Entry{TargetName: "theirs", Summary: "b", OwnerID: "u2"})
	body := get(t, h.h, "/").Body.String()
	if !strings.Contains(body, `<option value="mine" selected>Mine</option>`) || !strings.Contains(body, "who=mine") {
		t.Error("Mine isn't the default for a signed-in user")
	}
	if !strings.Contains(body, ">mine</span>") || strings.Contains(body, ">theirs</span>") {
		t.Error("a developer's feed shows someone else's server")
	}
}

func TestHomeFilters(t *testing.T) {
	t.Parallel()
	h := newFeedHarness(t, nil, adminViewer)
	h.record(activity.Entry{Kind: activity.KindJob, TargetName: "job 1", Summary: "passed"})
	h.record(activity.Entry{Kind: activity.KindSession, TargetName: "srv", Summary: "ssh session ended"})

	rec := get(t, h.h, "/?kind=job&who=all", htmxFor(feedTarget))
	body := rec.Body.String()
	if rec.Code != http.StatusOK || strings.Contains(body, "<html") || !strings.HasPrefix(body, `<section id="activity"`) {
		t.Fatalf("the htmx request got %d %q", rec.Code, body)
	}
	if !strings.Contains(body, "job 1") || strings.Contains(body, "ssh session ended") {
		t.Error("the kind filter didn't apply")
	}
	if !strings.Contains(body, `<option value="job" selected>Jobs</option>`) || !strings.Contains(body, "kind=job") {
		t.Error("the filtered feed doesn't keep its filter")
	}

	// htmx requests for other targets get the page.
	if body := get(t, h.h, "/", htmxFor("main")).Body.String(); !strings.Contains(body, "<html") {
		t.Error("an htmx request for another target didn't get the page")
	}

	// A filter that isn't one falls back to the defaults: Mine and every
	// kind.
	body = get(t, h.h, "/?kind=nope&who=them").Body.String()
	if !strings.Contains(body, `<option value="mine" selected>Mine</option>`) || !strings.Contains(body, `<option value="" selected>All events</option>`) {
		t.Error("an invalid filter didn't fall back to the defaults")
	}
}

func TestHomeWithoutAFeed(t *testing.T) {
	t.Parallel()
	r := chi.NewRouter()
	u, _ := New(Options{Viewer: adminViewer})
	u.Mount(r)
	u.MountStreams(r)
	body := get(t, r, "/").Body.String()
	if !strings.Contains(body, `data-empty="activity"`) || strings.Contains(body, "sse-connect") {
		t.Error("the feed's empty state without a feed is wrong")
	}
	for _, target := range []string{"/ui/activity?before=1", "/ui/activity/stream"} {
		r := chi.NewRouter()
		u, _ := New(Options{Viewer: adminViewer})
		u.Mount(r)
		u.MountStreams(r)
		if rec := get(t, r, target); rec.Code != http.StatusNotFound {
			t.Errorf("GET %s without a feed = %d", target, rec.Code)
		}
	}
}

func TestHomeFeedError(t *testing.T) {
	t.Parallel()
	path := t.TempDir() + "/x.db"
	storetest.Seed(t, path)
	st, err := store.Open(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	h := newFeedHarness(t, st, adminViewer)
	_ = st.Close()
	rec := get(t, h.h, "/")
	if rec.Code != http.StatusInternalServerError || !strings.Contains(h.logs.String(), "reading the activity feed") {
		t.Errorf("GET / with a broken store = %d, logs %s", rec.Code, h.logs)
	}
	rec = get(t, h.h, "/ui/activity?before=5")
	if rec.Code != http.StatusInternalServerError || !strings.Contains(h.logs.String(), "rendering a fragment") {
		t.Errorf("GET /ui/activity with a broken store = %d", rec.Code)
	}
}

func TestLoadMore(t *testing.T) {
	t.Parallel()
	h := newFeedHarness(t, nil, adminViewer)
	for i := range activity.DefaultLimit + 3 {
		h.record(activity.Entry{Kind: activity.KindJob, TargetName: fmt.Sprintf("job %d", i), Summary: "done"})
	}
	body := get(t, h.h, "/?kind=job&who=all").Body.String()
	if n := strings.Count(body, `class="feed-entry"`); n != activity.DefaultLimit {
		t.Errorf("the first page has %d entries", n)
	}
	more := regexp.MustCompile(`hx-get="(/ui/activity\?[^"]+)"`).FindStringSubmatch(body)
	if more == nil {
		t.Fatal("no Load more button")
	}
	url := strings.ReplaceAll(more[1], "&amp;", "&")
	if url != "/ui/activity?before=4&kind=job&who=all" {
		t.Errorf("Load more = %s", url)
	}
	rec := get(t, h.h, url)
	page := rec.Body.String()
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "text/html; charset=utf-8" || rec.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("GET %s = %d %v", url, rec.Code, rec.Header())
	}
	if n := strings.Count(page, `class="feed-entry"`); n != 3 || strings.Contains(page, "Load more") {
		t.Errorf("the last page = %q", page)
	}
	if rec.Header().Get("Content-Security-Policy") != ContentSecurityPolicy {
		t.Error("the fragment lacks the security headers")
	}
	for _, bad := range []string{"/ui/activity", "/ui/activity?before=0", "/ui/activity?before=x", "/ui/activity?before=3&kind=nope"} {
		if rec := get(t, h.h, bad); rec.Code != http.StatusBadRequest {
			t.Errorf("GET %s = %d", bad, rec.Code)
		}
	}
}

func TestActivityStream(t *testing.T) {
	t.Parallel()
	h := newFeedHarness(t, nil, adminViewer)
	srv := httptest.NewServer(h.h)
	defer srv.Close()
	resp, err := srv.Client().Get(srv.URL + "/ui/activity/stream?kind=session&who=all&after=" + h.hub.Cursor())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.Header.Get("Content-Security-Policy") != ContentSecurityPolicy || resp.Header.Get("Content-Type") != "text/event-stream" {
		t.Errorf("headers = %v", resp.Header)
	}
	h.record(activity.Entry{Kind: activity.KindLifecycle, TargetName: "skipped", Summary: "x"})
	e := h.record(activity.Entry{Kind: activity.KindSession, TargetName: "calm-heron", Summary: "ssh <ended>"})
	r := bufio.NewReader(resp.Body)
	var got strings.Builder
	for !strings.Contains(got.String(), "</li>") {
		line, err := r.ReadString('\n')
		if err != nil {
			t.Fatalf("reading %q: %v", got.String(), err)
		}
		got.WriteString(line)
	}
	s := got.String()
	if strings.Contains(s, "skipped") || !strings.Contains(s, "event: activity\n") ||
		!strings.Contains(s, fmt.Sprintf(`data: <li class="feed-entry" id="activity-entry-%d" data-kind="session">`, e.ID)) ||
		!strings.Contains(s, "ssh &lt;ended&gt;") {
		t.Errorf("stream = %q", s)
	}
	if rec := get(t, h.h, "/ui/activity/stream?who=them"); rec.Code != http.StatusBadRequest {
		t.Errorf("a bad filter = %d", rec.Code)
	}
}

func TestViewEntry(t *testing.T) {
	t.Parallel()
	e := activity.Entry{ID: 7, At: feedNow.Add(-time.Hour), Kind: activity.KindJob, TargetName: "t", Summary: "s", ActorID: "u1", OwnerID: "u1", ActorName: "jose"}
	v := viewEntry(e, feedNow)
	if v.DOMID != "activity-entry-7" || v.Time != "11:00" || v.By != "" {
		t.Errorf("view = %+v", v)
	}
	e.At = time.Date(2025, 12, 16, 11, 0, 0, 0, time.UTC)
	if v := viewEntry(e, feedNow); v.Time != "Dec 16 11:00" {
		t.Errorf("last year's time = %q", v.Time)
	}
}

func TestRenderFragmentFailure(t *testing.T) {
	t.Parallel()
	h := newFeedHarness(t, nil, adminViewer)
	rec := httptest.NewRecorder()
	h.u.renderFragment(rec, "nope", nil)
	if rec.Code != http.StatusInternalServerError {
		t.Errorf("status = %d", rec.Code)
	}
	if err := h.u.pages.renderPartial(failingWriter{}, "activity-entry", entryView{}); err == nil {
		t.Error("renderPartial to a failing writer succeeded")
	}
}

func TestFeedWhenNobodyIsSignedIn(t *testing.T) {
	t.Parallel()
	// A nil viewer hook refuses everyone, as a real one does when nobody
	// is signed in.
	for name, viewer := range map[string]activity.ViewerFunc{"nil hook": nil, "nobody": activity.Nobody} {
		h := newFeedHarness(t, nil, viewer)
		h.record(activity.Entry{TargetName: "secret-vm", Summary: "private"})
		rec := get(t, h.h, "/")
		body := rec.Body.String()
		if rec.Code != http.StatusOK || !strings.Contains(body, `data-empty="signed-out"`) ||
			strings.Contains(body, "secret-vm") || strings.Contains(body, "sse-connect") {
			t.Errorf("%s: home = %d %s", name, rec.Code, body)
		}
		if rec := get(t, h.h, "/", htmxFor(feedTarget)); rec.Code != http.StatusUnauthorized {
			t.Errorf("%s: the feed fragment = %d", name, rec.Code)
		}
		for _, target := range []string{"/ui/activity?before=99", "/ui/activity/stream"} {
			if rec := get(t, h.h, target); rec.Code != http.StatusUnauthorized || strings.Contains(rec.Body.String(), "secret-vm") {
				t.Errorf("%s: GET %s = %d", name, target, rec.Code)
			}
		}
	}
}

func TestFeedWhenTheViewerFails(t *testing.T) {
	t.Parallel()
	h := newFeedHarness(t, nil, func(*http.Request) (activity.Viewer, error) { return activity.Viewer{}, errors.New("boom") })
	for _, target := range []string{"/", "/ui/activity?before=99", "/ui/activity/stream"} {
		if rec := get(t, h.h, target); rec.Code != http.StatusInternalServerError {
			t.Errorf("GET %s = %d", target, rec.Code)
		}
	}
	if !strings.Contains(h.logs.String(), "boom") {
		t.Errorf("logs = %s", h.logs)
	}
}

func TestActivityStreamHead(t *testing.T) {
	t.Parallel()
	h := newFeedHarness(t, nil, adminViewer)
	rec := httptest.NewRecorder()
	h.u.activityStream(rec, httptest.NewRequest(http.MethodHead, "/ui/activity/stream", nil))
	if rec.Code != http.StatusOK || rec.Body.Len() != 0 || h.hub.Subscribers() != 0 {
		t.Errorf("HEAD = %d %q, %d subscribers", rec.Code, rec.Body, h.hub.Subscribers())
	}
}

func TestPeerIP(t *testing.T) {
	t.Parallel()
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.RemoteAddr = "192.0.2.1:1234"
	if got := peerIP(r); got != "192.0.2.1" {
		t.Errorf("peerIP = %q", got)
	}
	r.RemoteAddr = "pipe"
	if got := peerIP(r); got != "pipe" {
		t.Errorf("peerIP without a port = %q", got)
	}
}

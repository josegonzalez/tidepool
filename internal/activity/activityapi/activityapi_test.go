package activityapi

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/josegonzalez/tidepool/internal/activity"
	"github.com/josegonzalez/tidepool/internal/api/apitest"
	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/events"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/store/storetest"
)

var start = time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)

// adminViewer reads as an admin, who sees every entry.
func adminViewer(*http.Request) (activity.Viewer, error) {
	return activity.Viewer{ID: "u-admin", Admin: true}, nil
}

type harness struct {
	t    *testing.T
	hub  *events.Hub
	feed *activity.Feed
	h    http.Handler
	v    *apitest.Validator
}

func newHarness(t *testing.T, viewer activity.ViewerFunc) *harness {
	t.Helper()
	return newHarnessWith(t, viewer, events.Options{})
}

func newHarnessWith(t *testing.T, viewer activity.ViewerFunc, o events.Options) *harness {
	t.Helper()
	fake := clock.NewFake(start)
	o.Clock = fake
	hub := events.New(o)
	feed := activity.New(activity.Options{Store: storetest.New(t), Hub: hub, Clock: fake})
	cfg := config.Default()
	srv := server.New(server.Options{
		Config:       func() *config.Config { return cfg },
		Logger:       slog.New(slog.DiscardHandler),
		Clock:        fake,
		Registry:     prometheus.NewRegistry(),
		MountStreams: MountStreams(Options{Feed: feed, Viewer: viewer}),
	})
	return &harness{t: t, hub: hub, feed: feed, h: srv.Handler(), v: apitest.New(t)}
}

func (h *harness) record(e activity.Entry) activity.Entry {
	h.t.Helper()
	e, err := h.feed.Record(context.Background(), e)
	if err != nil {
		h.t.Fatal(err)
	}
	return e
}

// stream opens target on a real server and reads frames until it has n
// events, then closes the hub so the stream ends, checks the whole
// response against the spec, and returns the events' data by type.
func (h *harness) stream(target, last string, n int) (types []string, datas []string) {
	h.t.Helper()
	srv := httptest.NewServer(h.h)
	defer srv.Close()
	req, _ := http.NewRequest(http.MethodGet, srv.URL+target, nil)
	if last != "" {
		req.Header.Set("Last-Event-ID", last)
	}
	resp, err := srv.Client().Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	r := bufio.NewReader(resp.Body)
	var body strings.Builder
	typ := ""
	for len(types) < n {
		line, err := r.ReadString('\n')
		if err != nil {
			h.t.Fatalf("reading the stream after %q: %v", body.String(), err)
		}
		body.WriteString(line)
		switch {
		case strings.HasPrefix(line, "event: "):
			typ = strings.TrimSpace(strings.TrimPrefix(line, "event: "))
		case strings.HasPrefix(line, "data: ") && typ != "":
			types = append(types, typ)
			datas = append(datas, strings.TrimSpace(strings.TrimPrefix(line, "data: ")))
			typ = ""
		}
	}
	h.hub.Close()
	rest, _ := io.ReadAll(r)
	body.Write(rest)
	h.v.Check(h.t, req, resp.StatusCode, resp.Header, []byte(body.String()))
	return types, datas
}

func TestStreamsEntriesAsJSON(t *testing.T) {
	t.Parallel()
	h := newHarness(t, adminViewer)
	cursor := h.hub.Cursor()
	e := h.record(activity.Entry{Kind: activity.KindLifecycle, Action: "vm.running", OwnerID: "u1",
		ActorID: "u2", ActorName: "ana", TargetType: "vm", TargetID: "v1", TargetName: "brave-otter", Summary: "running"})
	h.record(activity.Entry{Kind: activity.KindJob, Action: "job.done", Summary: "passed"})
	types, datas := h.stream("/api/events?kind=lifecycle", cursor, 1)
	if types[0] != activity.EventType {
		t.Fatalf("types = %v", types)
	}
	h.v.CheckSchema(t, "ActivityEntry", []byte(datas[0]))
	var got gen.ActivityEntry
	if err := json.Unmarshal([]byte(datas[0]), &got); err != nil {
		t.Fatal(err)
	}
	if got.Id != e.ID || got.Summary != "running" || *got.Actor.Id != "u2" || *got.OwnerId != "u1" || *got.Target.Name != "brave-otter" {
		t.Errorf("entry = %+v", got)
	}
}

func TestStreamResets(t *testing.T) {
	t.Parallel()
	h := newHarness(t, adminViewer)
	types, datas := h.stream("/api/events", "OLD00000-5", 1)
	if types[0] != events.ResetEvent || datas[0] != "{}" {
		t.Errorf("first event = %s %s", types[0], datas[0])
	}
}

func TestStreamViewer(t *testing.T) {
	t.Parallel()
	h := newHarness(t, func(*http.Request) (activity.Viewer, error) { return activity.Viewer{ID: "u1"}, nil })
	cursor := h.hub.Cursor()
	h.record(activity.Entry{Kind: activity.KindJob, Action: "job.done", OwnerID: "u2", Summary: "theirs"})
	h.record(activity.Entry{Kind: activity.KindJob, Action: "job.done", OwnerID: "u1", Summary: "mine"})
	_, datas := h.stream("/api/events?who=all", cursor, 1)
	if !strings.Contains(datas[0], `"summary":"mine"`) {
		t.Errorf("a developer saw %s", datas[0])
	}
}

func TestStreamRefuses(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		viewer activity.ViewerFunc
		target string
		status int
	}{
		{"unauthenticated", func(*http.Request) (activity.Viewer, error) { return activity.Viewer{}, activity.ErrUnauthenticated }, "/api/events", http.StatusUnauthorized},
		{"viewer failed", func(*http.Request) (activity.Viewer, error) { return activity.Viewer{}, errors.New("db") }, "/api/events", http.StatusInternalServerError},
		{"no viewer hook", nil, "/api/events", http.StatusUnauthorized},
		{"bad who", adminViewer, "/api/events?who=them", http.StatusBadRequest},
		{"bad kind", adminViewer, "/api/events?kind=other", http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t, tc.viewer)
			r := h.v.Serve(t, h.h, httptest.NewRequest(http.MethodGet, tc.target, nil))
			if r.StatusCode != tc.status {
				t.Errorf("status = %d, want %d", r.StatusCode, tc.status)
			}
		})
	}
}

func TestStreamWhileShuttingDown(t *testing.T) {
	t.Parallel()
	h := newHarness(t, adminViewer)
	h.hub.Close()
	r := h.v.Serve(t, h.h, httptest.NewRequest(http.MethodGet, "/api/events", nil))
	var e gen.Error
	r.JSON(t, &e)
	if r.StatusCode != http.StatusServiceUnavailable || e.Error.Code != "unavailable" {
		t.Errorf("status = %d, %+v", r.StatusCode, e)
	}
}

func TestModelWithoutTarget(t *testing.T) {
	t.Parallel()
	m := Model(activity.Entry{ID: 1, Kind: activity.KindJob, Action: "a", ActorName: "system", Summary: "s"})
	if m.Target != nil || m.Actor.Id != nil || m.OwnerId != nil {
		t.Errorf("model = %+v", m)
	}
}

func TestStreamCapPerClient(t *testing.T) {
	t.Parallel()
	h := newHarnessWith(t, adminViewer, events.Options{MaxStreamsPerKey: 1})
	srv := httptest.NewServer(h.h)
	defer srv.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/api/events", nil)
	first, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = first.Body.Close() }()
	if first.StatusCode != http.StatusOK {
		t.Fatalf("first stream = %d", first.StatusCode)
	}
	// The same viewer gets no
	// second stream.
	req2, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+"/api/events", nil)
	second := h.v.Send(t, srv.Client(), req2)
	var e gen.Error
	second.JSON(t, &e)
	if second.StatusCode != http.StatusTooManyRequests || e.Error.Code != events.CodeTooManyStreams || second.Header.Get("Retry-After") == "" {
		t.Errorf("second stream = %d %+v", second.StatusCode, e)
	}
}

func TestPeerIP(t *testing.T) {
	t.Parallel()
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.RemoteAddr = "192.0.2.1:1234"
	if got := PeerIP(r); got != "192.0.2.1" {
		t.Errorf("PeerIP = %q", got)
	}
	r.RemoteAddr = "pipe"
	if got := PeerIP(r); got != "pipe" {
		t.Errorf("PeerIP without a port = %q", got)
	}
}

func TestHead(t *testing.T) {
	t.Parallel()
	h := newHarness(t, adminViewer)
	rec := httptest.NewRecorder()
	h.h.ServeHTTP(rec, httptest.NewRequest(http.MethodHead, "/api/events", nil))
	if rec.Code != http.StatusOK || rec.Body.Len() != 0 || h.hub.Subscribers() != 0 {
		t.Errorf("HEAD = %d %q, %d subscribers", rec.Code, rec.Body, h.hub.Subscribers())
	}
}

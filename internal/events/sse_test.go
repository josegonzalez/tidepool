package events

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// stream is a client reading an SSE response.
type stream struct {
	t    *testing.T
	resp *http.Response
	r    *bufio.Reader
}

// open starts a stream from srv with the given Last-Event-ID and query.
func open(t *testing.T, ctx context.Context, srv *httptest.Server, last, query string) *stream {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/"+query, nil)
	if err != nil {
		t.Fatal(err)
	}
	if last != "" {
		req.Header.Set("Last-Event-ID", last)
	}
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	return &stream{t: t, resp: resp, r: bufio.NewReader(resp.Body)}
}

// frame reads up to the next blank line and returns what came before it.
func (s *stream) frame() string {
	s.t.Helper()
	var b strings.Builder
	for {
		line, err := s.r.ReadString('\n')
		if err != nil {
			s.t.Fatalf("reading the stream after %q: %v", b.String(), err)
		}
		if line == "\n" {
			return b.String()
		}
		b.WriteString(line)
	}
}

// serve returns a test server streaming h's events with o, and a channel
// that gets a value each time a stream handler returns.
func serve(t *testing.T, h *Hub, o StreamOptions) (*httptest.Server, chan struct{}) {
	t.Helper()
	if o.Render == nil {
		o.Render = func(ev Event) ([]byte, error) { return []byte(fmt.Sprint(ev.Data)), nil }
	}
	ended := make(chan struct{}, 8)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() { ended <- struct{}{} }()
		h.Serve(w, r, o)
	}))
	t.Cleanup(srv.Close)
	return srv, ended
}

// waitEnded waits for a stream handler to return.
func waitEnded(t *testing.T, ended chan struct{}) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), guard)
	defer cancel()
	select {
	case <-ended:
	case <-ctx.Done():
		t.Fatal("the stream handler didn't return")
	}
}

func TestServeStreamsEvents(t *testing.T) {
	t.Parallel()
	h, _ := newHub(Options{})
	srv, _ := serve(t, h, StreamOptions{
		Filter: func(ev Event) bool { return ev.Type != "hidden" },
		Render: func(ev Event) ([]byte, error) {
			if ev.Data == "bad" {
				return nil, errors.New("no")
			}
			return []byte(fmt.Sprint(ev.Data)), nil
		},
	})
	s := open(t, t.Context(), srv, "", "")
	for name, want := range map[string]string{
		"Content-Type":      "text/event-stream",
		"Cache-Control":     "no-store",
		"X-Accel-Buffering": "no",
	} {
		if got := s.resp.Header.Get(name); got != want {
			t.Errorf("%s = %q", name, got)
		}
	}
	if got := s.frame(); got != "retry: 3000\n" {
		t.Errorf("first frame = %q", got)
	}
	if got := s.frame(); got != ": open\n" {
		t.Errorf("second frame = %q", got)
	}
	h.Publish("hidden", "x")
	h.Publish("note", "bad")
	ev := h.Publish("note", "line one\r\nline two\rthree")
	want := "id: " + ev.ID + "\nevent: note\ndata: line one\ndata: line two\ndata: three\n"
	if got := s.frame(); got != want {
		t.Errorf("event frame = %q, want %q", got, want)
	}
}

func TestServeResumes(t *testing.T) {
	t.Parallel()
	h, _ := newHub(Options{Window: 2})
	a := h.Publish("n", "a")
	h.Publish("n", "b")
	h.Publish("n", "c")
	srv, _ := serve(t, h, StreamOptions{})

	// The window keeps b and c, so resuming after a replays both.
	s := open(t, t.Context(), srv, a.ID, "")
	s.frame()
	s.frame()
	if got := s.frame(); !strings.Contains(got, "data: b\n") {
		t.Errorf("replay = %q", got)
	}
	if got := s.frame(); !strings.Contains(got, "data: c\n") {
		t.Errorf("replay = %q", got)
	}

	// The after parameter works the same when there is no header.
	s = open(t, t.Context(), srv, "", "?after="+h.Cursor())
	s.frame()
	if got := s.frame(); got != ": open\n" {
		t.Errorf("after the cursor = %q", got)
	}

	// A resume that can't be replayed starts with a reset at the cursor.
	s = open(t, t.Context(), srv, "OTHEREPO-1", "?after=ignored")
	s.frame()
	want := "id: " + h.Cursor() + "\nevent: reset\ndata: {}\n"
	if got := s.frame(); got != want {
		t.Errorf("reset frame = %q, want %q", got, want)
	}
}

func TestServeHeartbeats(t *testing.T) {
	t.Parallel()
	h, fc := newHub(Options{Heartbeat: 10 * 1e9})
	srv, _ := serve(t, h, StreamOptions{})
	s := open(t, t.Context(), srv, "", "")
	s.frame()
	s.frame()
	ctx, cancel := context.WithTimeout(t.Context(), guard)
	defer cancel()
	if err := fc.BlockUntil(ctx, 1); err != nil {
		t.Fatal(err)
	}
	fc.Advance(h.Heartbeat())
	if got := s.frame(); got != ": heartbeat\n" {
		t.Errorf("frame = %q", got)
	}
}

func TestServeEndsWhenTheHubCloses(t *testing.T) {
	t.Parallel()
	h, _ := newHub(Options{})
	srv, ended := serve(t, h, StreamOptions{})
	s := open(t, t.Context(), srv, "", "")
	s.frame()
	s.frame()
	h.Close()
	waitEnded(t, ended)
	if _, err := s.r.ReadString('\n'); err == nil {
		t.Error("the stream didn't end")
	}
}

func TestServeEndsWhenTheClientLeaves(t *testing.T) {
	t.Parallel()
	h, _ := newHub(Options{})
	srv, ended := serve(t, h, StreamOptions{})
	ctx, cancel := context.WithCancel(t.Context())
	s := open(t, ctx, srv, "", "")
	s.frame()
	s.frame()
	cancel()
	waitEnded(t, ended)
	if n := h.Subscribers(); n != 0 {
		t.Errorf("Subscribers = %d after the client left", n)
	}
}

func TestServeEndsWhenDropped(t *testing.T) {
	t.Parallel()
	h, _ := newHub(Options{Buffer: 1})
	w := &blockingWriter{header: http.Header{}, opened: make(chan struct{}), blocked: make(chan struct{}), release: make(chan struct{})}
	done := make(chan struct{})
	go func() {
		h.Serve(w, httptest.NewRequest(http.MethodGet, "/", nil), StreamOptions{Render: func(Event) ([]byte, error) { return []byte("x"), nil }})
		close(done)
	}()
	<-w.opened
	// The first event blocks the handler in Write; the next two fill and
	// overflow its buffer.
	h.Publish("n", 1)
	<-w.blocked
	h.Publish("n", 2)
	h.Publish("n", 3)
	close(w.release)
	ctx, cancel := context.WithTimeout(t.Context(), guard)
	defer cancel()
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("the dropped stream didn't end")
	}
}

// blockingWriter is a ResponseWriter without Flush. Its first Write (the
// opening frames) closes opened; its second closes blocked and waits for
// release.
type blockingWriter struct {
	header                   http.Header
	opened, blocked, release chan struct{}
	n                        int
}

func (w *blockingWriter) Header() http.Header { return w.header }
func (w *blockingWriter) WriteHeader(int)     {}
func (w *blockingWriter) Write(p []byte) (int, error) {
	w.n++
	switch w.n {
	case 1:
		close(w.opened)
	case 2:
		close(w.blocked)
		<-w.release
	}
	return len(p), nil
}

func TestServeStopsOnAWriteError(t *testing.T) {
	t.Parallel()
	h, _ := newHub(Options{})
	w := &failingWriter{header: http.Header{}, failAfter: 0}
	h.Serve(w, httptest.NewRequest(http.MethodGet, "/", nil), StreamOptions{})
	if h.Subscribers() != 0 {
		t.Error("the subscription outlived the stream")
	}

	// A write error after an event ends the stream too.
	w = &failingWriter{header: http.Header{}, failAfter: 1}
	done := make(chan struct{})
	go func() {
		h.Serve(w, httptest.NewRequest(http.MethodGet, "/", nil), StreamOptions{Render: func(Event) ([]byte, error) { return []byte("x"), nil }})
		close(done)
	}()
	ctx, cancel := context.WithTimeout(t.Context(), guard)
	defer cancel()
	for h.Subscribers() == 0 {
		select {
		case <-ctx.Done():
			t.Fatal("no subscriber")
		default:
		}
	}
	h.Publish("n", 1)
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("the stream didn't end")
	}
}

// failingWriter fails every Write after the first failAfter.
type failingWriter struct {
	header    http.Header
	failAfter int
	n         int
}

func (w *failingWriter) Header() http.Header { return w.header }
func (w *failingWriter) WriteHeader(int)     {}
func (w *failingWriter) Write(p []byte) (int, error) {
	w.n++
	if w.n > w.failAfter {
		return 0, errors.New("gone")
	}
	return len(p), nil
}

func TestServeWhenClosed(t *testing.T) {
	t.Parallel()
	h, _ := newHub(Options{})
	h.Close()
	rec := httptest.NewRecorder()
	h.Serve(rec, httptest.NewRequest(http.MethodGet, "/", nil), StreamOptions{})
	if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") != "3" {
		t.Errorf("status = %d, Retry-After %q", rec.Code, rec.Header().Get("Retry-After"))
	}
	rec = httptest.NewRecorder()
	var code string
	h.Serve(rec, httptest.NewRequest(http.MethodGet, "/", nil), StreamOptions{
		Error: func(w http.ResponseWriter, _ *http.Request, _ int, c, _ string) {
			code = c
			w.WriteHeader(http.StatusTeapot)
		},
	})
	if rec.Code != http.StatusTeapot || code != CodeUnavailable {
		t.Errorf("status = %d, code %q with Error", rec.Code, code)
	}
}

func TestServeHead(t *testing.T) {
	t.Parallel()
	h, _ := newHub(Options{})
	rec := httptest.NewRecorder()
	h.Serve(rec, httptest.NewRequest(http.MethodHead, "/", nil), StreamOptions{})
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "text/event-stream" || rec.Body.Len() != 0 {
		t.Errorf("HEAD = %d %v %q", rec.Code, rec.Header(), rec.Body)
	}
	if h.Subscribers() != 0 || h.Streams() != 0 {
		t.Error("HEAD left a subscription or a stream open")
	}
}

func TestServeCapsStreams(t *testing.T) {
	t.Parallel()
	h, _ := newHub(Options{MaxStreams: 3, MaxStreamsPerKey: 2})
	ended := make(chan struct{}, 8)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() { ended <- struct{}{} }()
		h.Serve(w, r, StreamOptions{Key: r.URL.Query().Get("key")})
	}))
	defer srv.Close()
	// open returns the status of a stream for key, and a function that
	// closes it.
	open := func(key string) (int, string, context.CancelFunc) {
		t.Helper()
		ctx, cancel := context.WithCancel(t.Context())
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/?key="+key, nil)
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusOK {
			_ = resp.Body.Close()
			waitEnded(t, ended)
		}
		return resp.StatusCode, resp.Header.Get("Retry-After"), func() { cancel(); _ = resp.Body.Close() }
	}
	_, _, closeA1 := open("a")
	defer closeA1()
	_, _, closeA2 := open("a")
	defer closeA2()
	if status, retry, _ := open("a"); status != http.StatusTooManyRequests || retry != "3" {
		t.Errorf("a third stream for a key = %d, Retry-After %q", status, retry)
	}
	_, _, closeB := open("b")
	defer closeB()
	if status, _, _ := open("c"); status != http.StatusServiceUnavailable {
		t.Errorf("a stream over the server's cap = %d", status)
	}
	if h.Streams() != 3 {
		t.Errorf("Streams = %d", h.Streams())
	}
	// Closing a stream frees its place.
	closeA1()
	waitEnded(t, ended)
	status, _, closeA3 := open("a")
	defer closeA3()
	if status != http.StatusOK {
		t.Errorf("a stream after one closed = %d", status)
	}
}

func TestServeEndsAtItsLifetime(t *testing.T) {
	t.Parallel()
	h, fc := newHub(Options{MaxLifetime: time.Hour})
	srv, ended := serve(t, h, StreamOptions{})
	s := open(t, t.Context(), srv, "", "")
	s.frame()
	s.frame()
	ctx, cancel := context.WithTimeout(t.Context(), guard)
	defer cancel()
	// The heartbeat ticker and the lifetime timer.
	if err := fc.BlockUntil(ctx, 2); err != nil {
		t.Fatal(err)
	}
	fc.Advance(time.Hour)
	waitEnded(t, ended)
}

func TestServeDropsAClientThatStopsReading(t *testing.T) {
	t.Parallel()
	// A heartbeat of 50ms gives writes 150ms of real time to finish.
	h, _ := newHub(Options{Heartbeat: 50 * time.Millisecond, Buffer: 100000})
	big := []byte(strings.Repeat("x", 64<<10))
	srv, ended := serve(t, h, StreamOptions{Render: func(Event) ([]byte, error) { return big, nil }})
	s := open(t, t.Context(), srv, "", "")
	s.frame()
	s.frame()
	// The client reads nothing more; the server's writes fill the
	// connection and then time out.
	for range 1000 {
		h.Publish("n", 1)
		select {
		case <-ended:
			return
		default:
		}
	}
	waitEnded(t, ended)
}

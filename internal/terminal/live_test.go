package terminal

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/josegonzalez/tidepool/internal/api/apitest"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/gateway"
)

const sessionID = "bbbbbbbbbbbbbbbbbbbbbbbbbb"

// fakeWatcher is a watcher whose events the test sends.
type fakeWatcher struct {
	events chan gateway.LiveEvent
	write  bool
	silent bool
	reason string
	mu     sync.Mutex
	in     strings.Builder
	closed chan struct{}
	once   sync.Once
	// wrote is signaled after each write, and writeErr, when set, is
	// each write's error.
	wrote    chan struct{}
	writeErr error
}

func newFakeWatcher(write bool) *fakeWatcher {
	return &fakeWatcher{events: make(chan gateway.LiveEvent, 8), write: write, closed: make(chan struct{}),
		wrote: make(chan struct{}, 8)}
}

func (f *fakeWatcher) Next(ctx context.Context) (gateway.LiveEvent, error) {
	select {
	case ev, ok := <-f.events:
		if !ok {
			return gateway.LiveEvent{}, io.EOF
		}
		return ev, nil
	case <-ctx.Done():
		return gateway.LiveEvent{}, ctx.Err()
	}
}

func (f *fakeWatcher) Write(p []byte) (int, error) {
	f.mu.Lock()
	f.in.Write(p)
	err := f.writeErr
	f.mu.Unlock()
	select {
	case f.wrote <- struct{}{}:
	default:
	}
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

func (f *fakeWatcher) Close()         { f.once.Do(func() { close(f.closed) }) }
func (f *fakeWatcher) Reason() string { return f.reason }
func (f *fakeWatcher) Writable() bool { return f.write }
func (f *fakeWatcher) Silent() bool   { return f.silent }
func (f *fakeWatcher) Info() gateway.LiveInfo {
	return gateway.LiveInfo{ID: sessionID, Username: "vera", Target: gateway.Target{Name: "brave-otter"}}
}

func (f *fakeWatcher) input() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.in.String()
}

// liveHarness is the live route with a fake Join.
type liveHarness struct {
	*harness
	mu      sync.Mutex
	reqs    []gateway.JoinRequest
	watcher *fakeWatcher
	err     error
	// wait, when set, holds Join until it is closed or the request's
	// context ends.
	wait chan struct{}
}

func newLiveHarness(t *testing.T, as auth.User, w *fakeWatcher) *liveHarness {
	t.Helper()
	l := &liveHarness{watcher: w}
	l.harness = newHarness(t, as, func(o *Options) {
		o.Join = func(ctx context.Context, r gateway.JoinRequest) (Watcher, error) {
			l.mu.Lock()
			l.reqs = append(l.reqs, r)
			wait, err := l.wait, l.err
			l.mu.Unlock()
			if r.Status != nil {
				r.Status("waiting for vera")
			}
			if wait != nil {
				select {
				case <-wait:
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
			if err != nil {
				return nil, err
			}
			return l.watcher, nil
		}
	})
	return l
}

func (l *liveHarness) liveURL(query string) string {
	return "ws" + strings.TrimPrefix(l.srv.URL, "http") + "/api/sessions/" + sessionID + "/live" + query
}

func (l *liveHarness) dialLive(query string) *websocket.Conn {
	l.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, _, err := websocket.Dial(ctx, l.liveURL(query), &websocket.DialOptions{HTTPClient: l.srv.Client(),
		HTTPHeader: http.Header{"Origin": {l.srv.URL}, "Sec-Fetch-Site": {"same-origin"}}})
	if err != nil {
		l.t.Fatal(err)
	}
	l.t.Cleanup(func() { _ = c.CloseNow() })
	return c
}

func expectText(t *testing.T, c *websocket.Conn, want string) {
	t.Helper()
	typ, got := read(t, c)
	if typ != websocket.MessageText || got != want {
		t.Fatalf("message %v %q, want %q", typ, got, want)
	}
}

func TestLiveViewOnly(t *testing.T) {
	t.Parallel()
	w := newFakeWatcher(false)
	l := newLiveHarness(t, ada, w)
	c := l.dialLive("")
	expectText(t, c, `{"type":"status","message":"waiting for vera"}`)
	expectText(t, c, `{"type":"joined","user":"vera","server":"brave-otter"}`)
	w.events <- gateway.LiveEvent{Cols: 80, Rows: 24}
	expectText(t, c, `{"type":"size","cols":80,"rows":24}`)
	w.events <- gateway.LiveEvent{Data: []byte("hello")}
	if typ, got := read(t, c); typ != websocket.MessageBinary || got != "hello" {
		t.Fatalf("output %v %q", typ, got)
	}
	// A view-only watcher's input goes nowhere.
	write(t, c, websocket.MessageBinary, "ignored")
	w.reason = "the session ended"
	close(w.events)
	expectText(t, c, `{"type":"end","reason":"the session ended"}`)
	if st := closedWith(t, c); st != websocket.StatusNormalClosure {
		t.Errorf("closed with %v", st)
	}
	select {
	case <-w.closed:
	case <-time.After(10 * time.Second):
		t.Fatal("the watcher wasn't closed")
	}
	if w.input() != "" {
		t.Errorf("view-only input %q", w.input())
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	r := l.reqs[0]
	if r.User.ID != ada.ID || r.SessionID != sessionID || r.Write || r.Via != "web" || r.ClientIP != "192.0.2.1" {
		t.Errorf("join request %+v", r)
	}
}

func TestLiveReadWrite(t *testing.T) {
	t.Parallel()
	w := newFakeWatcher(true)
	l := newLiveHarness(t, vera, w)
	c := l.dialLive("?mode=write")
	expectText(t, c, `{"type":"status","message":"waiting for vera"}`)
	expectText(t, c, `{"type":"joined","write":true,"user":"vera","server":"brave-otter"}`)
	write(t, c, websocket.MessageBinary, "typed")
	select {
	case <-w.wrote:
	case <-time.After(10 * time.Second):
		t.Fatal("the input didn't arrive")
	}
	if w.input() != "typed" {
		t.Errorf("input %q", w.input())
	}
	// A text message closes the WebSocket.
	write(t, c, websocket.MessageText, `{"type":"resize"}`)
	if st := closedWith(t, c); st != websocket.StatusUnsupportedData {
		t.Errorf("closed with %v", st)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.reqs[0].Write {
		t.Error("the join wasn't read-write")
	}
}

// Input the session refuses leaves the watch to the gateway, which ends
// it with its reason for the page to say.
func TestLiveRefusedInput(t *testing.T) {
	t.Parallel()
	w := newFakeWatcher(true)
	w.writeErr = io.ErrClosedPipe
	l := newLiveHarness(t, vera, w)
	c := l.dialLive("?mode=write")
	expectText(t, c, `{"type":"status","message":"waiting for vera"}`)
	expectText(t, c, `{"type":"joined","write":true,"user":"vera","server":"brave-otter"}`)
	write(t, c, websocket.MessageBinary, "typed")
	select {
	case <-w.wrote:
	case <-time.After(10 * time.Second):
		t.Fatal("the input didn't arrive")
	}
	w.reason = "the session's input closed"
	close(w.events)
	expectText(t, c, `{"type":"end","reason":"the session's input closed"}`)
}

func TestLiveTooMuchInput(t *testing.T) {
	t.Parallel()
	w := newFakeWatcher(true)
	l := newLiveHarness(t, vera, w)
	c := l.dialLive("?mode=write")
	expectText(t, c, `{"type":"status","message":"waiting for vera"}`)
	expectText(t, c, `{"type":"joined","write":true,"user":"vera","server":"brave-otter"}`)
	big := strings.Repeat("x", 60<<10)
	for range 80 {
		if err := c.Write(context.Background(), websocket.MessageBinary, []byte(big)); err != nil {
			break
		}
		select {
		case <-w.wrote:
		default:
		}
	}
	if st := closedWith(t, c); st != websocket.StatusPolicyViolation {
		t.Errorf("closed with %v", st)
	}
}

func TestLiveRefused(t *testing.T) {
	t.Parallel()
	l := newLiveHarness(t, vera, nil)
	l.err = &gateway.Refusal{Code: gateway.CodeJoinDeclined, Message: "vera declined your request to join"}
	c := l.dialLive("?mode=write")
	expectText(t, c, `{"type":"status","message":"waiting for vera"}`)
	expectText(t, c, `{"type":"end","reason":"vera declined your request to join"}`)
	if st := closedWith(t, c); st != websocket.StatusNormalClosure {
		t.Errorf("closed with %v", st)
	}
	l2 := newLiveHarness(t, vera, nil)
	l2.err = errors.New("boom")
	c2 := l2.dialLive("")
	expectText(t, c2, `{"type":"status","message":"waiting for vera"}`)
	expectText(t, c2, `{"type":"end","reason":"the gateway couldn't join the session; try again in a moment"}`)
}

func TestLiveLeavingWithdrawsTheRequest(t *testing.T) {
	t.Parallel()
	l := newLiveHarness(t, ada, newFakeWatcher(true))
	done := make(chan struct{})
	l.wait = done
	defer close(done)
	c := l.dialLive("?mode=write")
	expectText(t, c, `{"type":"status","message":"waiting for vera"}`)
	_ = c.Close(websocket.StatusNormalClosure, "")
	// Join sees its context end; nothing else to check than that the
	// handler returns, which the server's Close at cleanup waits for.
}

func TestLiveRefusesOtherOrigins(t *testing.T) {
	t.Parallel()
	l := newLiveHarness(t, vera, nil)
	req, _ := http.NewRequest(http.MethodGet, l.srv.URL+"/api/sessions/"+sessionID+"/live", nil)
	req.Header.Set("Origin", "https://evil.example")
	resp := apitest.New(t).Send(t, l.srv.Client(), req)
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(resp.Body), "cross_origin") {
		t.Errorf("cross-origin: %d %s", resp.StatusCode, resp.Body)
	}
}

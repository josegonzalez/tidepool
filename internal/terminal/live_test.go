package terminal

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/coder/websocket"

	"github.com/josegonzalez/tidepool/internal/api/apitest"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/clock"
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
	// sending, when set, gets each write's context before it is made, which
	// waits for hold.
	sending chan context.Context
	hold    chan struct{}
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

func (f *fakeWatcher) Send(ctx context.Context, p []byte) error {
	if f.sending != nil {
		f.sending <- ctx
		<-f.hold
	}
	f.mu.Lock()
	f.in.Write(p)
	err := f.writeErr
	f.mu.Unlock()
	select {
	case f.wrote <- struct{}{}:
	default:
	}
	return err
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

// await waits for ch, and hand for v to be taken from ch.
func await[T any](t *testing.T, what string, ch <-chan T) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(10 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
	panic("unreachable")
}

func hand[T any](t *testing.T, what string, ch chan<- T, v T) {
	t.Helper()
	select {
	case ch <- v:
	case <-time.After(10 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
}

// heldWatcher is a fakeWatcher that takes a message each time hold gets one.
func heldWatcher(t *testing.T) *fakeWatcher {
	w := newFakeWatcher(true)
	w.sending, w.hold = make(chan context.Context, 8), make(chan struct{})
	t.Cleanup(func() { close(w.hold) })
	return w
}

// typedLive is relayLiveInput for a joiner whose session takes one message
// each time take is called, and whose input has room for three keys.
type typedLive struct {
	t      *testing.T
	w      *fakeWatcher
	clock  *clock.Fake
	msgs   chan browserMessage
	alive  func()
	leave  func()
	ended  chan struct{}
	gaveUp bool
	// closed is why the browser was closed.
	closed []string
}

// newTypedLive returns a typedLive, in a synctest bubble.
func newTypedLive(t *testing.T) *typedLive {
	t.Helper()
	l := &typedLive{t: t, w: heldWatcher(t), clock: clock.NewFake(start), msgs: make(chan browserMessage, 1), alive: func() {},
		ended: make(chan struct{})}
	ctx, cancel := context.WithCancel(t.Context())
	l.leave = cancel
	t.Cleanup(cancel)
	go func() {
		defer close(l.ended)
		relayLiveInput(ctx, l, l.w, l.msgs, Options{InputRate: 1e9, InputBurst: 3 * (1 + messageCost), Clock: l.clock},
			func(context.Context) { l.alive() }, func() { l.gaveUp = true; cancel() })
	}()
	return l
}

func (l *typedLive) Close(_ websocket.StatusCode, reason string) error {
	l.closed = append(l.closed, reason)
	return nil
}

func (l *typedLive) typed(s string) {
	l.t.Helper()
	// The rate gives the room of what was typed before back at once.
	l.clock.Advance(time.Millisecond)
	hand(l.t, "the browser to be read", l.msgs, browserMessage{websocket.MessageBinary, []byte(s)})
	synctest.Wait()
}

// take has the session take the message that it was given.
func (l *typedLive) take() {
	l.t.Helper()
	hand(l.t, "the session to be given a message", l.w.hold, struct{}{})
	synctest.Wait()
}

// holdRelay has the relay stop once it took the next message, until the
// function it returns is called, so that it learns at once of what happens
// meanwhile.
func (l *typedLive) holdRelay() (release func()) {
	held := make(chan struct{})
	release = sync.OnceFunc(func() { close(held) })
	l.t.Cleanup(release)
	l.alive = func() { <-held }
	return release
}

// Input waits in order while the session takes none, and the browser is read
// all the while.
func TestLiveInputWaits(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newTypedLive(t)
		for _, s := range []string{"a", "b", "c"} {
			l.typed(s)
		}
		if n := len(l.w.sending); n != 1 {
			t.Errorf("%d messages are given to the session at once", n)
		}
		for range 3 {
			l.take()
		}
		if got := l.w.input(); got != "abc" {
			t.Errorf("the session got %q", got)
		}
		l.leave()
		await(t, "the relay to end", l.ended)
	})
}

// Nothing more is given to the session once the browser left, also when the
// session takes what it has at the same moment. The one it has is told.
func TestLiveLeavingWhileInputWaits(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newTypedLive(t)
		l.typed("a")
		l.typed("b")
		has := await(t, "the session to be given a message", l.w.sending)
		release := l.holdRelay()
		l.typed("c")
		l.take()
		l.leave()
		release()
		await(t, "the relay to end", l.ended)
		synctest.Wait()
		if has.Err() == nil {
			t.Error("the message that the session has isn't told")
		}
		if n := len(l.w.sending); n != 0 || l.w.input() != "a" {
			t.Errorf("%d more are given to the session, which got %q", n, l.w.input())
		}
		if !l.gaveUp {
			t.Error("the watch isn't ended")
		}
	})
}

// A send that completed before the next message is taken comes first: it makes
// room for that message, and when it failed, the session says why it ends,
// not the browser's message.
func TestLiveACompletedSendComesFirst(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		err  error
		want string
	}{"it makes room": {nil, "abcd"}, "it failed": {io.ErrClosedPipe, "a"}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			// The relay picks one of the two at random.
			for range 32 {
				synctest.Test(t, func(t *testing.T) {
					l := newTypedLive(t)
					l.w.writeErr = c.err
					l.typed("a")
					l.typed("b")
					release := l.holdRelay()
					l.typed("c")
					l.take()
					l.typed("d")
					release()
					synctest.Wait()
					if len(l.closed) != 0 {
						t.Fatalf("the browser is closed for %q", l.closed)
					}
					if c.err == nil {
						for range 3 {
							l.take()
						}
						l.leave()
					}
					await(t, "the relay to end", l.ended)
					if got := l.w.input(); got != c.want {
						t.Errorf("the session got %q, want %q", got, c.want)
					}
					if l.gaveUp != (c.err == nil) {
						t.Errorf("the watch is ended: %v", l.gaveUp)
					}
				})
			}
		})
	}
}

// A browser that left isn't closed for what it sent last.
func TestLiveLeavingComesFirst(t *testing.T) {
	t.Parallel()
	// The relay picks one of the two at random.
	for range 32 {
		synctest.Test(t, func(t *testing.T) {
			l := newTypedLive(t)
			l.typed("a")
			l.typed("b")
			release := l.holdRelay()
			l.typed("c")
			l.typed("one too many")
			l.leave()
			release()
			await(t, "the relay to end", l.ended)
			if len(l.closed) != 0 {
				t.Fatalf("the browser is closed for %q", l.closed)
			}
		})
	}
}

// A browser that sends more than may wait, or what it may not, is closed, and
// what waits is given up before it is told. What the session has counts until
// it was taken.
func TestLiveTooMuchWaitingInput(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		typ  websocket.MessageType
		want websocket.StatusCode
	}{"one key too many": {websocket.MessageBinary, websocket.StatusPolicyViolation},
		"a text message": {websocket.MessageText, websocket.StatusUnsupportedData}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := heldWatcher(t)
			l := &liveHarness{}
			took := make(chan struct{}, 8)
			l.harness = newHarness(t, vera, func(o *Options) {
				o.InputRate, o.InputBurst = 1e9, 3*(1+messageCost)
				o.Join = func(context.Context, gateway.JoinRequest) (Watcher, error) { return w, nil }
				o.KeepAlive = func(*auth.Principal) func(context.Context) {
					return func(context.Context) { took <- struct{}{} }
				}
			})
			ws := l.dialLive("?mode=write")
			expectText(t, ws, `{"type":"joined","write":true,"user":"vera","server":"brave-otter"}`)
			var has context.Context
			for i := range 4 {
				if i == 3 {
					// The session takes the first, and gets the second.
					await(t, "the session to be given the first", w.sending)
					hand(t, "the session to take the first", w.hold, struct{}{})
					has = await(t, "the session to be given the second", w.sending)
				}
				write(t, ws, websocket.MessageBinary, "k")
				await(t, "a key that has room to be taken", took)
				// The rate gives its room back at once.
				l.clock.Advance(time.Millisecond)
			}
			write(t, ws, c.typ, "k")
			if st := closedWith(t, ws); st != c.want {
				t.Errorf("closed with %v, want %v", st, c.want)
			}
			if has.Err() == nil {
				t.Error("what waits isn't given up")
			}
		})
	}
}

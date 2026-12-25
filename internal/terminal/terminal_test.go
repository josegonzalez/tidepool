package terminal

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/api/apitest"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/gateway"
	"github.com/josegonzalez/tidepool/internal/vms"
)

var start = time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

const serverID = "aaaaaaaaaaaaaaaaaaaaaaaaaa"

// fakeSession is a terminal session whose output the test writes.
type fakeSession struct {
	out    *io.PipeReader
	outW   *io.PipeWriter
	mu     sync.Mutex
	in     strings.Builder
	sizes  [][2]int
	status int
	exited bool
	closed chan struct{}
	once   sync.Once
	// changed is signaled after each write and resize.
	changed chan struct{}
}

func newFakeSession() *fakeSession {
	r, w := io.Pipe()
	return &fakeSession{out: r, outW: w, closed: make(chan struct{}), changed: make(chan struct{}, 1)}
}

func (f *fakeSession) signal() {
	select {
	case f.changed <- struct{}{}:
	default:
	}
}

// waitFor waits until cond holds, checking after each write and resize.
func (f *fakeSession) waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	timeout := time.After(10 * time.Second)
	for !cond() {
		select {
		case <-f.changed:
		case <-timeout:
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

func (f *fakeSession) Read(p []byte) (int, error) { return f.out.Read(p) }

func (f *fakeSession) Write(p []byte) (int, error) {
	f.mu.Lock()
	f.in.Write(p)
	f.mu.Unlock()
	f.signal()
	return len(p), nil
}

func (f *fakeSession) Resize(cols, rows int) error {
	f.mu.Lock()
	f.sizes = append(f.sizes, [2]int{cols, rows})
	f.mu.Unlock()
	f.signal()
	return nil
}

func (f *fakeSession) Exit() (int, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.status, f.exited
}

func (f *fakeSession) Close() error {
	f.once.Do(func() { close(f.closed) })
	_ = f.out.Close()
	return nil
}

// exit ends the session with the status, or none when ok is false.
func (f *fakeSession) exit(status int, ok bool) {
	f.mu.Lock()
	f.status, f.exited = status, ok
	f.mu.Unlock()
	_ = f.outW.Close()
}

func (f *fakeSession) input() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.in.String()
}

func (f *fakeSession) resized() [][2]int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([][2]int(nil), f.sizes...)
}

func (f *fakeSession) waitClosed(t *testing.T) {
	t.Helper()
	select {
	case <-f.closed:
	case <-time.After(10 * time.Second):
		t.Fatal("the session wasn't closed")
	}
}

// harness is the terminal's route behind a fake sign-in.
type harness struct {
	t       *testing.T
	srv     *httptest.Server
	clock   *clock.Fake
	sess    *fakeSession
	openErr error
	getErr  error
	vm      vms.VM
	mu      sync.Mutex
	reqs    []gateway.WebRequest
}

var (
	vera = auth.User{ID: "u-vera", Username: "vera", Role: auth.RoleDeveloper}
	ada  = auth.User{ID: "u-ada", Username: "ada", Role: auth.RoleAdmin}
)

func newHarness(t *testing.T, as auth.User, mods ...func(*Options)) *harness {
	t.Helper()
	h := &harness{t: t, clock: clock.NewFake(start), sess: newFakeSession(),
		vm: vms.VM{ID: serverID, OwnerID: vera.ID, Name: "brave-otter", State: vms.StateRunning}}
	o := Options{
		Servers: func(_ context.Context, id string) (vms.VM, error) {
			if h.getErr != nil {
				return vms.VM{}, h.getErr
			}
			if id != h.vm.ID {
				return vms.VM{}, vms.ErrNotFound
			}
			return h.vm, nil
		},
		Open: func(_ context.Context, r gateway.WebRequest) (Session, error) {
			h.mu.Lock()
			h.reqs = append(h.reqs, r)
			h.mu.Unlock()
			if h.openErr != nil {
				return nil, h.openErr
			}
			return h.sess, nil
		},
		ClientIP: func(*http.Request) string { return "192.0.2.1" },
		Clock:    h.clock,
	}
	for _, m := range mods {
		m(&o)
	}
	r := chi.NewRouter()
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Request-Id", "test")
			p := &auth.Principal{User: as, Role: as.Role, Method: auth.MethodSession}
			next.ServeHTTP(w, r.WithContext(auth.WithPrincipal(r.Context(), p)))
		})
	})
	Mount(o)(r)
	h.srv = httptest.NewServer(r)
	t.Cleanup(h.srv.Close)
	return h
}

func (h *harness) url(id, query string) string {
	return "ws" + strings.TrimPrefix(h.srv.URL, "http") + "/api/vms/" + id + "/terminal" + query
}

// dial opens the WebSocket from the page's origin.
func (h *harness) dial(query string) *websocket.Conn {
	h.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, _, err := websocket.Dial(ctx, h.url(serverID, query), &websocket.DialOptions{HTTPClient: h.srv.Client(),
		HTTPHeader: http.Header{"Origin": {h.srv.URL}, "Sec-Fetch-Site": {"same-origin"}}})
	if err != nil {
		h.t.Fatal(err)
	}
	h.t.Cleanup(func() { _ = c.CloseNow() })
	return c
}

// get makes a plain request to the route with headers.
func (h *harness) get(id string, headers map[string]string) (int, string) {
	h.t.Helper()
	req, _ := http.NewRequest(http.MethodGet, h.srv.URL+"/api/vms/"+id+"/terminal", nil)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if headers["Origin"] != "" && headers["Sec-Fetch-Site"] == "same-origin" && id == serverID && h.getErr == nil {
		// A request that isn't a WebSocket's past the checks: 426, which
		// the spec leaves out as the browser's own concern.
		resp, err := h.srv.Client().Do(req)
		if err != nil {
			h.t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		if resp.StatusCode == http.StatusUpgradeRequired {
			return resp.StatusCode, string(b)
		}
		apitest.New(h.t).Check(h.t, req, resp.StatusCode, resp.Header, b)
		return resp.StatusCode, string(b)
	}
	resp := apitest.New(h.t).Send(h.t, h.srv.Client(), req)
	return resp.StatusCode, string(resp.Body)
}

func read(t *testing.T, c *websocket.Conn) (websocket.MessageType, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	typ, b, err := c.Read(ctx)
	if err != nil {
		t.Fatalf("reading: %v", err)
	}
	return typ, string(b)
}

func write(t *testing.T, c *websocket.Conn, typ websocket.MessageType, s string) {
	t.Helper()
	if err := c.Write(context.Background(), typ, []byte(s)); err != nil {
		t.Fatal(err)
	}
}

// closedWith reads until the WebSocket closes and returns its status.
func closedWith(t *testing.T, c *websocket.Conn) websocket.StatusCode {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for {
		if _, _, err := c.Read(ctx); err != nil {
			return websocket.CloseStatus(err)
		}
	}
}

func TestTerminalRelaysTheSession(t *testing.T) {
	t.Parallel()
	h := newHarness(t, vera)
	c := h.dial("?cols=9999&rows=40&host=true")
	write(t, c, websocket.MessageBinary, "ls\r")
	write(t, c, websocket.MessageText, `{"type":"resize","cols":0,"rows":50}`)
	h.sess.waitFor(t, "the input", func() bool { return h.sess.input() == "ls\r" })
	h.sess.waitFor(t, "the resize", func() bool { return len(h.sess.resized()) == 1 })
	if got := h.sess.resized()[0]; got != [2]int{1, 50} {
		t.Errorf("resized %v", got)
	}
	go func() { _, _ = h.sess.outW.Write([]byte("file\r\n")) }()
	if typ, s := read(t, c); typ != websocket.MessageBinary || s != "file\r\n" {
		t.Errorf("read %v %q", typ, s)
	}
	h.sess.exit(0, true)
	if typ, s := read(t, c); typ != websocket.MessageText || s != `{"type":"exit","status":0}` {
		t.Errorf("read %v %q", typ, s)
	}
	if st := closedWith(t, c); st != websocket.StatusNormalClosure {
		t.Errorf("closed with %v", st)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.reqs) != 1 || !reflect.DeepEqual(h.reqs[0], gateway.WebRequest{User: vera, ClientIP: "192.0.2.1", Server: serverID, Cols: MaxSize, Rows: 40,
		Host: true}) {
		t.Errorf("opened %+v", h.reqs)
	}
}

func TestTerminalEndsWithoutAStatus(t *testing.T) {
	t.Parallel()
	h := newHarness(t, vera)
	c := h.dial("")
	h.sess.exit(0, false)
	if _, s := read(t, c); s != `{"type":"exit"}` {
		t.Errorf("read %q", s)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.reqs[0].Cols != 80 || h.reqs[0].Rows != 24 {
		t.Errorf("default size %+v", h.reqs[0])
	}
}

func TestTerminalBrowserLeaving(t *testing.T) {
	t.Parallel()
	h := newHarness(t, vera)
	c := h.dial("")
	_ = c.Close(websocket.StatusNormalClosure, "bye")
	h.sess.waitClosed(t)
}

func TestTerminalRefusals(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		err  error
		want string
	}{
		"refusal": {&gateway.Refusal{Code: gateway.CodeTooMany, Message: "too many"}, "tidepool: too many\r\n"},
		"error":   {errors.New("boom"), "tidepool: the gateway couldn't open the terminal; try again in a moment\r\n"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t, vera)
			h.openErr = c.err
			ws := h.dial("")
			if _, s := read(t, ws); s != c.want {
				t.Errorf("read %q", s)
			}
			if _, s := read(t, ws); s != `{"type":"exit","status":1}` {
				t.Errorf("read %q", s)
			}
		})
	}
}

func TestTerminalAccess(t *testing.T) {
	t.Parallel()
	same := func(h *harness) map[string]string {
		return map[string]string{"Origin": h.srv.URL, "Sec-Fetch-Site": "same-origin"}
	}
	for name, c := range map[string]struct {
		as      auth.User
		id      string
		getErr  error
		headers func(h *harness) map[string]string
		status  int
		code    string
	}{
		"missing":      {as: vera, id: "bbbbbbbbbbbbbbbbbbbbbbbbbb", headers: same, status: 404, code: "not_found"},
		"not theirs":   {as: auth.User{ID: "u-ivan", Username: "ivan", Role: auth.RoleDeveloper}, id: serverID, headers: same, status: 404, code: "not_found"},
		"admin":        {as: ada, id: serverID, headers: same, status: 403, code: "forbidden"},
		"lookup fails": {as: vera, id: serverID, getErr: errors.New("db down"), headers: same, status: 500, code: "internal_error"},
		"cross site": {as: vera, id: serverID, headers: func(h *harness) map[string]string {
			return map[string]string{"Origin": h.srv.URL, "Sec-Fetch-Site": "cross-site"}
		}, status: 403, code: "cross_origin"},
		"no origin":    {as: vera, id: serverID, headers: func(*harness) map[string]string { return nil }, status: 403, code: "cross_origin"},
		"other origin": {as: vera, id: serverID, headers: func(*harness) map[string]string { return map[string]string{"Origin": "https://evil.example"} }, status: 403, code: "cross_origin"},
		"bad origin":   {as: vera, id: serverID, headers: func(*harness) map[string]string { return map[string]string{"Origin": "::"} }, status: 403, code: "cross_origin"},
		"not a socket": {as: vera, id: serverID, headers: same, status: 426},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t, c.as)
			h.getErr = c.getErr
			status, body := h.get(c.id, c.headers(h))
			if status != c.status || (c.code != "" && !strings.Contains(body, `"code":"`+c.code+`"`)) {
				t.Errorf("got %d %s", status, body)
			}
		})
	}
}

func TestTerminalUnknownMessage(t *testing.T) {
	t.Parallel()
	h := newHarness(t, vera)
	c := h.dial("")
	write(t, c, websocket.MessageText, `{"type":"paste"}`)
	if st := closedWith(t, c); st != websocket.StatusUnsupportedData {
		t.Errorf("closed with %v", st)
	}
	h.sess.waitClosed(t)
}

// Input is limited by bytes, each message counting messageCost more.
func TestTerminalInputLimit(t *testing.T) {
	t.Parallel()
	h := newHarness(t, vera, func(o *Options) { o.InputRate, o.InputBurst = 100, 2*(1+messageCost)+20 })
	c := h.dial("")
	write(t, c, websocket.MessageBinary, "a")
	write(t, c, websocket.MessageBinary, "b")
	h.sess.waitFor(t, "the input", func() bool { return h.sess.input() == "ab" })
	// A second refills 100 bytes: one more message.
	h.clock.Advance(time.Second)
	write(t, c, websocket.MessageBinary, "c")
	h.sess.waitFor(t, "the input", func() bool { return h.sess.input() == "abc" })
	write(t, c, websocket.MessageBinary, "d")
	if st := closedWith(t, c); st != websocket.StatusPolicyViolation {
		t.Errorf("closed with %v", st)
	}
	h.sess.waitClosed(t)
	if h.sess.input() != "abc" {
		t.Errorf("input %q", h.sess.input())
	}
}

// The defaults take a fast mouse's reports for a long while, and a
// paste of a few megabytes, without closing the terminal.
func TestTerminalInputDefaults(t *testing.T) {
	t.Parallel()
	l := newLimiter(DefaultInputRate, DefaultInputBurst, clock.NewFake(start))
	report := float64(len("\x1b[<35;120;40M") + messageCost)
	for range 144 * 60 {
		if !l.allow(report) {
			t.Fatal("a minute of mouse motion at 144Hz broke the limit")
		}
	}
	l = newLimiter(DefaultInputRate, DefaultInputBurst, clock.NewFake(start))
	for range (3 << 20) / (32 << 10) {
		if !l.allow(32<<10 + messageCost) {
			t.Fatal("a 3MiB paste broke the limit")
		}
	}
}

// Control messages are limited by count.
func TestTerminalControlLimit(t *testing.T) {
	t.Parallel()
	h := newHarness(t, vera, func(o *Options) { o.Rate, o.Burst = 1, 2 })
	c := h.dial("")
	resize := `{"type":"resize","cols":80,"rows":24}`
	write(t, c, websocket.MessageText, resize)
	write(t, c, websocket.MessageText, resize)
	h.sess.waitFor(t, "the resizes", func() bool { return len(h.sess.resized()) == 2 })
	write(t, c, websocket.MessageText, resize)
	if st := closedWith(t, c); st != websocket.StatusPolicyViolation {
		t.Errorf("closed with %v", st)
	}
	h.sess.waitClosed(t)
}

// Input keeps the browser's session alive.
func TestTerminalKeepAlive(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	var who []string
	calls := 0
	h := newHarness(t, vera, func(o *Options) {
		o.KeepAlive = func(p *auth.Principal) func(context.Context) {
			mu.Lock()
			who = append(who, p.User.ID)
			mu.Unlock()
			return func(context.Context) {
				mu.Lock()
				calls++
				mu.Unlock()
			}
		}
	})
	c := h.dial("")
	write(t, c, websocket.MessageText, `{"type":"resize","cols":80,"rows":24}`)
	write(t, c, websocket.MessageBinary, "a")
	write(t, c, websocket.MessageBinary, "b")
	h.sess.waitFor(t, "the input", func() bool { return h.sess.input() == "ab" })
	mu.Lock()
	defer mu.Unlock()
	if len(who) != 1 || who[0] != vera.ID || calls != 2 {
		t.Errorf("kept alive for %v, %d times", who, calls)
	}
}

func TestTerminalMessageSize(t *testing.T) {
	t.Parallel()
	h := newHarness(t, vera, func(o *Options) { o.MaxMessage = 8 })
	c := h.dial("")
	write(t, c, websocket.MessageBinary, strings.Repeat("x", 16))
	if st := closedWith(t, c); st != websocket.StatusMessageTooBig {
		t.Errorf("closed with %v", st)
	}
	h.sess.waitClosed(t)
}

func TestTerminalPings(t *testing.T) {
	t.Parallel()
	pings := make(chan error, 4)
	h := newHarness(t, vera, func(o *Options) { o.PingEvery = time.Minute; o.pinged = func(err error) { pings <- err } })
	c := h.dial("")
	// A browser that reads answers the ping and keeps its terminal.
	go func() { _, _, _ = c.Read(context.Background()) }()
	// The ping ticker is the handler's only timer; advance once it runs.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := h.clock.BlockUntil(ctx, 1); err != nil {
		t.Fatal("no ping ticker")
	}
	h.clock.Advance(time.Minute)
	select {
	case err := <-pings:
		if err != nil {
			t.Errorf("ping = %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no ping")
	}
	select {
	case <-h.sess.closed:
		t.Fatal("a browser that answered pings was closed")
	default:
	}
}

func TestTerminalPingUnanswered(t *testing.T) {
	t.Parallel()
	pings := make(chan error, 4)
	h := newHarness(t, vera, func(o *Options) { o.PingEvery = time.Minute; o.pinged = func(err error) { pings <- err } })
	_ = h.dial("")
	// The browser reads nothing, so it never answers: the ping's timer
	// ends the ping, and the terminal.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := h.clock.BlockUntil(ctx, 1); err != nil {
		t.Fatal("no ping ticker")
	}
	h.clock.Advance(time.Minute)
	if err := h.clock.BlockUntil(ctx, 2); err != nil {
		t.Fatal("no ping timer")
	}
	h.clock.Advance(time.Minute)
	var err error
	select {
	case err = <-pings:
	case <-ctx.Done():
		t.Fatal("no ping")
	}
	if err == nil {
		t.Fatal("an unanswered ping succeeded")
	}
	h.sess.waitClosed(t)
}

func TestBound(t *testing.T) {
	t.Parallel()
	for in, want := range map[int]int{-5: 1, 0: 1, 1: 1, 80: 80, MaxSize: MaxSize, MaxSize + 1: MaxSize} {
		if got := bound(in); got != want {
			t.Errorf("bound(%d) = %d", in, got)
		}
	}
	b, _ := json.Marshal(exitMessage{Type: "exit"})
	if string(b) != `{"type":"exit"}` {
		t.Errorf("exit message %s", b)
	}
}

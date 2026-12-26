package previews

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/http/httputil"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/store/storetest"
	"github.com/josegonzalez/tidepool/internal/templates"
	"github.com/josegonzalez/tidepool/internal/tunnel"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// bare is a Service with a store and no servers.
func bare(t *testing.T, o Options) (*Service, *config.Config) {
	t.Helper()
	cfg, err := config.LoadWith("", func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatal(err)
	}
	cfg.Users.Preview.Domain = "Preview.Example.com."
	o.Store, o.Config = storetest.New(t), func() *config.Config { return cfg }
	if o.Servers == nil {
		o.Servers = func(context.Context, string) (vms.VM, error) { return vms.VM{}, vms.ErrNotFound }
	}
	o.Versions = func(context.Context, string, int) (templates.Version, error) {
		return templates.Version{}, templates.ErrNotFound
	}
	return New(o), cfg
}

func TestDialContext(t *testing.T) {
	t.Parallel()
	var dialed []string
	s, _ := bare(t, Options{Dial: func(_ context.Context, vmID string, port int, _ bool) (net.Conn, error) {
		a, b := net.Pipe()
		t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
		dialed = append(dialed, vmID+":"+strconv.Itoa(port))
		return a, nil
	}})
	x := s.proxy
	// The requests in flight are what is bounded, not the connections:
	// a connection just freed and one being made can pass each other,
	// so a server at its limit dials past it without being refused.
	for range MaxConns + 8 {
		if _, err := x.dialContext(t.Context(), "tcp", "vm1:3000"); err != nil {
			t.Fatal(err)
		}
	}
	if len(dialed) != MaxConns+8 || dialed[0] != "vm1:3000" {
		t.Errorf("dialed %v", dialed)
	}
	for _, addr := range []string{"vm1", "vm1:http"} {
		if _, err := x.dialContext(t.Context(), "tcp", addr); err == nil {
			t.Errorf("dialing %q worked", addr)
		}
	}

	rec := httptest.NewRecorder()
	x.upstreamError(rec, httptest.NewRequest(http.MethodGet, "/", nil), errBusy)
	if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") != "1" {
		t.Errorf("a busy server = %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	x.upstreamError(rec, httptest.NewRequest(http.MethodGet, "/", nil), dialError(tunnel.ErrTooManyStreams))
	if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") != "1" ||
		!strings.Contains(rec.Body.String(), "too many connections open; try again") {
		t.Errorf("a crowded tunnel = %d, %q", rec.Code, rec.Body.String())
	}

	// Without a dialer every server is offline.
	none, _ := bare(t, Options{})
	if _, err := none.proxy.dialContext(t.Context(), "tcp", "vm1:3000"); !errors.Is(err, ErrOffline) {
		t.Errorf("without a dialer = %v", err)
	}
}

// TestWaitForAStream: a preview waits for a stream of a crowded tunnel, with
// the idle connections closed, for as long as the request may still wait.
func TestWaitForAStream(t *testing.T) {
	t.Parallel()
	fake := clock.NewFake(time.Unix(1_800_000_000, 0))
	freed, public := make(chan struct{}), make(chan bool, 8)
	a, b := net.Pipe()
	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
	s, _ := bare(t, Options{Clock: fake, Dial: func(_ context.Context, _ string, _ int, p bool) (net.Conn, error) {
		public <- p
		select {
		case <-freed:
			return a, nil
		default:
			return nil, dialError(&tunnel.CrowdedError{Freed: freed})
		}
	}})
	dial := func(ctx context.Context) chan error {
		got := make(chan error, 1)
		go func() {
			_, err := s.proxy.dialContext(ctx, "tcp", "vm1:3000")
			got <- err
		}()
		return got
	}
	// A request that waited for its place before has less time left.
	pd := &proxied{until: fake.Now().Add(slotWait / 4), conn: t.Context()}
	pd.rt.p.Effective = AccessPublic
	got := dial(context.WithValue(t.Context(), routeKey{}, pd))
	if err := fake.BlockUntilDue(t.Context(), slotWait/4); err != nil {
		t.Fatal(err)
	}
	fake.Advance(slotWait / 4)
	if err := <-got; !errors.Is(err, errCrowded) || !<-public {
		t.Errorf("a request that waited too long = %v", err)
	}
	// Neither does it wait for one that ended, or has another connection.
	ctx, cancel := context.WithCancel(t.Context())
	got = dial(ctx)
	if err := fake.BlockUntilDue(t.Context(), slotWait); err != nil {
		t.Fatal(err)
	}
	cancel()
	if err := <-got; !errors.Is(err, errCrowded) {
		t.Errorf("a request that ended = %v", err)
	}
	pd = &proxied{until: fake.Now().Add(slotWait)}
	tr := httptrace.ContextClientTrace(pd.trace(t.Context()))
	tr.GetConn("vm1:3000")
	got = dial(context.WithValue(t.Context(), routeKey{}, pd))
	if err := fake.BlockUntilDue(t.Context(), slotWait); err != nil {
		t.Fatal(err)
	}
	tr.GotConn(httptrace.GotConnInfo{})
	if err := <-got; !errors.Is(err, errCrowded) {
		t.Errorf("a request that took another connection = %v", err)
	}
	got = dial(t.Context())
	if err := fake.BlockUntilDue(t.Context(), slotWait); err != nil {
		t.Fatal(err)
	}
	for len(public) > 0 {
		<-public
	}
	fake.Advance(burstWait)
	<-public
	close(freed)
	if err := <-got; err != nil {
		t.Errorf("a request that waited = %v", err)
	}
	if n := fake.Waiters(); n != 0 {
		t.Errorf("%d timers are left", n)
	}
}

func TestSignedValues(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_800_000_000, 0)
	c := claims{Preview: "p", User: "u", Expires: now.Add(time.Minute).Unix()}
	v := sign([]byte("k"), kindCookie, c)
	if got, ok := verify([]byte("k"), kindCookie, v, now); !ok || got != c {
		t.Fatalf("verify = %+v, %v", got, ok)
	}
	body, sig, _ := strings.Cut(v, ".")
	for name, bad := range map[string]func() (claims, bool){
		"another key":  func() (claims, bool) { return verify([]byte("x"), kindCookie, v, now) },
		"no key":       func() (claims, bool) { return verify(nil, kindCookie, sign(nil, kindCookie, c), now) },
		"another kind": func() (claims, bool) { return verify([]byte("k"), kindTicket, v, now) },
		"expired":      func() (claims, bool) { return verify([]byte("k"), kindCookie, v, now.Add(time.Minute)) },
		"tampered":     func() (claims, bool) { return verify([]byte("k"), kindCookie, body+"x."+sig, now) },
		"not base64": func() (claims, bool) {
			return verify([]byte("k"), kindCookie, "!."+mac([]byte("k"), kindCookie, "!"), now)
		},
		"not JSON": func() (claims, bool) {
			return verify([]byte("k"), kindCookie, "eA."+mac([]byte("k"), kindCookie, "eA"), now)
		},
	} {
		if _, ok := bad(); ok {
			t.Errorf("%s verified", name)
		}
	}
	// Without a key the proxy signs nothing that verifies.
	s, _ := bare(t, Options{})
	if s.proxy.signingKey() != nil {
		t.Error("a key without Options.Key")
	}
}

func TestSafePath(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{"/a?b=1": "/a?b=1", "": "/", "a": "/", "//evil.example": "/", "/\\evil": "/",
		"/a\nb": "/", "https://evil.example/": "/", "/%zz": "/"} {
		if got := safePath(in); got != want {
			t.Errorf("safePath(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestLimiter(t *testing.T) {
	t.Parallel()
	var l limiter
	now := time.Unix(1_800_000_000, 0)
	lim := config.RateLimit{RPS: 2, Burst: 3}
	for i := range 3 {
		if ok, _ := l.allow("p", lim, now); !ok {
			t.Fatalf("request %d of the burst was refused", i)
		}
	}
	if ok, wait := l.allow("p", lim, now); ok || wait != 500*time.Millisecond {
		t.Errorf("past the burst = %v, wait %s", ok, wait)
	}
	if ok, _ := l.allow("q", lim, now); !ok {
		t.Error("another preview shares the bucket")
	}
	now = now.Add(time.Hour)
	// A lower limit takes a full bucket down to its burst.
	if ok, _ := l.allow("p", config.RateLimit{RPS: 1, Burst: 1}, now); !ok {
		t.Error("a refilled bucket refused")
	}
	if ok, _ := l.allow("p", config.RateLimit{RPS: 1, Burst: 1}, now); ok {
		t.Error("the new burst wasn't applied")
	}
	l.forget("p")
	if ok, _ := l.allow("p", config.RateLimit{}, now); !ok {
		t.Error("a forgotten bucket refused")
	}
}

func TestRoutesAndFailures(t *testing.T) {
	t.Parallel()
	fake := clock.NewFake(time.Unix(1_800_000_000, 0))
	boom := errors.New("boom")
	var serverErr error
	s, cfg := bare(t, Options{Clock: fake, Secure: func(*http.Request) bool { return true },
		HTTPS: func(*http.Request) bool { return true },
		Servers: func(_ context.Context, id string) (vms.VM, error) {
			return vms.VM{ID: id, Name: "otter", State: vms.StateRunning}, serverErr
		}})
	if s.Domain() != "preview.example.com" || !s.Claims(httptest.NewRequest(http.MethodGet, "http://A.Preview.Example.COM:8080/", nil)) ||
		s.Claims(httptest.NewRequest(http.MethodGet, "http://notpreview.example.com/", nil)) {
		t.Fatal("the domain isn't matched as a host name")
	}
	if _, err := s.st.DB().Exec(`INSERT INTO previews (id, vm_id, port, subdomain, access, created_by, created_at)
		VALUES ('p1', 'vm1', 3000, 'demo', 'private', 'u', '2026-12-24 00:00:00')`); err != nil {
		t.Fatal(err)
	}
	get := func(path string, headers ...string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, "https://demo.preview.example.com"+path, nil)
		for i := 0; i+1 < len(headers); i += 2 {
			r.Header.Set(headers[i], headers[i+1])
		}
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, r)
		return rec
	}

	// Secure requests get the __Host- cookie, and only that name is
	// read. A sign-in through the auth proxy, which has no session,
	// gets a shorter one.
	s.proxy.key = func() []byte { return []byte("k") }
	ticket := s.Ticket(Preview{ID: "p1", Subdomain: "demo"}, Grant{UserID: "u"}, "/")
	rec := get(ticket[strings.Index(ticket, ReservedPath):])
	ck := rec.Result().Cookies()
	if rec.Code != http.StatusSeeOther || len(ck) != 1 || ck[0].Name != CookieSecure || !ck[0].Secure || ck[0].MaxAge != int(ProxyCookieTTL.Seconds()) {
		t.Fatalf("the ticket = %d, cookies %v", rec.Code, ck)
	}
	// With no way to check a grant, no cookie opens a private preview.
	if rec := get("/", "Cookie", ck[0].Name+"="+ck[0].Value); rec.Code != http.StatusUnauthorized {
		t.Errorf("a cookie without Sessions = %d", rec.Code)
	}

	// A server that can't be read is a failure, not a missing preview,
	// and isn't remembered.
	fake.Advance(routeTTL)
	serverErr = boom
	if rec := get("/"); rec.Code != http.StatusInternalServerError {
		t.Errorf("a failed read = %d", rec.Code)
	}
	if _, _, err := s.Get(t.Context(), "p1"); !errors.Is(err, boom) {
		t.Errorf("Get = %v", err)
	}
	serverErr = vms.ErrNotFound
	if rec := get("/"); rec.Code != http.StatusNotFound {
		t.Errorf("a preview without its server = %d", rec.Code)
	}
	if _, _, err := s.Get(t.Context(), "p1"); !errors.Is(err, ErrNotFound) {
		t.Errorf("Get = %v", err)
	}
	if err := s.Remove(t.Context(), "p1"); !errors.Is(err, ErrNotFound) {
		t.Errorf("Remove = %v", err)
	}

	// The remembered hosts are bounded.
	for i := range maxRoutes + 1 {
		if _, err := s.route(t.Context(), "h"+strconv.Itoa(i)); !errors.Is(err, ErrNotFound) {
			t.Fatal(err)
		}
	}
	if n := len(s.routes); n > maxRoutes || n == 0 {
		t.Errorf("%d hosts are remembered", n)
	}

	// The proxy says https upstream when the client's connection was.
	out := httptest.NewRequest(http.MethodGet, "http://x/", nil)
	in := out.WithContext(context.WithValue(out.Context(), routeKey{}, &proxied{rt: route{v: vms.VM{ID: "vm1"}, p: Preview{Port: 3000}}}))
	in.RemoteAddr = "192.0.2.7:1234"
	pr := &httputil.ProxyRequest{In: in, Out: out.Clone(out.Context())}
	s.proxy.rewrite(pr)
	if pr.Out.URL.Host != "vm1:3000" || pr.Out.Header.Get("X-Forwarded-For") != "192.0.2.7" || pr.Out.Header.Get("X-Forwarded-Proto") != "https" {
		t.Errorf("rewrite = %s %v", pr.Out.URL, pr.Out.Header)
	}

	// A closed store fails reads and writes.
	_ = s.st.Close()
	cfg.Users.Preview.Domain = "preview.example.com"
	if _, err := s.List(t.Context(), vms.VM{ID: "vm1"}); err == nil {
		t.Error("List on a closed store")
	}
	if _, err := s.readRoute(t.Context(), "demo"); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("readRoute on a closed store = %v", err)
	}
}

func TestSlots(t *testing.T) {
	t.Parallel()
	fake := clock.NewFake(time.Unix(1_800_000_000, 0))
	s, _ := bare(t, Options{Clock: fake})
	x := s.proxy
	ctx := t.Context()
	// Public previews have MaxPublicConns of a server's places, and
	// private ones the rest too.
	for i := range MaxPublicConns {
		if !x.acquire(ctx, "vm1", true) {
			t.Fatalf("public request %d got no place", i)
		}
	}
	for i := range MaxConns - MaxPublicConns {
		if !x.acquire(ctx, "vm1", false) {
			t.Fatalf("private request %d got no place", i)
		}
	}
	if !x.acquire(ctx, "vm2", true) {
		t.Fatal("another server shares the places")
	}
	x.release("vm2", true)

	// A request past them waits slotWait for one, and gives up when it
	// ends first.
	wait := func(public bool, ctx context.Context) chan bool {
		got := make(chan bool, 1)
		n := fake.Waiters()
		go func() { got <- x.acquire(ctx, "vm1", public) }()
		if err := fake.BlockUntil(t.Context(), n+1); err != nil {
			t.Fatal(err)
		}
		return got
	}
	got := wait(false, ctx)
	fake.Advance(slotWait)
	if <-got {
		t.Fatal("a request past the places got one")
	}
	gone, cancel := context.WithCancel(ctx)
	got = wait(true, gone)
	cancel()
	if <-got {
		t.Fatal("an ended request got a place")
	}
	// A private request's place doesn't make room for a public one; a
	// public one's does.
	got = wait(true, ctx)
	x.release("vm1", false)
	select {
	case ok := <-got:
		t.Fatalf("a public request took a private place: %v", ok)
	default:
	}
	x.release("vm1", true)
	if !<-got {
		t.Fatal("a waiting request didn't get the place that came free")
	}
	// Those that wait get places in the order they came.
	first, second := wait(true, ctx), wait(true, ctx)
	x.release("vm1", true)
	if !<-first {
		t.Fatal("the first got no place")
	}
	select {
	case ok := <-second:
		t.Fatalf("the second got a place too: %v", ok)
	default:
	}
	x.release("vm1", true)
	if !<-second {
		t.Fatal("the second got no place")
	}
	for range MaxPublicConns {
		x.release("vm1", true)
	}
	for range MaxConns - MaxPublicConns - 1 {
		x.release("vm1", false)
	}
	if len(x.load) != 0 || fake.Waiters() != 0 {
		t.Errorf("load = %v, %d timers left", x.load, fake.Waiters())
	}
}

type oneViewer struct {
	live, admin bool
	err         error
}

func (v oneViewer) PreviewViewer(_ context.Context, g Grant) (Viewer, bool, error) {
	return Viewer{UserID: g.UserID, Admin: v.admin}, v.live, v.err
}

func (oneViewer) TrackPreview(ctx context.Context, _ Grant) (context.Context, func()) {
	return ctx, func() {}
}

func TestHolds(t *testing.T) {
	t.Parallel()
	s, _ := bare(t, Options{})
	x := s.proxy
	owner := vms.VM{ID: "vm1", OwnerID: "u1"}
	private := &route{p: Preview{ID: "p1", Effective: AccessPrivate}, v: owner}
	public := &route{p: Preview{ID: "p1", Effective: AccessPublic}, v: owner}
	mine, theirs := &Grant{UserID: "u1"}, &Grant{UserID: "u2"}
	for name, c := range map[string]struct {
		st       stream
		rt       *route
		sessions Sessions
		want     bool
	}{
		"the preview is gone":               {stream{preview: "p1"}, nil, oneViewer{live: true}, false},
		"the host is another preview's now": {stream{preview: "p0"}, public, oneViewer{live: true}, false},
		"a public preview":                  {stream{preview: "p1"}, public, nil, true},
		"a public preview made private":     {stream{preview: "p1"}, private, oneViewer{live: true}, false},
		"no way to check":                   {stream{preview: "p1", grant: mine}, private, nil, false},
		"the owner":                         {stream{preview: "p1", grant: mine}, private, oneViewer{live: true}, true},
		"a signed-out owner":                {stream{preview: "p1", grant: mine}, private, oneViewer{}, false},
		"someone who lost access":           {stream{preview: "p1", grant: theirs}, private, oneViewer{live: true}, false},
		"an admin":                          {stream{preview: "p1", grant: theirs}, private, oneViewer{live: true, admin: true}, true},
		"the auth proxy's admin":            {stream{preview: "p1", grant: &Grant{UserID: "u2", GroupAdmin: true}}, private, oneViewer{live: true}, true},
		"a failed check keeps the request":  {stream{preview: "p1", grant: theirs}, private, oneViewer{err: errors.New("boom")}, true},
	} {
		x.sessions = c.sessions
		if got := x.holds(t.Context(), c.st, c.rt); got != c.want {
			t.Errorf("%s: holds = %v", name, got)
		}
	}
}

func TestRouteReadDuringAChange(t *testing.T) {
	t.Parallel()
	var s *Service
	change := true
	s, _ = bare(t, Options{Servers: func(_ context.Context, id string) (vms.VM, error) {
		// The preview changes while its route is being read.
		if change {
			s.changed("p1", "demo")
		}
		return vms.VM{ID: id, State: vms.StateRunning}, nil
	}})
	if _, err := s.st.DB().Exec(`INSERT INTO previews (id, vm_id, port, subdomain, access, created_by, created_at)
		VALUES ('p1', 'vm1', 3000, 'demo', 'private', 'u', '2026-12-24 00:00:00')`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.route(t.Context(), "demo"); err != nil {
		t.Fatal(err)
	}
	if len(s.routes) != 0 {
		t.Error("a route read before a change was remembered after it")
	}
	change = false
	if _, err := s.route(t.Context(), "demo"); err != nil || len(s.routes) != 1 {
		t.Errorf("a route read with no change wasn't remembered: %v", err)
	}
}

func TestStripCookie(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		`a=1; tidepool_preview=x; b="q u"; c=1=2`:                  `a=1; b="q u"; c=1=2`,
		`tidepool_preview=x; a=1;b=2 ;  __Host-tidepool_preview=y`: `a=1;b=2 `,
		`__Host-tidepool_preview=y`:                                ``,
		`tidepool_preview_2=kept; flag`:                            `tidepool_preview_2=kept; flag`,
	} {
		h := http.Header{"Cookie": {in}}
		stripCookie(h)
		if got := h.Get("Cookie"); got != want || (want == "" && len(h.Values("Cookie")) != 0) {
			t.Errorf("stripCookie(%q) = %q, want %q", in, got, want)
		}
	}
	stripCookie(http.Header{})
}

func TestTunnelDialer(t *testing.T) {
	t.Parallel()
	dial := TunnelDialer(tunnel.NewTunnelHub(tunnel.RegistryOptions{}))
	if c, err := dial(t.Context(), "vm1", 3000, false); !errors.Is(err, ErrOffline) || c != nil {
		t.Errorf("a server without a tunnel = %v, %v", c, err)
	}
	refused := dialError(fmt.Errorf("%w: connection refused", tunnel.ErrRefused))
	if !errors.Is(refused, ErrRefused) || !strings.Contains(refused.Error(), "connection refused") {
		t.Errorf("a refused dial = %v", refused)
	}
	for _, full := range []error{tunnel.ErrTooManyStreams, &tunnel.RefusedError{Full: true}} {
		if err := dialError(full); !errors.Is(err, errCrowded) {
			t.Errorf("a full tunnel = %v", err)
		}
	}
	boom := errors.New("boom")
	if dialError(boom) != boom || dialError(nil) != nil {
		t.Error("other errors aren't passed on")
	}
}

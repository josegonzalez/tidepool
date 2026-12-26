package previews_test

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/previews"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/templates"
	"github.com/josegonzalez/tidepool/internal/tunnel"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

const domain = "preview.example.com"

// fakeSessions answers the proxy's questions about grants.
type fakeSessions struct {
	mu      sync.Mutex
	dead    map[string]bool
	admin   map[string]bool
	err     error
	cancels []context.CancelFunc
}

func (f *fakeSessions) PreviewViewer(_ context.Context, g previews.Grant) (previews.Viewer, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return previews.Viewer{UserID: g.UserID, Admin: f.admin[g.UserID]}, !f.dead[g.Session], f.err
}

func (f *fakeSessions) TrackPreview(ctx context.Context, _ previews.Grant) (context.Context, func()) {
	ctx, cancel := context.WithCancel(ctx)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cancels = append(f.cancels, cancel)
	return ctx, cancel
}

func (f *fakeSessions) set(fn func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn()
}

// env is a previews Service on vmstest's servers, served through the
// control server's router as the preview domain's site, in front of an
// app that stands in for a server's port.
type env struct {
	*vmstest.Env
	t        *testing.T
	svc      *previews.Service
	site     *httptest.Server
	sessions *fakeSessions

	// appPort is the port the app listens on.
	appPort int

	mu      sync.Mutex
	seen    []*http.Request
	dialed  []string
	dialErr error
	traffic int
	app     http.Handler
	// serving counts the site's requests whose handlers haven't returned,
	// and served tells of each that has.
	serving int
	served  *sync.Cond
	// hub, when set, is where servers' ports are dialed: through their
	// agents' tunnels, in place of the app's address.
	hub *tunnel.Hub
	// shared are the users servers are shared with, as "user/server",
	// and sharedErr fails the read (sharing_test.go). afterShared,
	// when set, runs once, after the next read and before its answer.
	shared      map[string]bool
	sharedErr   error
	afterShared func()
}

func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{Env: vmstest.New(t, nil), t: t, sessions: &fakeSessions{dead: map[string]bool{}, admin: map[string]bool{vmstest.Ada: true}}}
	e.served = sync.NewCond(&e.mu)
	e.Config.Users.Preview.Domain = domain
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.mu.Lock()
		e.seen = append(e.seen, r.Clone(context.Background()))
		h := e.app
		e.mu.Unlock()
		if h != nil {
			h.ServeHTTP(w, r)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: previews.CookiePlain, Value: "forged"})
		http.SetCookie(w, &http.Cookie{Name: "app", Value: "1"})
		_, _ = io.WriteString(w, "app:"+r.URL.Path)
	}))
	t.Cleanup(app.Close)
	e.appPort = app.Listener.Addr().(*net.TCPAddr).Port
	cfg := func() *config.Config { return e.Config }
	e.svc = previews.New(previews.Options{Store: e.Store, Recorder: e.Recorder, Feed: e.Feed, Servers: e.Service.Get,
		Versions: e.Templates.Version, Config: cfg, Clock: e.Clock, Left: server.ClientLeft, Sessions: e.sessions, Key: func() []byte { return []byte("key") },
		Traffic: func(string) { e.mu.Lock(); e.traffic++; e.mu.Unlock() },
		Shared: func(_ context.Context, userID, vmID string) (bool, error) {
			e.mu.Lock()
			ok, err, then := e.shared[userID+"/"+vmID], e.sharedErr, e.afterShared
			e.afterShared = nil
			e.mu.Unlock()
			if then != nil {
				then()
			}
			return ok, err
		},
		Dial: func(ctx context.Context, vmID string, port int, public bool) (net.Conn, error) {
			e.mu.Lock()
			e.dialed = append(e.dialed, fmt.Sprintf("%s:%d", vmID, port))
			err, hub := e.dialErr, e.hub
			e.mu.Unlock()
			if err != nil {
				return nil, err
			}
			if hub != nil {
				return previews.TunnelDialer(hub)(ctx, vmID, port, public)
			}
			var d net.Dialer
			return d.DialContext(ctx, "tcp", app.Listener.Addr().String())
		}})
	refuse := func(http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "the UI", http.StatusTeapot) })
	}
	srv := server.New(server.Options{Config: cfg, Logger: slog.New(slog.DiscardHandler), Clock: e.Clock, Registry: prometheus.NewRegistry(),
		Middleware: []func(http.Handler) http.Handler{refuse},
		Hosts:      []server.Host{{Label: "preview", Match: e.svc.Claims, Handler: e.svc.Handler()}}})
	site := srv.Handler()
	e.site = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.mu.Lock()
		e.serving++
		e.mu.Unlock()
		defer func() {
			e.mu.Lock()
			e.serving--
			e.mu.Unlock()
			e.served.Broadcast()
		}()
		site.ServeHTTP(w, r)
	}))
	e.site.Config.ConnContext = server.ConnContext
	e.site.Start()
	t.Cleanup(e.site.Close)
	return e
}

// running makes a running server for bob.
func (e *env) running(name string) vms.VM {
	e.t.Helper()
	v, job, err := e.Service.Create(e.Ctx, vms.Creator{UserID: vmstest.Bob, Username: "bob",
		Perms: permissions.Permissions{Templates: []string{permissions.Any}}}, vms.CreateRequest{Name: name})
	if err != nil {
		e.t.Fatal(err)
	}
	e.RunOK(job)
	if err := e.Bootstrap(v.ID); err != nil {
		e.t.Fatal(err)
	}
	if v, err = e.Service.Get(e.t.Context(), v.ID); err != nil {
		e.t.Fatal(err)
	}
	return v
}

func (e *env) add(v vms.VM, req previews.AddRequest) previews.Preview {
	e.t.Helper()
	req.By = vmstest.Bob
	p, err := e.svc.Add(e.Ctx, v, req)
	if err != nil {
		e.t.Fatal(err)
	}
	return p
}

// do sends a request to the site for the host, without following
// redirects.
func (e *env) do(method, host, path string, headers ...string) (*http.Response, string) {
	e.t.Helper()
	req, err := http.NewRequestWithContext(e.t.Context(), method, e.site.URL+path, nil)
	if err != nil {
		e.t.Fatal(err)
	}
	req.Host = host
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Add(headers[i], headers[i+1])
	}
	// The site's own connections: any test's httptest.Server closes the
	// idle ones of http.DefaultTransport as it closes, which can fail a
	// request being answered (#248).
	client := *e.site.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	return resp, string(body)
}

// open sends a request and returns its response as it comes, for the
// caller to read and close.
func (e *env) open(ctx context.Context, method, host, path string, body io.Reader, headers ...string) *http.Response {
	e.t.Helper()
	req, err := http.NewRequestWithContext(ctx, method, e.site.URL+path, body)
	if err != nil {
		e.t.Fatal(err)
	}
	req.Host = host
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Add(headers[i], headers[i+1])
	}
	resp, err := (&http.Client{Transport: &http.Transport{}}).Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}

// serve makes h the app.
func (e *env) serve(h http.HandlerFunc) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.app = h
}

func (e *env) last() *http.Request {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.seen) == 0 {
		e.t.Fatal("the app saw no request")
	}
	return e.seen[len(e.seen)-1]
}

func (e *env) actions(table string) []string {
	e.t.Helper()
	rows, err := e.Store.ReadDB().Query(`SELECT action FROM ` + table + ` WHERE action LIKE 'preview.%' ORDER BY id`)
	if err != nil {
		e.t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var a string
		if err := rows.Scan(&a); err != nil {
			e.t.Fatal(err)
		}
		out = append(out, a)
	}
	return out
}

func host(p previews.Preview) string { return p.Subdomain + "." + domain }

func TestDefaultSubdomain(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		port           int
		name, username string
		want           string
		ok             bool
	}{
		{3000, "brave-otter", "jose", "3000-brave-otter-jose", true},
		{80, "a", "Jo.Se@Example_com", "80-a-jo-se-example-com", true},
		{80, "a", "+++", "80-a", true},
		{65535, strings.Repeat("a", 32), strings.Repeat("b", 30), "", false},
	} {
		got, ok := previews.DefaultSubdomain(c.port, c.name, c.username)
		if ok != c.ok || (ok && got != c.want) {
			t.Errorf("DefaultSubdomain(%d, %q, %q) = %q, %v; want %q, %v", c.port, c.name, c.username, got, ok, c.want, c.ok)
		}
	}
}

func TestAddUpdateRemove(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.running("brave-otter")
	p := e.add(v, previews.AddRequest{Port: 3000})
	if p.Subdomain != "3000-brave-otter-bob" || p.Custom || p.Access != previews.AccessPrivate || p.Effective != previews.AccessPrivate ||
		p.URL != "https://3000-brave-otter-bob.preview.example.com" || p.Protocol != previews.ProtocolHTTP {
		t.Fatalf("added %+v", p)
	}
	custom := e.add(v, previews.AddRequest{Port: 8080, Subdomain: "demo", Access: previews.AccessPublic})
	if !custom.Custom || custom.Effective != previews.AccessPublic || custom.URL != "https://demo.preview.example.com" {
		t.Fatalf("custom %+v", custom)
	}
	list, err := e.svc.List(e.Ctx, v)
	if err != nil || len(list) != 2 || list[0].Port != 3000 || list[1].ID != custom.ID {
		t.Fatalf("list = %+v, %v", list, err)
	}

	for _, c := range []struct {
		req  previews.AddRequest
		want error
	}{
		{previews.AddRequest{Port: 3000, Subdomain: "other"}, previews.ErrPortTaken},
		{previews.AddRequest{Port: 9000, Subdomain: "demo"}, previews.ErrSubdomainTaken},
		{previews.AddRequest{Port: 0}, &previews.InvalidError{}},
		{previews.AddRequest{Port: 70000}, &previews.InvalidError{}},
		{previews.AddRequest{Port: 9000, Subdomain: "Demo"}, &previews.InvalidError{}},
		{previews.AddRequest{Port: 9000, Subdomain: "-demo"}, &previews.InvalidError{}},
		{previews.AddRequest{Port: 9000, Subdomain: "3000-brave-otter-ada"}, &previews.InvalidError{}},
		{previews.AddRequest{Port: 9000, Access: "shared"}, &previews.InvalidError{}},
	} {
		_, err := e.svc.Add(e.Ctx, v, c.req)
		if ie := (&previews.InvalidError{}); errors.As(c.want, &ie) {
			if !errors.As(err, &ie) || ie.Error() == "" {
				t.Errorf("Add(%+v) = %v, want an InvalidError", c.req, err)
			}
		} else if !errors.Is(err, c.want) {
			t.Errorf("Add(%+v) = %v, want %v", c.req, err, c.want)
		}
	}
	// A username a DNS label can't hold whole needs a subdomain.
	long := v
	long.OwnerName = strings.Repeat("b", 60)
	if _, err := e.svc.Add(e.Ctx, long, previews.AddRequest{Port: 9000}); err == nil || !strings.Contains(err.Error(), "subdomain") {
		t.Errorf("a default over 63 characters = %v", err)
	}

	public, def := previews.AccessPublic, ""
	p, err = e.svc.Update(e.Ctx, p.ID, previews.Change{Access: &public})
	if err != nil || p.Access != previews.AccessPublic || p.Subdomain != "3000-brave-otter-bob" {
		t.Fatalf("made public: %+v, %v", p, err)
	}
	name := "docs"
	if p, err = e.svc.Update(e.Ctx, p.ID, previews.Change{Subdomain: &name}); err != nil || !p.Custom || p.Subdomain != "docs" {
		t.Fatalf("renamed: %+v, %v", p, err)
	}
	taken := "demo"
	if _, err := e.svc.Update(e.Ctx, p.ID, previews.Change{Subdomain: &taken}); !errors.Is(err, previews.ErrSubdomainTaken) {
		t.Errorf("a taken subdomain = %v", err)
	}
	bad := "9-lives"
	if _, err := e.svc.Update(e.Ctx, p.ID, previews.Change{Subdomain: &bad}); err == nil {
		t.Error("a default-like subdomain was taken")
	}
	if _, err := e.svc.Update(e.Ctx, p.ID, previews.Change{Access: &bad}); err == nil {
		t.Error("a bad access was taken")
	}
	if p, err = e.svc.Update(e.Ctx, p.ID, previews.Change{Subdomain: &def}); err != nil || p.Custom || p.Subdomain != "3000-brave-otter-bob" {
		t.Fatalf("back to the default: %+v, %v", p, err)
	}
	if _, err := e.svc.Update(e.Ctx, "nope", previews.Change{}); !errors.Is(err, previews.ErrNotFound) {
		t.Errorf("updating an unknown preview = %v", err)
	}
	if got, gv, err := e.svc.Get(e.Ctx, p.ID); err != nil || got.ID != p.ID || gv.ID != v.ID {
		t.Errorf("Get = %+v, %+v, %v", got, gv, err)
	}

	if err := e.svc.Remove(e.Ctx, custom.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Remove(e.Ctx, custom.ID); !errors.Is(err, previews.ErrNotFound) {
		t.Errorf("removing twice = %v", err)
	}
	// Opening a private preview is audited once in ten minutes.
	for range 3 {
		if err := e.svc.Authorized(e.Ctx, p, v); err != nil {
			t.Fatal(err)
		}
	}
	e.Clock.Advance(10 * time.Minute)
	if err := e.svc.Authorized(e.Ctx, p, v); err != nil {
		t.Fatal(err)
	}
	want := []string{"preview.add", "preview.add", "preview.update", "preview.update", "preview.update", "preview.remove"}
	if got := e.actions("activity_events"); !slices.Equal(got, want) {
		t.Errorf("feed = %v", got)
	}
	if got := e.actions("audit_events"); !slices.Equal(got, append(want, "preview.authorize", "preview.authorize")) {
		t.Errorf("audit = %v", got)
	}
}

func TestLimitsAndStates(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.running("brave-otter")
	for i := range previews.MaxPerServer {
		e.add(v, previews.AddRequest{Port: 3000 + i})
	}
	if _, err := e.svc.Add(e.Ctx, v, previews.AddRequest{Port: 9999}); !errors.Is(err, previews.ErrTooMany) {
		t.Errorf("one past the cap = %v", err)
	}
	p, err := e.svc.List(e.Ctx, v)
	if err != nil {
		t.Fatal(err)
	}

	// A terminated server takes no changes, its previews answer 404, and
	// its subdomains are free for the next server of the name.
	_, job, err := e.Service.Terminate(e.Ctx, v.ID)
	if err != nil {
		t.Fatal(err)
	}
	gone, _ := e.Service.Get(e.Ctx, v.ID)
	if _, err := e.svc.Add(e.Ctx, gone, previews.AddRequest{Port: 1}); !errors.Is(err, previews.ErrState) {
		t.Errorf("adding to a terminating server = %v", err)
	}
	if _, err := e.svc.Update(e.Ctx, p[0].ID, previews.Change{}); !errors.Is(err, previews.ErrState) {
		t.Errorf("updating a terminating server's preview = %v", err)
	}
	e.RunOK(job)
	if resp, _ := e.do(http.MethodGet, host(p[0]), "/"); resp.StatusCode != http.StatusNotFound {
		t.Errorf("a terminated server's preview = %d", resp.StatusCode)
	}
	next := e.running("brave-otter")
	if again := e.add(next, previews.AddRequest{Port: 3000}); again.Subdomain != p[0].Subdomain {
		t.Errorf("the next server's preview = %+v", again)
	}
	if left, _ := e.svc.List(e.Ctx, v); len(left) != 0 {
		t.Errorf("the terminated server kept %d previews", len(left))
	}

	// Without a preview domain there are no previews.
	e.Config.Users.Preview.Domain = ""
	if _, err := e.svc.Add(e.Ctx, next, previews.AddRequest{Port: 1}); !errors.Is(err, previews.ErrDisabled) {
		t.Errorf("adding without a domain = %v", err)
	}
	if _, err := e.svc.Update(e.Ctx, "x", previews.Change{}); !errors.Is(err, previews.ErrDisabled) {
		t.Errorf("updating without a domain = %v", err)
	}
	if e.svc.URL("x") != "" || e.svc.Claims(httptest.NewRequest(http.MethodGet, "http://x."+domain+"/", nil)) {
		t.Error("previews are served without a domain")
	}
}

func TestTemplatePolicy(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	tpl := e.CreateTemplate("locked", `{"provider": "fake", "image": "i", "size": "small", "regions": ["local"],
		"previews": {"access": "private", "rate_limit": {"rps": 1, "burst": 2}}}`)
	v, job, err := e.Service.Create(e.Ctx, vms.Creator{UserID: vmstest.Bob, Username: "bob",
		Perms: permissions.Permissions{Templates: []string{permissions.Any}}}, vms.CreateRequest{Name: "vault", Template: tpl.ID})
	if err != nil {
		t.Fatal(err)
	}
	e.RunOK(job)
	if err := e.Bootstrap(v.ID); err != nil {
		t.Fatal(err)
	}
	v, _ = e.Service.Get(e.Ctx, v.ID)
	pol, err := e.svc.PolicyOf(e.Ctx, v)
	if err != nil || pol.Forced != previews.AccessPrivate || !pol.LimitPrivate || pol.Limit != (config.RateLimit{RPS: 1, Burst: 2}) {
		t.Fatalf("policy = %+v, %v", pol, err)
	}
	if _, err := e.svc.Add(e.Ctx, v, previews.AddRequest{Port: 1, Access: previews.AccessPublic}); !errors.Is(err, previews.ErrAccessForced) {
		t.Errorf("a public preview under a private template = %v", err)
	}
	p := e.add(v, previews.AddRequest{Port: 3000})
	if p.Access != previews.AccessPrivate {
		t.Errorf("the forced access wasn't stored: %+v", p)
	}
	// The private preview has the template's limit: its burst, then 429.
	cookie := e.cookie(p, previews.Grant{UserID: vmstest.Bob, Session: "s1"})
	for i, want := range []int{200, 200, 429} {
		resp, _ := e.do(http.MethodGet, host(p), "/", "Cookie", cookie)
		if resp.StatusCode != want {
			t.Fatalf("request %d = %d, want %d", i, resp.StatusCode, want)
		}
		if want == 429 && resp.Header.Get("Retry-After") != "1" {
			t.Errorf("Retry-After = %q", resp.Header.Get("Retry-After"))
		}
	}
	e.Clock.Advance(time.Second)
	if resp, _ := e.do(http.MethodGet, host(p), "/", "Cookie", cookie); resp.StatusCode != http.StatusOK {
		t.Errorf("after a second = %d", resp.StatusCode)
	}

	// A server whose template is gone has the installation's defaults,
	// and a failed read is an error.
	lost := v
	lost.TemplateID = "gone"
	if pol, err := e.svc.PolicyOf(e.Ctx, lost); err != nil || pol.Forced != "" || pol.LimitPrivate || pol.Limit.RPS != 100 {
		t.Errorf("a lost template's policy = %+v, %v", pol, err)
	}
	broken := previews.New(previews.Options{Store: e.Store, Recorder: e.Recorder, Feed: e.Feed, Servers: e.Service.Get,
		Config: func() *config.Config { return e.Config },
		Versions: func(context.Context, string, int) (templates.Version, error) {
			return templates.Version{}, errors.New("boom")
		}})
	if _, err := broken.PolicyOf(e.Ctx, v); err == nil {
		t.Error("a failed template read gave a policy")
	}
	if _, err := broken.Add(e.Ctx, v, previews.AddRequest{Port: 1}); err == nil {
		t.Error("a failed template read added a preview")
	}
	if _, err := broken.List(e.Ctx, v); err == nil {
		t.Error("a failed template read listed previews")
	}
	if _, _, err := broken.Get(e.Ctx, p.ID); err == nil {
		t.Error("a failed template read got a preview")
	}
	if resp, _ := broken.Handler(), 0; resp == nil {
		t.Error("no handler")
	}
}

// cookie returns the Cookie header a preview's host gives the grant, by
// taking a ticket through the host.
func (e *env) cookie(p previews.Preview, g previews.Grant) string {
	e.t.Helper()
	ticket, err := url.Parse(e.svc.Ticket(p, g, "/next?x=1"))
	if err != nil {
		e.t.Fatal(err)
	}
	resp, body := e.do(http.MethodGet, ticket.Host, ticket.RequestURI())
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/next?x=1" {
		e.t.Fatalf("the ticket = %d to %q: %s", resp.StatusCode, resp.Header.Get("Location"), body)
	}
	for _, c := range resp.Cookies() {
		if c.Name == previews.CookiePlain && c.HttpOnly && c.Path == "/" && c.Domain == "" && c.SameSite == http.SameSiteLaxMode {
			return c.Name + "=" + c.Value
		}
	}
	e.t.Fatalf("no preview cookie in %v", resp.Header)
	return ""
}

func TestPublicPreview(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.running("brave-otter")
	p := e.add(v, previews.AddRequest{Port: 3000, Access: previews.AccessPublic})

	resp, body := e.do(http.MethodGet, strings.ToUpper(host(p))+":8443", "/a/b?c=1",
		"X-Forwarded-For", "6.6.6.6", "X-Forwarded-Host", "evil.example", "X-Forwarded-Proto", "gopher", "Forwarded", "for=6.6.6.6",
		"X-Real-Ip", "6.6.6.6", "X-Forwarded-Port", "1", "X-Forwarded-Prefix", "/x", "X-Forwarded-User", "root",
		"X-Original-Url", "/admin", "True-Client-Ip", "6.6.6.6",
		"Authorization", "Bearer tp_0123456789abcdef", "Connection", "X-Hop", "X-Hop", "1",
		"Cookie", previews.CookiePlain+`=stolen; app=1; quoted="a b"; `+previews.CookieSecure+"=stolen")
	if resp.StatusCode != http.StatusOK || body != "app:/a/b" {
		t.Fatalf("GET = %d %q", resp.StatusCode, body)
	}
	got := e.last()
	if got.Host != strings.ToUpper(host(p))+":8443" || got.URL.RawQuery != "c=1" {
		t.Errorf("the app saw host %q and query %q", got.Host, got.URL.RawQuery)
	}
	if got.Header.Get("X-Forwarded-For") != "127.0.0.1" || got.Header.Get("X-Forwarded-Host") != got.Host ||
		got.Header.Get("X-Forwarded-Proto") != "http" || got.Header.Get("Forwarded") != "" {
		t.Errorf("forwarded headers = %v", got.Header)
	}
	for _, name := range []string{"X-Real-Ip", "X-Forwarded-Port", "X-Forwarded-Prefix", "X-Forwarded-User", "X-Original-Url", "True-Client-Ip"} {
		if got.Header.Get(name) != "" {
			t.Errorf("the app got the client's %s", name)
		}
	}
	// The control server's request ID is the response's when the app
	// names none.
	if ids := resp.Header.Values("X-Request-Id"); len(ids) != 1 || ids[0] == "" {
		t.Errorf("X-Request-Id = %v", ids)
	}
	if got.Header.Get("Authorization") != "" || got.Header.Get("X-Hop") != "" || got.Header.Get("Cookie") != `app=1; quoted="a b"` {
		t.Errorf("the app got Tidepool's token, a hop header or the preview's cookie: %v", got.Header)
	}
	if set := resp.Header.Values("Set-Cookie"); len(set) != 1 || !strings.HasPrefix(set[0], "app=") {
		t.Errorf("Set-Cookie = %v", set)
	}
	// The app's own Authorization passes through.
	e.do(http.MethodPost, host(p), "/", "Authorization", "Bearer app-token")
	if e.last().Header.Get("Authorization") != "Bearer app-token" || e.last().Method != http.MethodPost {
		t.Errorf("the app's request = %s %v", e.last().Method, e.last().Header)
	}
	// A client can have its response before the proxy counts the end of the
	// request's traffic, which it does as the handler returns.
	e.mu.Lock()
	for e.serving > 0 {
		e.served.Wait()
	}
	dialed, traffic := slices.Clone(e.dialed), e.traffic
	e.mu.Unlock()
	if len(dialed) == 0 || dialed[0] != v.ID+":3000" || traffic != 4 {
		t.Errorf("dialed %v, traffic %d", dialed, traffic)
	}

	// A preview host serves nothing of Tidepool's but its reserved
	// paths, and the UI's host serves no preview.
	if resp, body := e.do(http.MethodGet, host(p), "/healthz"); resp.StatusCode != http.StatusOK || body != "app:/healthz" {
		t.Errorf("/healthz on a preview host = %d %q", resp.StatusCode, body)
	}
	if resp, _ := e.do(http.MethodGet, host(p), "/.tidepool/other"); resp.StatusCode != http.StatusNotFound {
		t.Errorf("a reserved path = %d", resp.StatusCode)
	}
	if resp, _ := e.do(http.MethodPost, host(p), "/.tidepool/auth"); resp.StatusCode != http.StatusNotFound {
		t.Errorf("a POST to the ticket path = %d", resp.StatusCode)
	}
	if resp, _ := e.do(http.MethodGet, "tidepool.example.com", "/"); resp.StatusCode != http.StatusTeapot {
		t.Errorf("the UI's host = %d", resp.StatusCode)
	}
	for _, h := range []string{domain, "nope." + domain, "a.b." + domain, "bad_label." + domain} {
		resp, body := e.do(http.MethodGet, h, "/")
		if resp.StatusCode != http.StatusNotFound || !strings.Contains(body, "no preview here") ||
			resp.Header.Get("Content-Security-Policy") != "default-src 'none'" {
			t.Errorf("%s = %d %q", h, resp.StatusCode, body)
		}
	}

	// The default limit: a burst of 200, then 429 until it refills.
	e.Clock.Advance(time.Minute)
	for i := range 200 {
		if resp, _ := e.do(http.MethodHead, host(p), "/"); resp.StatusCode != http.StatusOK {
			t.Fatalf("request %d of the burst = %d", i, resp.StatusCode)
		}
	}
	if resp, _ := e.do(http.MethodGet, host(p), "/"); resp.StatusCode != http.StatusTooManyRequests {
		t.Errorf("past the burst = %d", resp.StatusCode)
	}

	// Making it private takes effect at once.
	private := previews.AccessPrivate
	if _, err := e.svc.Update(e.Ctx, p.ID, previews.Change{Access: &private}); err != nil {
		t.Fatal(err)
	}
	if resp, _ := e.do(http.MethodGet, host(p), "/"); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("a private preview without a cookie = %d", resp.StatusCode)
	}
}

func TestPrivatePreview(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.running("brave-otter")
	p := e.add(v, previews.AddRequest{Port: 3000})
	other := e.add(v, previews.AddRequest{Port: 4000})

	// A browser opening the page goes through the UI; anything else
	// gets 401.
	resp, _ := e.do(http.MethodGet, host(p), "/app?x=1", "Accept", "text/html")
	want := "https://tidepool.example.com/previews/authorize?" + url.Values{"preview": {p.ID}, "next": {"/app?x=1"}}.Encode()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != want {
		t.Fatalf("a page = %d to %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	if resp, _ := e.do(http.MethodGet, host(p), "/", "Sec-Fetch-Mode", "navigate"); resp.StatusCode != http.StatusSeeOther {
		t.Errorf("a navigation = %d", resp.StatusCode)
	}
	for _, h := range [][]string{{"Accept", "application/json"}, {"Accept", "text/html", "Sec-Fetch-Mode", "cors"},
		{"Accept", "text/html", "Upgrade", "websocket"}} {
		if resp, _ := e.do(http.MethodGet, host(p), "/", h...); resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("%v = %d", h, resp.StatusCode)
		}
	}
	if resp, _ := e.do(http.MethodPost, host(p), "/", "Accept", "text/html"); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("a POST = %d", resp.StatusCode)
	}
	e.mu.Lock()
	if len(e.seen) != 0 {
		t.Errorf("the app saw %d requests without a sign-in", len(e.seen))
	}
	e.mu.Unlock()

	// A ticket is good once, on its own preview's host, and next stays
	// a path on it.
	g := previews.Grant{UserID: vmstest.Bob, Session: "s1", Absolute: e.Clock.Now().Add(time.Hour)}
	ticket, _ := url.Parse(e.svc.Ticket(p, g, "https://evil.example/"))
	if ticket.Host != host(p) || ticket.Query().Get("next") != "/" {
		t.Fatalf("ticket = %s", ticket)
	}
	if resp, _ := e.do(http.MethodGet, host(other), ticket.RequestURI()); resp.StatusCode != http.StatusForbidden {
		t.Errorf("a ticket on another preview's host = %d", resp.StatusCode)
	}
	resp, _ = e.do(http.MethodGet, host(p), ticket.RequestURI())
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/" || len(resp.Cookies()) != 1 {
		t.Fatalf("the ticket = %d to %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	// The cookie ends with the session.
	if c := resp.Cookies()[0]; c.MaxAge != 3600 {
		t.Errorf("the cookie lasts %ds", c.MaxAge)
	}
	if resp, _ := e.do(http.MethodGet, host(p), ticket.RequestURI()); resp.StatusCode != http.StatusForbidden {
		t.Errorf("a ticket used twice = %d", resp.StatusCode)
	}
	for _, q := range []string{"", "?token=x", "?token=a.b", "?token=" + strings.Repeat("a", 2000) + ".b"} {
		if resp, _ := e.do(http.MethodGet, host(p), "/.tidepool/auth"+q); resp.StatusCode != http.StatusForbidden {
			t.Errorf("ticket %q = %d", q, resp.StatusCode)
		}
	}
	late, _ := url.Parse(e.svc.Ticket(p, g, "/"))
	e.Clock.Advance(previews.TicketTTL)
	if resp, _ := e.do(http.MethodGet, host(p), late.RequestURI()); resp.StatusCode != http.StatusForbidden {
		t.Errorf("an expired ticket = %d", resp.StatusCode)
	}

	cookie := e.cookie(p, previews.Grant{UserID: vmstest.Bob, Session: "s1"})
	if resp, body := e.do(http.MethodGet, host(p), "/in", "Cookie", cookie); resp.StatusCode != http.StatusOK || body != "app:/in" {
		t.Fatalf("with the cookie = %d %q", resp.StatusCode, body)
	}
	if e.last().Header.Get("Cookie") != "" {
		t.Errorf("the app got the preview's cookie: %q", e.last().Header.Get("Cookie"))
	}
	// The cookie is this preview's alone, and a ticket isn't a cookie.
	if resp, _ := e.do(http.MethodGet, host(other), "/", "Cookie", cookie); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("a cookie on another preview's host = %d", resp.StatusCode)
	}
	fresh, _ := url.Parse(e.svc.Ticket(p, g, "/"))
	if resp, _ := e.do(http.MethodGet, host(p), "/", "Cookie", previews.CookiePlain+"="+fresh.Query().Get("token")); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("a ticket as a cookie = %d", resp.StatusCode)
	}
	// Private previews aren't limited unless the template says so.
	for range 250 {
		if resp, _ := e.do(http.MethodGet, host(p), "/", "Cookie", cookie); resp.StatusCode != http.StatusOK {
			t.Fatalf("a private preview was limited: %d", resp.StatusCode)
		}
	}

	// Another user's cookie opens nothing, an admin's does.
	alice := e.cookie(p, previews.Grant{UserID: "u9", Session: "s2"})
	if resp, _ := e.do(http.MethodGet, host(p), "/", "Cookie", alice); resp.StatusCode != http.StatusForbidden {
		t.Errorf("another user's cookie = %d", resp.StatusCode)
	}
	if resp, _ := e.do(http.MethodGet, host(p), "/", "Cookie", e.cookie(p, previews.Grant{UserID: vmstest.Ada, Session: "s3"})); resp.StatusCode != http.StatusOK {
		t.Errorf("an admin's cookie = %d", resp.StatusCode)
	}
	if resp, _ := e.do(http.MethodGet, host(p), "/", "Cookie", e.cookie(p, previews.Grant{UserID: "u8", GroupAdmin: true})); resp.StatusCode != http.StatusOK {
		t.Errorf("a group admin's cookie = %d", resp.StatusCode)
	}

	// Signing out of the UI ends the cookie; so does its age.
	e.sessions.set(func() { e.sessions.dead["s1"] = true })
	if resp, _ := e.do(http.MethodGet, host(p), "/", "Cookie", cookie, "Accept", "text/html"); resp.StatusCode != http.StatusSeeOther {
		t.Errorf("a signed-out session's cookie = %d", resp.StatusCode)
	}
	e.sessions.set(func() { e.sessions.dead["s1"] = false; e.sessions.err = errors.New("boom") })
	if resp, _ := e.do(http.MethodGet, host(p), "/", "Cookie", cookie); resp.StatusCode != http.StatusInternalServerError {
		t.Errorf("a failed check = %d", resp.StatusCode)
	}
	e.sessions.set(func() { e.sessions.err = nil })
	e.Clock.Advance(previews.CookieTTL)
	if resp, _ := e.do(http.MethodGet, host(p), "/", "Cookie", cookie); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("an expired cookie = %d", resp.StatusCode)
	}

	// Without a public URL there is nowhere to sign in.
	e.Config.Server.PublicURL = ""
	if resp, _ := e.do(http.MethodGet, host(p), "/", "Accept", "text/html"); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("a page without a public URL = %d", resp.StatusCode)
	}
	if got := e.svc.URL("x"); got != "http://x."+domain {
		t.Errorf("URL without a public URL = %q", got)
	}
	e.Config.Server.PublicURL = "http://localhost:8080"
	if got := e.svc.URL("x"); got != "http://x."+domain+":8080" {
		t.Errorf("URL with a port = %q", got)
	}
}

func TestUnreachableServers(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.running("brave-otter")
	p := e.add(v, previews.AddRequest{Port: 3000, Access: previews.AccessPublic})
	for _, c := range []struct {
		err    error
		status int
		says   string
	}{
		{previews.ErrOffline, http.StatusServiceUnavailable, "not connected"},
		{fmt.Errorf("%w: connection refused", previews.ErrRefused), http.StatusBadGateway, "Nothing answered on port 3000"},
		{errors.New("boom"), http.StatusBadGateway, "failed"},
	} {
		e.mu.Lock()
		e.dialErr = c.err
		e.mu.Unlock()
		resp, body := e.do(http.MethodGet, host(p), "/")
		if resp.StatusCode != c.status || !strings.Contains(body, c.says) {
			t.Errorf("%v = %d %q", c.err, resp.StatusCode, body)
		}
	}
	e.mu.Lock()
	e.dialErr = nil
	e.mu.Unlock()

	// A stopped server's preview says so, once what is remembered of it
	// is read again.
	_, job, err := e.Service.Stop(e.Ctx, v.ID)
	if err != nil {
		t.Fatal(err)
	}
	e.RunOK(job)
	e.Clock.Advance(10 * time.Second)
	if resp, body := e.do(http.MethodGet, host(p), "/"); resp.StatusCode != http.StatusServiceUnavailable || !strings.Contains(body, "not running") {
		t.Errorf("a stopped server = %d %q", resp.StatusCode, body)
	}
}

func TestClosedStore(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.running("brave-otter")
	p := e.add(v, previews.AddRequest{Port: 3000})
	_ = e.Store.Close()
	if _, err := e.svc.Add(e.Ctx, v, previews.AddRequest{Port: 4000}); err == nil {
		t.Error("Add on a closed store")
	}
	if _, err := e.svc.Update(e.Ctx, p.ID, previews.Change{}); err == nil {
		t.Error("Update on a closed store")
	}
	if err := e.svc.Remove(e.Ctx, p.ID); err == nil {
		t.Error("Remove on a closed store")
	}
}

func TestWebSocket(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.app = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			return
		}
		defer func() { _ = c.CloseNow() }()
		for {
			typ, msg, err := c.Read(r.Context())
			if err != nil {
				return
			}
			if err := c.Write(r.Context(), typ, append([]byte("echo:"), msg...)); err != nil {
				return
			}
		}
	})
	v := e.running("brave-otter")
	public := e.add(v, previews.AddRequest{Port: 3000, Access: previews.AccessPublic})
	private := e.add(v, previews.AddRequest{Port: 4000})
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	dial := func(p previews.Preview, cookie string) *websocket.Conn {
		t.Helper()
		h := http.Header{}
		if cookie != "" {
			h.Set("Cookie", cookie)
		}
		c, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(e.site.URL, "http")+"/ws", &websocket.DialOptions{Host: host(p), HTTPHeader: h})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.CloseNow() })
		return c
	}
	echo := func(c *websocket.Conn) error {
		if err := c.Write(ctx, websocket.MessageText, []byte("hi")); err != nil {
			return err
		}
		_, msg, err := c.Read(ctx)
		if err == nil && string(msg) != "echo:hi" {
			err = fmt.Errorf("read %q", msg)
		}
		return err
	}

	pub := dial(public, "")
	if err := echo(pub); err != nil {
		t.Fatal(err)
	}
	// Removing the preview closes the connections upgraded through it.
	if err := e.svc.Remove(e.Ctx, public.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := pub.Read(ctx); err == nil || ctx.Err() != nil {
		t.Errorf("the removed preview's WebSocket stayed open: %v", err)
	}

	// A private preview's WebSocket ends with its viewer's sign-in.
	priv := dial(private, e.cookie(private, previews.Grant{UserID: vmstest.Bob, Session: "s1"}))
	if err := echo(priv); err != nil {
		t.Fatal(err)
	}
	e.sessions.set(func() {
		for _, c := range e.sessions.cancels {
			c()
		}
	})
	if _, _, err := priv.Read(ctx); err == nil || ctx.Err() != nil {
		t.Errorf("the signed-out viewer's WebSocket stayed open: %v", err)
	}
}

func TestPrivatePreviewOrigins(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.running("brave-otter")
	api := e.add(v, previews.AddRequest{Port: 8080})
	front := e.add(v, previews.AddRequest{Port: 3000})
	open := e.add(v, previews.AddRequest{Port: 9000, Access: previews.AccessPublic})
	theirs := e.add(e.running("calm-heron"), previews.AddRequest{Port: 3000})
	cookie := e.cookie(api, previews.Grant{UserID: vmstest.Bob, Session: "s1"})
	origin := func(p previews.Preview) string { return "https://" + host(p) }

	for name, c := range map[string]struct {
		method  string
		headers []string
		want    int
	}{
		"its own page":                          {http.MethodPost, []string{"Origin", origin(api)}, 200},
		"a page of the server's front end":      {http.MethodPost, []string{"Origin", origin(front), "Sec-Fetch-Site", "same-site"}, 200},
		"a page of another server":              {http.MethodPost, []string{"Origin", origin(theirs), "Sec-Fetch-Site", "same-site"}, 403},
		"a page of no preview":                  {http.MethodPost, []string{"Origin", "https://nope." + domain}, 403},
		"another site":                          {http.MethodPost, []string{"Origin", "https://evil.example"}, 403},
		"a sandboxed page":                      {http.MethodPost, []string{"Origin", "null"}, 403},
		"a sandboxed page elsewhere":            {http.MethodPost, []string{"Origin", "null", "Sec-Fetch-Site", "cross-site"}, 403},
		"its own page without a referrer":       {http.MethodPost, []string{"Origin", "null", "Sec-Fetch-Site", "same-origin"}, 200},
		"the front end's image":                 {http.MethodGet, []string{"Sec-Fetch-Site", "same-site", "Sec-Fetch-Mode", "no-cors", "Referer", origin(front) + "/page"}, 200},
		"another server's image":                {http.MethodGet, []string{"Sec-Fetch-Site", "same-site", "Sec-Fetch-Mode", "no-cors", "Referer", origin(theirs) + "/page"}, 403},
		"another site's image":                  {http.MethodGet, []string{"Sec-Fetch-Site", "cross-site", "Sec-Fetch-Mode", "no-cors", "Referer", "https://evil.example/"}, 403},
		"a frame on the front end":              {http.MethodGet, []string{"Sec-Fetch-Site", "same-site", "Sec-Fetch-Mode", "navigate", "Sec-Fetch-Dest", "iframe", "Referer", origin(front) + "/"}, 200},
		"a frame on another server":             {http.MethodGet, []string{"Sec-Fetch-Site", "same-site", "Sec-Fetch-Mode", "navigate", "Sec-Fetch-Dest", "iframe", "Referer", origin(theirs) + "/"}, 403},
		"a frame on another site":               {http.MethodGet, []string{"Sec-Fetch-Site", "cross-site", "Sec-Fetch-Mode", "navigate", "Sec-Fetch-Dest", "iframe"}, 403},
		"a link on another site, as a document": {http.MethodGet, []string{"Sec-Fetch-Site", "cross-site", "Sec-Fetch-Mode", "navigate", "Sec-Fetch-Dest", "document"}, 200},
		"a bad origin":                          {http.MethodPost, []string{"Origin", "%zz"}, 403},
		"a command-line client":                 {http.MethodPost, nil, 200},
		"an address typed in":                   {http.MethodGet, []string{"Sec-Fetch-Site", "none", "Sec-Fetch-Mode", "navigate"}, 200},
		"a link on another site":                {http.MethodGet, []string{"Sec-Fetch-Site", "cross-site", "Sec-Fetch-Mode", "navigate"}, 200},
		"another preview's image":               {http.MethodGet, []string{"Sec-Fetch-Site", "same-site", "Sec-Fetch-Mode", "no-cors"}, 403},
		"another site's script":                 {http.MethodGet, []string{"Sec-Fetch-Site", "cross-site", "Sec-Fetch-Mode", "cors"}, 403},
		"its own script":                        {http.MethodGet, []string{"Sec-Fetch-Site", "same-origin", "Sec-Fetch-Mode", "cors"}, 200},
		"another server's WebSocket":            {http.MethodGet, []string{"Origin", origin(theirs), "Upgrade", "websocket", "Connection", "Upgrade"}, 403},
		"another site's WebSocket":              {http.MethodGet, []string{"Sec-Fetch-Site", "cross-site", "Sec-Fetch-Mode", "navigate", "Upgrade", "websocket", "Connection", "Upgrade"}, 403},
	} {
		resp, body := e.do(c.method, host(api), "/", append([]string{"Cookie", cookie}, c.headers...)...)
		if resp.StatusCode != c.want {
			t.Errorf("%s = %d, want %d: %s", name, resp.StatusCode, c.want, body)
		}
	}
	// Refused before the sign-in is looked at, so a page elsewhere
	// learns nothing of it, and the app sees none of it.
	if resp, _ := e.do(http.MethodPost, host(api), "/", "Origin", "https://evil.example"); resp.StatusCode != http.StatusForbidden {
		t.Errorf("another site without a cookie = %d", resp.StatusCode)
	}
	// A frame is not sent to sign in, even one the server's own front
	// end made: the cookie is given to a page the viewer sees open.
	for _, dest := range []string{"iframe", "frame", "embed", "object"} {
		resp, _ := e.do(http.MethodGet, host(api), "/", "Accept", "text/html", "Sec-Fetch-Mode", "navigate", "Sec-Fetch-Dest", dest,
			"Sec-Fetch-Site", "same-site", "Referer", origin(front)+"/")
		if resp.StatusCode != http.StatusUnauthorized || resp.Header.Get("Location") != "" {
			t.Errorf("a %s without a cookie = %d", dest, resp.StatusCode)
		}
	}

	// A preflight comes without the cookie, so the proxy answers it: a
	// page of the server's other previews may go on to send its request,
	// and the app is never reached unsigned.
	e.mu.Lock()
	seen := len(e.seen)
	e.mu.Unlock()
	resp, _ := e.do(http.MethodOptions, host(api), "/things", "Origin", origin(front), "Access-Control-Request-Method", "PUT",
		"Access-Control-Request-Headers", "content-type, x-app")
	h := resp.Header
	if resp.StatusCode != http.StatusNoContent || h.Get("Access-Control-Allow-Origin") != origin(front) ||
		h.Get("Access-Control-Allow-Credentials") != "true" || h.Get("Access-Control-Allow-Methods") != "PUT" ||
		h.Get("Access-Control-Allow-Headers") != "content-type, x-app" || h.Get("Access-Control-Max-Age") != "600" || h.Get("Vary") != "Origin" {
		t.Errorf("the front end's preflight = %d %v", resp.StatusCode, h)
	}
	if resp, _ := e.do(http.MethodOptions, host(api), "/", "Origin", origin(front), "Access-Control-Request-Method", "GET"); resp.StatusCode != http.StatusNoContent ||
		resp.Header.Get("Access-Control-Allow-Headers") != "" {
		t.Errorf("a preflight that asks for no headers = %d %v", resp.StatusCode, resp.Header)
	}
	for _, from := range []string{origin(theirs), "https://evil.example", "null"} {
		resp, _ := e.do(http.MethodOptions, host(api), "/", "Origin", from, "Access-Control-Request-Method", "PUT")
		if resp.StatusCode != http.StatusForbidden || resp.Header.Get("Access-Control-Allow-Origin") != "" {
			t.Errorf("a preflight from %s = %d", from, resp.StatusCode)
		}
	}
	// An OPTIONS request that isn't a preflight is a request like any
	// other, and a public preview's preflights are its app's.
	if resp, _ := e.do(http.MethodOptions, host(api), "/"); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("OPTIONS without a cookie = %d", resp.StatusCode)
	}
	e.mu.Lock()
	if len(e.seen) != seen {
		t.Errorf("the app saw %d requests of preflights and unsigned requests", len(e.seen)-seen)
	}
	e.mu.Unlock()
	if resp, _ := e.do(http.MethodOptions, host(open), "/", "Origin", "https://evil.example", "Access-Control-Request-Method", "PUT"); resp.StatusCode != http.StatusOK {
		t.Errorf("a public preview's preflight = %d", resp.StatusCode)
	}
	if resp, _ := e.do(http.MethodGet, host(api), "/", "Sec-Fetch-Mode", "navigate", "Sec-Fetch-Dest", "document"); resp.StatusCode != http.StatusSeeOther {
		t.Errorf("a page without a cookie = %d", resp.StatusCode)
	}
	// A public preview has no sign-in of Tidepool's to protect.
	if resp, _ := e.do(http.MethodPost, host(open), "/", "Origin", "https://evil.example"); resp.StatusCode != http.StatusOK {
		t.Errorf("another site's request to a public preview = %d", resp.StatusCode)
	}
}

func TestAppHeadersAndTrailers(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	p := e.add(e.running("brave-otter"), previews.AddRequest{Port: 3000, Access: previews.AccessPublic})
	e.serve(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("X-Request-Id", "app-1")
		w.Header().Set("Clear-Site-Data", `"cookies"`)
		_, _ = fmt.Fprintf(w, "%s %s", body, r.Trailer.Get("X-Sum"))
	})
	// The client's trailers follow its body to the app.
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, e.site.URL+"/", io.NopCloser(strings.NewReader("body")))
	if err != nil {
		t.Fatal(err)
	}
	req.Host, req.Trailer = host(p), http.Header{"X-Sum": {"abc"}}
	resp, err := e.site.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "body abc" {
		t.Errorf("the app read %q", body)
	}
	// The app's request ID is the response's, alone, and it can't clear
	// the site's cookies.
	if ids := resp.Header.Values("X-Request-Id"); len(ids) != 1 || ids[0] != "app-1" {
		t.Errorf("X-Request-Id = %v", ids)
	}
	if resp.Header.Get("Clear-Site-Data") != "" {
		t.Error("the app's Clear-Site-Data was passed on")
	}
}

func TestBusyServer(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.running("brave-otter")
	public := e.add(v, previews.AddRequest{Port: 3000, Access: previews.AccessPublic})
	private := e.add(v, previews.AddRequest{Port: 4000})
	arrived, release := make(chan struct{}, previews.MaxPublicConns), make(chan struct{})
	e.serve(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/hold" {
			arrived <- struct{}{}
			<-release
		}
		_, _ = io.WriteString(w, "ok")
	})
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	var held sync.WaitGroup
	for range previews.MaxPublicConns {
		held.Go(func() {
			resp := e.open(ctx, http.MethodGet, host(public), "/hold", nil)
			_, _ = io.Copy(io.Discard, resp.Body)
		})
	}
	for range previews.MaxPublicConns {
		select {
		case <-arrived:
		case <-ctx.Done():
			t.Fatal("the public requests didn't reach the app")
		}
	}
	// The public previews' share is taken: one more waits, then is told
	// the server is busy. The owner's private preview still answers.
	waiting := func() chan *http.Response {
		got := make(chan *http.Response, 1)
		n := e.Clock.Waiters()
		go func() { got <- e.open(ctx, http.MethodGet, host(public), "/", nil) }()
		if err := e.Clock.BlockUntil(ctx, n+1); err != nil {
			t.Fatal(err)
		}
		return got
	}
	got := waiting()
	e.Clock.Advance(2 * time.Second)
	if resp := <-got; resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("Retry-After") != "1" {
		t.Errorf("past the public share = %d", resp.StatusCode)
	}
	cookie := e.cookie(private, previews.Grant{UserID: vmstest.Bob, Session: "s1"})
	if resp, _ := e.do(http.MethodGet, host(private), "/", "Cookie", cookie); resp.StatusCode != http.StatusOK {
		t.Errorf("the private preview of a busy server = %d", resp.StatusCode)
	}
	// A waiting request takes the place that comes free.
	got = waiting()
	close(release)
	if resp := <-got; resp.StatusCode != http.StatusOK {
		t.Errorf("a request that waited = %d", resp.StatusCode)
	}
	held.Wait()

	// More clients at once than the server has places all get answers:
	// each waits its turn, and none is refused for a connection another
	// request just gave back.
	var burst sync.WaitGroup
	refused := make(chan int, 150)
	for range 50 {
		burst.Go(func() {
			for range 3 {
				resp := e.open(ctx, http.MethodGet, host(public), "/", nil)
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					refused <- resp.StatusCode
				}
			}
		})
	}
	burst.Wait()
	if n := len(refused); n != 0 {
		t.Errorf("%d of a burst's 150 requests were refused, the first with %d", n, <-refused)
	}
}

func TestOpenRequestsEnd(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.running("brave-otter")
	public := e.add(v, previews.AddRequest{Port: 3000, Access: previews.AccessPublic})
	swept := e.add(v, previews.AddRequest{Port: 3001, Access: previews.AccessPublic})
	private := e.add(v, previews.AddRequest{Port: 4000})
	lost := e.add(v, previews.AddRequest{Port: 4001})
	// An event stream: a line at once, then nothing until it is ended.
	e.serve(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "data: one\n\n")
		_ = http.NewResponseController(w).Flush()
		<-r.Context().Done()
	})
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	stream := func(p previews.Preview, headers ...string) *bufio.Reader {
		t.Helper()
		resp := e.open(ctx, http.MethodGet, host(p), "/events", nil, headers...)
		r := bufio.NewReader(resp.Body)
		if line, err := r.ReadString('\n'); err != nil || line != "data: one\n" {
			t.Fatalf("the stream's first line = %q, %v", line, err)
		}
		return r
	}
	ended := func(name string, r *bufio.Reader) {
		t.Helper()
		if _, err := io.Copy(io.Discard, r); ctx.Err() != nil {
			t.Fatalf("%s: the stream stayed open (%v)", name, err)
		}
	}

	// Changing a preview ends what is open through it.
	open := stream(public)
	access := previews.AccessPrivate
	if _, err := e.svc.Update(e.Ctx, public.ID, previews.Change{Access: &access}); err != nil {
		t.Fatal(err)
	}
	ended("a preview made private", open)

	// A private preview's stream ends with its viewer's sign-in, as any
	// request of it does, not only an upgraded connection.
	mine := stream(private, "Cookie", e.cookie(private, previews.Grant{UserID: vmstest.Bob, Session: "s1"}))
	e.sessions.set(func() {
		for _, c := range e.sessions.cancels {
			c()
		}
		e.sessions.cancels = nil
	})
	ended("a signed-out viewer", mine)

	// What nothing announces is found by the sweep: a preview that is
	// gone, and a viewer who lost access.
	gone := stream(swept)
	theirs := stream(lost, "Cookie", e.cookie(lost, previews.Grant{UserID: vmstest.Bob, Session: "s2"}))
	if _, err := e.Store.DB().Exec(`DELETE FROM previews WHERE id = ?`, swept.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Store.DB().Exec(`UPDATE vms SET owner_id = ? WHERE id = ?`, vmstest.Ada, v.ID); err != nil {
		t.Fatal(err)
	}
	e.sessions.set(func() { e.sessions.admin = map[string]bool{} })
	// A sweep leaves a request that just began.
	e.svc.Sweep(ctx)
	n := e.Clock.Waiters()
	done := make(chan struct{})
	go func() { e.svc.Run(ctx); close(done) }()
	if err := e.Clock.BlockUntil(ctx, n+2); err != nil {
		t.Fatal(err)
	}
	e.Clock.Advance(previews.SweepInterval)
	ended("a removed preview", gone)
	ended("a viewer without access", theirs)
	cancel()
	<-done
}

func TestSubdomainsAcrossOwners(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	make := func(userID, username, name string) vms.VM {
		t.Helper()
		v, job, err := e.Service.Create(e.Ctx, vms.Creator{UserID: userID, Username: username,
			Perms: permissions.Permissions{Templates: []string{permissions.Any}}}, vms.CreateRequest{Name: name})
		if err != nil {
			t.Fatal(err)
		}
		e.RunOK(job)
		if _, err := e.Store.DB().Exec(`UPDATE users SET username = ? WHERE id = ?`, username, userID); err != nil {
			t.Fatal(err)
		}
		if v, err = e.Service.Get(e.Ctx, v.ID); err != nil {
			t.Fatal(err)
		}
		return v
	}
	// Server a of b-c and server a-b of c have one default, 80-a-b-c:
	// it is the first one's while its preview lasts, and no longer.
	first := make(vmstest.Bob, "b-c", "a")
	second := make(vmstest.Ada, "c", "a-b")
	p := e.add(first, previews.AddRequest{Port: 80})
	if p.Subdomain != "80-a-b-c" {
		t.Fatalf("the default = %q", p.Subdomain)
	}
	if _, err := e.svc.Add(e.Ctx, second, previews.AddRequest{Port: 80}); !errors.Is(err, previews.ErrSubdomainTaken) {
		t.Fatalf("the other owner's default = %v", err)
	}
	theirs, err := e.svc.Add(e.Ctx, second, previews.AddRequest{Port: 80, Subdomain: "mine", By: vmstest.Ada})
	if err != nil {
		t.Fatal(err)
	}
	def := ""
	if _, err := e.svc.Update(e.Ctx, theirs.ID, previews.Change{Subdomain: &def}); !errors.Is(err, previews.ErrSubdomainTaken) {
		t.Errorf("going back to a default another owner has = %v", err)
	}
	if err := e.svc.Remove(e.Ctx, p.ID); err != nil {
		t.Fatal(err)
	}
	if got, err := e.svc.Update(e.Ctx, theirs.ID, previews.Change{Subdomain: &def}); err != nil || got.Subdomain != "80-a-b-c" {
		t.Errorf("the default once the first owner's preview is removed = %+v, %v", got, err)
	}

	// A terminated server's subdomain is free to a preview that is
	// changed to it, not only to a new one.
	held := e.add(first, previews.AddRequest{Port: 81, Subdomain: "demo"})
	_, job, err := e.Service.Terminate(e.Ctx, first.ID)
	if err != nil {
		t.Fatal(err)
	}
	e.RunOK(job)
	demo := "demo"
	if got, err := e.svc.Update(e.Ctx, theirs.ID, previews.Change{Subdomain: &demo}); err != nil || got.Subdomain != held.Subdomain {
		t.Errorf("taking a terminated server's subdomain = %+v, %v", got, err)
	}
}

// TestClientThatLeft: a request ends once its client is gone, also when its
// app reads nothing of what the client sent and stays silent, so that
// nothing reads the connection. One whose client is there goes on, also
// when that has finished sending.
func TestClientThatLeft(t *testing.T) {
	t.Parallel()
	upload := "POST / HTTP/1.1\r\nHost: %s\r\nTransfer-Encoding: chunked\r\n\r\n"
	upgrade := "GET / HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"
	for name, tc := range map[string]struct {
		head string
		// short is a client that ends what it sends, and stays one that
		// doesn't leave.
		short, stays bool
	}{
		"an upload":                        {upload, false, false},
		"an upgraded connection":           {upgrade, false, false},
		"an upload, there":                 {upload, false, true},
		"an upgraded connection, there":    {upgrade, false, true},
		"an upgraded connection, all sent": {upgrade, true, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			p := e.add(e.running("brave-otter"), previews.AddRequest{Port: 3000, Access: previews.AccessPublic})
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			over := make(chan struct{})
			t.Cleanup(sync.OnceFunc(func() { close(over) }))
			say := make(chan struct{})
			e.serve(func(w http.ResponseWriter, r *http.Request) {
				var to io.Writer = w
				flush := http.NewResponseController(w).Flush
				if r.Header.Get("Upgrade") != "" {
					w.Header().Set("Connection", "Upgrade")
					w.Header().Set("Upgrade", "websocket")
					w.WriteHeader(http.StatusSwitchingProtocols)
					c, _, err := http.NewResponseController(w).Hijack()
					if err != nil {
						t.Error(err)
						return
					}
					defer func() { _ = c.Close() }()
					to, flush = c, func() error { return nil }
				} else {
					_ = http.NewResponseController(w).EnableFullDuplex()
				}
				_ = flush()
				select {
				case <-say:
					_, _ = io.WriteString(to, "still here")
					_ = flush()
				case <-over:
				}
				<-over
			})
			waiters := e.Clock.Waiters()
			go e.svc.Run(ctx)
			if err := e.Clock.BlockUntil(ctx, waiters+2); err != nil {
				t.Fatal(err)
			}

			conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", e.site.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			c := conn.(*net.TCPConn)
			defer func() { _ = c.Close() }()
			if _, err := fmt.Fprintf(c, tc.head, host(p)); err != nil {
				t.Fatal(err)
			}
			answer := bufio.NewReader(c)
			for line := ""; line != "\r\n"; {
				if line, err = answer.ReadString('\n'); err != nil {
					t.Fatal(err)
				}
			}
			// Until nothing on the way to the app takes any more, so nothing
			// reads the connection.
			piece := []byte("8000\r\n" + strings.Repeat("x", 0x8000) + "\r\n")
			for err == nil && !tc.short {
				_ = c.SetWriteDeadline(time.Now().Add(500 * time.Millisecond))
				_, err = c.Write(piece)
			}
			if tc.short {
				_ = c.CloseWrite()
			}
			if tc.stays {
				for range 5 {
					e.Clock.Advance(previews.LeftInterval)
				}
				close(say)
				_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
				var got strings.Builder
				for !strings.Contains(got.String(), "still here") {
					line := make([]byte, 64)
					n, err := answer.Read(line)
					if err != nil {
						t.Fatalf("the answer ended after %q: %v", got.String(), err)
					}
					got.Write(line[:n])
				}
				return
			}
			// As the system does for a client that is gone.
			_ = c.SetLinger(0)
			_ = c.Close()
			for {
				e.mu.Lock()
				serving := e.serving
				e.mu.Unlock()
				if serving == 0 {
					return
				}
				if ctx.Err() != nil {
					t.Fatal("the request outlives its client")
				}
				e.Clock.Advance(previews.LeftInterval)
				time.Sleep(time.Millisecond)
			}
		})
	}
}

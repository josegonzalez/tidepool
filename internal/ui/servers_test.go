package ui

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/activity"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/enroll"
	"github.com/josegonzalez/tidepool/internal/gateway"
	"github.com/josegonzalez/tidepool/internal/hostkeys"
	"github.com/josegonzalez/tidepool/internal/hosts"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/previews"
	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/reconcile"
	"github.com/josegonzalez/tidepool/internal/recording"
	"github.com/josegonzalez/tidepool/internal/recording/search"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// vmSite serves the UI over a vmstest.Env with the principal the
// X-Test-User header names: ada, an admin, or bob, a developer (the
// default), signed in through the browser. X-Test-Scope makes it an API
// token with that scope, and X-Test-Servers a vm_control token limited
// to those servers. No header with X-Test-User "nobody" is no principal.
type vmSite struct {
	previews *previews.Service
	*vmstest.Env
	t *testing.T
	h http.Handler
	u *UI
	// rc is the needs attention list the admin page shows.
	rc *reconcile.Service
	// sessions are the sessions the pages show, with their recordings
	// under dataDir.
	sessions *recording.Service
	dataDir  string
	// search indexes the recordings for the sessions page.
	search *search.Index
	// keys are the servers' host keys the admin page decides on.
	keys *hostkeys.Service
	// live is the gateway's live sessions the pages show (live.go).
	live *fakeLive

	mu       sync.Mutex
	perms    permissions.Permissions
	permsErr error
	// free is the free disk space the sessions see; plenty when 0.
	free int64
	// auth is the site's auth service, on a site made with it
	// (sharing_test.go); its principals read their grants from it.
	auth *auth.Service
}

func (s *vmSite) freeSpace(string) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.free == 0 {
		return 1 << 50, nil
	}
	return s.free, nil
}

func newVMSite(t *testing.T) *vmSite { t.Helper(); return newVMSiteOn(t, nil) }

// newVMSiteOn is newVMSite on the provider p, the Fake when nil. opts
// change the search index's options.
func newVMSiteOn(t *testing.T, p providers.Provider, opts ...func(*search.Options)) *vmSite {
	t.Helper()
	return newVMSiteWith(t, p, false, opts...)
}

// gusID is the user sharing tests share servers with, as X-Test-User
// gus on a site with an auth service.
const gusID = "u3"

// newVMSiteWith is newVMSiteOn, with an auth service on the store when
// withAuth is set: the site then has the sharing forms, a third user,
// gus, and principals that read their grants and permissions from it.
func newVMSiteWith(t *testing.T, p providers.Provider, withAuth bool, opts ...func(*search.Options)) *vmSite {
	t.Helper()
	s := &vmSite{Env: vmstest.New(t, p), t: t, perms: permissions.Permissions{Templates: []string{permissions.Any}},
		live: newFakeLive()}
	var grants auth.GrantReader
	if withAuth {
		svc, err := auth.New(t.Context(), auth.Options{Store: s.Store, Recorder: s.Recorder, Config: func() *config.Config { return s.Config },
			Clock: s.Clock})
		if err != nil {
			t.Fatal(err)
		}
		svc.SetSharingFilter(s.Service.SharingAllowedIDs)
		if _, err := s.Store.DB().Exec(`INSERT INTO users (id, username, role, source, must_change_password, uid, gid, created_at)
			VALUES (?, 'gus', 'developer', 'builtin', 0, 10002, 10002, ?)`, gusID, vmstest.Start); err != nil {
			t.Fatal(err)
		}
		s.auth, grants = svc, svc
	}
	viewer := func(r *http.Request) (activity.Viewer, error) {
		if p := auth.FromContext(r.Context()); p != nil {
			return activity.Viewer{ID: p.User.ID, Admin: p.ActsAsAdmin()}, nil
		}
		return activity.Viewer{}, activity.ErrUnauthenticated
	}
	s.keys = hostkeys.New(hostkeys.Options{Store: s.Store, Recorder: s.Recorder, Version: "1.0.0", Clock: s.Clock, Logger: slog.New(slog.DiscardHandler)})
	s.rc = reconcile.New(reconcile.Options{Store: s.Store, Recorder: s.Recorder, Queue: s.Queue, Providers: s.Providers,
		VMs: s.Service, Config: func() *config.Config { return s.Config }, Clock: s.Clock, Logger: slog.New(slog.DiscardHandler)})
	s.dataDir = t.TempDir()
	sessions, err := recording.New(recording.Options{Store: s.Store, Recorder: s.Recorder, Feed: s.Feed,
		Lookup: func(context.Context, gateway.TapInfo) (recording.TargetInfo, error) {
			return recording.TargetInfo{}, nil
		},
		DataDir: func() string { return s.dataDir }, Config: func() *config.Config { return s.Config }, Queue: s.Queue,
		HTTP: s.ObjectStorageHTTP, FreeSpace: s.freeSpace, Clock: s.Clock, Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	s.sessions = sessions
	so := search.Options{Store: s.Store, Sessions: sessions, Queue: s.Queue, Clock: s.Clock}
	for _, o := range opts {
		o(&so)
	}
	if s.search, err = search.New(so); err != nil {
		t.Fatal(err)
	}
	s.previews = previews.New(previews.Options{Store: s.Store, Recorder: s.Recorder, Feed: s.Feed, Servers: s.Service.Get,
		Versions: s.Templates.Version, Config: func() *config.Config { return s.Config }, Clock: s.Clock})
	u, err := New(Options{Logger: slog.New(slog.DiscardHandler), Feed: s.Feed, Viewer: viewer, Clock: s.Clock, Templates: s.Templates,
		Previews: s.previews, Providers: s.Providers, VMs: s.Service, Permissions: func(context.Context, string) (permissions.Permissions, error) {
			s.mu.Lock()
			defer s.mu.Unlock()
			return s.perms, s.permsErr
		}, Reconcile: s.rc, Sessions: sessions, Search: s.search, HostKeys: s.keys, Hosts: hosts.New(hosts.Options{Store: s.Store, Recorder: s.Recorder,
			Config: func() *config.Config { return s.Config }, Clock: s.Clock, Keys: s.keys, Creator: s.hostCaller,
			Tokens: enroll.New(enroll.Options{Store: s.Store, Recorder: s.Recorder, Clock: s.Clock})}), Quotas: s.Quotas, Terminal: true, Live: s.live,
		Dotfiles: s.Dotfiles, Auth: s.auth, Secrets: s.Secrets,
		Gateway:  func(string) (string, int, bool) { return "ssh.example.com", 2222, true },
		AgentURL: func() string { return "https://agents.example.com:8443" }, CAPEM: func() []byte { return []byte("CA PEM\n") }})
	if err != nil {
		t.Fatal(err)
	}
	r := chi.NewRouter()
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p := &auth.Principal{User: auth.User{ID: vmstest.Bob, Username: "bob"}, Role: auth.RoleDeveloper, Method: auth.MethodSession, Grants: grants}
			switch r.Header.Get("X-Test-User") {
			case "gus":
				p.User = auth.User{ID: gusID, Username: "gus"}
			case "ada":
				p.User, p.Role = auth.User{ID: vmstest.Ada, Username: "ada"}, auth.RoleAdmin
			case "nobody":
				next.ServeHTTP(w, r)
				return
			}
			if sc := r.Header.Get("X-Test-Scope"); sc != "" {
				p.Method, p.Scope = auth.MethodToken, sc
			}
			if ids := r.Header.Get("X-Test-Servers"); ids != "" {
				p.Method, p.Scope, p.Servers = auth.MethodToken, auth.ScopeVMControl, strings.Split(ids, ",")
			}
			next.ServeHTTP(w, r.WithContext(auth.WithPrincipal(r.Context(), p)))
		})
	})
	u.Mount(r)
	u.MountStreams(r)
	// The admin pages need sign-in, which this site doesn't have; the
	// needs attention page is mounted on its own.
	u.mountNeeds(r)
	u.mountFleet(r)
	u.mountPools(r)
	s.h, s.u = r, u
	return s
}

func (s *vmSite) setPerms(p permissions.Permissions, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.perms, s.permsErr = p, err
}

// send makes a request with the headers given as name, value pairs.
func (s *vmSite) send(method, target string, form url.Values, headers ...string) *httptest.ResponseRecorder {
	s.t.Helper()
	var req *http.Request
	if form != nil {
		req = httptest.NewRequest(method, target, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	} else {
		req = httptest.NewRequest(method, target, nil)
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	w := httptest.NewRecorder()
	s.h.ServeHTTP(w, req)
	return w
}

// create makes a server for the user (ada or bob) with the name.
func (s *vmSite) create(owner, name string) vms.VM {
	s.t.Helper()
	c := vms.Creator{UserID: vmstest.Bob, Username: "bob", Perms: permissions.Permissions{Templates: []string{permissions.Any}}}
	if owner == "ada" {
		c.UserID, c.Username = vmstest.Ada, "ada"
	}
	v, _, err := s.Service.Create(s.Ctx, c, vms.CreateRequest{Name: name})
	if err != nil {
		s.t.Fatal(err)
	}
	return v
}

// running takes a new server to running.
func (s *vmSite) running(v vms.VM) {
	s.t.Helper()
	s.RunAll()
	if err := s.Bootstrap(v.ID); err != nil {
		s.t.Fatal(err)
	}
}

func lacks(t *testing.T, w *httptest.ResponseRecorder, unwanted ...string) {
	t.Helper()
	for _, u := range unwanted {
		if strings.Contains(w.Body.String(), u) {
			t.Errorf("the page has %q", u)
		}
	}
}

func TestServersList(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	mine := s.create("bob", "brave-otter")
	theirs := s.create("ada", "calm-heron")

	w := s.send(http.MethodGet, "/vms", nil)
	expectPage(t, w, http.StatusOK, "<title>Servers · Tidepool</title>", `<a href="/vms" class="active" aria-current="page">Servers</a>`,
		`<a id="vms-row-`+mine.ID+`" href="/vms/`+mine.ID+`">brave-otter</a>`, `<span class="state state-pending">pending</span>`, "go-dev <span class=\"muted\">v1</span>",
		`<option value="" selected>All but terminated</option>`, `sse-connect="/ui/vms/stream?after=`, `mine=1`)
	lacks(t, w, "calm-heron", `name="who"`, ">Owner<")

	// An admin sees their own, or everyone's with the owner.
	w = s.send(http.MethodGet, "/vms", nil, "X-Test-User", "ada")
	expectPage(t, w, http.StatusOK, "calm-heron", `<select id="vms-who" name="who"`, `<option value="mine" selected>Mine</option>`)
	lacks(t, w, "brave-otter")
	w = s.send(http.MethodGet, "/vms?who=all", nil, "X-Test-User", "ada")
	expectPage(t, w, http.StatusOK, "calm-heron", "brave-otter", ">Owner<", `data-label="Owner">bob<`, `<option value="all" selected>All</option>`,
		`hx-get="/vms?who=all"`)
	lacks(t, w, "mine=1")
	// An admin's read token reaches only the admin's own.
	w = s.send(http.MethodGet, "/vms?who=all", nil, "X-Test-User", "ada", "X-Test-Scope", auth.ScopeRead)
	lacks(t, w, "brave-otter", `name="who"`)
	// A token limited to servers lists only those.
	w = s.send(http.MethodGet, "/vms", nil, "X-Test-Servers", theirs.ID)
	expectPage(t, w, http.StatusOK, "No servers", "Create one")
	lacks(t, w, "brave-otter")

	// Terminated servers are listed only when asked for; a state that
	// isn't one lists the default.
	if _, _, err := s.Service.Terminate(s.Ctx, mine.ID); err != nil {
		t.Fatal(err)
	}
	s.RunAll()
	expectPage(t, s.send(http.MethodGet, "/vms", nil), http.StatusOK, "You have no servers.")
	expectPage(t, s.send(http.MethodGet, "/vms?state=terminated", nil), http.StatusOK, "brave-otter",
		`<option value="terminated" selected>Terminated</option>`, `hx-get="/vms?state=terminated"`)
	expectPage(t, s.send(http.MethodGet, "/vms?state=running", nil), http.StatusOK, "No server matches the filter.")
	expectPage(t, s.send(http.MethodGet, "/vms?state=sleeping", nil), http.StatusOK, `<option value="" selected>`)
}

func TestServersListPages(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	s.KnownWithoutVolumes()
	for i := range serversPageSize + 1 {
		s.create("ada", fmt.Sprintf("server-%02d", i))
	}
	w := s.send(http.MethodGet, "/vms?who=all", nil, "X-Test-User", "ada")
	expectPage(t, w, http.StatusOK, "server-50", "server-01", "Load more", `colspan="6"`)
	lacks(t, w, ">server-00<")
	// A reload keeps the rows shown, up to maxServersShown.
	all := s.send(http.MethodGet, "/vms?who=all&shown=51", nil, "X-Test-User", "ada")
	expectPage(t, all, http.StatusOK, ">server-00<")
	lacks(t, all, "Load more")
	expectPage(t, s.send(http.MethodGet, "/vms?shown=2", nil, "X-Test-User", "ada"), http.StatusOK, "server-01", `colspan="5"`)
	start := strings.Index(w.Body.String(), `hx-get="/vms?before=`)
	more := w.Body.String()[start+len(`hx-get="`):]
	more = strings.ReplaceAll(more[:strings.Index(more, `"`)], "&amp;", "&")
	if !strings.Contains(more, "who=all") {
		t.Errorf("next page %q", more)
	}
	w = s.send(http.MethodGet, more, nil, "X-Test-User", "ada")
	expectPage(t, w, http.StatusOK, ">server-00<")
	lacks(t, w, "server-01", "Load more")
}

func TestNewServerPage(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	other := s.CreateTemplate("py-gpu", `{"provider": "fake", "image": "py", "regions": ["sfo3", "nyc3"], "agent_install": "prebaked"}`)

	w := s.send(http.MethodGet, "/vms/new", nil)
	expectPage(t, w, http.StatusOK, "<title>New server · Tidepool</title>", `<option value="`+s.Template.ID+`" selected>go-dev</option>`,
		`<option value="`+other.ID+`">py-gpu</option>`, `<option value="local" selected>local</option>`, `<option value="remote">remote</option>`,
		"Create server", `hx-get="/vms/new"`)
	// Picking a template shows its regions, with the one asked for.
	w = s.send(http.MethodGet, "/vms/new?template=py-gpu&region=nyc3&name=quick-lynx", nil)
	expectPage(t, w, http.StatusOK, `<option value="`+other.ID+`" selected>py-gpu</option>`, `<option value="sfo3">sfo3</option>`,
		`<option value="nyc3" selected>nyc3</option>`, `value="quick-lynx"`)

	// A developer with no templates, or a token limited to servers, is
	// told why there's no form.
	s.setPerms(permissions.Permissions{}, nil)
	w = s.send(http.MethodGet, "/vms/new", nil)
	expectPage(t, w, http.StatusOK, "You may use no templates yet.")
	lacks(t, w, "Create server")
	expectPage(t, s.send(http.MethodGet, "/vms/new", nil, "X-Test-Servers", "x"), http.StatusOK, "An API token limited to servers can&#39;t create one.")
	// The developer's templates are their permission sets'; admins may
	// use any.
	s.setPerms(permissions.Permissions{Templates: []string{other.ID}}, nil)
	w = s.send(http.MethodGet, "/vms/new", nil)
	expectPage(t, w, http.StatusOK, `<option value="`+other.ID+`" selected>py-gpu</option>`)
	lacks(t, w, ">go-dev<")
	expectPage(t, s.send(http.MethodGet, "/vms/new", nil, "X-Test-User", "ada"), http.StatusOK, ">go-dev<")
	// A template without regions says so.
	s.CreateTemplate("anywhere", `{"provider": "fake", "image": "py", "regions": [], "agent_install": "prebaked"}`)
	expectPage(t, s.send(http.MethodGet, "/vms/new?template=anywhere", nil, "X-Test-User", "ada"), http.StatusOK, "its provider picks")

	s.setPerms(permissions.Permissions{}, errors.New("broken"))
	expectPage(t, s.send(http.MethodGet, "/vms/new", nil), http.StatusInternalServerError, "could not be rendered")
}

func TestCreateServer(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	w := s.send(http.MethodPost, "/vms", url.Values{"name": {" brave-otter "}, "template": {s.Template.ID}, "region": {"remote"}})
	if w.Code != http.StatusSeeOther || !strings.HasPrefix(w.Header().Get("Location"), "/vms/") {
		t.Fatalf("create = %d %q: %s", w.Code, w.Header().Get("Location"), w.Body)
	}
	list, err := s.Service.List(s.Ctx, vms.Filter{Name: "brave-otter"})
	if err != nil || len(list) != 1 || list[0].OwnerID != vmstest.Bob || list[0].Region != "remote" ||
		w.Header().Get("Location") != "/vms/"+list[0].ID {
		t.Fatalf("created %+v, %v", list, err)
	}

	// Refusals keep the form, with what was typed.
	expectPage(t, s.send(http.MethodPost, "/vms", url.Values{"name": {"brave-otter"}, "template": {s.Template.ID}}),
		http.StatusConflict, "You already have a server with that name.", `value="brave-otter"`, `id="server_name"`)
	expectPage(t, s.send(http.MethodPost, "/vms", url.Values{"name": {"Not_valid"}, "template": {s.Template.ID}}),
		http.StatusBadRequest, "The name is not valid", `value="Not_valid" maxlength="32" autocomplete="off" spellcheck="false" autocapitalize="none" placeholder="brave-otter" aria-describedby="server_name_hint new-server-error" aria-invalid="true"`)
	expectPage(t, s.send(http.MethodPost, "/vms", url.Values{"template": {s.Template.ID}, "region": {"mars"}}),
		http.StatusBadRequest, "The region is not valid", `<select id="server_region" name="region" aria-invalid="true" aria-describedby="new-server-error">`)
	s.CreateTemplate("second", `{"provider": "fake", "image": "py", "agent_install": "prebaked"}`)
	expectPage(t, s.send(http.MethodPost, "/vms", url.Values{}), http.StatusBadRequest, "Choose a template.")
	expectPage(t, s.send(http.MethodPost, "/vms", url.Values{"template": {s.Template.ID}}, "X-Test-Servers", "x"),
		http.StatusForbidden, "An API token limited to servers can&#39;t create one.")
	if w := s.send(http.MethodPost, "/vms", nil); w.Code != http.StatusUnsupportedMediaType {
		t.Errorf("a create without a form = %d", w.Code)
	}
	s.setPerms(permissions.Permissions{}, errors.New("broken"))
	expectPage(t, s.send(http.MethodPost, "/vms", url.Values{}), http.StatusInternalServerError, "could not be rendered")
}

func TestCreateServerFormFails(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	// The create is refused, and reading the templates again for the form
	// fails: the store is gone.
	_ = s.Store.Close()
	expectPage(t, s.send(http.MethodPost, "/vms", url.Values{"name": {"Not_valid"}, "template": {"go-dev"}}),
		http.StatusInternalServerError, "could not be rendered")
}

func TestServerPage(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	v := s.create("bob", "brave-otter")
	page := "/vms/" + v.ID

	w := s.send(http.MethodGet, page, nil)
	expectPage(t, w, http.StatusOK, "<title>brave-otter · Tidepool</title>", `<h1 id="server-heading" tabindex="-1">brave-otter</h1>`, `hx-get="/vms/`+v.ID+`" hx-trigger`,
		`<span class="state state-pending">pending</span>`, "go-dev v1 · fake local · amd64", `data-stream="/api/vms/`+v.ID+`/stream?after=`,
		`hx-trigger="vm-reload"`, `<li class="progress-line progress-active" data-event="1" data-at="`, ">Terminate</button>", "Owner</dt><dd>bob</dd>")
	lacks(t, w, ">Stop</button>", ">Start</button>", "ready in", `href="/admin/templates/`)

	// The create's job makes it bootstrapping, its agent running.
	s.running(v)
	w = s.send(http.MethodGet, page, nil)
	expectPage(t, w, http.StatusOK, `state-running`, ">Stop</button>", "ready in 0s", "✓", "Instance</dt>", "Private</dt>",
		`<span hidden data-announce>brave-otter is running. running</span>`, `<p id="vm-status" class="visually-hidden" role="status" data-said="brave-otter is running. running">`)
	lacks(t, w, "progress-active")

	// An admin sees it, with the template's editor linked; another
	// developer, or a token limited to other servers, doesn't.
	expectPage(t, s.send(http.MethodGet, page, nil, "X-Test-User", "ada"), http.StatusOK, `<a id="vm-template" href="/admin/templates/`+s.Template.ID+`">go-dev v1</a>`)
	other := s.create("ada", "calm-heron")
	expectPage(t, s.send(http.MethodGet, "/vms/"+other.ID, nil), http.StatusNotFound, "No such server")
	expectPage(t, s.send(http.MethodGet, page, nil, "X-Test-Servers", other.ID), http.StatusNotFound, "No such server")
	expectPage(t, s.send(http.MethodGet, "/vms/nope", nil), http.StatusNotFound, "No such server")
}

func TestServerPageFailed(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	v := s.create("bob", "brave-otter")
	// As a create that failed after its retries leaves it.
	if _, err := s.Store.DB().Exec(`UPDATE vms SET state = 'failed', error = 'out of capacity' WHERE id = ?`, v.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Store.DB().Exec(`INSERT INTO vm_events (vm_id, at, kind, detail) VALUES (?, ?, 'state', 'failed: out of capacity')`,
		v.ID, vmstest.Start); err != nil {
		t.Fatal(err)
	}
	w := s.send(http.MethodGet, "/vms/"+v.ID, nil)
	expectPage(t, w, http.StatusOK, "state-failed", "Failed: ", "progress-failed", "✗", ">Terminate</button>")

	// The status region says only the first line of a provider's error,
	// not its stderr.
	if _, err := s.Store.DB().Exec(`INSERT INTO vm_events (vm_id, at, kind, detail) VALUES (?, ?, 'error', ?)`,
		v.ID, vmstest.Start.Add(time.Second), "create: exit 1\n"+strings.Repeat("stderr\n", 500)); err != nil {
		t.Fatal(err)
	}
	w = s.send(http.MethodGet, "/vms/"+v.ID, nil)
	expectPage(t, w, http.StatusOK, `<span hidden data-announce>brave-otter is failed. create: exit 1…</span>`, "stderr\nstderr")
}

func TestServerActions(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	v := s.create("bob", "brave-otter")
	page := "/vms/" + v.ID
	s.running(v)

	expectRedirect(t, s.send(http.MethodPost, page+"/stop", url.Values{}), page)
	s.RunAll()
	expectPage(t, s.send(http.MethodGet, page, nil), http.StatusOK, "state-stopped", ">Start</button>")
	// A second stop finds it stopped: the page says so, in the answer to
	// htmx's form, or after a redirect for a plain one.
	// The message names the refused action, and a live reload keeps it
	// until the next action.
	refused := `<p id="vm-error" class="form-error" role="alert" tabindex="-1">The server couldn&#39;t be stopped in the state it was in.</p>`
	keeps := `hx-get="` + page + `?refused=stop"`
	expectPage(t, s.send(http.MethodPost, page+"/stop", url.Values{}, "HX-Request", "true"), http.StatusConflict,
		refused, keeps, ">Start</button>")
	expectRedirect(t, s.send(http.MethodPost, page+"/stop", url.Values{}), page+"?refused=stop")
	expectPage(t, s.send(http.MethodGet, page+"?refused=stop", nil), http.StatusOK, refused, keeps)
	// Started since, the page still says what was refused, not that the
	// state doesn't allow what it now does.
	w := s.send(http.MethodGet, page+"?refused=start", nil)
	expectPage(t, w, http.StatusOK, "The server couldn&#39;t be started in the state it was in.")
	w = s.send(http.MethodGet, page+"?refused=nonsense", nil)
	expectPage(t, w, http.StatusOK, `hx-get="`+page+`" hx-trigger`)
	lacks(t, w, `id="vm-error"`)
	// A card's refused action goes back home, which says so.
	home := "/?refused=stop&vm=" + v.ID
	expectRedirect(t, s.send(http.MethodPost, page+"/stop", url.Values{"back": {"home"}}), home)
	expectPage(t, s.send(http.MethodGet, home, nil), http.StatusOK,
		`<p id="home-error" class="form-error" role="alert" tabindex="-1">brave-otter couldn&#39;t be stopped in the state it was in.</p>`)
	// Nobody signed in, a server that doesn't exist or that the caller
	// can't see, and an action that isn't one say nothing, nor the name.
	hidden := s.create("ada", "hidden-heron")
	for _, w := range []*httptest.ResponseRecorder{
		s.send(http.MethodGet, home, nil, "X-Test-User", "nobody"),
		s.send(http.MethodGet, "/?refused=stop&vm=nope", nil),
		s.send(http.MethodGet, "/?refused=nonsense&vm="+v.ID, nil),
		s.send(http.MethodGet, "/?refused=stop&vm="+hidden.ID, nil),
		s.send(http.MethodGet, home, nil, "X-Test-Servers", hidden.ID),
	} {
		expectPage(t, w, http.StatusOK)
		lacks(t, w, `id="home-error"`, "hidden-heron", "couldn&#39;t be")
	}
	// From the home page's card, it goes back home.
	expectRedirect(t, s.send(http.MethodPost, page+"/start", url.Values{"back": {"home"}}), "/")
	expectRedirect(t, s.send(http.MethodPost, page+"/terminate", url.Values{}), page)
	s.RunAll()
	w = s.send(http.MethodGet, page, nil)
	expectPage(t, w, http.StatusOK, "state-terminated")
	lacks(t, w, "server-actions", "progress-active")

	// Someone else's server is missing; a form that can't be read is
	// refused.
	other := s.create("ada", "calm-heron")
	expectPage(t, s.send(http.MethodPost, "/vms/"+other.ID+"/terminate", url.Values{}), http.StatusNotFound, "No such server")
	if w := s.send(http.MethodPost, "/vms/"+other.ID+"/stop", nil, "X-Test-User", "ada"); w.Code != http.StatusUnsupportedMediaType {
		t.Errorf("an action without a form = %d", w.Code)
	}
	// An admin acts on anyone's.
	quick := s.create("bob", "quick-lynx")
	expectRedirect(t, s.send(http.MethodPost, "/vms/"+quick.ID+"/terminate", url.Values{}, "X-Test-User", "ada"), "/vms/"+quick.ID)
}

func TestServerActionFails(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	v := s.create("bob", "brave-otter")
	_ = s.Store.Close()
	expectPage(t, s.send(http.MethodPost, "/vms/"+v.ID+"/stop", url.Values{}), http.StatusInternalServerError, "could not be rendered")
}

func TestServerCards(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	w := s.send(http.MethodGet, "/", nil)
	expectPage(t, w, http.StatusOK, "No servers yet", "You have no servers", "/ui/vms/stream?after=")

	brave := s.create("bob", "brave-otter")
	quick := s.create("bob", "quick-lynx")
	s.create("ada", "calm-heron")
	s.running(brave)
	s.running(quick)
	if _, _, err := s.Service.Stop(s.Ctx, quick.ID); err != nil {
		t.Fatal(err)
	}
	s.RunAll()
	s.Clock.Advance(44 * time.Minute)
	w = s.send(http.MethodGet, "/", nil)
	expectPage(t, w, http.StatusOK, "2 servers", `<article class="card server-card" aria-label="brave-otter">`,
		`aria-label="Stop brave-otter"`, `aria-label="Start quick-lynx"`, `<span class="chip">stopped 44m ago</span>`,
		`name="back" value="home"`, "go-dev · local")
	lacks(t, w, "calm-heron", "You have no servers", `aria-label="Stop quick-lynx"`)

	// At most maxCards cards, with the count of all.
	for i := range maxCards {
		s.create("bob", fmt.Sprintf("server-%02d", i))
	}
	w = s.send(http.MethodGet, "/", nil)
	expectPage(t, w, http.StatusOK, fmt.Sprintf("%d servers", maxCards+2))
	if n := strings.Count(w.Body.String(), `<article class="card server-card"`); n != maxCards {
		t.Errorf("%d cards", n)
	}
	lacks(t, w, `aria-label="brave-otter"`)

	// The cards' own reload gets the cards alone.
	w = s.send(http.MethodGet, "/", nil, "HX-Request", "true", "HX-Target", cardsTarget)
	expectPage(t, w, http.StatusOK, `<section id="server-cards"`, `id="cards-all"`, `id="cards-new"`, `id="card-`)
	lacks(t, w, "<html", `id="activity"`)

	// Signed out, as when the session ended while the page was open, the
	// cards' reload is refused rather than answered with no servers.
	w = s.send(http.MethodGet, "/", nil, "HX-Request", "true", "HX-Target", cardsTarget, "X-Test-User", "nobody")
	expectPage(t, w, http.StatusUnauthorized, "Sign in to see servers.")
	lacks(t, w, "No servers yet")
}

func TestServerCardsFail(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	_ = s.Store.Close()
	if w := s.send(http.MethodGet, "/", nil); w.Code != http.StatusInternalServerError {
		t.Errorf("home = %d", w.Code)
	}
	if w := s.send(http.MethodGet, "/", nil, "HX-Request", "true", "HX-Target", cardsTarget); w.Code != http.StatusInternalServerError {
		t.Errorf("cards = %d", w.Code)
	}
}

func TestServersNeedTheirServices(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	u, err := New(Options{VMs: s.Service})
	if err != nil {
		t.Fatal(err)
	}
	r := chi.NewRouter()
	u.Mount(r)
	u.MountStreams(r)
	for _, target := range []string{"/vms", "/ui/vms/stream"} {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, target, nil))
		if w.Code != http.StatusNotFound {
			t.Errorf("GET %s without the other services = %d", target, w.Code)
		}
	}
}

func TestServersStream(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	mine := s.create("bob", "brave-otter")
	theirs := s.create("ada", "calm-heron")
	srv := httptest.NewServer(s.h)
	t.Cleanup(srv.Close)

	open := func(query string, headers ...string) *bufio.Reader {
		t.Helper()
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/ui/vms/stream?after="+s.Feed.Hub().Cursor()+query, nil)
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i+1 < len(headers); i += 2 {
			req.Header.Set(headers[i], headers[i+1])
		}
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = resp.Body.Close() })
		if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "text/event-stream" {
			t.Fatalf("stream = %d %s", resp.StatusCode, resp.Header.Get("Content-Type"))
		}
		return bufio.NewReader(resp.Body)
	}
	// next returns the data of the stream's next event.
	next := func(r *bufio.Reader) string {
		t.Helper()
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				t.Fatal(err)
			}
			if data, ok := strings.CutPrefix(line, "data: "); ok {
				return strings.TrimSpace(data)
			}
		}
	}
	bob := open("")
	bobOne := open("&vm=" + mine.ID)
	adaMine := open("&mine=1", "X-Test-User", "ada")
	adaAll := open("", "X-Test-User", "ada")

	// Bob's streams skip Ada's server, and the one-server stream skips
	// Ada's; Ada's own stream skips Bob's.
	s.RunAll()
	if got := next(bob); got != mine.ID {
		t.Errorf("bob's stream sent %q first", got)
	}
	if got := next(bobOne); got != mine.ID {
		t.Errorf("bob's one-server stream sent %q", got)
	}
	if got := next(adaMine); got != theirs.ID {
		t.Errorf("ada's own stream sent %q", got)
	}
	if got := next(adaAll); got != mine.ID && got != theirs.ID {
		t.Errorf("ada's stream sent %q", got)
	}

	w := s.send(http.MethodGet, "/ui/vms/stream", nil, "X-Test-User", "nobody")
	if w.Code != http.StatusUnauthorized {
		t.Errorf("a stream without a principal = %d", w.Code)
	}
}

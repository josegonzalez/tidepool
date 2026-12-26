package ui

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/hosts"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// hostCaller is who the site's users are to the registered hosts: ada an
// admin, and the others with the site's permissions.
func (s *vmSite) hostCaller(_ context.Context, id string) (hosts.Caller, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := hosts.Caller{UserID: id, Login: "bob", UID: 10001, GID: 10001, Perms: s.perms}
	if id == vmstest.Ada {
		c = hosts.Caller{UserID: id, Login: "ada", UID: 10000, GID: 10000, Admin: true}
	}
	return c, s.permsErr == nil, s.permsErr
}

// host registers db-1 with env=prod, on the profile web with the spec, as
// a host with an agent when agent is set.
func (s *vmSite) host(spec string, agent bool) string {
	s.t.Helper()
	p, err := s.u.hosts.CreateProfile(s.Ctx, vmstest.Ada, "web", config.HostProfileSpec(spec))
	if err != nil {
		s.t.Fatal(err)
	}
	h, err := s.u.hosts.Register(s.Ctx, hosts.Caller{UserID: vmstest.Ada, Admin: true}, hosts.NewHost{Name: "db-1", Address: "192.0.2.10",
		Profile: p.ID, Labels: map[string]string{"env": "prod"}})
	if err != nil {
		s.t.Fatal(err)
	}
	if agent {
		if _, err := s.Store.DB().Exec(`UPDATE hosts SET mode = 'agent', address = NULL`); err != nil {
			s.t.Fatal(err)
		}
	}
	return h.ID
}

func onProd(logins ...string) permissions.Permissions {
	return permissions.Permissions{HostLogins: []permissions.HostLogin{{Labels: permissions.Labels{"env": "prod"}, Logins: logins}}}
}

// fromHosts are the headers of a visit from the list of hosts.
var fromHosts = []string{"Sec-Fetch-Site", "same-origin", "Referer", "http://example.com/hosts"}

// TestHostTerminalPage checks which login the page opens the terminal as,
// and that it connects by itself only for a visit from Tidepool's pages.
func TestHostTerminalPage(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	id := s.host("{}", false)
	page := "/hosts/" + id + "/terminal"
	s.setPerms(onProd("deploy"), nil)

	// The only login needs no choice.
	w := s.send(http.MethodGet, page, nil, fromHosts...)
	expectPage(t, w, http.StatusOK, "<title>deploy on db-1 terminal · Tidepool</title>", `data-socket="/api/hosts/`+id+`/terminal" data-login="deploy"`,
		`<a href="/hosts/`+id+`">db-1</a> <span class="muted">as deploy</span>`, `data-key="esc"`, "vendor/xterm", "terminal/terminal")
	lacks(t, w, "data-terminal-ask", "Use another login", "data-terminal-page hidden")
	if got := w.Header().Get("Content-Security-Policy"); got != TerminalContentSecurityPolicy || !strings.Contains(got, "frame-ancestors 'none'") {
		t.Errorf("CSP %q", got)
	}

	// Any other visit, and one the browser says nothing of, waits for a
	// click.
	for _, site := range []string{"", "none", "same-site", "cross-site", "Same-Origin", "same-origin, cross-site", "bogus"} {
		w := s.send(http.MethodGet, page+"?login=deploy", nil, "Sec-Fetch-Site", site, "Referer", fromHosts[3])
		expectPage(t, w, http.StatusOK, "data-terminal-ask", "Connect to db-1?", `as <strong class="mono">deploy</strong>`, "data-terminal-page hidden")
	}

	// So does one from another of Tidepool's pages: somebody who followed
	// a link signed out comes from the sign-in page, and a terminal shows
	// links others wrote.
	for _, from := range []string{"", "/login?next=" + page, "/account/password", "/", "/hosts/other", "/hosts/other/terminal", "/hosts/" + id + "/x", "/vms/a/terminal", "/sessions/a/live"} {
		if from != "" {
			from = "http://example.com" + from
		}
		w := s.send(http.MethodGet, page+"?login=deploy", nil, "Sec-Fetch-Site", "same-origin", "Referer", from)
		expectPage(t, w, http.StatusOK, "data-terminal-ask")
	}
	for _, from := range []string{"http://evil.example/hosts", "/hosts", "http://%zz/hosts"} {
		w := s.send(http.MethodGet, page, nil, "Sec-Fetch-Site", "same-origin", "Referer", from)
		expectPage(t, w, http.StatusOK, "data-terminal-ask")
	}
	// The pages that link to it need no click.
	for _, from := range []string{"/hosts?q=db", "/hosts/" + id, page} {
		w := s.send(http.MethodGet, page, nil, "Sec-Fetch-Site", "same-origin", "Referer", "http://example.com"+from)
		expectPage(t, w, http.StatusOK, "data-socket")
		lacks(t, w, "data-terminal-ask")
	}

	// Several are offered, and the one picked is used.
	s.setPerms(onProd("deploy", "ubuntu"), nil)
	w = s.send(http.MethodGet, page, nil, fromHosts...)
	expectPage(t, w, http.StatusOK, "Choose the login", `name="login" value="deploy">deploy</button>`, `name="login" value="ubuntu">ubuntu</button>`)
	lacks(t, w, "data-socket", "vendor/xterm", `id="terminal-login"`)
	expectPage(t, s.send(http.MethodGet, page+"?login=ubuntu", nil, fromHosts...), http.StatusOK, `data-login="ubuntu"`,
		`<a class="small terminal-other" href="`+page+`">Use another login</a>`)

	// One they don't have, or that no host has, isn't, and isn't repeated.
	for login, want := range map[string]struct {
		status int
		says   string
	}{
		"root":                              {http.StatusForbidden, "You don&#39;t have that login on this host."},
		"%3Cscript%3Ealert(1)%3C/script%3E": {http.StatusBadRequest, "That is no login a host can have."},
		"root%2Bdb-2":                       {http.StatusBadRequest, "That is no login a host can have."},
		"%1b%5b2J":                          {http.StatusBadRequest, "That is no login a host can have."},
	} {
		w := s.send(http.MethodGet, page+"?login="+login, nil, fromHosts...)
		expectPage(t, w, want.status, want.says, "Choose the login")
		lacks(t, w, "data-socket", "alert(1)", "db-2", "[2J", ">root<")
	}

	// An admin names any, and none is picked for them.
	w = s.send(http.MethodGet, page, nil, append([]string{"X-Test-User", "ada"}, fromHosts...)...)
	expectPage(t, w, http.StatusOK, `id="terminal-login"`, `value=""`)
	lacks(t, w, "data-socket", "Choose the login")
	expectPage(t, s.send(http.MethodGet, page+"?login=root", nil, append([]string{"X-Test-User", "ada"}, fromHosts...)...), http.StatusOK, `data-login="root"`)

	// A host they can't see, or that isn't there, is missing.
	s.setPerms(permissions.Permissions{}, nil)
	expectPage(t, s.send(http.MethodGet, page, nil), http.StatusNotFound, "No such host")
	expectPage(t, s.send(http.MethodGet, "/hosts/nope/terminal", nil, "X-Test-User", "ada"), http.StatusNotFound, "No such host")
	s.setPerms(permissions.Permissions{}, context.DeadlineExceeded)
	if w := s.send(http.MethodGet, page, nil); w.Code != http.StatusInternalServerError {
		t.Errorf("an access that can't be read = %d", w.Code)
	}
}

// TestHostTerminalPageOwnAccounts checks the page where the host's agent
// makes the users' own accounts: an admin's own is offered, and one made
// for someone else never.
func TestHostTerminalPageOwnAccounts(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	page := "/hosts/" + s.host(`{"login_mode": "both"}`, true) + "/terminal"
	if _, err := s.Store.DB().Exec(`INSERT INTO host_accounts (host_id, user_id, login, uid, gid, created_at, made_at)
		SELECT id, ?1, 'bob', 10001, 10001, ?2, ?2 FROM hosts`, vmstest.Bob, s.Clock.Now()); err != nil {
		t.Fatal(err)
	}
	admin := append([]string{"X-Test-User", "ada"}, fromHosts...)
	expectPage(t, s.send(http.MethodGet, page, nil, admin...), http.StatusOK, `value="ada"`)
	w := s.send(http.MethodGet, page+"?login=bob", nil, admin...)
	expectPage(t, w, http.StatusForbidden, "You don&#39;t have that login on this host.")
	lacks(t, w, "data-socket")
	s.setPerms(onProd(permissions.Self), nil)
	expectPage(t, s.send(http.MethodGet, page, nil, fromHosts...), http.StatusOK, `data-login="bob"`)

	// Where only those are allowed, it is the admin's only one.
	spec := config.HostProfileSpec(`{"login_mode": "created"}`)
	var profile string
	if err := s.Store.DB().QueryRow(`SELECT profile_id FROM hosts`).Scan(&profile); err != nil {
		t.Fatal(err)
	}
	if _, err := s.u.hosts.UpdateProfile(s.Ctx, vmstest.Ada, profile, hosts.ProfileChange{Spec: &spec}); err != nil {
		t.Fatal(err)
	}
	expectPage(t, s.send(http.MethodGet, page, nil, admin...), http.StatusOK, `data-login="ada"`)
}

// TestHostTerminalPageRefused checks that the page says why a host has no
// login for the user.
func TestHostTerminalPageRefused(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, spec, problems, want string }{
		{"standing access", `{"standing_access": false}`, "", "allows no standing access"},
		{"an agent", `{"login_mode": "created"}`, "", "has no agent to make them"},
		{"a login", `{}`, "", "You have no login on this host."},
		{"a sound profile", `{}`, `{"recording": "nope"}`, "profile has problems"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := newVMSite(t)
			page := "/hosts/" + s.host(tc.spec, false) + "/terminal"
			p := onProd("deploy")
			if tc.name == "a login" {
				p = permissions.Permissions{ApproveAccess: []permissions.ApproveAccess{{Labels: permissions.Labels{"env": "prod"}}}}
			}
			s.setPerms(p, nil)
			if tc.problems != "" {
				if _, err := s.Store.DB().Exec(`UPDATE host_profile_versions SET spec = ?`, tc.problems); err != nil {
					t.Fatal(err)
				}
			}
			w := s.send(http.MethodGet, page+"?login=deploy", nil, fromHosts...)
			expectPage(t, w, http.StatusForbidden, "No terminal on db-1", tc.want)
			lacks(t, w, "data-socket", "vendor/xterm")
		})
	}
}

// TestHostTerminalNeedsABrowser checks that an API token opens neither the
// page nor the WebSocket.
func TestHostTerminalNeedsABrowser(t *testing.T) {
	t.Parallel()
	for _, route := range []string{"GET /hosts/{id}/terminal", "GET /api/hosts/{id}/terminal"} {
		if r, ok := auth.DefaultRules[route]; !ok || !r.Session {
			t.Errorf("%s has the rule %+v, %v", route, r, ok)
		}
	}
}

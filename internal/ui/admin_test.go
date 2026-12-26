package ui

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/templates"
)

// user returns the user with the username.
func (s *site) user(name string) auth.User {
	s.t.Helper()
	u, err := s.svc.UserByName(context.Background(), name)
	if err != nil {
		s.t.Fatal(err)
	}
	return u
}

// addDeveloper creates a developer with a temporary password.
func (s *site) addDeveloper(name string) auth.User {
	s.t.Helper()
	u, err := s.svc.CreateUser(context.Background(), auth.NewUser{Username: name, Role: auth.RoleDeveloper, Password: adminPassword})
	if err != nil {
		s.t.Fatal(err)
	}
	return u
}

func TestAdminPagesAreForAdmins(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	dev := signedInDeveloper(t, s)
	for _, path := range []string{"/admin", "/admin/users", "/admin/invites", "/admin/groups", "/admin/permission-sets", "/admin/audit"} {
		if w := dev.send(http.MethodGet, path, nil); w.Code != http.StatusForbidden {
			t.Errorf("a developer's GET %s = %d", path, w.Code)
		}
	}
	if w := dev.send(http.MethodPost, "/admin/invites", url.Values{"role": {"admin"}}); w.Code != http.StatusForbidden {
		t.Errorf("a developer's invite = %d", w.Code)
	}
	// Developers don't see the Admin link; admins do, and it leads to
	// the users page.
	if w := dev.send(http.MethodGet, "/account", nil); strings.Contains(w.Body.String(), ">Admin</a>") {
		t.Error("a developer sees the Admin link")
	}
	admin := signedInAdmin(t, s)
	expectPage(t, admin.send(http.MethodGet, "/account", nil), http.StatusOK, `<a href="/admin/users">Admin</a>`)
	expectRedirect(t, admin.send(http.MethodGet, "/admin", nil), "/admin/users")
	// The template pages (#30) share the sidebar.
	expectPage(t, admin.send(http.MethodGet, "/admin/templates", nil), http.StatusOK, `aria-label="Admin"`,
		`<a href="/admin/templates" class="active" aria-current="page">Templates</a>`)
	expectPage(t, admin.send(http.MethodGet, "/admin/templates/new", nil), http.StatusOK,
		`<a href="/admin/templates" class="active" aria-current="true">Templates</a>`, "New template")
	// Signed out, a page goes to sign in.
	expectRedirect(t, s.visitor().send(http.MethodGet, "/admin/users", nil), "/login?next=%2Fadmin%2Fusers")
}

func TestUsersPage(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	admin := signedInAdmin(t, s)
	for i := range usersPerPage {
		s.addDeveloper("dev" + strconv.Itoa(100+i))
	}
	w := admin.send(http.MethodGet, "/admin/users", nil)
	expectPage(t, w, http.StatusOK, "<title>Users · Tidepool</title>", `aria-label="Admin"`,
		`<a href="/admin/users" class="active" aria-current="page">Users</a>`, `<a href="/admin/users" class="active" aria-current="page">Admin</a>`,
		">admin</a>", "temporary password", `href="/admin/users?after=dev148">Next page</a>`)
	if strings.Contains(w.Body.String(), ">dev149<") {
		t.Error("the first page shows more than a page of users")
	}
	expectPage(t, admin.send(http.MethodGet, "/admin/users?after=dev148", nil), http.StatusOK, ">dev149</a>", "First page")
	expectPage(t, admin.send(http.MethodGet, "/admin/users?after=zzz", nil), http.StatusOK, "No more users")
}

func TestUserPage(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	admin := signedInAdmin(t, s)
	signedInDeveloper(t, s)
	vera := s.user("vera")
	page := "/admin/users/" + vera.ID
	expectPage(t, admin.send(http.MethodGet, page, nil), http.StatusOK, "<title>vera · Tidepool</title>", `aria-label="Breadcrumb"`,
		`aria-current="true">Users</a>`, "Save role", "Disable vera", "No SSH keys", "No API tokens", "Create token",
		"Nothing beyond their own servers")
	expectPage(t, admin.send(http.MethodGet, "/admin/users/nope", nil), http.StatusNotFound, "That no longer exists")

	// The admin's own page has no role, state or token controls.
	me := s.user("admin")
	w := admin.send(http.MethodGet, "/admin/users/"+me.ID, nil)
	expectPage(t, w, http.StatusOK, "You can't change your own role.", "Make your own tokens on your Account page.", "Admins can do everything")
	if strings.Contains(w.Body.String(), "Disable admin") {
		t.Error("the admin can disable themselves")
	}
	expectPage(t, admin.send(http.MethodPost, "/admin/users/"+me.ID+"/role", url.Values{"role": {"developer"}}), http.StatusConflict,
		"You can't change your own role")

	// Role.
	expectRedirect(t, admin.send(http.MethodPost, page+"/role", url.Values{"role": {"admin"}}), page+"?saved=role")
	expectPage(t, admin.send(http.MethodGet, page+"?saved=role", nil), http.StatusOK, "The role is saved.")
	if s.user("vera").Role != auth.RoleAdmin {
		t.Error("vera wasn't promoted")
	}
	expectPage(t, admin.send(http.MethodPost, page+"/role", url.Values{"role": {"root"}}), http.StatusBadRequest, "The role must be developer or admin.")
	expectRedirect(t, admin.send(http.MethodPost, page+"/role", url.Values{"role": {"developer"}}), page+"?saved=role")

	// Disable and enable.
	expectRedirect(t, admin.send(http.MethodPost, page+"/disable", url.Values{}), page+"?saved=disabled")
	expectPage(t, admin.send(http.MethodGet, page+"?saved=disabled", nil), http.StatusOK, "The user is disabled", "Offboarding", "Data deleted",
		"Enable vera", "A disabled user can&#39;t have tokens.")
	expectRedirect(t, admin.send(http.MethodPost, page+"/enable", url.Values{}), page+"?saved=enabled")
	expectPage(t, admin.send(http.MethodPost, "/admin/users/"+me.ID+"/disable", url.Values{}), http.StatusConflict, "disable yourself")
	expectPage(t, admin.send(http.MethodPost, page+"/role", nil), http.StatusUnsupportedMediaType, "application/x-www-form-urlencoded")
}

func TestUserPermissionSets(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	admin := signedInAdmin(t, s)
	vera := s.addDeveloper("vera")
	page := "/admin/users/" + vera.ID
	ctx := context.Background()
	sets, err := s.svc.ListPermissionSets(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var viewer auth.PermissionSet
	for _, ps := range sets {
		if ps.Name == "viewer" {
			viewer = ps
		}
	}
	g, err := s.svc.CreateGroup(ctx, auth.GroupInput{Name: new("ops")})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.svc.SetMember(ctx, g.ID, vera.ID, true); err != nil {
		t.Fatal(err)
	}
	user := sets[0]
	for _, ps := range sets {
		if ps.Name == "user" {
			user = ps
		}
	}
	if err := s.svc.SetAssigned(ctx, auth.SubjectGroup, g.ID, user.ID, true); err != nil {
		t.Fatal(err)
	}
	expectPage(t, admin.send(http.MethodGet, page, nil), http.StatusOK, `>ops</a>`, "Through groups:", ">user</a> (ops)",
		`<option value="`+viewer.ID+`">viewer</option>`, "Server actions", "connect")
	expectPage(t, admin.send(http.MethodPost, page+"/permission-sets", url.Values{"set_id": {""}}), http.StatusBadRequest, "Choose one first.")
	expectRedirect(t, admin.send(http.MethodPost, page+"/permission-sets", url.Values{"set_id": {viewer.ID}}), page+"?saved=assigned")
	expectPage(t, admin.send(http.MethodGet, page, nil), http.StatusOK, `aria-label="Unassign viewer"`, "view_sessions, join_read")
	expectRedirect(t, admin.send(http.MethodPost, page+"/permission-sets/"+viewer.ID+"/remove", url.Values{}), page+"?saved=unassigned")
	expectPage(t, admin.send(http.MethodPost, page+"/permission-sets/"+viewer.ID+"/remove", url.Values{}), http.StatusNotFound, "That no longer exists")
	expectPage(t, admin.send(http.MethodPost, page+"/permission-sets", url.Values{"set_id": {"nope"}}), http.StatusNotFound, "That no longer exists")
	expectPage(t, admin.send(http.MethodPost, page+"/permission-sets", nil), http.StatusUnsupportedMediaType, "application/x-www-form-urlencoded")
}

func TestUserTokens(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	admin := signedInAdmin(t, s)
	signedInDeveloper(t, s)
	vera := s.user("vera")
	page := "/admin/users/" + vera.ID
	w := admin.send(http.MethodGet, page, nil)
	id := formID(t, w)
	if strings.Contains(w.Body.String(), `name="scope" value="admin"`) {
		t.Error("the admin scope is offered for another user")
	}
	expectPage(t, admin.send(http.MethodPost, page+"/tokens", url.Values{"form_id": {id}, "name": {"ci"}, "scope": {"vm_control"},
		"expires_in_days": {"0"}}), http.StatusBadRequest, "The expiry must be a whole number of days", `value="vm_control" checked`)
	expectPage(t, admin.send(http.MethodPost, page+"/tokens", url.Values{"name": {"ci"}, "scope": {"read"}, "expires_in_days": {"3"}}),
		http.StatusBadRequest, "This form is out of date.")
	expectPage(t, admin.send(http.MethodPost, page+"/tokens", url.Values{"form_id": {id}, "name": {"ci"}, "scope": {"admin"},
		"expires_in_days": {"3"}}), http.StatusBadRequest, "not admin")
	w = admin.send(http.MethodPost, page+"/tokens", url.Values{"form_id": {id}, "name": {"ci"}, "scope": {"vm_control"},
		"expires_in_days": {"3"}, "servers": {"brave-otter"}})
	expectPage(t, w, http.StatusOK, "Made the token ci.", `id="new-token-value"`, "made by an admin", "brave-otter", "1 of 100")
	value := regexp.MustCompile(`tp_[0-9a-f]{48}`).FindString(w.Body.String())
	if value == "" {
		t.Fatal("the token's value isn't shown")
	}
	expectPage(t, admin.send(http.MethodPost, page+"/tokens", url.Values{"form_id": {id}, "name": {"ci"}, "scope": {"read"},
		"expires_in_days": {"3"}}), http.StatusConflict, "This form was already sent")
	tokens, err := s.svc.ListTokens(context.Background(), vera.ID)
	if err != nil || len(tokens) != 1 {
		t.Fatalf("tokens = %v, %v", tokens, err)
	}
	expectRedirect(t, admin.send(http.MethodPost, page+"/tokens/"+tokens[0].ID+"/revoke", url.Values{}), page+"?saved=revoked")
	expectPage(t, admin.send(http.MethodPost, page+"/tokens/"+tokens[0].ID+"/revoke", url.Values{}), http.StatusNotFound, "That no longer exists")
	expectPage(t, admin.send(http.MethodPost, page+"/tokens", nil), http.StatusUnsupportedMediaType, "application/x-www-form-urlencoded")

	// A user with a temporary password can't have one.
	temp := s.addDeveloper("temp")
	w = admin.send(http.MethodGet, "/admin/users/"+temp.ID, nil)
	expectPage(t, w, http.StatusOK, "must change their temporary password")
	expectPage(t, admin.send(http.MethodPost, "/admin/users/"+temp.ID+"/tokens", url.Values{"form_id": {"x1"}, "name": {"ci"},
		"scope": {"read"}, "expires_in_days": {"3"}}), http.StatusConflict, "must change their temporary password")
}

// proxyAdminSite is a site whose auth proxy makes members of "admins"
// admins.
func proxyAdminSite(t *testing.T) *site {
	t.Helper()
	s := newSite(t)
	s.cfg.Auth.Proxy = config.AuthProxy{TrustedProxies: []string{"192.0.2.0/24"}, TrustedProxiesExplicit: true, UserHeader: "X-User",
		GroupsHeader: "X-Groups", AdminGroup: "admins"}
	return s
}

func TestUserTokensFromAProxyAdmin(t *testing.T) {
	t.Parallel()
	s := proxyAdminSite(t)
	signedInDeveloper(t, s)
	vera := s.user("vera")
	pa := s.visitor()
	pa.header.Set("X-User", "pat")
	pa.header.Set("X-Groups", "admins")
	expectPage(t, pa.send(http.MethodGet, "/admin/users/"+vera.ID, nil), http.StatusOK, "Only an admin by stored role")
	expectPage(t, pa.send(http.MethodPost, "/admin/users/"+vera.ID+"/tokens", url.Values{"form_id": {"x1"}, "name": {"ci"},
		"scope": {"read"}, "expires_in_days": {"3"}}), http.StatusForbidden, "Only an admin by stored role")
	expectPage(t, pa.send(http.MethodGet, "/admin/invites", nil), http.StatusOK,
		`value="admin" disabled><span>Admin <span class="muted">only an admin by stored role can invite admins</span>`)
	expectPage(t, pa.send(http.MethodPost, "/admin/invites", url.Values{"form_id": {"x2"}, "role": {"admin"}, "expires_in_days": {"3"}}),
		http.StatusForbidden, "Only an admin by stored role can invite admins")
	expectPage(t, pa.send(http.MethodPost, "/admin/invites", url.Values{"form_id": {"x3"}, "role": {"developer"}, "expires_in_days": {"3"}}),
		http.StatusOK, "Made an invite for the developer role.")
}

func TestInvitesPage(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	admin := signedInAdmin(t, s)
	w := admin.send(http.MethodGet, "/admin/invites", nil)
	expectPage(t, w, http.StatusOK, "<title>Invites · Tidepool</title>", "No pending invites", `value="7"`)
	id := formID(t, w)
	expectPage(t, admin.send(http.MethodPost, "/admin/invites", url.Values{"form_id": {id}, "role": {"admin"}, "expires_in_days": {"31"}}),
		http.StatusBadRequest, "from 1 to 30", `value="admin" checked`, `value="31"`)
	expectPage(t, admin.send(http.MethodPost, "/admin/invites", url.Values{"role": {"admin"}, "expires_in_days": {"3"}}),
		http.StatusBadRequest, "This form is out of date.")
	expectPage(t, admin.send(http.MethodPost, "/admin/invites", url.Values{"form_id": {id}, "role": {"root"}, "expires_in_days": {"3"}}),
		http.StatusBadRequest, "The role must be developer or admin.")
	w = admin.send(http.MethodPost, "/admin/invites", url.Values{"form_id": {id}, "role": {"admin"}, "expires_in_days": {"3"}})
	expectPage(t, w, http.StatusOK, "Made an invite for the admin role.", "http://example.com/invite?token=tpi_", ">Admin", "Dec 19, 2026")
	expectPage(t, admin.send(http.MethodPost, "/admin/invites", url.Values{"form_id": {id}, "role": {"admin"}, "expires_in_days": {"3"}}),
		http.StatusConflict, "This form was already sent")
	s.cfg.Server.PublicURL = "https://tidepool.example.com"
	w = admin.send(http.MethodPost, "/admin/invites", url.Values{"form_id": {"another"}, "role": {"developer"}, "expires_in_days": {"1"}})
	expectPage(t, w, http.StatusOK, "https://tidepool.example.com/invite?token=tpi_")

	invites, err := s.svc.ListInvites(context.Background())
	if err != nil || len(invites) != 2 {
		t.Fatalf("invites = %v, %v", invites, err)
	}
	expectRedirect(t, admin.send(http.MethodPost, "/admin/invites/"+invites[0].ID+"/revoke", url.Values{}), "/admin/invites?revoked=1")
	expectPage(t, admin.send(http.MethodGet, "/admin/invites?revoked=1", nil), http.StatusOK, "The invite is revoked")
	expectPage(t, admin.send(http.MethodPost, "/admin/invites/"+invites[0].ID+"/revoke", url.Values{}), http.StatusNotFound, "That no longer exists")
	expectPage(t, admin.send(http.MethodPost, "/admin/invites", nil), http.StatusUnsupportedMediaType, "application/x-www-form-urlencoded")
}

func TestGroupPages(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	admin := signedInAdmin(t, s)
	vera := s.addDeveloper("vera")
	expectPage(t, admin.send(http.MethodGet, "/admin/groups", nil), http.StatusOK, "No groups yet", "groups header isn't set")
	expectPage(t, admin.send(http.MethodPost, "/admin/groups", url.Values{"name": {" bad name! "}, "description": {"d"}}),
		http.StatusBadRequest, "The name must", `value="bad name!"`)
	w := admin.send(http.MethodPost, "/admin/groups", url.Values{"name": {"ops"}, "description": {"Operations"}, "proxy_group": {"ops-team"}})
	loc := w.Header().Get("Location")
	if w.Code != http.StatusSeeOther || !strings.HasPrefix(loc, "/admin/groups/") || !strings.HasSuffix(loc, "?saved=created") {
		t.Fatalf("create = %d %q", w.Code, loc)
	}
	page := strings.TrimSuffix(loc, "?saved=created")
	expectPage(t, admin.send(http.MethodPost, "/admin/groups", url.Values{"name": {"OPS"}}), http.StatusConflict, "That name is taken.")
	expectPage(t, admin.send(http.MethodGet, loc, nil), http.StatusOK, "The group is made.", `value="Operations"`, `value="ops-team"`, "No members yet")
	expectPage(t, admin.send(http.MethodGet, "/admin/groups", nil), http.StatusOK, ">ops</a>", "ops-team", "1 groups")

	// Edit.
	expectRedirect(t, admin.send(http.MethodPost, page, url.Values{"name": {"operations"}, "description": {""}, "proxy_group": {""}}), page+"?saved=saved")
	expectPage(t, admin.send(http.MethodGet, page+"?saved=saved", nil), http.StatusOK, "The group is saved.", "<h1>operations</h1>")
	other, err := s.svc.CreateGroup(context.Background(), auth.GroupInput{Name: new("other"), ProxyGroup: new("taken")})
	if err != nil {
		t.Fatal(err)
	}
	expectPage(t, admin.send(http.MethodPost, page, url.Values{"name": {"operations"}, "proxy_group": {"taken"}}), http.StatusConflict,
		"Another group is linked", `value="taken"`)

	// Members.
	expectPage(t, admin.send(http.MethodPost, page+"/members", url.Values{"username": {"nobody"}}), http.StatusNotFound,
		"No user has that username.", `value="nobody"`)
	expectRedirect(t, admin.send(http.MethodPost, page+"/members", url.Values{"username": {"VERA"}}), page+"?saved=added")
	expectPage(t, admin.send(http.MethodGet, page+"?saved=added", nil), http.StatusOK, "The member is added.", ">vera</a>", "an admin")
	expectRedirect(t, admin.send(http.MethodPost, page+"/members/"+vera.ID+"/remove", url.Values{}), page+"?saved=removed")
	expectPage(t, admin.send(http.MethodPost, page+"/members/"+vera.ID+"/remove", url.Values{}), http.StatusNotFound, "That no longer exists")

	// Permission sets.
	sets, err := s.svc.ListPermissionSets(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	expectPage(t, admin.send(http.MethodPost, page+"/permission-sets", url.Values{}), http.StatusBadRequest, "Choose one first.")
	expectRedirect(t, admin.send(http.MethodPost, page+"/permission-sets", url.Values{"set_id": {sets[0].ID}}), page+"?saved=assigned")
	expectPage(t, admin.send(http.MethodGet, page, nil), http.StatusOK, `aria-label="Unassign `+sets[0].Name+`"`)
	expectRedirect(t, admin.send(http.MethodPost, page+"/permission-sets/"+sets[0].ID+"/remove", url.Values{}), page+"?saved=unassigned")
	expectPage(t, admin.send(http.MethodPost, page+"/permission-sets/"+sets[0].ID+"/remove", url.Values{}), http.StatusNotFound, "That no longer exists")

	// Delete.
	expectRedirect(t, admin.send(http.MethodPost, page+"/delete", url.Values{}), "/admin/groups?deleted=1")
	expectPage(t, admin.send(http.MethodGet, "/admin/groups?deleted=1", nil), http.StatusOK, "The group is deleted", ">other</a>")
	expectPage(t, admin.send(http.MethodGet, page, nil), http.StatusNotFound, "That group no longer exists", `aria-current="true">Groups</a>`)
	expectPage(t, admin.send(http.MethodPost, page+"/delete", url.Values{}), http.StatusNotFound, "That group no longer exists")
	for _, path := range []string{"/admin/groups", "/admin/groups/" + other.ID, "/admin/groups/" + other.ID + "/members", "/admin/groups/" + other.ID + "/permission-sets"} {
		expectPage(t, admin.send(http.MethodPost, path, nil), http.StatusUnsupportedMediaType, "application/x-www-form-urlencoded")
	}
}

func TestPermissionSetPages(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	admin := signedInAdmin(t, s)
	vera := s.addDeveloper("vera")
	ops, err := s.svc.CreateGroup(context.Background(), auth.GroupInput{Name: new("ops")})
	if err != nil {
		t.Fatal(err)
	}
	expectPage(t, admin.send(http.MethodGet, "/admin/permission-sets", nil), http.StatusOK, "<title>Permission sets · Tidepool</title>",
		">co-owner</a>", ">viewer</a>", "Server actions:</span> view_sessions, join_read")
	expectPage(t, admin.send(http.MethodPost, "/admin/permission-sets", url.Values{"name": {"viewer"}}), http.StatusConflict, "That name is taken.", `value="viewer"`)
	w := admin.send(http.MethodPost, "/admin/permission-sets", url.Values{"name": {"go devs"}, "description": {"Go developers"}})
	loc := w.Header().Get("Location")
	if w.Code != http.StatusSeeOther || !strings.HasSuffix(loc, "?saved=created") {
		t.Fatalf("create = %d %q", w.Code, loc)
	}
	page := strings.TrimSuffix(loc, "?saved=created")
	expectPage(t, admin.send(http.MethodGet, loc, nil), http.StatusOK, "The permission set is made", `value="Go developers"`,
		"Save permission set", "Not assigned to anyone", "Delete permission set", `<option value="`+ops.ID+`">ops</option>`)

	// Save the editor: templates are picked by name and saved by id.
	me := s.user("admin")
	goDev, err := s.tpl.Create(context.Background(), me.ID, "go-dev", config.TemplateSpec(`{"provider":"docker"}`))
	if err != nil {
		t.Fatal(err)
	}
	python, err := s.tpl.Create(context.Background(), me.ID, "python", config.TemplateSpec(`{"provider":"docker"}`))
	if err != nil {
		t.Fatal(err)
	}
	expectPage(t, admin.send(http.MethodGet, page, nil), http.StatusOK, `value="*"><span>Any template</span>`,
		`value="`+goDev.ID+`"><span>go-dev</span>`, `value="`+python.ID+`"><span>python</span>`)
	form := url.Values{"name": {"go devs"}, "description": {"Go developers"}, "templates": {goDev.ID, python.ID}, "grantable": {"viewer, go devs"},
		"server": {"connect", "pause"}, "watch": {"shared"}, "port_forwarding": {"1"}, "host_shell": {"1"},
		"rules": {"host_logins:\n  - labels: { env: prod }\n    logins: [deploy]\nrequest_access:\n  - labels: { env: prod }\n    logins: [root]\n"}}
	expectRedirect(t, admin.send(http.MethodPost, page, form), page+"?saved=saved")
	w = admin.send(http.MethodGet, page+"?saved=saved", nil)
	expectPage(t, w, http.StatusOK, "The permission set is saved.", `value="`+goDev.ID+`" checked><span>go-dev</span>`, `value="*"><span>Any template</span>`, `value="connect" checked`, `value="pause" checked`,
		`<option value="shared" selected>`, `name="port_forwarding" value="1" checked`, "logins:", "deploy", "Changed Dec 16, 2026")
	id := strings.TrimPrefix(page, "/admin/permission-sets/")
	ps, err := s.svc.GetPermissionSet(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	if p := ps.Permissions; len(p.HostLogins) != 1 || len(p.RequestAccess) != 1 || p.RequestAccess[0].Logins[0] != "root" || p.HostLogins[0].Labels["env"] != "prod" || !p.PortForwarding || p.BreakGlass ||
		p.Recordings.Watch != permissions.RecordingsShared || strings.Join(p.Grantable, "|") != "go devs|viewer" || !slices.Equal(slices.Sorted(slices.Values(p.Templates)), slices.Sorted(slices.Values([]string{goDev.ID, python.ID}))) {
		t.Errorf("saved = %+v", p)
	}
	expectPage(t, admin.send(http.MethodGet, "/admin/permission-sets", nil), http.StatusOK, "Templates:</span> go-dev, python")

	// A deleted template stays listed, checked, until it is unchecked.
	if err := s.tpl.Delete(context.Background(), python.ID); err != nil {
		t.Fatal(err)
	}
	expectPage(t, admin.send(http.MethodGet, page, nil), http.StatusOK, `value="go devs, viewer"`,
		`value="`+python.ID+`" disabled><span>`+python.ID+` (deleted; grants nothing, and saving drops it)</span>`)
	expectPage(t, admin.send(http.MethodGet, "/admin/permission-sets", nil), http.StatusOK, "Templates:</span> "+python.ID+" (deleted), go-dev")

	// Errors keep what was typed; a deleted template can't be sent.
	bad := url.Values{"name": {"go devs"}, "templates": {"*", python.ID}, "rules": {"host_logins:\n  - logins: [deploy]\n"}}
	expectPage(t, admin.send(http.MethodPost, page, bad), http.StatusBadRequest, "The permissions.templates[1] names no template",
		`value="*" checked><span>Any template</span>`, `value="`+python.ID+`" disabled>`, `value="`+goDev.ID+`"><span>go-dev</span>`)
	bad.Del("templates")
	bad.Set("rules", "host_logins: []\n---\nenroll_hosts: []\n")
	expectPage(t, admin.send(http.MethodPost, page, bad), http.StatusBadRequest, "The host rules must be YAML or JSON", "one document only")
	bad.Set("rules", "nope: [")
	expectPage(t, admin.send(http.MethodPost, page, bad), http.StatusBadRequest, "The host rules must be YAML or JSON", "nope: [")
	bad.Set("rules", "unknown: 1")
	expectPage(t, admin.send(http.MethodPost, page, bad), http.StatusBadRequest, "The host rules must be YAML or JSON")
	// Saving as the page offers it drops the deleted template.
	keep := url.Values{"name": {"go devs"}, "templates": {goDev.ID}, "grantable": {"viewer, go devs"}}
	expectRedirect(t, admin.send(http.MethodPost, page, keep), page+"?saved=saved")
	if ps, err := s.svc.GetPermissionSet(context.Background(), id); err != nil || strings.Join(ps.Permissions.Templates, ",") != goDev.ID {
		t.Errorf("after the save = %+v, %v", ps.Permissions.Templates, err)
	}

	// Assignments.
	expectPage(t, admin.send(http.MethodPost, page+"/assignments", url.Values{"kind": {"user"}, "username": {"nobody"}}), http.StatusNotFound,
		"No user has that username.", `value="nobody"`)
	expectPage(t, admin.send(http.MethodPost, page+"/assignments", url.Values{"kind": {"group"}}), http.StatusBadRequest, "Choose one first.")
	expectPage(t, admin.send(http.MethodPost, page+"/assignments", url.Values{"kind": {"other"}}), http.StatusBadRequest, "Choose one first.")
	expectRedirect(t, admin.send(http.MethodPost, page+"/assignments", url.Values{"kind": {"user"}, "username": {"vera"}}), page+"?saved=assigned")
	expectRedirect(t, admin.send(http.MethodPost, page+"/assignments", url.Values{"kind": {"group"}, "group_id": {ops.ID}}), page+"?saved=assigned")
	expectPage(t, admin.send(http.MethodGet, page, nil), http.StatusOK, `<a href="/admin/users/`+vera.ID+`">vera</a>`,
		`<a href="/admin/groups/`+ops.ID+`">ops</a>`, `aria-label="Unassign from vera"`)
	expectRedirect(t, admin.send(http.MethodPost, page+"/assignments/user/"+vera.ID+"/remove", url.Values{}), page+"?saved=unassigned")
	expectPage(t, admin.send(http.MethodPost, page+"/assignments/user/"+vera.ID+"/remove", url.Values{}), http.StatusNotFound, "That no longer exists")

	for _, path := range []string{"/admin/permission-sets", page, page + "/assignments"} {
		expectPage(t, admin.send(http.MethodPost, path, nil), http.StatusUnsupportedMediaType, "application/x-www-form-urlencoded")
	}

	// Delete.
	expectRedirect(t, admin.send(http.MethodPost, page+"/delete", url.Values{}), "/admin/permission-sets?deleted=1")
	expectPage(t, admin.send(http.MethodGet, "/admin/permission-sets?deleted=1", nil), http.StatusOK, "The permission set is deleted")
	expectPage(t, admin.send(http.MethodGet, page, nil), http.StatusNotFound, "That no longer exists")
	expectPage(t, admin.send(http.MethodPost, page+"/delete", url.Values{}), http.StatusNotFound, "That no longer exists")
}

func TestConfigPermissionSets(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	admin := signedInAdmin(t, s)
	s.cfg.PermissionSets = config.PermissionSets{{Name: "viewer", Description: "From the file",
		Permissions: permissions.Permissions{Server: []string{permissions.ServerConnect}, BreakGlass: true}}}
	sets, err := s.svc.ListPermissionSets(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var declared, hidden auth.PermissionSet
	for _, ps := range sets {
		switch {
		case ps.Source == auth.SourceConfig:
			declared = ps
		case ps.HiddenByConfig:
			hidden = ps
		}
	}
	expectPage(t, admin.send(http.MethodGet, "/admin/permission-sets", nil), http.StatusOK, `<span class="chip">config</span>`, "hidden by config")
	w := admin.send(http.MethodGet, "/admin/permission-sets/"+url.PathEscape(declared.ID), nil)
	expectPage(t, w, http.StatusOK, "Declared in the configuration file", `fieldset class="plain" disabled`, "Assign to a user")
	for _, absent := range []string{"Save permission set", "Delete permission set"} {
		if strings.Contains(w.Body.String(), absent) {
			t.Errorf("a declared set's page has %q", absent)
		}
	}
	expectPage(t, admin.send(http.MethodPost, "/admin/permission-sets/"+url.PathEscape(declared.ID), url.Values{"name": {"x"}}),
		http.StatusConflict, "managed in the configuration file")
	w = admin.send(http.MethodGet, "/admin/permission-sets/"+hidden.ID, nil)
	expectPage(t, w, http.StatusOK, "applies instead", "Delete permission set")
	if strings.Contains(w.Body.String(), "Assign to a user") {
		t.Error("a hidden set can be assigned")
	}
	expectPage(t, admin.send(http.MethodPost, "/admin/permission-sets/"+hidden.ID+"/assignments", url.Values{"kind": {"user"}, "username": {"admin"}}),
		http.StatusConflict, "managed in the configuration file")
	expectPage(t, admin.send(http.MethodPost, "/admin/permission-sets/"+url.PathEscape(declared.ID)+"/delete", url.Values{}),
		http.StatusConflict, "managed in the configuration file")
}

// auditEntries records n entries with the action.
func (s *site) auditEntries(action string, n int) {
	s.t.Helper()
	for range n {
		if err := s.rec.Record(context.Background(), audit.Entry{Action: action, Target: audit.Target{Type: "test", Name: "thing"},
			Details: map[string]any{"note": "hello"}}); err != nil {
			s.t.Fatal(err)
		}
	}
}

func TestAuditPage(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	admin := signedInAdmin(t, s)
	s.auditEntries("test.thing", audit.DefaultLimit+1)
	w := admin.send(http.MethodGet, "/admin/audit", nil)
	expectPage(t, w, http.StatusOK, "<title>Audit log · Tidepool</title>", "test.thing", `href="/api/admin/audit/export" download`,
		"Older entries", "Search with a query or a range first", "&#34;note&#34;: &#34;hello&#34;")
	next := regexp.MustCompile(`href="(/admin/audit\?cursor=[^"]+)">Older entries`).FindStringSubmatch(w.Body.String())
	if next == nil {
		t.Fatal("no link to older entries")
	}
	expectPage(t, admin.send(http.MethodGet, strings.ReplaceAll(next[1], "&amp;", "&"), nil), http.StatusOK, "Newest entries")

	q := url.Values{"q": {"action:test.thing"}, "from": {"2026-12-16T00:00"}, "to": {"2026-12-17T00:00:00"}}
	w = admin.send(http.MethodGet, "/admin/audit?"+q.Encode(), nil)
	expectPage(t, w, http.StatusOK, `value="action:test.thing"`, "Count matching entries",
		`href="/api/admin/audit/export?from=2026-12-16T00%3A00%3A00Z&amp;q=action%3Atest.thing&amp;to=2026-12-17T00%3A00%3A00Z"`)
	expectPage(t, admin.send(http.MethodGet, "/admin/audit?q=action:nothing.here", nil), http.StatusOK, "No entries match")
	w = admin.send(http.MethodGet, "/admin/audit?q=(", nil)
	expectPage(t, w, http.StatusBadRequest, "The query is invalid at column")
	if strings.Contains(w.Body.String(), "Export CSV") {
		t.Error("a search that fails is offered for export")
	}
	expectPage(t, admin.send(http.MethodGet, "/admin/audit?from=yesterday", nil), http.StatusBadRequest, "The from time must be")
	expectPage(t, admin.send(http.MethodGet, "/admin/audit?to=nope", nil), http.StatusBadRequest, "The to time must be")
	expectPage(t, admin.send(http.MethodGet, "/admin/audit?cursor=nope", nil), http.StatusBadRequest, "Cursor is not one")
}

func TestAuditPurge(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	admin := signedInAdmin(t, s)
	s.auditEntries("test.erase", 3)
	s.auditEntries("test.keep", 2)
	base := url.Values{"q": {"action:test.erase"}, "reason": {"erasure request"}}
	with := func(extra url.Values) url.Values {
		v := url.Values{}
		for k, vals := range base {
			v[k] = vals
		}
		for k, vals := range extra {
			v[k] = vals
		}
		return v
	}
	expectPage(t, admin.send(http.MethodPost, "/admin/audit/purge", url.Values{"q": {"action:test.erase"}, "step": {"count"}}),
		http.StatusBadRequest, "A purge needs a reason.")
	expectPage(t, admin.send(http.MethodPost, "/admin/audit/purge", url.Values{"q": {"("}, "reason": {"r"}}),
		http.StatusBadRequest, "The query is invalid")
	expectPage(t, admin.send(http.MethodPost, "/admin/audit/purge", url.Values{"reason": {"r"}}),
		http.StatusBadRequest, "A purge needs a query or a time range")
	expectPage(t, admin.send(http.MethodPost, "/admin/audit/purge", with(url.Values{"step": {"count"}})), http.StatusOK,
		"<strong>3</strong> entries match", `name="expected_count" value="3"`, "Delete 3 entries", "erasure request")
	expectPage(t, admin.send(http.MethodPost, "/admin/audit/purge", with(url.Values{"step": {"purge"}})), http.StatusBadRequest,
		"Count the matching entries first.")
	expectPage(t, admin.send(http.MethodPost, "/admin/audit/purge", with(url.Values{"step": {"purge"}, "expected_count": {"3"}})),
		http.StatusBadRequest, `Type &#34;purge&#34; to confirm.`, "Delete 3 entries")
	expectPage(t, admin.send(http.MethodPost, "/admin/audit/purge", with(url.Values{"step": {"purge"}, "expected_count": {"2"}, "confirm": {"purge"}})),
		http.StatusConflict, "3 entries match now, not 2.", `name="expected_count" value="3"`)
	w := admin.send(http.MethodPost, "/admin/audit/purge", with(url.Values{"step": {"purge"}, "expected_count": {"3"}, "confirm": {"purge"}}))
	expectPage(t, w, http.StatusOK, "Deleted 3 audit entries.", "No entries match")
	page, err := s.rec.Search(context.Background(), audit.Query{Filter: audit.Filter{Query: "action:test.*"}})
	if err != nil || len(page.Events) != 2 {
		t.Errorf("left = %+v, %v", page.Events, err)
	}
	s.rec.Flush()
	page, err = s.rec.Search(context.Background(), audit.Query{Filter: audit.Filter{Query: "action:audit.purge*"}})
	if err != nil {
		t.Fatal(err)
	}
	var actions []string
	for _, ev := range page.Events {
		actions = append(actions, ev.Action+" "+ev.Outcome)
	}
	if got := strings.Join(actions, ","); !strings.Contains(got, "audit.purge success") || !strings.Contains(got, "audit.purge_denied failure") {
		t.Errorf("purge entries = %s", got)
	}
	expectPage(t, admin.send(http.MethodPost, "/admin/audit/purge", nil), http.StatusUnsupportedMediaType, "application/x-www-form-urlencoded")
	// A count of nothing can't be deleted.
	expectPage(t, admin.send(http.MethodPost, "/admin/audit/purge", url.Values{"q": {"action:none"}, "reason": {"r"}}), http.StatusOK,
		"<strong>0</strong> entries match", "Delete 0 entries</button>")
}

func TestAdminFailures(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	me := s.user("admin")
	g, err := s.svc.CreateGroup(context.Background(), auth.GroupInput{Name: new("ops")})
	if err != nil {
		t.Fatal(err)
	}
	// The pages can't be read without the database. The router has no
	// auth middleware, which would need the database too.
	bare := chi.NewRouter()
	s.u.Mount(bare)
	_ = s.st.Close()
	for _, path := range []string{"/admin/users", "/admin/users/" + me.ID, "/admin/invites", "/admin/groups", "/admin/groups/" + g.ID,
		"/admin/permission-sets", "/admin/permission-sets/viewer", "/admin/audit"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		w := httptest.NewRecorder()
		r := req.WithContext(auth.WithPrincipal(req.Context(), &auth.Principal{User: me, Role: auth.RoleAdmin, Method: auth.MethodSession}))
		bare.ServeHTTP(w, r)
		if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), "Something went wrong") {
			t.Errorf("GET %s without a database = %d", path, w.Code)
		}
	}
}

func TestAdminErrorMessages(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		err    error
		status int
		want   string
	}{
		{auth.ErrLastAdmin, http.StatusConflict, "last enabled admin"},
		{auth.ErrTooManyTokens, http.StatusConflict, "This user has 100 tokens"},
		{&audit.PurgeError{Deleted: 4}, http.StatusInternalServerError, "after deleting 4 entries"},
		{errInviteDays, http.StatusBadRequest, "The expiry must be a whole number of days from 1 to 30."},
	} {
		status, msg := adminError(c.err)
		if status != c.status || !strings.Contains(msg, c.want) {
			t.Errorf("adminError(%v) = %d %q", c.err, status, msg)
		}
	}
}

func TestTemplateOptions(t *testing.T) {
	t.Parallel()
	all := []templates.Ref{{ID: "T1", Name: "go"}, {ID: "T2", Name: "go", Hidden: true}, {ID: "config:rust", Name: "rust"}}
	chosen := []auth.TemplateRef{{ID: "*", Name: "*"}, {ID: "config:rust", Name: "rust"}, {ID: "T2", Name: "go", Hidden: true}, {Name: "python"}, {ID: "T9"}}
	var got []string
	for _, o := range templateOptions(all, chosen) {
		got = append(got, fmt.Sprintf("%s=%s:%v:%v", o.Value, o.Label, o.Checked, o.Disabled))
	}
	want := "*=Any template:true:false T1=go:false:false T2=go (hidden by the configuration file):true:false config:rust=rust:true:false " +
		"python=python (no such template):true:false T9=T9 (deleted; grants nothing, and saving drops it):false:true"
	if strings.Join(got, " ") != want {
		t.Errorf("options = %s", strings.Join(got, " "))
	}
	// Without the hidden template chosen, it isn't offered.
	got = nil
	for _, o := range templateOptions(all, nil) {
		got = append(got, o.Value)
	}
	want = "* T1 config:rust"
	if strings.Join(got, " ") != want {
		t.Errorf("options = %s", strings.Join(got, " "))
	}
	if l := templateLabel(auth.TemplateRef{ID: "*", Name: "*"}); l != "any template" {
		t.Errorf("label of * = %q", l)
	}
	refs, err := (&UI{}).templateRefs(context.Background())
	if refs != nil || err != nil {
		t.Errorf("without templates = %v, %v", refs, err)
	}
}

package ui

import (
	"bufio"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/previews"
	"github.com/josegonzalez/tidepool/internal/recording"
	"github.com/josegonzalez/tidepool/internal/templates"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// permSet makes a permission set with the server actions.
func (s *vmSite) permSet(name string, p permissions.Permissions) auth.PermissionSet {
	s.t.Helper()
	ps, err := s.auth.CreatePermissionSet(s.Ctx, auth.PermissionSetInput{Name: &name, Permissions: &p})
	if err != nil {
		s.t.Fatal(err)
	}
	return ps
}

// share grants the set on the server to the user or group, as an admin.
func (s *vmSite) share(v vms.VM, kind, subject, set string) {
	s.t.Helper()
	if _, err := s.auth.SetGrant(s.Ctx, auth.GrantRequest{Server: audit.Target{Type: "vm", ID: v.ID, Name: v.Name}, OwnerID: v.OwnerID,
		Kind: kind, Subject: subject, Set: set, GranterID: vmstest.Ada, Any: true}); err != nil {
		s.t.Fatal(err)
	}
}

func gus(headers ...string) []string { return append([]string{"X-Test-User", "gus"}, headers...) }

// The owner's sharing card: the grants, the form with the sets they
// may grant, and what it says of the owner being root.
func TestSharingCard(t *testing.T) {
	t.Parallel()
	s := newVMSiteWith(t, nil, true)
	v := s.create("bob", "brave-otter")
	s.running(v)
	page := "/vms/" + v.ID
	pairing := s.permSet("pairing", permissions.Permissions{Server: []string{permissions.ServerConnect, permissions.ServerStop}})
	s.permSet("watching", permissions.Permissions{Server: []string{permissions.ServerViewSessions}})

	// Without a grantable set bob sees the card, and no form.
	w := s.send(http.MethodGet, page, nil)
	expectPage(t, w, http.StatusOK, "data-sharing", `data-empty="grants"`, "data-no-sets")
	lacks(t, w, `id="share-add"`, "data-shared-with-you")
	// A form posted anyway is refused on the page.
	form := url.Values{"kind": {"user"}, "subject": {"gus"}, "set": {pairing.ID}}
	expectPage(t, s.send(http.MethodPost, page+"/grants", form, "HX-Request", "true"), http.StatusForbidden, `id="vm-sharing-error"`)

	owners := s.permSet("owners", permissions.Permissions{Grantable: []string{"pairing"}})
	if err := s.auth.SetAssigned(s.Ctx, auth.SubjectUser, vmstest.Bob, owners.ID, true); err != nil {
		t.Fatal(err)
	}
	w = s.send(http.MethodGet, page, nil)
	expectPage(t, w, http.StatusOK, `id="share-add"`, `<option value="`+pairing.ID+`">pairing</option>`,
		"As root on this server, its owner can see those accounts and their files.", "nothing from their own sets",
		"the server's data volume is open to every account on it", "terminal sessions here are always recorded in full; file transfers stay metadata-only")
	lacks(t, w, ">watching</option>", "data-no-sets")
	// An admin may grant any set.
	expectPage(t, s.send(http.MethodGet, page, nil, "X-Test-User", "ada"), http.StatusOK, ">watching</option>", ">pairing</option>")

	// Sharing it lists the grant, with what its set allows.
	expectRedirect(t, s.send(http.MethodPost, page+"/grants", form), page)
	w = s.send(http.MethodGet, page, nil)
	expectPage(t, w, http.StatusOK, `data-grant="user:gus"`, "pairing: connect, stop", "by bob", `id="share-remove-user-`+gusID+`"`)
	lacks(t, w, `data-empty="grants"`)

	// What the rules refuse says why, in the card.
	for name, c := range map[string]struct {
		form url.Values
		code int
		want string
	}{
		"no subject":      {url.Values{"kind": {"user"}, "subject": {" "}, "set": {pairing.ID}}, http.StatusNotFound, "vm-sharing-error"},
		"an unknown user": {url.Values{"kind": {"user"}, "subject": {"nobody"}, "set": {pairing.ID}}, http.StatusNotFound, "vm-sharing-error"},
		"the owner":       {url.Values{"kind": {"user"}, "subject": {"bob"}, "set": {pairing.ID}}, http.StatusConflict, "The server&#39;s owner needs no grant."},
		"a bad kind":      {url.Values{"kind": {"team"}, "subject": {"gus"}, "set": {pairing.ID}}, http.StatusNotFound, "vm-sharing-error"},
	} {
		w := s.send(http.MethodPost, page+"/grants", c.form, "HX-Request", "true")
		if w.Code != c.code || !strings.Contains(w.Body.String(), c.want) {
			t.Errorf("%s = %d, with the error %v", name, w.Code, strings.Contains(w.Body.String(), c.want))
		}
	}

	// Removing the grant empties the list, and a second removal finds
	// none.
	remove := url.Values{"kind": {"user"}, "subject": {gusID}}
	expectRedirect(t, s.send(http.MethodPost, page+"/grants/remove", remove), page)
	expectPage(t, s.send(http.MethodGet, page, nil), http.StatusOK, `data-empty="grants"`)
	expectPage(t, s.send(http.MethodPost, page+"/grants/remove", remove, "HX-Request", "true"), http.StatusNotFound, `id="vm-sharing-error"`)

	// A template that turns sharing off says so, and offers no form.
	sp, err := config.ParseTemplateSpec([]byte(`{"provider": "fake", "image": "tidepool-go", "size": "small", "regions": ["local", "remote"],
		"agent_install": "cloud_init", "sharing": false}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Templates.Update(s.Ctx, vmstest.Ada, s.Template.ID, templates.Change{Spec: &sp}); err != nil {
		t.Fatal(err)
	}
	w = s.send(http.MethodGet, page, nil, "X-Test-User", "ada")
	expectPage(t, w, http.StatusOK, "data-sharing-off")
	lacks(t, w, `id="share-add"`, "data-no-sets")
	expectPage(t, s.send(http.MethodPost, page+"/grants", form, "HX-Request", "true", "X-Test-User", "ada"), http.StatusConflict,
		`id="vm-sharing-error"`)

	// A terminated server has no card, and a terminating one no form.
	if _, err := s.Store.DB().Exec(`UPDATE vms SET state = 'terminating' WHERE id = ?`, v.ID); err != nil {
		t.Fatal(err)
	}
	expectPage(t, s.send(http.MethodPost, page+"/grants", form, "HX-Request", "true", "X-Test-User", "ada"), http.StatusConflict,
		"A server being terminated can&#39;t be shared.")
	if _, err := s.Store.DB().Exec(`UPDATE vms SET state = 'terminated' WHERE id = ?`, v.ID); err != nil {
		t.Fatal(err)
	}
	lacks(t, s.send(http.MethodGet, page, nil), "data-sharing")
}

// A server is full at the most grants it can have.
func TestSharingCardFull(t *testing.T) {
	t.Parallel()
	s := newVMSiteWith(t, nil, true)
	v := s.create("bob", "brave-otter")
	s.permSet("pairing", permissions.Permissions{Server: []string{permissions.ServerConnect}})
	for i := range auth.MaxServerGrants {
		g, err := s.auth.CreateGroup(s.Ctx, auth.GroupInput{Name: new(fmt.Sprintf("team-%d", i))})
		if err != nil {
			t.Fatal(err)
		}
		s.share(v, auth.SubjectGroup, g.ID, "pairing")
	}
	w := s.send(http.MethodGet, "/vms/"+v.ID, nil, "X-Test-User", "ada")
	expectPage(t, w, http.StatusOK, "Shared with the most users and groups a server can be.", `<span class="chip">group</span>`)
	lacks(t, w, `id="share-add"`)
}

// Fetching an archived recording back takes the grant's watch level,
// as watching it does.
func TestSharedServerRehydrate(t *testing.T) {
	t.Parallel()
	s := newVMSiteWith(t, nil, true)
	v := s.create("bob", "brave-otter")
	s.addSession("s1", vmstest.Bob, v.ID, time.Minute, recording.StateLocal, false)
	s.archive("s1")
	seeing := s.permSet("seeing", permissions.Permissions{Server: []string{permissions.ServerViewSessions}})
	s.share(v, auth.SubjectUser, gusID, seeing.ID)
	w := s.send(http.MethodGet, "/sessions/s1", nil, gus()...)
	expectPage(t, w, http.StatusOK, `data-archive-state="archived"`)
	lacks(t, w, `id="session-fetch"`)
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		if w := s.send(method, "/sessions/s1/rehydrate", nil, gus("HX-Request", "true")...); w.Code != http.StatusNotFound {
			t.Errorf("%s without the watch level = %d", method, w.Code)
		}
	}
	watching := s.permSet("watching", permissions.Permissions{Server: []string{permissions.ServerViewSessions},
		Recordings: permissions.Recordings{Watch: permissions.RecordingsShared}})
	s.share(v, auth.SubjectUser, gusID, watching.ID)
	expectPage(t, s.send(http.MethodGet, "/sessions/s1", nil, gus()...), http.StatusOK, `id="session-fetch"`)
	if w := s.send(http.MethodPost, "/sessions/s1/rehydrate", nil, gus("HX-Request", "true")...); w.Code != http.StatusOK {
		t.Errorf("with the watch level = %d: %s", w.Code, w.Body)
	}
}

// What a user a server is shared with sees and may do there follows
// their grants (§7.17.1).
func TestSharedServerPages(t *testing.T) {
	t.Parallel()
	s := newVMSiteWith(t, nil, true)
	s.Config.Users.Preview.Domain = "preview.example.com"
	v := s.create("bob", "brave-otter")
	s.running(v)
	own := s.create("ada", "calm-heron")
	page := "/vms/" + v.ID
	if _, err := s.previews.Add(s.Ctx, v, previews.AddRequest{Port: 3000}); err != nil {
		t.Fatal(err)
	}

	// Not shared, it isn't there.
	expectPage(t, s.send(http.MethodGet, page, nil, gus()...), http.StatusNotFound, "No such server")
	lacks(t, s.send(http.MethodGet, "/vms", nil, gus()...), "brave-otter")

	// Shared to see: listed with its owner, with nothing to do there.
	seeing := s.permSet("seeing", permissions.Permissions{})
	s.share(v, auth.SubjectUser, gusID, seeing.ID)
	w := s.send(http.MethodGet, "/vms", nil, gus()...)
	expectPage(t, w, http.StatusOK, "brave-otter", "data-shared-by>shared by bob</span>")
	lacks(t, w, "calm-heron")
	w = s.send(http.MethodGet, page, nil, gus()...)
	expectPage(t, w, http.StatusOK, "data-shared-by>shared by bob</span>", "data-shared-with-you>bob shared this server with you. You can: see it.",
		"bob is root on this server and can see that account and its files", `id="vm-leave"`,
		"exactly what this grant gives", "the server's data volume is open to every account on it", "terminal sessions here are always recorded in full; file transfers stay metadata-only")
	lacks(t, w, `id="vm-stop"`, `id="vm-terminate"`, `id="vm-terminal"`, `id="vm-pause"`, `id="vm-extend"`, `id="preview-add"`, `id="share-add"`,
		"data-grant=")
	for _, action := range []string{"stop", "start", "terminate", "pause", "resume", "extend", "home/apply", "previews", "grants"} {
		form := url.Values{"duration": {"1h"}, "port": {"3001"}, "kind": {"user"}, "subject": {"ada"}, "set": {seeing.ID}}
		if w := s.send(http.MethodPost, page+"/"+action, form, gus()...); w.Code != http.StatusForbidden && w.Code != http.StatusNotFound {
			t.Errorf("%s shared to see = %d", action, w.Code)
		}
	}
	if got, err := s.Service.Get(s.Ctx, v.ID); err != nil || got.State != vms.StateRunning {
		t.Fatalf("the server after the refused actions: %v, %v", got.State, err)
	}
	// An admin's own list leaves it out unless it is shared with them.
	lacks(t, s.send(http.MethodGet, "/vms", nil, "X-Test-User", "ada"), "brave-otter")
	_ = own

	// With the actions, their buttons and forms.
	s.share(v, auth.SubjectUser, gusID, s.permSet("co-owning", permissions.Permissions{Server: []string{permissions.ServerConnect,
		permissions.ServerStop, permissions.ServerPause, permissions.ServerTerminate, permissions.ServerPreviews, permissions.ServerShare}}).ID)
	w = s.send(http.MethodGet, page, nil, gus()...)
	expectPage(t, w, http.StatusOK, `id="vm-stop"`, `id="vm-terminate"`, `id="vm-terminal"`, `id="vm-pause"`, `id="preview-add"`,
		`data-grant="user:gus"`, "data-no-sets")
	lacks(t, w, `id="vm-extend"`)
	expectPage(t, s.send(http.MethodGet, page+"/terminal", nil, gus()...), http.StatusOK)
	expectRedirect(t, s.send(http.MethodPost, page+"/pause", url.Values{"duration": {"30m"}}, gus()...), page)
	expectRedirect(t, s.send(http.MethodPost, page+"/resume", url.Values{}, gus()...), page)
	expectRedirect(t, s.send(http.MethodPost, page+"/previews", url.Values{"port": {"3001"}}, gus()...), page)
	if w := s.send(http.MethodPost, page+"/extend", url.Values{"duration": {"1h"}}, gus()...); w.Code != http.StatusNotFound {
		t.Errorf("a guest's extend = %d", w.Code)
	}
	expectRedirect(t, s.send(http.MethodPost, page+"/stop", url.Values{}, gus()...), page)

	// Leaving goes back to the list, which no longer has it; htmx is
	// told to go there.
	s.share(v, auth.SubjectUser, gusID, seeing.ID)
	left := s.send(http.MethodPost, page+"/grants/remove", url.Values{"kind": {"user"}, "subject": {gusID}}, gus("HX-Request", "true")...)
	if left.Code != http.StatusNoContent || left.Header().Get("HX-Redirect") != "/vms" {
		t.Errorf("leaving through htmx = %d, to %q", left.Code, left.Header().Get("HX-Redirect"))
	}
	s.share(v, auth.SubjectUser, gusID, seeing.ID)
	expectRedirect(t, s.send(http.MethodPost, page+"/grants/remove", url.Values{"kind": {"user"}, "subject": {gusID}}, gus()...), "/vms")
	lacks(t, s.send(http.MethodGet, "/vms", nil, gus()...), "brave-otter")
	expectPage(t, s.send(http.MethodPost, page+"/grants/remove", url.Values{"kind": {"user"}, "subject": {gusID}}, gus()...),
		http.StatusNotFound, "No such server")

	// Shared through a group, there is no grant of their own to leave.
	team, err := s.auth.CreateGroup(s.Ctx, auth.GroupInput{Name: new("team")})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.auth.SetMember(s.Ctx, team.ID, gusID, true); err != nil {
		t.Fatal(err)
	}
	s.share(v, auth.SubjectGroup, team.ID, seeing.ID)
	w = s.send(http.MethodGet, page, nil, gus()...)
	expectPage(t, w, http.StatusOK, "data-shared-with-you")
	lacks(t, w, `id="vm-leave"`)
	// Another's grant isn't theirs to remove.
	if w := s.send(http.MethodPost, page+"/grants/remove", url.Values{"kind": {"group"}, "subject": {team.ID}}, gus()...); w.Code != http.StatusForbidden {
		t.Errorf("removing the group's grant = %d", w.Code)
	}

	// Grants that can't be read fail the pages.
	if _, err := s.Store.DB().Exec(`ALTER TABLE vm_grants RENAME TO broken_vm_grants`); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"/vms", page, "/ui/vms/stream", "/sessions"} {
		if w := s.send(http.MethodGet, target, nil, gus()...); w.Code != http.StatusInternalServerError {
			t.Errorf("%s with unreadable grants = %d", target, w.Code)
		}
	}
	if w := s.send(http.MethodGet, page, nil); w.Code != http.StatusInternalServerError {
		t.Errorf("the owner's page with unreadable grants = %d", w.Code)
	}
}

// The servers' stream carries the servers shared with the viewer.
func TestServersStreamShared(t *testing.T) {
	t.Parallel()
	s := newVMSiteWith(t, nil, true)
	shared := s.create("bob", "brave-otter")
	other := s.create("bob", "calm-heron")
	s.share(shared, auth.SubjectUser, gusID, s.permSet("seeing", permissions.Permissions{}).ID)
	srv := httptest.NewServer(s.h)
	t.Cleanup(srv.Close)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/ui/vms/stream?mine=1&after="+s.Feed.Hub().Cursor(), nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Test-User", "gus")
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	// The other server's change comes first and isn't theirs to hear.
	for _, v := range []vms.VM{other, shared} {
		if _, _, err := s.Service.Terminate(s.Ctx, v.ID); err != nil {
			t.Fatal(err)
		}
	}
	r := bufio.NewReader(resp.Body)
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if data, ok := strings.CutPrefix(line, "data: "); ok {
			if got := strings.TrimSpace(data); got != shared.ID {
				t.Errorf("the stream told of %q, want %q", got, shared.ID)
			}
			return
		}
	}
}

// TestSharedServerHidesSecretNames: the server's page shows the names of its
// secrets and stores to its owner only.
func TestSharedServerHidesSecretNames(t *testing.T) {
	t.Parallel()
	s := newVMSiteWith(t, nil, true)
	v := s.create("bob", "brave-otter")
	s.running(v)
	s.share(v, "user", "gus", s.permSet("pairing", permissions.Permissions{Server: []string{permissions.ServerConnect}}).ID)
	if _, err := s.Store.DB().Exec(`INSERT INTO vm_events (vm_id, at, kind, detail, step, status) VALUES (?, ?, 'step', 'skipped npm (store vault)',
		'secrets', 'succeeded')`, v.ID, s.Clock.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Store.DB().Exec(`UPDATE vms SET secrets_refreshed_at = ?, secrets_failures = 3, secrets_error = 'the secret deploy' WHERE id = ?`,
		s.Clock.Now().UTC(), v.ID); err != nil {
		t.Fatal(err)
	}
	page := "/vms/" + v.ID
	expectPage(t, s.send(http.MethodGet, page, nil), http.StatusOK, "secrets succeeded: skipped npm (store vault)", "the secret deploy")
	w := s.send(http.MethodGet, page, nil, gus()...)
	expectPage(t, w, http.StatusOK, "secrets succeeded")
	lacks(t, w, "skipped npm", "the secret deploy")
}

package vmsapi_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/templates"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmsapi"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// cat is a second developer's id, in harnesses that serve sharing.
const cat = "u3"

// newSharingHarness is a harness that serves sharing, with the sets
// pairing (connect and view_sessions) and ops (every server action),
// and bob allowed to grant pairing.
func newSharingHarness(t *testing.T) *harness {
	t.Helper()
	env := vmstest.New(t, nil)
	if _, err := env.Store.DB().Exec(`INSERT INTO users (id, username, role, source, must_change_password, uid, gid, created_at)
		VALUES (?, 'cat', 'developer', 'builtin', 0, 10002, 10002, ?)`, cat, vmstest.Start); err != nil {
		t.Fatal(err)
	}
	authSvc, err := auth.New(t.Context(), auth.Options{Store: env.Store, Recorder: env.Recorder, Config: func() *config.Config { return env.Config },
		Clock: env.Clock, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), HashParams: auth.HashParams{Memory: 64, Time: 1, Threads: 1}})
	if err != nil {
		t.Fatal(err)
	}
	authSvc.SetSharingFilter(env.Service.SharingAllowedIDs)
	h := newHarnessWith(t, env, authSvc)
	h.set("pairing", permissions.Permissions{Server: []string{permissions.ServerConnect, permissions.ServerViewSessions}})
	h.set("ops", permissions.Permissions{Server: permissions.ServerActions})
	sharers := h.set("sharers", permissions.Permissions{Grantable: []string{"pairing"}})
	if err := authSvc.SetAssigned(h.Ctx, auth.SubjectUser, vmstest.Bob, sharers.ID, true); err != nil {
		t.Fatal(err)
	}
	return h
}

// set makes a permission set.
func (h *harness) set(name string, p permissions.Permissions) auth.PermissionSet {
	h.t.Helper()
	ps, err := h.auth.CreatePermissionSet(h.Ctx, auth.PermissionSetInput{Name: &name, Permissions: &p})
	if err != nil {
		h.t.Fatal(err)
	}
	return ps
}

// setSharing publishes a version of the servers' template with sharing
// on or off.
func (h *harness) setSharing(on bool) {
	h.t.Helper()
	spec, err := config.ParseTemplateSpec([]byte(fmt.Sprintf(
		`{"provider": "fake", "image": "tidepool-go", "size": "small", "regions": ["local", "remote"], "agent_install": "cloud_init", "sharing": %v}`, on)))
	if err != nil {
		h.t.Fatal(err)
	}
	if _, err := h.Templates.Update(h.Ctx, vmstest.Ada, h.Template.ID, templates.Change{Spec: &spec}); err != nil {
		h.t.Fatal(err)
	}
}

// grant shares the server as user and returns the grant.
func (h *harness) grant(user, id, kind, subject, set string) gen.VMGrant {
	h.t.Helper()
	var g gen.VMGrant
	h.expect(user, http.MethodPut, "/api/vms/"+id+"/grants/"+kind+"/"+subject, `{"permission_set":"`+set+`"}`, http.StatusOK).JSON(h.t, &g)
	return g
}

func TestSharing(t *testing.T) {
	t.Parallel()
	h := newSharingHarness(t)
	id := h.running()
	base := "/api/vms/" + id
	listed := func(user, query string) []gen.VM {
		t.Helper()
		var page gen.VMPage
		h.expect(user, http.MethodGet, "/api/vms"+query, "", http.StatusOK).JSON(t, &page)
		return page.Items
	}

	// A server that isn't shared with cat is no server to her.
	h.expect("cat", http.MethodGet, base, "", http.StatusNotFound)
	h.expect("cat", http.MethodDelete, base+"/grants/user/cat", "", http.StatusNotFound)
	if got := listed("cat", ""); len(got) != 0 {
		t.Errorf("cat lists %+v", got)
	}

	// The owner grants the sets their own sets list as grantable.
	for name, tc := range map[string]struct {
		path, body string
		status     int
		code       string
	}{
		"a set bob may not grant": {"/grants/user/cat", `{"permission_set":"ops"}`, http.StatusForbidden, "not_grantable"},
		"no such set":             {"/grants/user/cat", `{"permission_set":"nope"}`, http.StatusNotFound, "not_found"},
		"no such user":            {"/grants/user/nobody", `{"permission_set":"pairing"}`, http.StatusNotFound, "not_found"},
		"no such kind":            {"/grants/robot/cat", `{"permission_set":"pairing"}`, http.StatusNotFound, "not_found"},
		"the owner":               {"/grants/user/bob", `{"permission_set":"pairing"}`, http.StatusConflict, "owner"},
		"no set":                  {"/grants/user/cat", `{"permission_set":""}`, http.StatusBadRequest, "bad_request"},
		"not JSON":                {"/grants/user/cat", `{`, http.StatusBadRequest, "bad_request"},
	} {
		if got := code(t, h.expect("bob", http.MethodPut, base+tc.path, tc.body, tc.status)); got != tc.code {
			t.Errorf("%s: %s, want %s", name, got, tc.code)
		}
	}
	g := h.grant("bob", id, "user", "cat", "pairing")
	if g.Kind != "user" || g.Subject != "cat" || g.SubjectId != cat || g.PermissionSet != "pairing" || g.GrantedBy != "bob" ||
		!slices.Equal(g.Actions, []gen.ServerAction{gen.ServerActionConnect, gen.ServerActionViewSessions}) {
		t.Errorf("grant = %+v", g)
	}

	// Cat sees it, with what she may do there, and not whom it is
	// shared with; the owner sees the grants.
	got := h.get("cat", id)
	if got.Access == nil || !slices.Equal(*got.Access, g.Actions) || got.Grants != nil || got.Owner != "bob" ||
		got.AccessPortForwarding == nil || *got.AccessPortForwarding {
		t.Errorf("cat's view = %+v", got)
	}
	if own := h.get("bob", id); own.Access != nil || own.AccessPortForwarding != nil || own.Grants == nil || len(*own.Grants) != 1 ||
		(*own.Grants)[0].Subject != "cat" {
		t.Errorf("bob's view = %+v", own)
	}
	// Its volumes, home and sync stay the owner's and the admins' to
	// see.
	if got.Volumes != nil || got.Home != nil || got.Sync != nil {
		t.Errorf("cat sees the owner's volumes, home or sync: %+v", got)
	}
	for _, user := range []string{"bob", "ada"} {
		if own := h.get(user, id); own.Volumes == nil || own.Home == nil {
			t.Errorf("%s sees no volumes or home: %+v", user, own)
		}
	}
	mine := h.create("cat", `{"template":"go-dev"}`).Vm.Id
	if all := listed("cat", ""); len(all) != 2 || all[0].Id != mine || all[0].Access != nil || all[0].AccessPortForwarding != nil ||
		all[1].Id != id || all[1].Access == nil || all[1].AccessPortForwarding == nil {
		t.Errorf("cat lists %+v", all)
	}
	if shared := listed("cat", "?shared=true"); len(shared) != 1 || shared[0].Id != id {
		t.Errorf("shared=true lists %+v", shared)
	}
	if own := listed("cat", "?shared=false"); len(own) != 1 || own[0].Id != mine {
		t.Errorf("shared=false lists %+v", own)
	}
	if shared := listed("bob", "?shared=true"); len(shared) != 0 {
		t.Errorf("bob's shared = %+v", shared)
	}
	if shared := listed("ada", "?shared=true"); len(shared) != 0 {
		t.Errorf("ada's shared = %+v", shared)
	}
	h.expect("cat", http.MethodGet, "/api/vms?shared=maybe", "", http.StatusBadRequest)
	// A token limited to other servers doesn't reach it.
	h.expect("cat", http.MethodGet, base, "", http.StatusNotFound, "X-Test-Servers", mine)
	if got := listed("cat", "?shared=true&x=1"); len(got) != 1 {
		t.Errorf("shared=true = %+v", got)
	}
	var evs gen.VMEventList
	h.expect("cat", http.MethodGet, base+"/events", "", http.StatusOK).JSON(t, &evs)

	// She takes only the actions her grant holds; extending is the
	// owner's and admins' alone.
	for _, tc := range []struct{ method, path, body string }{
		{http.MethodPost, "/stop", ""}, {http.MethodPost, "/start", ""}, {http.MethodDelete, "", ""},
		{http.MethodPut, "/pause", `{}`}, {http.MethodDelete, "/pause", ""},
		{http.MethodGet, "/grants", ""}, {http.MethodPut, "/grants/user/ada", `{"permission_set":"pairing"}`},
		{http.MethodDelete, "/grants/user/ada", ""},
	} {
		if got := code(t, h.expect("cat", tc.method, base+tc.path, tc.body, http.StatusForbidden)); got != "forbidden" {
			t.Errorf("%s %s: %s", tc.method, tc.path, got)
		}
	}
	h.expect("cat", http.MethodPost, base+"/extend", `{"duration":"1h"}`, http.StatusNotFound)

	// An admin grants any set, and to a group; the grant replaces the
	// subject's.
	if g := h.grant("ada", id, "user", cat, "ops"); g.PermissionSet != "ops" || g.GrantedBy != "ada" {
		t.Errorf("replaced = %+v", g)
	}
	team, err := h.auth.CreateGroup(h.Ctx, auth.GroupInput{Name: new("team")})
	if err != nil {
		t.Fatal(err)
	}
	h.grant("ada", id, "group", "team", "pairing")
	var grants gen.VMGrantList
	h.expect("cat", http.MethodGet, base+"/grants", "", http.StatusOK).JSON(t, &grants)
	if len(grants.Items) != 2 || grants.Items[0].Subject != "cat" || grants.Items[1].SubjectId != team.ID {
		t.Errorf("grants = %+v", grants)
	}
	if got := h.get("cat", id); got.Grants == nil || len(*got.Grants) != 2 {
		t.Errorf("with share, cat sees %+v", got.Grants)
	}
	// With share she still grants only what her own sets allow.
	if got := code(t, h.expect("cat", http.MethodPut, base+"/grants/user/ada", `{"permission_set":"pairing"}`, http.StatusForbidden)); got != "not_grantable" {
		t.Errorf("cat granting: %s", got)
	}
	h.expect("cat", http.MethodDelete, base+"/grants/group/team", "", http.StatusNoContent)
	h.expect("cat", http.MethodDelete, base+"/grants/group/team", "", http.StatusNotFound)
	h.expect("cat", http.MethodDelete, base+"/grants/robot/team", "", http.StatusNotFound)
	h.expect("cat", http.MethodPut, base+"/pause", `{}`, http.StatusOK)
	h.expect("cat", http.MethodDelete, base+"/pause", "", http.StatusOK)
	var act gen.VMAction
	h.expect("cat", http.MethodPost, base+"/stop", "", http.StatusAccepted).JSON(t, &act)
	h.RunAll()

	// An admin a server is shared with sees both.
	h.grant("bob", id, "user", "ada", "pairing")
	if got := h.get("ada", id); got.Access == nil || got.Grants == nil {
		t.Errorf("a shared admin's view = %+v", got)
	}
	if shared := listed("ada", "?shared=true"); len(shared) != 1 || shared[0].Id != id {
		t.Errorf("ada's shared = %+v", shared)
	}

	// She leaves: her own grant is hers to remove, whatever it holds.
	h.grant("bob", id, "user", "cat", "pairing")
	h.expect("cat", http.MethodDelete, base+"/grants/user/cat", "", http.StatusNoContent)
	h.expect("cat", http.MethodGet, base, "", http.StatusNotFound)

	// A terminated server is shared with no one.
	h.grant("bob", id, "user", "cat", "pairing")
	h.expect("bob", http.MethodDelete, base, "", http.StatusAccepted)
	if got := code(t, h.expect("bob", http.MethodPut, base+"/grants/user/cat", `{"permission_set":"pairing"}`, http.StatusConflict)); got != "conflict" {
		t.Errorf("sharing a terminating server: %s", got)
	}
	h.RunAll()
	h.expect("cat", http.MethodGet, base, "", http.StatusNotFound)
}

func TestSharingOffAndRate(t *testing.T) {
	t.Parallel()
	h := newSharingHarness(t)
	id := h.running()
	base := "/api/vms/" + id
	h.grant("bob", id, "user", "cat", "pairing")
	// The template turns sharing off: no grant is made, and the ones
	// there give nothing while it is off.
	h.setSharing(false)
	if got := code(t, h.expect("bob", http.MethodPut, base+"/grants/user/ada", `{"permission_set":"pairing"}`, http.StatusConflict)); got != "sharing_disabled" {
		t.Errorf("sharing with sharing off: %s", got)
	}
	h.expect("cat", http.MethodGet, base, "", http.StatusNotFound)
	if ok, err := h.Service.SharingAllowedIDs(h.Ctx, nil); err != nil || len(ok) != 0 {
		t.Errorf("no ids = %v, %v", ok, err)
	}
	if ok, err := h.Service.SharingAllowedIDs(h.Ctx, []string{id, "nope"}); err != nil || ok[id] || ok["nope"] {
		t.Errorf("allowed = %v, %v", ok, err)
	}
	// The owner still removes them.
	h.expect("bob", http.MethodDelete, base+"/grants/user/cat", "", http.StatusNoContent)
	h.setSharing(true)
	h.grant("bob", id, "user", "cat", "pairing")
	h.expect("cat", http.MethodGet, base, "", http.StatusOK)

	// Sharing and unsharing are limited for each user.
	limited := false
	for range auth.GrantChangeLimit {
		resp := h.do("bob", http.MethodDelete, base+"/grants/user/ada", "")
		if resp.StatusCode == http.StatusTooManyRequests {
			limited = code(t, resp) == "rate_limited"
			break
		}
	}
	if !limited {
		t.Error("bob was never limited")
	}
	if got := code(t, h.expect("bob", http.MethodPut, base+"/grants/user/ada", `{"permission_set":"pairing"}`, http.StatusTooManyRequests)); got != "rate_limited" {
		t.Errorf("sharing past the limit: %s", got)
	}
	h.expect("ada", http.MethodDelete, base+"/grants/user/cat", "", http.StatusNoContent)

	// Without sharing served, the endpoints are no routes' worth.
	plain := newHarness(t)
	pid := plain.running()
	for _, tc := range []struct{ method, path, body string }{
		{http.MethodGet, "/grants", ""}, {http.MethodPut, "/grants/user/ada", `{"permission_set":"pairing"}`}, {http.MethodDelete, "/grants/user/ada", ""},
	} {
		plain.expect("bob", tc.method, "/api/vms/"+pid+tc.path, tc.body, http.StatusNotFound)
	}
}

// failingGrants fails every read of what is shared.
// noSubjects fails reading a grant's subject.
type noSubjects struct{ vmsapi.Sharing }

func (noSubjects) GrantSubject(context.Context, string, string) (string, error) { return "", errGrants }

// TestUnshareOwnGrant: the grant a user removes as their own is the one
// of the user the subject names, read as the removal reads it, and not
// one a name happens to spell.
func TestUnshareOwnGrant(t *testing.T) {
	t.Parallel()
	h := newSharingHarness(t)
	id := h.running()
	// dan's username is cat's id.
	if _, err := h.Store.DB().Exec(`INSERT INTO users (id, username, role, source, must_change_password, uid, gid, created_at)
		VALUES ('u4', ?, 'developer', 'builtin', 0, 10003, 10003, ?)`, cat, vmstest.Start); err != nil {
		t.Fatal(err)
	}
	h.grant("bob", id, "user", "cat", "pairing")
	if g := h.grant("bob", id, "user", "u4", "pairing"); g.SubjectId != "u4" {
		t.Fatalf("dan's grant = %+v", g)
	}
	v, err := h.Service.Get(h.Ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	dan := &auth.Principal{User: auth.User{ID: "u4", Username: cat}, Role: auth.RoleDeveloper, Method: auth.MethodSession, Grants: h.auth}
	reach, err := vmsapi.ReachOf(h.Ctx, dan, v)
	if err != nil || !reach.Sees() {
		t.Fatalf("dan's reach = %+v, %v", reach, err)
	}
	subjects := func() []string {
		t.Helper()
		grants, err := h.auth.ListGrants(h.Ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, g := range grants {
			out = append(out, g.SubjectID)
		}
		slices.Sort(out)
		return out
	}
	// His own username names cat, whose grant isn't his to remove.
	if err := vmsapi.Unshare(h.Ctx, h.auth, dan, v, reach, "user", cat); !errors.Is(err, vmsapi.ErrNotAllowed) {
		t.Errorf("removing the grant his username spells = %v", err)
	}
	if got := subjects(); !slices.Equal(got, []string{cat, "u4"}) {
		t.Errorf("grants = %v", got)
	}
	if err := vmsapi.Unshare(h.Ctx, noSubjects{h.auth}, dan, v, reach, "user", "u4"); !errors.Is(err, errGrants) {
		t.Errorf("with the subject unread = %v", err)
	}
	if err := vmsapi.Unshare(h.Ctx, h.auth, dan, v, reach, "user", "u4"); err != nil {
		t.Errorf("removing his own = %v", err)
	}
	if got := subjects(); !slices.Equal(got, []string{cat}) {
		t.Errorf("grants after he left = %v", got)
	}
	// A subject that is gone is named by its id, by those who may
	// share.
	bob := &auth.Principal{User: auth.User{ID: vmstest.Bob, Username: "bob"}, Role: auth.RoleDeveloper, Method: auth.MethodSession, Grants: h.auth}
	if err := vmsapi.Unshare(h.Ctx, h.auth, bob, v, vmsapi.Reach{Owner: true}, "user", "ghost"); !errors.Is(err, auth.ErrNotFound) {
		t.Errorf("removing a grant no one has = %v", err)
	}
}

type failingGrants struct{}

var errGrants = errors.New("database is locked")

func (failingGrants) ServerAccess(context.Context, string, string) (auth.ServerAccess, error) {
	return auth.ServerAccess{}, errGrants
}

func (failingGrants) SharedServers(context.Context, string) (map[string]auth.ServerAccess, error) {
	return nil, errGrants
}

func TestReach(t *testing.T) {
	t.Parallel()
	h := newSharingHarness(t)
	id := h.running()
	h.grant("bob", id, "user", "cat", "pairing")
	v, err := h.Service.Get(h.Ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	guest := &auth.Principal{User: auth.User{ID: cat, Username: "cat"}, Role: auth.RoleDeveloper, Method: auth.MethodSession, Grants: h.auth}
	owner := &auth.Principal{User: auth.User{ID: vmstest.Bob}, Role: auth.RoleDeveloper, Method: auth.MethodSession, Grants: h.auth}
	r, err := vmsapi.ReachOf(h.Ctx, guest, v)
	if err != nil || r.Owner || !r.Sees() || !r.Can(permissions.ServerConnect) || r.Can(permissions.ServerStop) || len(r.Actions()) != 2 {
		t.Errorf("guest reach = %+v, %v", r, err)
	}
	if r, err := vmsapi.ReachOf(h.Ctx, owner, v); err != nil || !r.Owner || !r.Can(permissions.ServerTerminate) || r.Actions() != nil {
		t.Errorf("owner reach = %+v, %v", r, err)
	}
	if r, err := vmsapi.ReachOf(h.Ctx, nil, v); err != nil || r.Sees() {
		t.Errorf("no principal's reach = %+v, %v", r, err)
	}
	for p, want := range map[*auth.Principal]bool{guest: true, owner: true, nil: false} {
		if ok, err := vmsapi.CanConnect(h.Ctx, p, v); err != nil || ok != want {
			t.Errorf("CanConnect(%+v) = %v, %v", p, ok, err)
		}
	}
	// An admin reaches another user's server as anyone does: with a
	// grant.
	admin := &auth.Principal{User: auth.User{ID: vmstest.Ada}, Role: auth.RoleAdmin, Method: auth.MethodSession, Grants: h.auth}
	if ok, err := vmsapi.CanConnect(h.Ctx, admin, v); err != nil || ok {
		t.Errorf("an admin connects = %v, %v", ok, err)
	}
	if _, _, err := vmsapi.Allowed(h.Ctx, h.Service, guest, id, permissions.ServerStop); !errors.Is(err, vmsapi.ErrNotAllowed) {
		t.Errorf("allowed to stop = %v", err)
	}
	if _, _, err := vmsapi.Allowed(h.Ctx, h.Service, guest, "nope", ""); !errors.Is(err, vms.ErrNotFound) {
		t.Errorf("a missing server = %v", err)
	}

	// A failed read of the grants fails the request.
	broken := &auth.Principal{User: guest.User, Role: auth.RoleDeveloper, Method: auth.MethodSession, Grants: failingGrants{}}
	if _, err := vmsapi.ReachOf(h.Ctx, broken, v); !errors.Is(err, errGrants) {
		t.Errorf("reach = %v", err)
	}
	if _, _, err := vmsapi.Allowed(h.Ctx, h.Service, broken, id, ""); !errors.Is(err, errGrants) {
		t.Errorf("allowed = %v", err)
	}
	if _, err := vmsapi.CanConnect(h.Ctx, broken, v); !errors.Is(err, errGrants) {
		t.Errorf("connect = %v", err)
	}
	var f vms.Filter
	if _, err := vmsapi.NarrowShared(h.Ctx, broken, &f); !errors.Is(err, errGrants) {
		t.Errorf("narrow = %v", err)
	}
}

// A token limited to servers lists, of those shared with its user, only
// the ones it is limited to, and grants that can't be read fail the
// requests that need them.
func TestSharingLimitedTokensAndFailures(t *testing.T) {
	t.Parallel()
	h := newSharingHarness(t)
	id := h.running()
	h.grant("bob", id, "user", "cat", "pairing")
	var page gen.VMPage
	h.expect("cat", http.MethodGet, "/api/vms?shared=true", "", http.StatusOK, "X-Test-Servers", id).JSON(t, &page)
	if len(page.Items) != 1 || page.Items[0].Id != id {
		t.Errorf("a token for the shared server lists %+v", page.Items)
	}
	h.expect("cat", http.MethodGet, "/api/vms?shared=true", "", http.StatusOK, "X-Test-Servers", "other").JSON(t, &page)
	if len(page.Items) != 0 {
		t.Errorf("a token for another server lists %+v", page.Items)
	}

	if _, err := h.Store.DB().Exec(`ALTER TABLE vm_grants RENAME TO broken_vm_grants`); err != nil {
		t.Fatal(err)
	}
	base := "/api/vms/" + id
	h.expect("cat", http.MethodGet, "/api/vms", "", http.StatusInternalServerError)
	h.expect("bob", http.MethodGet, base, "", http.StatusInternalServerError)
	h.expect("bob", http.MethodGet, base+"/grants", "", http.StatusInternalServerError)
	h.expect("bob", http.MethodPut, base+"/grants/user/cat", `{"permission_set":"pairing"}`, http.StatusInternalServerError)
	h.expect("bob", http.MethodDelete, base+"/grants/user/cat", "", http.StatusInternalServerError)
}

// TestSharedServerHidesSecretNames: the names of a server's secrets and
// stores in its progress log, read or followed, and in why it failed, are its
// owner's and admins' alone.
func TestSharedServerHidesSecretNames(t *testing.T) {
	t.Parallel()
	for _, step := range []string{vms.StepSecrets, vms.StepHomeSeed} {
		t.Run(step, func(t *testing.T) {
			t.Parallel()
			h := newSharingHarness(t)
			id := h.create("bob", `{"name":"brave-otter"}`).Vm.Id
			h.RunAll()
			h.grant("bob", id, "user", "cat", "pairing")
			next, end := h.openStream("cat", "/api/vms/"+id+"/stream", "")
			p, err := h.Service.Plan(t.Context(), id, h.AgentSerial(id))
			if err != nil {
				t.Fatal(err)
			}
			const why = "the secret deploy (store vault): HTTP 403"
			if _, err := h.Store.DB().Exec(`UPDATE vms SET bootstrap_steps = bootstrap_steps || ',' || ? WHERE id = ?`, step, id); err != nil {
				t.Fatal(err)
			}
			if err := h.Service.ReportStep(t.Context(), id, vms.StepReport{Run: p.Run, Step: step, Status: vms.StatusFailed, Detail: why}); err != nil {
				t.Fatal(err)
			}
			if err := h.Service.Bootstrapped(t.Context(), id, vms.Result{Run: p.Run, Step: step, Error: why}); err != nil {
				t.Fatal(err)
			}
			for _, ev := range next(func(ev sseEvent) bool { return ev.typ == vms.StreamState }) {
				if strings.Contains(ev.data, "deploy") {
					t.Errorf("the stream = %s", ev.data)
				}
			}
			end()
			for user, sees := range map[string]bool{"bob": true, "ada": true, "cat": false} {
				log := string(h.expect(user, http.MethodGet, "/api/vms/"+id+"/events", "", http.StatusOK).Body)
				if strings.Contains(log, why) != sees || !strings.Contains(log, `"step":"`+step+`"`) {
					t.Errorf("%s's log = %s", user, log)
				}
				detail := string(h.expect(user, http.MethodGet, "/api/vms/"+id, "", http.StatusOK).Body)
				if strings.Contains(detail, "deploy") || !strings.Contains(detail, "the bootstrap step "+step+" failed; its line in the progress log says why") {
					t.Errorf("%s's server = %s", user, detail)
				}
			}
		})
	}
}

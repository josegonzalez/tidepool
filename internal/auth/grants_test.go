package auth

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/permissions"
)

// vm adds a server of the owner's to the store.
func (e *env) vm(id string, owner User, state string) audit.Target {
	e.t.Helper()
	var seq int
	if err := e.st.DB().QueryRow(`SELECT COALESCE(MAX(seq), 0) + 1 FROM vms`).Scan(&seq); err != nil {
		e.t.Fatal(err)
	}
	if _, err := e.st.DB().Exec(`INSERT INTO vms (id, seq, owner_id, name, template_id, template_version, provider_id, region, arch, state,
		created_at, updated_at) VALUES (?, ?, ?, ?, 't1', 1, 'config:docker', 'local', 'amd64', ?, ?, ?)`,
		id, seq, owner.ID, "name-"+id, state, start, start); err != nil {
		e.t.Fatal(err)
	}
	return audit.Target{Type: "vm", ID: id, Name: "name-" + id}
}

// set makes a permission set.
func (e *env) set(name string, p permissions.Permissions) PermissionSet {
	e.t.Helper()
	ps, err := e.svc.CreatePermissionSet(context.Background(), PermissionSetInput{Name: &name, Permissions: &p})
	if err != nil {
		e.t.Fatal(err)
	}
	return ps
}

// changes records the users OnAccessChanged named.
type changes struct {
	mu  sync.Mutex
	ids []string
}

func (c *changes) add(ids []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ids = append(c.ids, ids...)
}

// take returns the users named since the last take, sorted.
func (c *changes) take() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := slices.Compact(slices.Sorted(slices.Values(c.ids)))
	c.ids = nil
	return out
}

// share grants the set on the server as an admin would.
func (e *env) share(server audit.Target, owner User, kind, subject, set string) Grant {
	e.t.Helper()
	g, err := e.svc.SetGrant(context.Background(), GrantRequest{Server: server, OwnerID: owner.ID, Kind: kind, Subject: subject, Set: set,
		GranterID: owner.ID, Any: true})
	if err != nil {
		e.t.Fatal(err)
	}
	return g
}

func TestSetGrantRules(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	ctx := context.Background()
	owner := e.addUser("olga", RoleDeveloper, false)
	guest := e.addUser("gus", RoleDeveloper, false)
	_, gone := disabledDev(t, e)
	srv := e.vm("v1", owner, "running")
	pair := e.set("pairing", permissions.Permissions{Server: []string{permissions.ServerConnect}})
	e.set("ops", permissions.Permissions{Server: []string{permissions.ServerStop}})
	team, err := e.svc.CreateGroup(ctx, GroupInput{Name: ptr("team")})
	if err != nil {
		t.Fatal(err)
	}
	req := GrantRequest{Server: srv, OwnerID: owner.ID, Kind: SubjectUser, Subject: "gus", Set: "pairing", GranterID: owner.ID}

	// The owner's own sets must list the set as grantable.
	if _, err := e.svc.SetGrant(ctx, req); !errors.Is(err, ErrNotGrantable) {
		t.Fatalf("without grantable = %v", err)
	}
	may := e.set("sharers", permissions.Permissions{Grantable: []string{"Pairing"}})
	if err := e.svc.SetAssigned(ctx, SubjectUser, owner.ID, may.ID, true); err != nil {
		t.Fatal(err)
	}
	g, err := e.svc.SetGrant(ctx, req)
	if err != nil || g.SubjectID != guest.ID || g.Subject != "gus" || g.SetID != pair.ID || g.SetName != "pairing" ||
		!slices.Equal(g.Server, []string{permissions.ServerConnect}) || g.GrantedName != "olga" || !g.CreatedAt.Equal(start) {
		t.Fatalf("grant = %+v, %v", g, err)
	}
	for name, tc := range map[string]struct {
		change func(*GrantRequest)
		want   error
	}{
		"another set":     {func(r *GrantRequest) { r.Set = "ops" }, ErrNotGrantable},
		"no such set":     {func(r *GrantRequest) { r.Set = "nope" }, ErrNotFound},
		"no such user":    {func(r *GrantRequest) { r.Subject = "nobody" }, ErrNotFound},
		"no such group":   {func(r *GrantRequest) { r.Kind, r.Subject = SubjectGroup, "nobody" }, ErrNotFound},
		"no such kind":    {func(r *GrantRequest) { r.Kind = "robot" }, ErrNotFound},
		"the owner":       {func(r *GrantRequest) { r.Subject = owner.ID }, ErrGrantOwner},
		"a disabled user": {func(r *GrantRequest) { r.Subject = gone.Username }, ErrGrantDisabled},
	} {
		r := req
		tc.change(&r)
		if _, err := e.svc.SetGrant(ctx, r); !errors.Is(err, tc.want) {
			t.Errorf("%s = %v, want %v", name, err, tc.want)
		}
	}

	// The same grant again changes nothing and isn't audited; an admin
	// grants any set, to a group by its name too, and a new set replaces
	// the subject's.
	before := len(e.actions())
	if again, err := e.svc.SetGrant(ctx, req); err != nil || again.SetID != pair.ID || again.Subject != "gus" {
		t.Errorf("the same grant = %+v, %v", again, err)
	}
	if n := len(e.actions()); n != before {
		t.Errorf("an unchanged grant was audited: %v", e.actions()[before:])
	}
	admin := req
	admin.Any, admin.Set = true, "OPS"
	if g, err := e.svc.SetGrant(ctx, admin); err != nil || g.SetName != "ops" {
		t.Errorf("replaced = %+v, %v", g, err)
	}
	admin.Kind, admin.Subject = SubjectGroup, "TEAM"
	if g, err := e.svc.SetGrant(ctx, admin); err != nil || g.SubjectID != team.ID || g.Subject != "team" {
		t.Errorf("group grant = %+v, %v", g, err)
	}
	if !contains(e.actions(), "vm.share success anonymous") {
		t.Errorf("audited %v", e.actions())
	}
	list, err := e.svc.ListGrants(ctx, "v1")
	if err != nil || len(list) != 2 || list[0].Kind != SubjectUser || list[0].SetName != "ops" || list[1].Subject != "team" ||
		list[1].GrantedName != "olga" {
		t.Errorf("grants = %+v, %v", list, err)
	}

	// A set the configuration file hides can't be granted; the declared
	// one is, by its name.
	e.cfg.PermissionSets = config.PermissionSets{{Name: "ops", Permissions: permissions.Permissions{Server: []string{permissions.ServerPause}}}}
	hidden := admin
	hidden.Set = list[0].SetID
	if _, err := e.svc.SetGrant(ctx, hidden); !errors.Is(err, ErrConfigManaged) {
		t.Errorf("a hidden set = %v", err)
	}
	hidden.Set = "ops"
	if g, err := e.svc.SetGrant(ctx, hidden); err != nil || !slices.Equal(g.Server, []string{permissions.ServerPause}) {
		t.Errorf("the declared set = %+v, %v", g, err)
	}
	e.cfg.PermissionSets = nil
	// The declared set is gone: the grant names no set, and gives
	// nothing.
	list, err = e.svc.ListGrants(ctx, "v1")
	if err != nil || list[1].SetName != "" || list[1].Server != nil {
		t.Errorf("a grant of a set that is gone = %+v, %v", list, err)
	}
	if err := e.svc.SetMember(ctx, team.ID, guest.ID, true); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.RemoveGrant(ctx, srv, SubjectUser, "gus"); err != nil {
		t.Fatal(err)
	}
	if a, err := e.svc.ServerAccess(ctx, guest.ID, "v1"); err != nil || a.Shared {
		t.Errorf("access through a set that is gone = %+v, %v", a, err)
	}
}

func TestGrantLimitAndTerminatedServers(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	ctx := context.Background()
	owner := e.addUser("olga", RoleDeveloper, false)
	srv := e.vm("v1", owner, "running")
	old := e.vm("v0", owner, "running")
	e.set("pairing", permissions.Permissions{Server: []string{permissions.ServerConnect}})
	first := e.addUser("user-first", RoleDeveloper, false)
	e.share(old, owner, SubjectUser, first.ID, "pairing")
	if _, err := e.st.DB().Exec(`UPDATE vms SET state = 'terminated' WHERE id = 'v0'`); err != nil {
		t.Fatal(err)
	}
	// A terminated server is shared with no one, and its grants go with
	// the next one made.
	if m, err := e.svc.SharedServers(ctx, first.ID); err != nil || len(m) != 0 {
		t.Errorf("a terminated server is shared: %v, %v", m, err)
	}
	for i := range MaxServerGrants {
		u := e.addUser(fmt.Sprintf("user%d", i), RoleDeveloper, false)
		e.share(srv, owner, SubjectUser, u.ID, "pairing")
	}
	if list, err := e.svc.ListGrants(ctx, "v0"); err != nil || len(list) != 0 {
		t.Errorf("the terminated server's grants = %v, %v", list, err)
	}
	if _, err := e.svc.SetGrant(ctx, GrantRequest{Server: srv, OwnerID: owner.ID, Kind: SubjectUser, Subject: first.ID, Set: "pairing",
		Any: true}); !errors.Is(err, ErrGrantLimit) {
		t.Errorf("past the limit = %v", err)
	}
	// Changing one of them is still allowed.
	e.set("ops", permissions.Permissions{Server: []string{permissions.ServerStop}})
	e.share(srv, owner, SubjectUser, "user0", "ops")
}

func TestServerAccess(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	ctx := context.Background()
	owner := e.addUser("olga", RoleDeveloper, false)
	guest := e.addUser("gus", RoleDeveloper, false)
	other := e.addUser("omar", RoleDeveloper, false)
	srv := e.vm("v1", owner, "running")
	e.vm("v2", owner, "running")
	// The guest's own sets, and a granted set with more than server
	// actions and recording levels.
	own := e.set("own", permissions.Permissions{Server: []string{permissions.ServerViewSessions}, PortForwarding: true})
	if err := e.svc.SetAssigned(ctx, SubjectUser, guest.ID, own.ID, true); err != nil {
		t.Fatal(err)
	}
	e.set("pairing", permissions.Permissions{Server: []string{permissions.ServerConnect, permissions.ServerStop}, AgentForwarding: true,
		PortForwarding: true, HostShell: true, Recordings: permissions.Recordings{Watch: permissions.RecordingsShared}})
	team, err := e.svc.CreateGroup(ctx, GroupInput{Name: ptr("team")})
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range []User{guest, owner} {
		if err := e.svc.SetMember(ctx, team.ID, u.ID, true); err != nil {
			t.Fatal(err)
		}
	}
	e.share(srv, owner, SubjectGroup, team.ID, "pairing")

	a, err := e.svc.ServerAccess(ctx, guest.ID, "v1")
	if err != nil || !a.Shared || !slices.Equal(a.Sets, []string{"pairing"}) {
		t.Fatalf("access = %+v, %v", a, err)
	}
	for action, want := range map[string]bool{permissions.ServerConnect: true, permissions.ServerStop: true,
		permissions.ServerViewSessions: false, permissions.ServerTerminate: false} {
		if a.Can(action) != want {
			t.Errorf("%s = %v", action, !want)
		}
	}
	// Of the granted set, only its server actions, recording levels
	// and port forwarding apply, and the guest's own sets add nothing
	// there.
	if p := a.Permissions; !p.PortForwarding || p.AgentForwarding || p.HostShell || p.Recordings.Watch != permissions.RecordingsShared ||
		p.Recordings.Search != "" {
		t.Errorf("permissions = %+v", p)
	}
	if len(a.Actions()) != 2 {
		t.Errorf("actions = %v", a.Actions())
	}
	// A server that isn't shared: nothing, but their own permissions.
	if a, err := e.svc.ServerAccess(ctx, guest.ID, "v2"); err != nil || a.Shared || a.Can(permissions.ServerViewSessions) ||
		a.Actions() != nil || !a.Permissions.PortForwarding {
		t.Errorf("an unshared server = %+v, %v", a, err)
	}
	if a, err := e.svc.ServerAccess(ctx, other.ID, "v1"); err != nil || a.Shared {
		t.Errorf("another user = %+v, %v", a, err)
	}
	// The owner's own server isn't shared with them through their group.
	if m, err := e.svc.SharedServers(ctx, owner.ID); err != nil || len(m) != 0 {
		t.Errorf("the owner's shared servers = %v, %v", m, err)
	}
	if m, err := e.svc.SharedServers(ctx, guest.ID); err != nil || len(m) != 1 || !m["v1"].Shared {
		t.Errorf("shared servers = %v, %v", m, err)
	}

	// A principal reads the same, within the servers its token names.
	p := &Principal{User: guest, Role: RoleDeveloper, Grants: e.svc}
	if a, err := p.ServerAccess(ctx, "v1"); err != nil || !a.Can(permissions.ServerConnect) {
		t.Errorf("principal access = %+v, %v", a, err)
	}
	if m, err := p.SharedServers(ctx); err != nil || len(m) != 1 {
		t.Errorf("principal shared = %v, %v", m, err)
	}
	limited := &Principal{User: guest, Role: RoleDeveloper, Grants: e.svc, Method: MethodToken, Servers: []string{"v9"}}
	if a, err := limited.ServerAccess(ctx, "v1"); err != nil || a.Shared {
		t.Errorf("a limited token's access = %+v, %v", a, err)
	}
	if m, err := limited.SharedServers(ctx); err != nil || len(m) != 0 {
		t.Errorf("a limited token's shared = %v, %v", m, err)
	}
	var none *Principal
	if a, err := none.ServerAccess(ctx, "v1"); err != nil || a.Shared {
		t.Errorf("no principal = %+v, %v", a, err)
	}
	if m, err := (&Principal{User: guest}).SharedServers(ctx); err != nil || m != nil {
		t.Errorf("no reader = %v, %v", m, err)
	}

	// A template that turns sharing off leaves the grants giving
	// nothing.
	off := true
	e.svc.SetSharingFilter(func(_ context.Context, ids []string) (map[string]bool, error) {
		out := map[string]bool{}
		for _, id := range ids {
			out[id] = !off
		}
		return out, nil
	})
	if a, err := e.svc.ServerAccess(ctx, guest.ID, "v1"); err != nil || a.Shared {
		t.Errorf("with sharing off = %+v, %v", a, err)
	}
	off = false
	if a, err := e.svc.ServerAccess(ctx, guest.ID, "v1"); err != nil || !a.Shared {
		t.Errorf("with sharing on again = %+v, %v", a, err)
	}
	failed := errors.New("no templates")
	e.svc.SetSharingFilter(func(context.Context, []string) (map[string]bool, error) { return nil, failed })
	if _, err := e.svc.ServerAccess(ctx, guest.ID, "v1"); !errors.Is(err, failed) {
		t.Errorf("a failing filter = %v", err)
	}
	e.svc.SetSharingFilter(nil)

	// Nothing is shared with a disabled user.
	admin := e.addUser("ada", RoleAdmin, false)
	if _, err := e.svc.SetDisabled(ctx, &Principal{User: admin, Role: RoleAdmin}, guest.ID, true); err != nil {
		t.Fatal(err)
	}
	if a, err := e.svc.ServerAccess(ctx, guest.ID, "v1"); err != nil || a.Shared {
		t.Errorf("a disabled user's access = %+v, %v", a, err)
	}
}

// Every way a user loses a shared server tells the OnAccessChanged
// functions, which close what they have open there.
func TestGrantChangesAreAnnounced(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	ctx := context.Background()
	owner := e.addUser("olga", RoleDeveloper, false)
	guest := e.addUser("gus", RoleDeveloper, false)
	member := e.addUser("mia", RoleDeveloper, false)
	srv := e.vm("v1", owner, "running")
	pair := e.set("pairing", permissions.Permissions{Server: []string{permissions.ServerConnect}})
	team, err := e.svc.CreateGroup(ctx, GroupInput{Name: ptr("team")})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.SetMember(ctx, team.ID, member.ID, true); err != nil {
		t.Fatal(err)
	}
	seen := &changes{}
	e.svc.OnAccessChanged(seen.add)
	both := []string{guest.ID, member.ID}
	slices.Sort(both)

	e.share(srv, owner, SubjectUser, guest.ID, pair.ID)
	if got := seen.take(); !slices.Equal(got, []string{guest.ID}) {
		t.Errorf("a grant to a user told %v", got)
	}
	e.share(srv, owner, SubjectGroup, team.ID, pair.ID)
	if got := seen.take(); !slices.Equal(got, []string{member.ID}) {
		t.Errorf("a grant to a group told %v", got)
	}
	// The set's edit reaches the users it is granted to.
	stop := permissions.Permissions{Server: []string{permissions.ServerStop}}
	if _, err := e.svc.UpdatePermissionSet(ctx, pair.ID, PermissionSetInput{Permissions: &stop}); err != nil {
		t.Fatal(err)
	}
	if got := seen.take(); !slices.Equal(got, both) {
		t.Errorf("a set's edit told %v", got)
	}
	if a, err := e.svc.ServerAccess(ctx, guest.ID, "v1"); err != nil || a.Can(permissions.ServerConnect) || !a.Can(permissions.ServerStop) {
		t.Errorf("after the edit = %+v, %v", a, err)
	}
	// Leaving the group.
	if err := e.svc.SetMember(ctx, team.ID, member.ID, false); err != nil {
		t.Fatal(err)
	}
	if got := seen.take(); !slices.Equal(got, []string{member.ID}) {
		t.Errorf("leaving the group told %v", got)
	}
	if a, err := e.svc.ServerAccess(ctx, member.ID, "v1"); err != nil || a.Shared {
		t.Errorf("after leaving = %+v, %v", a, err)
	}
	if err := e.svc.SetMember(ctx, team.ID, member.ID, true); err != nil {
		t.Fatal(err)
	}
	seen.take()
	// A template's sharing setting changed.
	e.svc.SharingChanged(ctx)
	if got := seen.take(); !slices.Equal(got, both) {
		t.Errorf("a sharing change told %v", got)
	}
	// One template's change tells only the users of its servers.
	e.svc.SharingChanged(ctx, "another-template")
	if got := seen.take(); len(got) != 0 {
		t.Errorf("another template's sharing change told %v", got)
	}
	e.svc.SharingChanged(ctx, "another-template", "t1")
	if got := seen.take(); !slices.Equal(got, both) {
		t.Errorf("the template's sharing change told %v", got)
	}
	// Unsharing, by the group's name; a grant that isn't there is not
	// found.
	if err := e.svc.RemoveGrant(ctx, srv, SubjectGroup, "team"); err != nil {
		t.Fatal(err)
	}
	if got := seen.take(); !slices.Equal(got, []string{member.ID}) {
		t.Errorf("unsharing told %v", got)
	}
	if err := e.svc.RemoveGrant(ctx, srv, SubjectGroup, "team"); !errors.Is(err, ErrNotFound) {
		t.Errorf("unsharing twice = %v", err)
	}
	if !contains(e.actions(), "vm.unshare success anonymous") {
		t.Errorf("audited %v", e.actions())
	}
	// Deleting the group takes its grants, and deleting the set every
	// grant of it.
	e.share(srv, owner, SubjectGroup, team.ID, pair.ID)
	if err := e.svc.DeleteGroup(ctx, team.ID); err != nil {
		t.Fatal(err)
	}
	if list, err := e.svc.ListGrants(ctx, "v1"); err != nil || len(list) != 1 {
		t.Errorf("after the group's deletion = %v, %v", list, err)
	}
	seen.take()
	if err := e.svc.DeletePermissionSet(ctx, pair.ID); err != nil {
		t.Fatal(err)
	}
	if got := seen.take(); !slices.Equal(got, []string{guest.ID}) {
		t.Errorf("the set's deletion told %v", got)
	}
	if list, err := e.svc.ListGrants(ctx, "v1"); err != nil || len(list) != 0 {
		t.Errorf("after the set's deletion = %v, %v", list, err)
	}
	// With nothing shared, a sharing change tells no one.
	e.svc.SharingChanged(ctx)
	if got := seen.take(); len(got) != 0 {
		t.Errorf("nothing shared told %v", got)
	}
}

func TestOffboardingRemovesGrants(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	ctx := context.Background()
	by, dev := disabledDev(t, e)
	owner := e.addUser("olga", RoleDeveloper, false)
	srv := e.vm("v1", owner, "running")
	e.set("pairing", permissions.Permissions{Server: []string{permissions.ServerConnect}})
	if _, err := e.svc.SetDisabled(ctx, by, dev.ID, false); err != nil {
		t.Fatal(err)
	}
	e.share(srv, owner, SubjectUser, dev.ID, "pairing")
	if _, err := e.svc.SetDisabled(ctx, by, dev.ID, true); err != nil {
		t.Fatal(err)
	}
	makeDue(e, dev.ID)
	_, removed, err := e.svc.CompleteOffboarding(ctx, dev.ID, nil, nil)
	if err != nil || removed.Grants != 1 {
		t.Fatalf("removed = %+v, %v", removed, err)
	}
	if list, err := e.svc.ListGrants(ctx, "v1"); err != nil || len(list) != 0 {
		t.Errorf("grants after offboarding = %v, %v", list, err)
	}
}

func TestGrantChangeRate(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	for i := range GrantChangeLimit {
		if err := e.svc.AllowGrantChange("u1"); err != nil {
			t.Fatalf("change %d = %v", i, err)
		}
	}
	if err := e.svc.AllowGrantChange("u1"); !errors.Is(err, ErrGrantRate) {
		t.Errorf("past the limit = %v", err)
	}
	// Each user has their own count, and the window passes.
	if err := e.svc.AllowGrantChange("u2"); err != nil {
		t.Error(err)
	}
	e.clock.Advance(GrantChangeWindow)
	if err := e.svc.AllowGrantChange("u1"); err != nil {
		t.Errorf("after the window = %v", err)
	}
}

func TestGuestAccounts(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	ctx := context.Background()
	for _, g := range []Guest{{VMID: "v1", UserID: "u1", Login: "gus", UID: 10001}, {VMID: "v1", UserID: "u2", Login: "mia", UID: 10002},
		{VMID: "v2", UserID: "u1", Login: "gus", UID: 10001}} {
		if err := e.svc.RecordGuest(ctx, g); err != nil {
			t.Fatal(err)
		}
	}
	if list, err := e.svc.Guests(ctx, "", "u1", false); err != nil || len(list) != 2 || list[0].VMID != "v1" || list[0].UID != 10001 || list[0].GID <= 0 ||
		!list[0].RevokedAt.IsZero() {
		t.Errorf("a user's = %+v, %v", list, err)
	}
	// One that isn't revoked isn't forgotten.
	if err := e.svc.ForgetGuest(ctx, "v1", "u1"); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(time.Minute)
	if err := e.svc.RevokeGuest(ctx, "v1", "u1"); err != nil {
		t.Fatal(err)
	}
	list, err := e.svc.Guests(ctx, "v1", "", true)
	if err != nil || len(list) != 1 || list[0].UserID != "u1" || !list[0].RevokedAt.Equal(start.Add(time.Minute)) {
		t.Errorf("a server's revoked = %+v, %v", list, err)
	}
	// Connecting again takes the mark away.
	if err := e.svc.RecordGuest(ctx, Guest{VMID: "v1", UserID: "u1", Login: "gus2", UID: 10001}); err != nil {
		t.Fatal(err)
	}
	if list, err := e.svc.Guests(ctx, "v1", "u1", false); err != nil || len(list) != 1 || list[0].Login != "gus2" || !list[0].RevokedAt.IsZero() {
		t.Errorf("recorded again = %+v, %v", list, err)
	}
	if err := e.svc.RevokeGuest(ctx, "v1", "u1"); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.ForgetGuest(ctx, "v1", "u1"); err != nil {
		t.Fatal(err)
	}
	if list, err := e.svc.Guests(ctx, "v1", "", false); err != nil || len(list) != 1 || list[0].UserID != "u2" {
		t.Errorf("after forgetting = %+v, %v", list, err)
	}
}

// TestForgetTerminated: the grants and guest accounts of servers that
// are terminated, or gone, are deleted, and the others' stay.
func TestForgetTerminated(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	ctx := context.Background()
	owner, guest := e.addUser("olga", RoleDeveloper, false), e.addUser("gus", RoleDeveloper, false)
	e.set("pairing", permissions.Permissions{Server: []string{permissions.ServerConnect}})
	live, done := e.vm("v1", owner, "running"), e.vm("v2", owner, "running")
	for _, srv := range []audit.Target{live, done} {
		e.share(srv, owner, SubjectUser, guest.ID, "pairing")
		if err := e.svc.RecordGuest(ctx, Guest{VMID: srv.ID, UserID: guest.ID, Login: "gus", UID: 10001}); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.svc.RecordGuest(ctx, Guest{VMID: "gone", UserID: guest.ID, Login: "gus", UID: 10001}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.DB().Exec(`UPDATE vms SET state = 'terminated' WHERE id = 'v2'`); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.ForgetTerminated(ctx); err != nil {
		t.Fatal(err)
	}
	if list, err := e.svc.Guests(ctx, "", guest.ID, false); err != nil || len(list) != 1 || list[0].VMID != "v1" {
		t.Errorf("guests = %+v, %v", list, err)
	}
	for id, want := range map[string]int{"v1": 1, "v2": 0} {
		if grants, err := e.svc.ListGrants(ctx, id); err != nil || len(grants) != want {
			t.Errorf("grants of %s = %+v, %v", id, grants, err)
		}
	}
}

// TestGrantSubjectByID: a name that is also another user's id names
// that user, for a grant, its repeat and its removal alike.
func TestGrantSubjectByID(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	ctx := context.Background()
	owner, guest := e.addUser("olga", RoleDeveloper, false), e.addUser("gus", RoleDeveloper, false)
	// A user named as gus's id.
	twin := e.addUser(guest.ID, RoleDeveloper, false)
	e.set("pairing", permissions.Permissions{Server: []string{permissions.ServerConnect}})
	srv := e.vm("v1", owner, "running")
	if id, err := e.svc.GrantSubject(ctx, SubjectUser, guest.ID); err != nil || id != guest.ID {
		t.Errorf("subject = %q, %v", id, err)
	}
	if id, err := e.svc.GrantSubject(ctx, SubjectUser, "GUS"); err != nil || id != guest.ID {
		t.Errorf("subject by name = %q, %v", id, err)
	}
	if _, err := e.svc.GrantSubject(ctx, SubjectUser, "nobody"); !errors.Is(err, ErrNotFound) {
		t.Errorf("no subject = %v", err)
	}
	e.share(srv, owner, SubjectUser, twin.ID, "pairing")
	e.share(srv, owner, SubjectUser, guest.ID, "pairing")
	// The same grant again answers gus's, not the one of the user of
	// that name.
	g, err := e.svc.SetGrant(ctx, GrantRequest{Server: srv, OwnerID: owner.ID, Kind: SubjectUser, Subject: guest.ID, Set: "pairing",
		GranterID: owner.ID, Any: true})
	if err != nil || g.SubjectID != guest.ID {
		t.Errorf("the grant again = %+v, %v", g, err)
	}
	if err := e.svc.RemoveGrant(ctx, srv, SubjectUser, guest.ID); err != nil {
		t.Fatal(err)
	}
	if grants, err := e.svc.ListGrants(ctx, "v1"); err != nil || len(grants) != 1 || grants[0].SubjectID != twin.ID {
		t.Errorf("grants = %+v, %v", grants, err)
	}
}

func TestGrantDatabaseErrors(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for table, failing := range map[string][]string{
		"vm_grants": {"ServerAccess", "SharedServers", "ListGrants", "SetGrant", "SetGroupGrant", "RemoveGrant", "RemoveGroupGrant",
			"DeleteGroup", "DeletePermissionSet", "UpdatePermissionSet", "ForgetTerminated"},
		"vms":                     {"ServerAccess", "SharedServers", "SetGrant", "SetGroupGrant"},
		"users":                   {"ServerAccess", "SetGrant", "RemoveGrant", "ListGrants"},
		"groups":                  {"SetGroupGrant", "RemoveGroupGrant", "ListGrants"},
		"group_members":           {"ServerAccess", "SetGroupGrant", "RemoveGroupGrant"},
		"permission_sets":         {"ServerAccess", "ListGrants", "SetGrant", "SetGroupGrant"},
		"subject_permission_sets": {"SetGrantAsOwner"},
		"audit_events":            {"SetGrant", "SetGroupGrant", "RemoveGrant", "RemoveGroupGrant"},
		"vm_guests":               {"RecordGuest", "Guests", "RevokeGuest", "ForgetGuest", "ForgetTerminated"},
	} {
		t.Run(table, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t, nil)
			owner := e.addUser("olga", RoleDeveloper, false)
			guest := e.addUser("gus", RoleDeveloper, false)
			other := e.addUser("omar", RoleDeveloper, false)
			srv := e.vm("v1", owner, "running")
			e.vm("v2", owner, "running")
			pair := e.set("pairing", permissions.Permissions{Server: []string{permissions.ServerConnect}})
			e.set("ops", permissions.Permissions{Server: []string{permissions.ServerStop}})
			team, err := e.svc.CreateGroup(ctx, GroupInput{Name: ptr("team")})
			if err != nil {
				t.Fatal(err)
			}
			if err := e.svc.SetMember(ctx, team.ID, guest.ID, true); err != nil {
				t.Fatal(err)
			}
			e.share(srv, owner, SubjectUser, guest.ID, pair.ID)
			e.share(srv, owner, SubjectGroup, team.ID, pair.ID)
			if err := e.svc.RecordGuest(ctx, Guest{VMID: "v1", UserID: guest.ID, Login: "gus", UID: guest.UID}); err != nil {
				t.Fatal(err)
			}
			req := GrantRequest{Server: srv, OwnerID: owner.ID, Kind: SubjectUser, Subject: other.ID, Set: "ops", GranterID: owner.ID, Any: true}
			e.breakTable(table)
			calls := map[string]func() error{
				"ServerAccess":  func() error { _, err := e.svc.ServerAccess(ctx, guest.ID, "v1"); return err },
				"SharedServers": func() error { _, err := e.svc.SharedServers(ctx, guest.ID); return err },
				"ListGrants":    func() error { _, err := e.svc.ListGrants(ctx, "v1"); return err },
				"SetGrant":      func() error { _, err := e.svc.SetGrant(ctx, req); return err },
				"SetGrantAsOwner": func() error {
					r := req
					r.Any = false
					_, err := e.svc.SetGrant(ctx, r)
					return err
				},
				"SetGroupGrant": func() error {
					r := req
					r.Kind, r.Subject = SubjectGroup, team.ID
					_, err := e.svc.SetGrant(ctx, r)
					return err
				},
				"RemoveGrant":         func() error { return e.svc.RemoveGrant(ctx, srv, SubjectUser, guest.ID) },
				"RemoveGroupGrant":    func() error { return e.svc.RemoveGrant(ctx, srv, SubjectGroup, team.ID) },
				"DeleteGroup":         func() error { return e.svc.DeleteGroup(ctx, team.ID) },
				"DeletePermissionSet": func() error { return e.svc.DeletePermissionSet(ctx, pair.ID) },
				"UpdatePermissionSet": func() error {
					_, err := e.svc.UpdatePermissionSet(ctx, pair.ID, PermissionSetInput{Description: ptr("changed")})
					return err
				},
				"RecordGuest":      func() error { return e.svc.RecordGuest(ctx, Guest{VMID: "v2", UserID: guest.ID, Login: "gus", UID: 1}) },
				"Guests":           func() error { _, err := e.svc.Guests(ctx, "v1", "", false); return err },
				"RevokeGuest":      func() error { return e.svc.RevokeGuest(ctx, "v1", guest.ID) },
				"ForgetGuest":      func() error { return e.svc.ForgetGuest(ctx, "v1", guest.ID) },
				"ForgetTerminated": func() error { return e.svc.ForgetTerminated(ctx) },
			}
			for _, name := range failing {
				if err := calls[name](); err == nil {
					t.Errorf("%s succeeded", name)
				}
			}
			// A change of what may be shared tells no one when the
			// users can't be read.
			seen := &changes{}
			e.svc.OnAccessChanged(seen.add)
			e.svc.SharingChanged(ctx)
			if got := seen.take(); (table == "vm_grants" || table == "group_members") && len(got) != 0 {
				t.Errorf("told %v", got)
			}
		})
	}
}

// Rows that can't be read fail the reads.
func TestGrantRowsThatCantBeRead(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	ctx := context.Background()
	owner := e.addUser("olga", RoleDeveloper, false)
	guest := e.addUser("gus", RoleDeveloper, false)
	srv := e.vm("v1", owner, "running")
	e.vm("v2", owner, "running")
	pair := e.set("pairing", permissions.Permissions{Server: []string{permissions.ServerConnect}})
	e.share(srv, owner, SubjectUser, guest.ID, pair.ID)
	// The same set granted on two servers, and gone: neither is shared.
	if _, err := e.st.DB().Exec(`INSERT INTO vm_grants (vm_id, subject_kind, subject_id, permission_set_id, granted_by, created_at)
		VALUES ('v2', 'user', ?, ?, ?, ?)`, guest.ID, pair.ID, owner.ID, start); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.DB().Exec(`DELETE FROM permission_sets WHERE id = ?`, pair.ID); err != nil {
		t.Fatal(err)
	}
	if m, err := e.svc.SharedServers(ctx, guest.ID); err != nil || len(m) != 0 {
		t.Errorf("shared through a set that is gone = %v, %v", m, err)
	}
	if err := e.svc.RecordGuest(ctx, Guest{VMID: "v1", UserID: guest.ID, Login: "gus", UID: 1}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.DB().Exec(`UPDATE vm_guests SET uid = 'not a number'`); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Guests(ctx, "v1", "", false); err == nil {
		t.Error("a guest row that can't be read was read")
	}
	if _, err := e.st.DB().Exec(`UPDATE vm_grants SET created_at = 'not a time'`); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.ListGrants(ctx, "v1"); err == nil {
		t.Error("a grant row that can't be read was read")
	}
}

// The templates are read after the user's own permissions: a failure
// there fails the read of what is shared too.
func TestServerAccessTemplatesFail(t *testing.T) {
	t.Parallel()
	failed := errors.New("no templates")
	var mu sync.Mutex
	fail := false
	e := newEnv(t, nil, func(o *Options) {
		o.Templates = func(context.Context) ([]TemplateRef, error) {
			mu.Lock()
			defer mu.Unlock()
			if fail {
				return nil, failed
			}
			return nil, nil
		}
	})
	ctx := context.Background()
	owner := e.addUser("olga", RoleDeveloper, false)
	guest := e.addUser("gus", RoleDeveloper, false)
	srv := e.vm("v1", owner, "running")
	e.set("pairing", permissions.Permissions{Server: []string{permissions.ServerConnect}})
	e.share(srv, owner, SubjectUser, guest.ID, "pairing")
	// The filter runs between the two reads.
	e.svc.SetSharingFilter(func(_ context.Context, ids []string) (map[string]bool, error) {
		mu.Lock()
		defer mu.Unlock()
		fail = true
		return map[string]bool{ids[0]: true}, nil
	})
	if _, err := e.svc.ServerAccess(ctx, guest.ID, "v1"); !errors.Is(err, failed) {
		t.Errorf("access = %v", err)
	}
}

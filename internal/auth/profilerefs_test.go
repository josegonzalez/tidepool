package auth

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/permissions"
)

func TestHostProfileRefs(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	var fail atomic.Bool
	profiles := func(context.Context) ([]TemplateRef, error) {
		if fail.Load() {
			return nil, errors.New("profiles unavailable")
		}
		return []TemplateRef{{ID: "p1", Name: "web"}, {ID: "p2", Name: "db"}}, nil
	}
	e := newEnv(t, func(c *config.Config) {
		c.PermissionSets = config.PermissionSets{{Name: "declared", Permissions: permissions.Permissions{
			EnrollHosts: []permissions.EnrollHosts{{Profiles: []string{"WEB", "gone"}}, {Profiles: []string{"gone"}}}}}}
	}, func(o *Options) { o.HostProfiles = profiles })
	vera := e.addUser("vera", RoleDeveloper, false)

	// Names and ids are stored as ids, and shown with the current names.
	ps, err := e.svc.CreatePermissionSet(ctx, PermissionSetInput{Name: ptr("enrollers"),
		Permissions: &permissions.Permissions{EnrollHosts: []permissions.EnrollHosts{
			{Profiles: []string{"web", "p2"}, Labels: permissions.Labels{"env": "*"}}, {Profiles: []string{"*", "p1"}}}}})
	if err != nil || fmt.Sprint(ps.Permissions.EnrollHosts) != "[{[p1 p2] map[env:*]} {[*] map[]}]" ||
		fmt.Sprint(ps.HostProfiles) != "[{p1 web false} {p2 db false} {* * false}]" {
		t.Fatalf("created = %+v %+v, %v", ps.Permissions.EnrollHosts, ps.HostProfiles, err)
	}
	var input *InputError
	if _, err := e.svc.UpdatePermissionSet(ctx, ps.ID, PermissionSetInput{Permissions: &permissions.Permissions{
		EnrollHosts: []permissions.EnrollHosts{{Profiles: []string{"web", "missing"}}}}}); !errors.As(err, &input) ||
		input.Field != "permissions.enroll_hosts[0].profiles[1]" {
		t.Errorf("an unknown profile = %v", err)
	}

	// A declared set resolves its names when permissions are worked out,
	// and a name no profile has matches nothing.
	declared, err := e.svc.GetPermissionSet(ctx, "config:declared")
	if err != nil || fmt.Sprint(declared.HostProfiles) != "[{p1 WEB false} { gone false}]" {
		t.Errorf("declared = %+v, %v", declared.HostProfiles, err)
	}
	if err := e.svc.SetAssigned(ctx, SubjectUser, vera.ID, "config:declared", true); err != nil {
		t.Fatal(err)
	}
	acc, err := e.svc.UserAccess(ctx, vera.ID)
	if err != nil || !acc.Permissions.CanEnroll("p1", nil) || acc.Permissions.CanEnroll("gone", nil) ||
		fmt.Sprint(acc.HostProfiles) != "[{p1 web false}]" {
		t.Errorf("access = %+v %+v, %v", acc.Permissions.EnrollHosts, acc.HostProfiles, err)
	}
	list, err := e.svc.ListPermissionSets(ctx)
	if err != nil || len(list) != 5 || fmt.Sprint(list[2].HostProfiles) != fmt.Sprint(ps.HostProfiles) {
		t.Errorf("list = %+v, %v", list, err)
	}

	// The profiles failing to load fails the reads and the writes that
	// need them.
	fail.Store(true)
	if _, err := e.svc.GetPermissionSet(ctx, ps.ID); err == nil {
		t.Error("a read without the profiles succeeded")
	}
	if _, err := e.svc.CreatePermissionSet(ctx, PermissionSetInput{Name: ptr("x"), Permissions: &permissions.Permissions{
		EnrollHosts: []permissions.EnrollHosts{{Profiles: []string{"web"}}}}}); err == nil {
		t.Error("a write without the profiles succeeded")
	}
}

// TestDeclaredSetWithoutAnIndex: resolving a declared set against an
// index of nothing, as sharing does for a set's server actions, drops
// the names rather than crashing for want of the profiles' index.
func TestDeclaredSetWithoutAnIndex(t *testing.T) {
	t.Parallel()
	got := resolveDeclared(templateIndex{}, permissions.Permissions{Templates: []string{"small"}, Server: []string{"connect"},
		EnrollHosts: []permissions.EnrollHosts{{Profiles: []string{"web"}, Labels: permissions.Labels{"env": "prod"}}}})
	if len(got.Server) != 1 || got.Server[0] != "connect" || len(got.Templates) != 0 {
		t.Errorf("resolved = %+v", got)
	}
	for _, e := range got.EnrollHosts {
		if len(e.Profiles) != 0 {
			t.Errorf("resolved profiles = %q", e.Profiles)
		}
	}
	s := &Service{}
	if got := s.effective(templateIndex{}, PermissionSet{Source: SourceConfig,
		Permissions: permissions.Permissions{Server: []string{"connect"}}}); len(got.Server) != 1 {
		t.Errorf("effective = %+v", got)
	}
}

// TestDeclaredProfileMatches: a declared set follows the profile that has
// the name, unlike one in the database, so a name no profile has is a
// warning, and one that starts matching a profile, or matches another, is
// logged and audited, once.
func TestDeclaredProfileMatches(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	var refs atomic.Pointer[[]TemplateRef]
	set := func(r ...TemplateRef) { refs.Store(&r) }
	set(TemplateRef{ID: "p1", Name: "web"})
	e := newEnv(t, func(c *config.Config) {
		c.PermissionSets = config.PermissionSets{{Name: "declared", Permissions: permissions.Permissions{
			EnrollHosts: []permissions.EnrollHosts{{Profiles: []string{"web", "*"}}, {Profiles: []string{"WEB"}}}}}}
	}, func(o *Options) {
		o.HostProfiles = func(context.Context) ([]TemplateRef, error) { return *refs.Load(), nil }
	})
	stored, err := e.svc.CreatePermissionSet(ctx, PermissionSetInput{Name: ptr("stored"), Permissions: &permissions.Permissions{
		EnrollHosts: []permissions.EnrollHosts{{Profiles: []string{"web"}}}}})
	if err != nil {
		t.Fatal(err)
	}
	check := func(what string, warnings, matches int, declared string) {
		t.Helper()
		got := e.svc.LogTemplateWarnings(ctx)
		if len(got) != warnings || (warnings > 0 && got[0] != `permission set "declared" names host profile "web", which doesn't exist; it matches nothing`) {
			t.Errorf("%s: warnings = %q", what, got)
		}
		if n := strings.Count(strings.Join(e.actions(), "\n"), "permission_set.host_profile_match success system"); n != matches {
			t.Errorf("%s: %d matches audited, want %d", what, n, matches)
		}
		ps, err := e.svc.GetPermissionSet(ctx, "config:declared")
		if err != nil || ps.HostProfiles[len(ps.HostProfiles)-1].ID != declared {
			t.Errorf("%s: declared = %+v, %v", what, ps.HostProfiles, err)
		}
		if ps, err = e.svc.GetPermissionSet(ctx, stored.ID); err != nil || ps.HostProfiles[0].ID != "p1" {
			t.Errorf("%s: stored = %+v, %v", what, ps.HostProfiles, err)
		}
	}
	check("at startup", 0, 0, "p1")
	set(TemplateRef{ID: "p1", Name: "web-old"})
	check("renamed away", 1, 0, "")
	set(TemplateRef{ID: "p1", Name: "web-old"}, TemplateRef{ID: "p2", Name: "Web"})
	check("another with the name", 0, 1, "p2")
	check("unchanged", 0, 1, "p2")
	if got := e.logs.String(); !strings.Contains(got, "now matches a host profile") || !strings.Contains(got, "p2") {
		t.Errorf("logs = %s", got)
	}
}

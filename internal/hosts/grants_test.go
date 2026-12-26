package hosts

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/permissions"
)

// asks lets a user ask for any of the logins the tests give.
func asks(label, value string) permissions.Permissions {
	p := grants(label, value, "deploy")
	p.RequestAccess = []permissions.HostLogin{{Labels: permissions.Labels{label: value}, Logins: []string{"root", "@self"}, Sudo: true}}
	return p
}

// addGrant gives the user u2 a grant for the hosts.
func (e *env) addGrant(g Grant, hosts ...string) Grant {
	e.t.Helper()
	g.UserID, g.Source = "u2", SourceJIT
	if err := e.st.Tx(context.Background(), func(tx *sql.Tx) (err error) {
		g, err = e.svc.addGrantTx(context.Background(), tx, g, hosts)
		return err
	}); err != nil {
		e.t.Fatal(err)
	}
	return g
}

const jitOnly = `{"standing_access":false,"login_mode":"both","sudo":true}`

// TestStoredGrants checks which hosts a grant covers, and how it ends.
func TestStoredGrants(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	web := e.profile("web", jitOnly)
	for _, id := range []string{"h1", "h2", "h3"} {
		e.agentHost(id, id, web.ID, map[string]string{"env": "prod"})
	}
	bob := Caller{UserID: "u2", Login: "bob", UID: 10001, GID: 10001, Perms: asks("env", "prod")}
	e.madeBy(bob, true, nil)
	var told []string
	e.svc.OnAccess(func(id string) { told = append(told, id) })
	logins := func(host string) string {
		t.Helper()
		a, err := e.svc.Access(ctx, "u2", host)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(a.Logins, " ")
	}
	one := e.addGrant(Grant{Login: "deploy", ExpiresAt: start.Add(time.Hour), RequestID: "r1"}, "h1")
	many := e.addGrant(Grant{Login: "@self", Sudo: true, Selector: permissions.Labels{"env": "prod"}, ExpiresAt: start.Add(2 * time.Hour)}, "h1", "h2")
	if a, b, c := logins("h1"), logins("h2"), logins("h3"); a != "bob deploy" || b != "bob" || c != "" {
		t.Fatalf("logins = %q, %q, %q", a, b, c)
	}
	if list, err := e.svc.Reachable(ctx, "u2", 10); err != nil || len(list) != 2 {
		t.Errorf("Reachable = %+v, %v", list, err)
	}
	a, _ := e.svc.Access(ctx, "u2", "h1")
	for login, want := range map[string][2]string{"deploy": {one.ID, ""}, "bob": {many.ID, many.ID}, "root": {}} {
		if l, s := a.Grants(login); l != want[0] || s != want[1] {
			t.Errorf("the grants of %s = %q, %q", login, l, s)
		}
	}
	// A host that no longer matches the labels isn't covered.
	if _, err := e.svc.SetLabels(ctx, admin, "h2", LabelChange{Set: map[string]string{"env": "dev"}}); err != nil {
		t.Fatal(err)
	}
	e.madeBy(Caller{UserID: "u2", Login: "bob", UID: 10001, GID: 10001, Perms: asks("env", "dev")}, true, nil)
	if got := logins("h2"); got != "" {
		t.Errorf("a host with other labels: %q", got)
	}
	e.madeBy(bob, true, nil)

	// A grant's end counts at once, and is noted once.
	told = nil
	e.clock.Advance(time.Hour)
	if got := logins("h1"); got != "bob" {
		t.Errorf("after an hour: %q", got)
	}
	for range 2 {
		if err := e.svc.EndGrants(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if strings.Join(told, " ") != "h1" {
		t.Errorf("told = %v", told)
	}
	// A maximum that is made longer again doesn't bring back what ended.
	for i, most := range []string{"30m", "8h"} {
		spec := hspec(t, strings.TrimSuffix(jitOnly, "}")+`,"jit_max_duration":"`+most+`"}`)
		if _, err := e.svc.UpdateProfile(ctx, "u1", web.ID, ProfileChange{Spec: &spec}); err != nil {
			t.Fatal(i, err)
		}
		if err := e.svc.EndGrants(ctx); err != nil {
			t.Fatal(err)
		}
		if got := logins("h1"); got != "" {
			t.Errorf("a maximum of %s: %q", most, got)
		}
	}
	if _, err := e.svc.RevokeGrant(ctx, bob, one.ID); !errors.Is(err, ErrGrantOver) {
		t.Errorf("revoking one that ended = %v", err)
	}
	if got := strings.Count(strings.Join(e.actions(), " "), "access.expire"); got != 3 {
		t.Errorf("%d ends audited", got)
	}
}

// TestRevokeGrant checks who may end a grant early.
func TestRevokeGrant(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	web := e.profile("web", jitOnly)
	only := e.profile("admins", strings.TrimSuffix(jitOnly, "}")+`,"approvers":["admins"]}`)
	e.agentHost("h1", "h1", web.ID, map[string]string{"env": "prod"})
	e.agentHost("h2", "h2", web.ID, map[string]string{"env": "dev"})
	e.agentHost("h3", "h3", only.ID, map[string]string{"env": "prod"})
	bob := Caller{UserID: "u2", Perms: asks("env", "prod")}
	e.madeBy(bob, true, nil)
	approver := Caller{UserID: "u3", Perms: permissions.Permissions{ApproveAccess: []permissions.ApproveAccess{{Labels: permissions.Labels{"env": "prod"}}}}}
	for _, tc := range []struct {
		name string
		by   Caller
		on   []string
		err  error
	}{
		{"its user", bob, []string{"h1"}, nil},
		{"an admin", admin, []string{"h1", "h2"}, nil},
		{"an approver", approver, []string{"h1"}, nil},
		{"an approver of some", approver, []string{"h1", "h2"}, ErrNotFound},
		{"only admins approve", approver, []string{"h3"}, ErrNotFound},
		{"someone else", Caller{UserID: "u4", Perms: bob.Perms}, []string{"h1"}, ErrNotFound},
	} {
		g := e.addGrant(Grant{Login: "root", ExpiresAt: e.clock.Now().Add(time.Hour)}, tc.on...)
		if _, err := e.svc.RevokeGrant(ctx, tc.by, g.ID); !errors.Is(err, tc.err) {
			t.Errorf("%s = %v", tc.name, err)
		}
		if a, err := e.svc.Access(ctx, "u2", tc.on[0]); err != nil || a.Allows("root") != (tc.err != nil) {
			t.Errorf("%s: %+v, %v", tc.name, a, err)
		}
		if _, err := e.svc.RevokeGrant(ctx, admin, g.ID); tc.err == nil && !errors.Is(err, ErrGrantOver) {
			t.Errorf("%s, again = %v", tc.name, err)
		}
	}
	if _, err := e.svc.RevokeGrant(ctx, admin, "nope"); !errors.Is(err, ErrNotFound) {
		t.Errorf("no such grant = %v", err)
	}
}

// TestLapsedGrant checks what goes on after a grant's end where the
// profile says so.
func TestLapsedGrant(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	web := e.profile("web", strings.TrimSuffix(jitOnly, "}")+`,"grant_expiry":"continue"}`)
	e.agentHost("h1", "h1", web.ID, map[string]string{"env": "prod"})
	bob := Caller{UserID: "u2", Login: "bob", UID: 10001, GID: 10001, Perms: asks("env", "prod")}
	e.madeBy(bob, true, nil)
	g := e.addGrant(Grant{Login: "@self", Sudo: true, ExpiresAt: start.Add(time.Hour)}, "h1")
	check := func(what string, allows, goesOn bool) {
		t.Helper()
		if a, err := e.svc.Access(ctx, "u2", "h1"); err != nil || a.Allows("bob") != allows || a.Continues(g.ID, "bob") != goesOn || a.Continues(g.ID, "deploy") || a.Continues("", "bob") {
			t.Errorf("%s: %+v, %v", what, a, err)
		}
	}
	check("before", true, false)
	e.clock.Advance(time.Hour)
	if err := e.svc.EndGrants(ctx); err != nil {
		t.Fatal(err)
	}
	check("after", false, true)
	if _, err := e.svc.RevokeGrant(ctx, bob, g.ID); err != nil {
		t.Fatal(err)
	}
	check("revoked", false, false)
}

// TestGrantWithoutRequest checks that a grant counts only while its user
// may still ask for the login.
func TestGrantWithoutRequest(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	web := e.profile("web", jitOnly)
	open := e.profile("open", `{"login_mode":"both","sudo":true}`)
	e.agentHost("h1", "h1", web.ID, map[string]string{"env": "prod"})
	e.agentHost("h2", "h2", open.ID, map[string]string{"env": "prod"})
	for _, l := range []string{"deploy", "root", "@self"} {
		e.addGrant(Grant{Login: l, Sudo: l == "@self", ExpiresAt: start.Add(time.Hour)}, "h1", "h2")
	}
	self := asks("env", "prod")
	self.RequestAccess[0].Sudo = false
	for _, tc := range []struct {
		name   string
		perms  permissions.Permissions
		admin  bool
		h1, h2 string
		sudo   bool
	}{
		{"all", asks("env", "prod"), false, "bob deploy root", "bob deploy root", true},
		{"no sudo", self, false, "bob deploy root", "bob deploy root", false},
		// host_logins count where they give nothing by themselves.
		{"host_logins", grants("env", "prod", "deploy", "root"), false, "deploy root", "deploy root", false},
		{"an admin", permissions.Permissions{}, true, "bob deploy root", "bob deploy root", true},
	} {
		e.madeBy(Caller{UserID: "u2", Login: "bob", UID: 10001, GID: 10001, Admin: tc.admin, Perms: tc.perms}, true, nil)
		for host, want := range map[string]string{"h1": tc.h1, "h2": tc.h2} {
			a, err := e.svc.Access(context.Background(), "u2", host)
			if err != nil || strings.Join(a.Logins, " ") != want || a.Sudo != tc.sudo {
				t.Errorf("%s, %s: %v, sudo %v, %v", tc.name, host, a.Logins, a.Sudo, err)
			}
		}
	}
}

// TestBadGrants checks the grants that aren't stored.
func TestBadGrants(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	later := start.Add(time.Hour)
	for _, tc := range []struct {
		g     Grant
		hosts []string
	}{
		{Grant{Login: "a b", ExpiresAt: later}, []string{"h1"}},
		{Grant{Login: "deploy", Sudo: true, ExpiresAt: later}, []string{"h1"}},
		{Grant{Login: "deploy", ExpiresAt: later}, nil},
		{Grant{Login: "deploy", ExpiresAt: start}, []string{"h1"}},
		{Grant{Login: "deploy", ExpiresAt: later, Selector: permissions.Labels{}}, []string{"h1"}},
		{Grant{Login: "deploy", ExpiresAt: later}, []string{"nope"}},
	} {
		if err := e.st.Tx(context.Background(), func(tx *sql.Tx) error {
			_, err := e.svc.addGrantTx(context.Background(), tx, tc.g, tc.hosts)
			return err
		}); err == nil {
			t.Errorf("%+v on %v was stored", tc.g, tc.hosts)
		}
	}
}

// TestGrants checks what a user's grants add to standing access, and
// until when.
func TestGrants(t *testing.T) {
	t.Parallel()
	now := start
	grant := func(login string, sudo bool, left time.Duration) Grant {
		return Grant{ID: "g", Login: login, Sudo: sudo, Source: SourceJIT, StartsAt: now.Add(-time.Hour), ExpiresAt: now.Add(left)}
	}
	revoked := grant("deploy", false, time.Hour)
	revoked.RevokedAt = now
	early := grant("deploy", false, time.Hour)
	early.StartsAt = now.Add(time.Second)
	bob := Caller{UserID: "u2", Login: "bob", UID: 10001, GID: 10001, Perms: permissions.Permissions{RequestAccess: []permissions.HostLogin{
		{Labels: permissions.Labels{"env": "prod"}, Logins: []string{"deploy", "root", "ana", "@self"}, Sudo: true}}}}
	standing := func(sudo bool, logins ...string) Caller {
		c := bob
		c.Perms.HostLogins = grants("env", "prod", logins...).HostLogins
		c.Perms.HostLogins[0].Sudo = sudo
		return c
	}
	boss := bob
	boss.Admin = true
	jit := config.HostProfileSettings{LoginMode: LoginBoth, Sudo: true, JITMaxDuration: config.Duration(8 * time.Hour)}
	with := func(change func(*config.HostProfileSettings)) config.HostProfileSettings {
		s := jit
		change(&s)
		return s
	}
	open := with(func(s *config.HostProfileSettings) { s.StandingAccess = true })
	for _, tc := range []struct {
		name     string
		c        Caller
		settings config.HostProfileSettings
		mode     string
		problems []string
		made     map[string]string
		grants   []Grant
		logins   string
		sudo     bool
		denied   Denied
		// login is asked when it ends, after left; none when zero.
		login string
		left  time.Duration
	}{
		{name: "none", c: standing(true, "deploy", "@self"), settings: jit, denied: DeniedStanding},
		{name: "one", c: bob, settings: jit, grants: []Grant{grant("deploy", false, time.Hour)}, logins: "deploy", login: "deploy", left: time.Hour},
		{name: "nothing standing beside it", c: standing(true, "root", "@self"), settings: jit,
			grants: []Grant{grant("deploy", false, time.Hour)}, logins: "deploy", login: "deploy", left: time.Hour},
		{name: "an admin needs one too", c: boss, settings: jit, grants: []Grant{grant("deploy", false, time.Hour)}, logins: "deploy", login: "deploy", left: time.Hour},
		{name: "the last to end", c: bob, settings: jit, grants: []Grant{grant("deploy", false, 2*time.Hour), grant("deploy", false, time.Hour)},
			logins: "deploy", login: "deploy", left: 2 * time.Hour},
		{name: "ended", c: bob, settings: jit, grants: []Grant{grant("deploy", false, 0)}, denied: DeniedStanding},
		{name: "revoked", c: bob, settings: jit, grants: []Grant{revoked}, denied: DeniedStanding},
		{name: "not begun", c: bob, settings: jit, grants: []Grant{early}, denied: DeniedStanding},
		{name: "a shorter maximum", c: bob, settings: with(func(s *config.HostProfileSettings) { s.JITMaxDuration = config.Duration(90 * time.Minute) }),
			grants: []Grant{grant("deploy", false, 5*time.Hour)}, logins: "deploy", login: "deploy", left: 30 * time.Minute},
		{name: "problems", c: bob, settings: jit, problems: []string{"x"}, grants: []Grant{grant("deploy", false, time.Hour)}, denied: DeniedProfile},
		{name: "own", c: bob, settings: jit, grants: []Grant{grant("@self", true, time.Hour)}, logins: "bob", sudo: true, login: "bob", left: time.Hour},
		{name: "own, the profile gives no sudo", c: bob, settings: with(func(s *config.HostProfileSettings) { s.Sudo = false }),
			grants: []Grant{grant("@self", true, time.Hour)}, logins: "bob", login: "bob", left: time.Hour},
		{name: "own, mapped only", c: bob, settings: with(func(s *config.HostProfileSettings) { s.LoginMode = LoginMapped }),
			grants: []Grant{grant("@self", true, time.Hour)}, denied: DeniedStanding},
		{name: "mapped, own only", c: bob, settings: with(func(s *config.HostProfileSettings) { s.LoginMode = LoginCreated }),
			grants: []Grant{grant("deploy", false, time.Hour)}, denied: DeniedStanding},
		{name: "own, without an agent", c: bob, settings: with(func(s *config.HostProfileSettings) { s.LoginMode = LoginCreated }), mode: ModeAgentless,
			grants: []Grant{grant("@self", false, time.Hour)}, denied: DeniedAgent},
		{name: "another user's account", c: bob, settings: jit, made: map[string]string{"ana": "u3"},
			grants: []Grant{grant("ana", false, time.Hour)}, denied: DeniedStanding},
		{name: "own, taken by another", c: bob, settings: jit, made: map[string]string{"bob": "u3"},
			grants: []Grant{grant("@self", false, time.Hour)}, denied: DeniedStanding},
		{name: "standing too", c: standing(false, "deploy"), settings: open, grants: []Grant{grant("deploy", false, time.Hour), grant("root", false, time.Hour)},
			logins: "deploy root", login: "deploy"},
		{name: "beside standing", c: standing(false, "deploy"), settings: open, grants: []Grant{grant("root", false, time.Hour)},
			logins: "deploy root", login: "root", left: time.Hour},
		{name: "sudo for a standing account", c: standing(false, "@self"), settings: open, grants: []Grant{grant("@self", true, time.Hour)},
			logins: "bob", sudo: true, login: "bob", left: time.Hour},
		{name: "standing sudo", c: standing(true, "@self"), settings: open, grants: []Grant{grant("@self", true, time.Hour)},
			logins: "bob", sudo: true, login: "bob"},
		{name: "sudo ends first", c: bob, settings: jit, grants: []Grant{grant("@self", false, 3*time.Hour), grant("@self", true, time.Hour)},
			logins: "bob", sudo: true, login: "bob", left: time.Hour},
		{name: "a standing mapped login that is the user's own for now", c: standing(false, "bob"), settings: open,
			grants: []Grant{grant("@self", false, time.Hour)}, logins: "bob", login: "bob", left: time.Hour},
	} {
		h := Host{ID: "h1", Mode: ModeAgent, State: StateActive, Labels: []Label{{Key: "env", Value: "prod"}}}
		if tc.mode != "" {
			h.Mode = tc.mode
		}
		a := accessOf(tc.c, h, Profile{Settings: tc.settings, Problems: tc.problems}, tc.made, tc.grants, now)
		if strings.Join(a.Logins, " ") != tc.logins || a.Sudo != tc.sudo || a.Denied != tc.denied {
			t.Errorf("%s: %v, sudo %v, %q", tc.name, a.Logins, a.Sudo, a.Denied)
		}
		at, ok := a.Ends(tc.login, a.Sudo)
		if ok != (tc.left > 0) || ok && !at.Equal(now.Add(tc.left)) {
			t.Errorf("%s: ends %v, %v", tc.name, at, ok)
		}
		if !tc.settings.StandingAccess && a.Allows("other") {
			t.Errorf("%s: any login", tc.name)
		}
	}
}

// TestGrantOnGoneHost checks that a deregistered host, whose profile was
// deleted since, keeps no grant from ending and nobody from revoking one.
func TestGrantOnGoneHost(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	web, old := e.profile("web", jitOnly), e.profile("old", jitOnly)
	e.agentHost("h1", "h1", web.ID, map[string]string{"env": "prod"})
	e.agentHost("h2", "h2", old.ID, map[string]string{"env": "prod"})
	e.madeBy(Caller{UserID: "u2", Perms: grants("env", "prod", "deploy")}, true, nil)
	g := e.addGrant(Grant{Login: "deploy", ExpiresAt: start.Add(time.Hour)}, "h1", "h2")
	gone := e.addGrant(Grant{Login: "deploy", ExpiresAt: start.Add(time.Hour)}, "h2")
	if _, err := e.svc.Deregister(ctx, admin, "h2", DeregisterOptions{Force: true}); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.DeleteProfile(ctx, old.ID); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := e.svc.EndGrants(ctx); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := e.st.DB().Query(`SELECT actor_kind || ' ' || target_id FROM audit_events WHERE action = 'access.expire'`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	n := 0
	for rows.Next() {
		var got string
		if err := rows.Scan(&got); err != nil || got != "system h2" {
			t.Errorf("audited %q, %v", got, err)
		}
		n++
	}
	if n != 2 {
		t.Errorf("%d expiries audited", n)
	}
	approver := Caller{UserID: "u3", Perms: permissions.Permissions{ApproveAccess: []permissions.ApproveAccess{{}}}}
	if _, err := e.svc.RevokeGrant(ctx, approver, gone.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("one for gone hosts alone, as an approver: %v", err)
	}
	if _, err := e.svc.RevokeGrant(ctx, admin, gone.ID); !errors.Is(err, ErrGrantOver) {
		t.Errorf("one for gone hosts alone, as an admin: %v", err)
	}
	if _, err := e.svc.RevokeGrant(ctx, approver, g.ID); err != nil {
		t.Errorf("one for a host that is left: %v", err)
	}
}

// TestGrantAfterClockSetBack checks that a grant that was seen to have
// ended stays so when the clock had jumped ahead.
func TestGrantAfterClockSetBack(t *testing.T) {
	t.Parallel()
	now := start
	g := Grant{StartsAt: start, ExpiresAt: start.Add(time.Hour), endedAt: start.Add(time.Hour)}
	s := config.HostProfileSettings{JITMaxDuration: config.Duration(8 * time.Hour)}
	if g.active(s, now) || g.lapsed(s, now) {
		t.Error("a grant that ended counts again")
	}
	s.GrantExpiry = ExpiryContinue
	if g.active(s, now) || !g.lapsed(s, now) {
		t.Error("a grant that ended counts again, or its sessions don't go on")
	}
}

// TestGrantFailures checks that what can't be read or written changes
// nothing and gives nobody access.
func TestGrantFailures(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	web := e.profile("web", jitOnly)
	e.agentHost("h1", "h1", web.ID, map[string]string{"env": "prod"})
	bob := Caller{UserID: "u2", Perms: asks("env", "prod")}
	e.madeBy(bob, true, nil)
	approver := Caller{UserID: "u3", Perms: permissions.Permissions{ApproveAccess: []permissions.ApproveAccess{{}}}}
	g := e.addGrant(Grant{Login: "deploy", ExpiresAt: start.Add(time.Hour)}, "h1")
	add := func() error {
		return e.st.Tx(ctx, func(tx *sql.Tx) error {
			_, err := e.svc.addGrantTx(ctx, tx, Grant{Login: "deploy", ExpiresAt: start.Add(9 * time.Hour)}, []string{"h1"})
			return err
		})
	}
	revoke := func() error { _, err := e.svc.RevokeGrant(ctx, bob, g.ID); return err }
	end := func() error { return e.svc.EndGrants(ctx) }
	for _, tc := range []struct {
		op, table string
		run       func() error
	}{
		{"INSERT", "access_grants", add},
		{"INSERT", "access_grant_hosts", add},
		{"INSERT", "audit_events", add},
		{"UPDATE", "access_grants", revoke},
		{"INSERT", "audit_events", revoke},
	} {
		e.failOn(tc.op, tc.table)
		if err := tc.run(); !isBoom(err) {
			t.Errorf("%s %s: %v", tc.op, tc.table, err)
		}
		e.allow(tc.op, tc.table)
	}
	if a, err := e.svc.Access(ctx, "u2", "h1"); err != nil || !a.Allows("deploy") {
		t.Fatalf("after failures: %+v, %v", a, err)
	}
	e.clock.Advance(time.Hour)
	for _, tc := range [][2]string{{"UPDATE", "access_grant_hosts"}, {"INSERT", "audit_events"}} {
		e.failOn(tc[0], tc[1])
		if err := end(); !isBoom(err) {
			t.Errorf("ending, %v: %v", tc, err)
		}
		e.allow(tc[0], tc[1])
	}

	// One that can't be read gives no login, and can't pass for one that
	// covers every host.
	exec := func(q string) {
		t.Helper()
		if _, err := e.st.DB().Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	fails := func(when string, more ...func() error) {
		t.Helper()
		for i, run := range append(more, revoke, end,
			func() error { _, err := e.svc.Access(ctx, "u2", "h1"); return err },
			func() error { _, err := e.svc.Reachable(ctx, "u2", 9); return err }) {
			if err := run(); err == nil {
				t.Errorf("%s: no error from %d", when, i)
			}
		}
	}
	for _, labels := range []string{"x", "{}", "null"} {
		exec(`UPDATE access_grants SET label_selector = '` + labels + `'`)
		fails("the labels " + labels)
	}
	exec(`UPDATE access_grants SET label_selector = NULL; UPDATE host_profile_versions SET published_at = 'x'`)
	exec(`UPDATE access_grant_hosts SET ended_at = '2026-01-01 00:00:00'`)
	for _, by := range []Caller{approver, bob} {
		if _, err := e.svc.RevokeGrant(ctx, by, g.ID); err == nil || errors.Is(err, ErrNotFound) || errors.Is(err, ErrGrantOver) {
			t.Errorf("an unreadable profile: %v", err)
		}
	}
	exec(`UPDATE access_grant_hosts SET ended_at = NULL`)
	if err := end(); err == nil {
		t.Error("ending with an unreadable profile: no error")
	}
	exec(`ALTER TABLE access_grant_hosts RENAME TO gone`)
	fails("no hosts")
}

// logged passes on each line that is logged.
type logged chan string

func (l logged) Write(p []byte) (int, error) {
	l <- string(p)
	return len(p), nil
}

// TestRunGrants checks that ends are noted each minute, and that one that
// fails is tried again.
func TestRunGrants(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	web := e.profile("web", jitOnly)
	e.agentHost("h1", "h1", web.ID, map[string]string{"env": "prod"})
	e.addGrant(Grant{Login: "deploy", ExpiresAt: start.Add(time.Hour)}, "h1")
	e.clock.Advance(time.Hour)
	told, logs := make(chan string, 1), make(logged)
	e.svc.log = slog.New(slog.NewTextHandler(logs, nil))
	e.svc.OnAccess(func(id string) { told <- id })
	e.failOn("INSERT", "audit_events")
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.svc.RunGrants(ctx); close(done) }()
	if l := <-logs; !strings.Contains(l, "boom") || len(told) != 0 {
		t.Errorf("logged %q, told %d", l, len(told))
	}
	e.allow("INSERT", "audit_events")
	e.clock.Advance(grantsEvery)
	if id := <-told; id != "h1" {
		t.Errorf("told of %s", id)
	}
	stop()
	<-done
}

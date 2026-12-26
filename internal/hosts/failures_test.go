package hosts

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/enroll"
)

// failOn makes every statement of op (INSERT, UPDATE or DELETE) on table
// fail, while reads keep working, so a test reaches the error branches
// inside a transaction.
func (e *env) failOn(op, table string) {
	e.t.Helper()
	if _, err := e.st.DB().Exec(`CREATE TRIGGER fail_` + strings.ToLower(op) + `_` + table + ` BEFORE ` + op + ` ON ` + table +
		` BEGIN SELECT RAISE(ABORT, 'boom'); END`); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) allow(op, table string) {
	e.t.Helper()
	if _, err := e.st.DB().Exec(`DROP TRIGGER fail_` + strings.ToLower(op) + `_` + table); err != nil {
		e.t.Fatal(err)
	}
}

func isBoom(err error) bool { return err != nil && strings.Contains(err.Error(), "boom") }

func TestProfileWriteFailures(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	p := e.profile("web", `{}`)
	next := hspec(t, `{"sudo":true}`)
	name := "web2"
	for _, tc := range []struct {
		op, table string
		run       func() error
	}{
		{"INSERT", "host_profiles", func() error { _, err := e.svc.CreateProfile(ctx, "u1", "a", next); return err }},
		{"INSERT", "host_profile_versions", func() error { _, err := e.svc.CreateProfile(ctx, "u1", "a", next); return err }},
		{"INSERT", "audit_events", func() error { _, err := e.svc.CreateProfile(ctx, "u1", "a", next); return err }},
		{"UPDATE", "host_profiles", func() error { _, err := e.svc.UpdateProfile(ctx, "u1", p.ID, ProfileChange{Name: &name}); return err }},
		{"INSERT", "audit_events", func() error { _, err := e.svc.UpdateProfile(ctx, "u1", p.ID, ProfileChange{Name: &name}); return err }},
		{"INSERT", "host_profile_versions", func() error { _, err := e.svc.UpdateProfile(ctx, "u1", p.ID, ProfileChange{Spec: &next}); return err }},
		{"UPDATE", "host_profiles", func() error { _, err := e.svc.UpdateProfile(ctx, "u1", p.ID, ProfileChange{Spec: &next}); return err }},
		{"INSERT", "audit_events", func() error { _, err := e.svc.UpdateProfile(ctx, "u1", p.ID, ProfileChange{Spec: &next}); return err }},
		{"DELETE", "host_profile_versions", func() error { return e.svc.DeleteProfile(ctx, p.ID) }},
		{"DELETE", "host_profiles", func() error { return e.svc.DeleteProfile(ctx, p.ID) }},
		{"INSERT", "audit_events", func() error { return e.svc.DeleteProfile(ctx, p.ID) }},
	} {
		e.failOn(tc.op, tc.table)
		if err := tc.run(); !isBoom(err) {
			t.Errorf("%s %s: %v", tc.op, tc.table, err)
		}
		e.allow(tc.op, tc.table)
	}
}

// TestReadFailures checks errors from reads that happen after the
// profile itself was read, by dropping the tables they need.
func TestReadFailures(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	p := e.profile("web", `{}`)
	if _, err := e.st.DB().Exec(`DROP INDEX join_tokens_profile; ALTER TABLE join_tokens RENAME TO join_tokens_gone`); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.DeleteProfile(ctx, p.ID); err == nil || !strings.Contains(err.Error(), "join_tokens") {
		t.Errorf("delete: %v", err)
	}
	// A version row that doesn't scan.
	if _, err := e.st.DB().Exec(`UPDATE host_profile_versions SET published_at = 'x'`); err != nil {
		t.Fatal(err)
	}
	for what, err := range map[string]error{
		"list":     func() error { _, err := e.svc.Profiles(ctx); return err }(),
		"versions": func() error { _, err := e.svc.Versions(ctx, p.ID); return err }(),
	} {
		if err == nil {
			t.Errorf("%s: no error", what)
		}
	}
}

func TestNewDefaults(t *testing.T) {
	t.Parallel()
	s := New(Options{})
	if s.clock == nil || s.log == nil {
		t.Error("no defaults")
	}
	s.SetTokens(brokenTokens{})
	if s.tokens == nil {
		t.Error("tokens not set")
	}
	s = New(Options{Clock: clock.NewFake(start)})
	if _, ok := s.clock.(*clock.Fake); !ok {
		t.Error("clock not kept")
	}
}

func TestHostWriteFailures(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	web := e.profile("web", `{}`)
	e.agentHost("h1", "web1", web.ID, map[string]string{"env": "prod"})
	key := hostKeyLine(t)
	reg := func(name string) func() error {
		return func() error {
			_, err := e.svc.Register(ctx, admin, NewHost{Name: name, Address: "a.b", Profile: "web",
				Labels: map[string]string{"env": "x"}, HostKey: key})
			return err
		}
	}
	e.profile("db", `{}`)
	addr, prof := "c.d", "db"
	n := 0
	set := func() error {
		n++
		if _, err := e.st.DB().Exec(`INSERT OR IGNORE INTO host_labels (host_id, key, value, source) VALUES ('h1', 'tmp', 'v', 'ui')`); err != nil {
			t.Fatal(err)
		}
		_, err := e.svc.SetLabels(ctx, admin, "h1", LabelChange{Set: map[string]string{"env": fmt.Sprint("v", n)}, Remove: []string{"tmp"}})
		return err
	}
	for _, tc := range []struct {
		op, table string
		run       func() error
	}{
		{"INSERT", "hosts", reg("a")},
		{"INSERT", "host_labels", reg("b")},
		{"INSERT", "host_keys", reg("c")},
		{"INSERT", "audit_events", reg("d")},
		{"DELETE", "host_labels", set},
		{"UPDATE", "host_labels", set},
		{"UPDATE", "hosts", set},
		{"INSERT", "audit_events", set},
		{"UPDATE", "hosts", func() error { _, err := e.svc.Update(ctx, admin, "h1", HostChange{Profile: &prof}); return err }},
		{"UPDATE", "join_tokens", func() error {
			_, _ = e.svc.CreateJoinToken(ctx, admin, NewJoinToken{Profile: "web", HostID: "h1"})
			_, err := e.svc.Deregister(ctx, admin, "h1", DeregisterOptions{})
			return err
		}},
		{"UPDATE", "hosts", func() error { _, err := e.svc.Deregister(ctx, admin, "h1", DeregisterOptions{}); return err }},
		{"INSERT", "join_tokens", func() error { _, err := e.svc.CreateJoinToken(ctx, admin, NewJoinToken{Profile: "web"}); return err }},
	} {
		e.failOn(tc.op, tc.table)
		if err := tc.run(); !isBoom(err) {
			t.Errorf("%s %s: %v", tc.op, tc.table, err)
		}
		e.allow(tc.op, tc.table)
	}
	// Update's own failure: an agentless host to change.
	r, err := e.svc.Register(ctx, admin, NewHost{Name: "nas", Address: "a.b", Profile: "web"})
	if err != nil {
		t.Fatal(err)
	}
	e.failOn("INSERT", "audit_events")
	if _, err := e.svc.Update(ctx, admin, r.ID, HostChange{Address: &addr}); !isBoom(err) {
		t.Errorf("update audit: %v", err)
	}
	if _, err := e.svc.Deregister(ctx, admin, r.ID, DeregisterOptions{}); !isBoom(err) {
		t.Errorf("deregister audit: %v", err)
	}
	e.allow("INSERT", "audit_events")
}

// TestHostReadFailures checks the reads' errors, with rows that don't
// scan and tables gone.
func TestHostReadFailures(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	web := e.profile("web", `{}`)
	e.agentHost("h1", "web1", web.ID, map[string]string{"env": "prod"})
	if _, err := e.st.DB().Exec(`UPDATE hosts SET agent_last_seen_at = 'x'`); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Hosts(ctx, admin); err == nil {
		t.Error("hosts: no error")
	}
	if _, err := e.svc.CreateJoinToken(ctx, admin, NewJoinToken{Profile: "web", HostID: "h1"}); err == nil {
		t.Error("token for an unreadable host: no error")
	}
	if _, err := e.st.DB().Exec(`UPDATE hosts SET agent_last_seen_at = NULL; UPDATE host_profile_versions SET published_at = 'x'`); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.EnrollableProfiles(ctx, admin); err == nil {
		t.Error("enrollable profiles: no error")
	}
	if _, err := e.svc.CreateJoinToken(ctx, admin, NewJoinToken{Profile: "web"}); err == nil {
		t.Error("token with an unreadable profile: no error")
	}
	if _, err := e.st.DB().Exec(`ALTER TABLE host_labels RENAME TO host_labels_gone`); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Hosts(ctx, admin); err == nil {
		t.Error("hosts without labels: no error")
	}
	if _, err := e.st.DB().Exec(`ALTER TABLE host_profiles RENAME TO host_profiles_gone`); err != nil {
		t.Fatal(err)
	}
	for what, err := range map[string]error{
		"refs":  func() error { _, err := e.svc.ProfileRefs(ctx); return err }(),
		"hosts": func() error { _, err := e.svc.Hosts(ctx, admin); return err }(),
		"token revoke": func() error {
			e.svc.tokens = brokenTokens{}
			return e.svc.RevokeJoinToken(ctx, admin, "x")
		}(),
	} {
		if err == nil {
			t.Errorf("%s: no error", what)
		}
	}
}

// brokenTokens fails every read.
type brokenTokens struct{ Tokens }

func (brokenTokens) GetToken(context.Context, string) (enroll.Token, error) {
	return enroll.Token{}, errors.New("broken")
}

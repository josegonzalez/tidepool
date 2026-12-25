package hosts

import (
	"context"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/clock"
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
	s = New(Options{Clock: clock.NewFake(start)})
	if _, ok := s.clock.(*clock.Fake); !ok {
		t.Error("clock not kept")
	}
}

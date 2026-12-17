package templates

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/config"
)

// failOn makes every statement of op (INSERT, UPDATE or DELETE) on table
// fail, while reads keep working, so a test reaches the error branches
// inside a transaction.
func (e *env) failOn(op, table string) {
	e.t.Helper()
	name := "fail_" + strings.ToLower(op) + "_" + table
	if _, err := e.st.DB().Exec(`CREATE TRIGGER ` + name + ` BEFORE ` + op + ` ON ` + table +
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

func TestWriteFailures(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	ctx := context.Background()
	tpl, err := e.svc.Create(ctx, "u1", "go", spec(t, `{"provider":"docker"}`))
	if err != nil {
		t.Fatal(err)
	}
	next := spec(t, `{"provider":"podman"}`)
	name := "golang"
	for _, tc := range []struct {
		op, table string
		run       func() error
	}{
		{"INSERT", "templates", func() error { _, err := e.svc.Create(ctx, "u1", "a", next); return err }},
		{"INSERT", "template_versions", func() error { _, err := e.svc.Create(ctx, "u1", "a", next); return err }},
		{"INSERT", "audit_events", func() error { _, err := e.svc.Create(ctx, "u1", "a", next); return err }},
		{"UPDATE", "templates", func() error { _, err := e.svc.Update(ctx, "u1", tpl.ID, Change{Name: &name}); return err }},
		{"INSERT", "audit_events", func() error { _, err := e.svc.Update(ctx, "u1", tpl.ID, Change{Name: &name}); return err }},
		{"INSERT", "template_versions", func() error { _, err := e.svc.Update(ctx, "u1", tpl.ID, Change{Spec: &next}); return err }},
		{"UPDATE", "templates", func() error { _, err := e.svc.Update(ctx, "u1", tpl.ID, Change{Spec: &next}); return err }},
		{"INSERT", "audit_events", func() error { _, err := e.svc.Update(ctx, "u1", tpl.ID, Change{Spec: &next}); return err }},
		{"DELETE", "template_versions", func() error { return e.svc.Delete(ctx, tpl.ID) }},
		{"DELETE", "templates", func() error { return e.svc.Delete(ctx, tpl.ID) }},
		{"INSERT", "audit_events", func() error { return e.svc.Delete(ctx, tpl.ID) }},
	} {
		e.failOn(tc.op, tc.table)
		if err := tc.run(); !isBoom(err) {
			t.Errorf("%s %s: err = %v", tc.op, tc.table, err)
		}
		e.allow(tc.op, tc.table)
	}
}

func TestSyncFailures(t *testing.T) {
	t.Parallel()
	declared := func(name, s string) func(*config.Config) {
		return func(c *config.Config) { declare(c, name, s) }
	}
	e := newEnv(t, declared("go", `{"provider":"docker"}`))
	ctx := context.Background()
	for _, tc := range []struct{ op, table string }{
		{"INSERT", "templates"}, {"INSERT", "template_versions"}, {"INSERT", "audit_events"},
	} {
		e.failOn(tc.op, tc.table)
		if _, err := e.svc.SyncConfig(ctx); !isBoom(err) {
			t.Errorf("first sync, %s %s: err = %v", tc.op, tc.table, err)
		}
		e.allow(tc.op, tc.table)
	}
	if _, err := e.svc.SyncConfig(ctx); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		op, table string
		mutate    func(*config.Config)
	}{
		{"UPDATE", "templates", declared("GO", `{"provider":"docker"}`)},
		{"INSERT", "audit_events", declared("GO", `{"provider":"docker"}`)},
		{"INSERT", "template_versions", declared("go", `{"provider":"podman"}`)},
		{"UPDATE", "templates", declared("go", `{"provider":"podman"}`)},
		{"INSERT", "audit_events", declared("go", `{"provider":"podman"}`)},
	} {
		e.setConfig(tc.mutate)
		e.failOn(tc.op, tc.table)
		if _, err := e.svc.SyncConfig(ctx); !isBoom(err) {
			t.Errorf("%s %s: err = %v", tc.op, tc.table, err)
		}
		e.allow(tc.op, tc.table)
	}
}

func TestReadFailures(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	ctx := context.Background()
	tpl, err := e.svc.Create(ctx, "u1", "go", spec(t, `{"provider":"docker"}`))
	if err != nil {
		t.Fatal(err)
	}
	// A row that can't be scanned breaks List and Versions part way.
	if _, err := e.st.DB().Exec(`INSERT INTO templates (id, name, source, current_version, created_at, updated_at)
		VALUES ('bad', 'zz', 'database', 1, 'not a time', 'not a time')`); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.DB().Exec(`INSERT INTO template_versions (template_id, version, spec, published_by, published_at)
		VALUES ('bad', 1, '{}', 'u1', '2026-01-01 00:00:00'), (?, 2, '{}', 'u1', 'not a time')`, tpl.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.List(ctx); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("List = %v", err)
	}
	if _, err := e.svc.Versions(ctx, tpl.ID); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("Versions = %v", err)
	}
	if _, err := e.svc.Version(ctx, tpl.ID, 2); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("Version = %v", err)
	}
}

package templates

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/josegonzalez/tidepool/internal/config"
)

// TestProviderMustExist checks a template names a declared provider: one
// that doesn't is refused on create and publish, and a declared template
// naming one still loads, listed with the problem and unusable.
func TestProviderMustExist(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(c *config.Config) { declare(c, "decl", `{"provider":"gcp"}`) })
	ctx := context.Background()
	want := []string{`provider: no provider is named "gcp"`}
	_, err := e.svc.Create(ctx, "u1", "go", spec(t, `{"provider":"gcp"}`))
	var ie *InvalidError
	if !errors.As(err, &ie) || !slices.Equal(ie.Problems, want) || ie.Field() != "provider" {
		t.Fatalf("create: %v", err)
	}
	// A provider's name matches without regard to case.
	tpl, err := e.svc.Create(ctx, "u1", "go", spec(t, `{"provider":"Docker"}`))
	if err != nil {
		t.Fatal(err)
	}
	gcp := spec(t, `{"provider":"gcp"}`)
	if _, err := e.svc.Update(ctx, "u1", tpl.ID, Change{Spec: &gcp}); !errors.As(err, &ie) {
		t.Errorf("publish: %v", err)
	}
	if _, err := e.svc.SyncConfig(ctx); err != nil {
		t.Fatal(err)
	}
	decl, err := e.svc.Get(ctx, ConfigID("decl"))
	if err != nil {
		t.Fatal(err)
	}
	if decl.Usable() || !slices.Equal(decl.Problems, want) {
		t.Errorf("declared = %+v", decl)
	}
	// Removing the provider makes the database template unusable too.
	e.setConfig(func(c *config.Config) { c.Providers = nil })
	if got, _ := e.svc.Get(ctx, tpl.ID); got.Usable() {
		t.Error("a template without its provider is usable")
	}
}

// addProvider stores a database provider called name, as
// internal/providers does.
func (e *env) addProvider(name string) {
	e.t.Helper()
	if _, err := e.st.DB().Exec(`INSERT INTO providers (id, name, type, script_path, env, created_at, updated_at)
		VALUES (?, ?, 'script', 'x.sh', '', ?, ?)`, "P-"+name, name, start, start); err != nil {
		e.t.Fatal(err)
	}
}

// TestDatabaseProviders checks a template may name a provider stored in
// the database as well as a declared one, and that UsingProvider finds
// the templates naming one.
func TestDatabaseProviders(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(c *config.Config) { declare(c, "decl", `{"provider":"GCP"}`) })
	ctx := context.Background()
	e.addProvider("gcp")
	tpl, err := e.svc.Create(ctx, "u1", "go", spec(t, `{"provider":"gcp"}`))
	if err != nil {
		t.Fatal(err)
	}
	other := spec(t, `{"provider":"docker"}`)
	if _, err := e.svc.Update(ctx, "u1", tpl.ID, Change{Spec: &other}); err != nil {
		t.Fatal(err)
	}
	back := spec(t, `{"provider":"gcp"}`)
	if _, err := e.svc.Update(ctx, "u1", tpl.ID, Change{Spec: &back}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.SyncConfig(ctx); err != nil {
		t.Fatal(err)
	}
	if decl, err := e.svc.Get(ctx, ConfigID("decl")); err != nil || !decl.Usable() {
		t.Errorf("declared = %+v, %v", decl, err)
	}
	if _, problems, err := e.svc.Resolve(ctx, spec(t, `{"provider":"gcp"}`)); err != nil || len(problems) != 0 {
		t.Errorf("resolve = %v, %v", problems, err)
	}
	if v, err := e.svc.Versions(ctx, tpl.ID); err != nil || len(v) != 3 || len(v[0].Problems) != 0 {
		t.Errorf("versions = %+v, %v", v, err)
	}
	if v, err := e.svc.Version(ctx, tpl.ID, 2); err != nil || len(v.Problems) != 0 {
		t.Errorf("version = %+v, %v", v, err)
	}
	users, err := e.svc.UsingProvider(ctx, "GCP")
	if err != nil || !slices.Equal(users, []string{"decl", "go"}) {
		t.Errorf("using = %v, %v", users, err)
	}
	if users, err := e.svc.UsingProvider(ctx, "podman"); err != nil || len(users) != 0 {
		t.Errorf("using podman = %v, %v", users, err)
	}

	// Without the providers table, nothing that checks providers reads.
	if _, err := e.st.DB().Exec(`DROP TABLE providers`); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.svc.Resolve(ctx, back); err == nil {
		t.Error("resolve without providers")
	}
	if _, err := e.svc.UsingProvider(ctx, "gcp"); err == nil {
		t.Error("using without providers")
	}
	if _, err := e.svc.Get(ctx, tpl.ID); err == nil {
		t.Error("get without providers")
	}
	if _, err := e.svc.Versions(ctx, tpl.ID); err == nil {
		t.Error("versions without providers")
	}
	if _, err := e.svc.Version(ctx, tpl.ID, 1); err == nil {
		t.Error("version without providers")
	}
	if _, err := e.svc.Create(ctx, "u1", "rust", back); err == nil {
		t.Error("create without providers")
	}
	if _, err := e.svc.Update(ctx, "u1", tpl.ID, Change{Spec: &other}); err == nil {
		t.Error("update without providers")
	}
}

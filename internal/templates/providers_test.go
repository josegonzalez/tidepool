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

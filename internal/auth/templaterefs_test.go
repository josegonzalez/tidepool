package auth

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/store"
)

// templateSource is a template list a test can make fail.
type templateSource struct {
	fail atomic.Bool
	// gone adds a template called gone.
	gone atomic.Bool
}

func (s *templateSource) list(context.Context) ([]TemplateRef, error) {
	if s.fail.Load() {
		return nil, errors.New("templates unavailable")
	}
	out := []TemplateRef{{ID: "T1", Name: "go"}, {ID: "T2", Name: "rust", Hidden: true}, {ID: "config:rust", Name: "rust"}}
	if s.gone.Load() {
		out = append(out, TemplateRef{ID: "T3", Name: "Gone"})
	}
	return out, nil
}

func TestTemplateRefs(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	src := &templateSource{}
	e := newEnv(t, func(c *config.Config) {
		c.PermissionSets = config.PermissionSets{
			{Name: "declared", Permissions: permissions.Permissions{Templates: []string{"RUST", "gone"}}},
			{Name: "plain", Permissions: permissions.Permissions{HostShell: true}},
		}
	}, func(o *Options) { o.Templates = src.list })
	vera := e.addUser("vera", RoleDeveloper, false)

	// A name a hidden template has resolves to the template hiding it.
	ps, err := e.svc.CreatePermissionSet(ctx, PermissionSetInput{Name: ptr("builders"),
		Permissions: &permissions.Permissions{Templates: []string{"rust", "T1"}}})
	if err != nil || fmt.Sprint(ps.Permissions.Templates) != "[T1 config:rust]" || fmt.Sprint(ps.Templates) != "[{T1 go false} {config:rust rust false}]" {
		t.Fatalf("created = %+v, %v", ps, err)
	}
	for _, name := range []string{ps.ID, "config:declared", "config:plain"} {
		if err := e.svc.SetAssigned(ctx, SubjectUser, vera.ID, name, true); err != nil {
			t.Fatal(err)
		}
	}
	acc, err := e.svc.UserAccess(ctx, vera.ID)
	if err != nil || fmt.Sprint(acc.Permissions.Templates) != "[T1 config:rust]" || !acc.Permissions.HostShell {
		t.Errorf("access = %+v, %v", acc.Permissions, err)
	}

	// A declared set shows each name with the id it resolves to, or none.
	declared, err := e.svc.GetPermissionSet(ctx, "config:declared")
	if err != nil || fmt.Sprint(declared.Templates) != "[{config:rust RUST false} { gone false}]" {
		t.Errorf("declared = %+v, %v", declared.Templates, err)
	}

	// A name no template has is refused on write, and logged as a warning
	// when a declared set gives it.
	_, err = e.svc.UpdatePermissionSet(ctx, ps.ID, PermissionSetInput{
		Permissions: &permissions.Permissions{Templates: []string{"*", "missing"}}})
	var input *InputError
	if !errors.As(err, &input) || input.Field != "permissions.templates[1]" {
		t.Errorf("update with an unknown template = %v", err)
	}
	want := `[permission set "declared" names template "gone", which doesn't exist; it matches nothing]`
	if got := e.svc.LogTemplateWarnings(ctx); fmt.Sprint(got) != want {
		t.Errorf("warnings = %q", got)
	}
	if !strings.Contains(e.logs.String(), "names template") {
		t.Errorf("logs = %s", e.logs.String())
	}
	// A template created with the missing name now grants it: that is
	// logged and audited, once.
	src.gone.Store(true)
	for range 2 {
		if got, err := e.svc.CheckTemplateRefs(ctx); err != nil || got != nil {
			t.Errorf("warnings = %q, %v", got, err)
		}
	}
	if n := strings.Count(strings.Join(e.actions(), "\n"), "permission_set.template_match success system"); n != 1 {
		t.Errorf("actions = %q", e.actions())
	}
	if !strings.Contains(e.logs.String(), "now matches a template") {
		t.Errorf("logs = %s", e.logs.String())
	}
	src.gone.Store(false)

	// Without the templates, reads that show them fail; writes that name
	// none still work, without the descriptions.
	src.fail.Store(true)
	fails(t, map[string]func() error{
		"list":     func() error { _, err := e.svc.ListPermissionSets(ctx); return err },
		"get":      func() error { _, err := e.svc.GetPermissionSet(ctx, ps.ID); return err },
		"access":   func() error { _, err := e.svc.UserAccess(ctx, vera.ID); return err },
		"warnings": func() error { _, err := e.svc.CheckTemplateRefs(ctx); return err },
		"create": func() error {
			_, err := e.svc.CreatePermissionSet(ctx, PermissionSetInput{Name: ptr("x"),
				Permissions: &permissions.Permissions{Templates: []string{"go"}}})
			return err
		},
	})
	other, err := e.svc.CreatePermissionSet(ctx, PermissionSetInput{Name: ptr("other")})
	if err != nil || other.Templates != nil {
		t.Errorf("created without templates = %+v, %v", other, err)
	}
	if got := e.svc.LogTemplateWarnings(ctx); got != nil {
		t.Errorf("warnings = %q", got)
	}
	if !strings.Contains(e.logs.String(), "templates unavailable") {
		t.Errorf("logs = %s", e.logs.String())
	}
	src.fail.Store(false)

	// The list fails on a database error after the templates are read.
	e.breakTable("permission_sets")
	if _, err := e.svc.ListPermissionSets(ctx); err == nil {
		t.Error("listed a broken table")
	}
}

// TestRefsResolvedInTheTransaction checks that no other write commits
// between a set's names being resolved and the set being written, so
// nothing it names is deleted in between.
func TestRefsResolvedInTheTransaction(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	var st *store.Store
	seen := make(chan int, 1)
	var once sync.Once
	e := newEnv(t, nil, func(o *Options) {
		o.Templates = func(context.Context) ([]TemplateRef, error) {
			if st != nil {
				once.Do(func() {
					go func() {
						n := -1
						_ = st.Tx(ctx, func(tx *sql.Tx) error {
							return tx.QueryRow(`SELECT count(*) FROM permission_sets WHERE name = 'builders'`).Scan(&n)
						})
						seen <- n
					}()
				})
			}
			return []TemplateRef{{ID: "T1", Name: "go"}}, nil
		}
	})
	st = e.st
	if _, err := e.svc.CreatePermissionSet(ctx, PermissionSetInput{Name: ptr("builders"),
		Permissions: &permissions.Permissions{Templates: []string{"go"}}}); err != nil {
		t.Fatal(err)
	}
	if n := <-seen; n != 1 {
		t.Errorf("a write started while names were resolved found %d sets called builders, want 1", n)
	}
}

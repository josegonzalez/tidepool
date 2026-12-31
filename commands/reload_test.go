package commands

import (
	"context"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/store/storetest"
	"github.com/josegonzalez/tidepool/internal/templates"
)

// TestAfterReloadFailures checks a reload's warnings when the templates
// can't be stored or read.
func TestAfterReloadFailures(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st := storetest.New(t)
	cfg := config.Default()
	cfg.Templates = config.Templates{{Name: "go", Spec: `{"provider":"docker"}`}}
	cfgFn := func() *config.Config { return cfg }
	logger := slog.New(slog.DiscardHandler)
	rec := audit.New(audit.Options{Store: st, Logger: logger})
	tpl := templates.New(templates.Options{Store: st, Recorder: rec, Config: cfgFn, Logger: logger})
	authSvc, err := auth.New(ctx, auth.Options{Store: st, Recorder: rec, Config: cfgFn, Logger: logger, Templates: templateRefs(tpl),
		HashParams: auth.HashParams{Memory: 64, Time: 1, Threads: 1}})
	if err != nil {
		t.Fatal(err)
	}
	// The template names a provider the configuration doesn't declare.
	got := afterReload(ctx, tpl, authSvc)
	if len(got) != 1 || got[0] != `the declared template "go" can't be used: provider: no provider is named "docker"` {
		t.Errorf("warnings = %q", got)
	}
	cfg.Providers = config.Providers{{Name: "docker", Type: config.ProviderTypeScript, Script: config.ProviderScript{Path: "/d"}}}
	if got := afterReload(ctx, tpl, authSvc); len(got) != 0 {
		t.Errorf("warnings = %q", got)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	got = afterReload(ctx, tpl, authSvc)
	if len(got) != 3 || !strings.Contains(got[0], "storing the templates") || !strings.Contains(got[1], "listing the templates") ||
		!strings.Contains(got[2], "checking the permission sets") {
		t.Errorf("warnings = %q", got)
	}
}

// TestReloadTurnsSharingOff: a reload that stores a declared template's
// new version with sharing off tells of the users its servers are
// shared with, once the version is stored, so what they have open is
// checked against it.
func TestReloadTurnsSharingOff(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st := storetest.New(t)
	cfg := config.Default()
	cfg.Providers = config.Providers{{Name: "docker", Type: config.ProviderTypeScript, Script: config.ProviderScript{Path: "/d"}}}
	cfg.Templates = config.Templates{{Name: "go", Spec: `{"provider":"docker"}`}}
	var mu sync.Mutex
	cfgFn := func() *config.Config { mu.Lock(); defer mu.Unlock(); return cfg }
	logger := slog.New(slog.DiscardHandler)
	rec := audit.New(audit.Options{Store: st, Logger: logger})
	tpl := templates.New(templates.Options{Store: st, Recorder: rec, Config: cfgFn, Logger: logger})
	authSvc, err := auth.New(ctx, auth.Options{Store: st, Recorder: rec, Config: cfgFn, Logger: logger, Templates: templateRefs(tpl),
		HashParams: auth.HashParams{Memory: 64, Time: 1, Threads: 1}})
	if err != nil {
		t.Fatal(err)
	}
	if got := afterReload(ctx, tpl, authSvc); len(got) != 0 {
		t.Fatalf("warnings = %q", got)
	}
	list, err := tpl.List(ctx)
	if err != nil || len(list) != 1 {
		t.Fatalf("templates = %+v, %v", list, err)
	}
	// The sharing filter reads the template's current version, as the
	// server's does.
	authSvc.SetSharingFilter(func(ctx context.Context, ids []string) (map[string]bool, error) {
		cur, err := tpl.Get(ctx, list[0].ID)
		ok := map[string]bool{}
		for _, id := range ids {
			ok[id] = cur.Settings.Sharing
		}
		return ok, err
	})
	owner, err := authSvc.CreateUser(ctx, auth.NewUser{Username: "olga", Role: auth.RoleDeveloper, Password: "a temporary password"})
	if err != nil {
		t.Fatal(err)
	}
	guest, err := authSvc.CreateUser(ctx, auth.NewUser{Username: "gus", Role: auth.RoleDeveloper, Password: "a temporary password"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB().Exec(`INSERT INTO vms (id, seq, owner_id, name, template_id, template_version, provider_id, region, arch, state,
		created_at, updated_at) VALUES ('v1', 1, ?, 'brave-otter', ?, 1, 'config:docker', 'local', 'amd64', 'running', ?, ?)`,
		owner.ID, list[0].ID, time.Now().UTC(), time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	name := "pairing"
	p := permissions.Permissions{Server: []string{permissions.ServerConnect}}
	if _, err := authSvc.CreatePermissionSet(ctx, auth.PermissionSetInput{Name: &name, Permissions: &p}); err != nil {
		t.Fatal(err)
	}
	if _, err := authSvc.SetGrant(ctx, auth.GrantRequest{Server: audit.Target{Type: "vm", ID: "v1", Name: "brave-otter"}, OwnerID: owner.ID,
		Kind: auth.SubjectUser, Subject: guest.ID, Set: "pairing", GranterID: owner.ID, Any: true}); err != nil {
		t.Fatal(err)
	}
	// What hears of the change reads the access as it is then: the
	// stored version's.
	heard := make(chan bool, 8)
	authSvc.OnAccessChanged(func(ids []string) {
		a, err := authSvc.ServerAccess(context.Background(), guest.ID, "v1")
		heard <- err == nil && slices.Contains(ids, guest.ID) && !a.Shared
	})
	mu.Lock()
	next := *cfg
	next.Templates = config.Templates{{Name: "go", Spec: `{"provider":"docker","sharing":false}`}}
	cfg = &next
	mu.Unlock()
	if got := afterReload(ctx, tpl, authSvc); len(got) != 0 {
		t.Fatalf("warnings = %q", got)
	}
	select {
	case ok := <-heard:
		if !ok {
			t.Error("the change was told before the template's new version was stored, or not of the guest")
		}
	case <-t.Context().Done():
		t.Fatal("the reload told no one")
	}
}

func TestTemplateTextHelpers(t *testing.T) {
	t.Parallel()
	name := "ada"
	if publisher("U1", &name) != "ada" || publisher("config", nil) != "config" {
		t.Error("publisher")
	}
	if listOrNone(nil) != "none" || listOrNone([]string{"a", "b"}) != "\n  a\n  b" {
		t.Error("listOrNone")
	}
	if got := printable("a\x1b[2Jb\r\n\tc\x07\u009b"); got != "a\\u001b[2Jb\\u000d\n\tc\\u0007\\u009b" {
		t.Errorf("printable = %q", got)
	}
}

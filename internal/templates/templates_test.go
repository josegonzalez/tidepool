package templates

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/store"
	"github.com/josegonzalez/tidepool/internal/store/storetest"
)

var start = time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)

type env struct {
	t       *testing.T
	cfg     atomic.Pointer[config.Config]
	st      *store.Store
	clock   *clock.Fake
	svc     *Service
	changed atomic.Int32
	// sharing counts the SharingChanged calls.
	sharing atomic.Int32
}

func newEnv(t *testing.T, mutate func(*config.Config)) *env {
	t.Helper()
	e := &env{t: t, st: storetest.New(t), clock: clock.NewFake(start)}
	e.setConfig(mutate)
	rec := audit.New(audit.Options{Store: e.st, Clock: e.clock})
	e.svc = New(Options{Store: e.st, Recorder: rec, Config: e.cfg.Load, Clock: e.clock,
		Changed: func(context.Context) { e.changed.Add(1) }, SharingChanged: func(context.Context, string) { e.sharing.Add(1) }})
	_, err := e.st.DB().Exec(`INSERT INTO users (id, username, role, source, must_change_password, uid, gid, created_at)
		VALUES ('u1', 'ada', 'admin', 'builtin', 0, 10000, 10000, ?)`, start)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// setConfig puts a fresh configuration in effect, changed by mutate.
func (e *env) setConfig(mutate func(*config.Config)) {
	c, err := config.LoadWith("", func(string) (string, bool) { return "", false })
	if err != nil {
		e.t.Fatal(err)
	}
	c.Providers = testProviders
	if mutate != nil {
		mutate(c)
	}
	e.cfg.Store(c)
}

// testProviders are the providers the tests' templates name.
var testProviders = config.Providers{
	{Name: "docker", Type: config.ProviderTypeScript, Script: config.ProviderScript{Path: "/docker.sh"}},
	{Name: "podman", Type: config.ProviderTypeScript, Script: config.ProviderScript{Path: "/podman.sh"}},
}

func spec(t *testing.T, s string) config.TemplateSpec {
	t.Helper()
	out, err := config.ParseTemplateSpec([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// declare adds a template to the configuration in c.
func declare(c *config.Config, name, s string) {
	sp, err := config.ParseTemplateSpec([]byte(s))
	if err != nil {
		panic(err)
	}
	c.Templates = append(c.Templates, config.Template{Name: name, Spec: sp})
}

func (e *env) audit() []string {
	e.t.Helper()
	rows, err := e.st.ReadDB().Query(`SELECT actor_kind, action, COALESCE(target_name, ''), COALESCE(details, '') FROM audit_events ORDER BY id`)
	if err != nil {
		e.t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var kind, action, name, details string
		if err := rows.Scan(&kind, &action, &name, &details); err != nil {
			e.t.Fatal(err)
		}
		out = append(out, kind+" "+action+" "+name+" "+details)
	}
	return out
}

func TestCreateAndList(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	ctx := context.Background()
	tpl, err := e.svc.Create(ctx, "u1", "go-dev", spec(t, `{"provider":"docker","idle_timeout":"2h"}`))
	if err != nil {
		t.Fatal(err)
	}
	if tpl.Version != 1 || tpl.Source != SourceDatabase || tpl.PublishedByName != "ada" || tpl.Settings.IdleTimeout.Std() != 2*time.Hour ||
		tpl.ReadOnly() || !tpl.Usable() || !tpl.PublishedAt.Equal(start) || tpl.ID == "" {
		t.Errorf("template = %+v", tpl)
	}
	if e.changed.Load() != 1 {
		t.Error("Changed wasn't called")
	}
	for _, tc := range []struct {
		name string
		spec string
		want error
	}{
		{"GO-DEV", `{"provider":"docker"}`, ErrNameTaken},
		{"bad name", `{"provider":"docker"}`, &InvalidError{}},
		{"other", `{}`, &InvalidError{}},
	} {
		_, err := e.svc.Create(ctx, "u1", tc.name, spec(t, tc.spec))
		var ie *InvalidError
		if _, isInvalid := tc.want.(*InvalidError); isInvalid != errors.As(err, &ie) || (!isInvalid && !errors.Is(err, tc.want)) {
			t.Errorf("%s: err = %v", tc.name, err)
		}
	}
	_, err = e.svc.Create(ctx, "u1", "other", spec(t, `{}`))
	if ie, ok := errors.AsType[*InvalidError](err); !ok || ie.Field() != "provider" || !strings.Contains(ie.Error(), "provider: must be set") {
		t.Errorf("err = %v", err)
	}
	if _, err := e.svc.Create(ctx, "u1", "alpha", spec(t, `{"provider":"docker"}`)); err != nil {
		t.Fatal(err)
	}
	list, err := e.svc.List(ctx)
	if err != nil || len(list) != 2 || list[0].Name != "alpha" || list[1].Name != "go-dev" {
		t.Fatalf("list = %+v, %v", list, err)
	}
	got, err := e.svc.Get(ctx, tpl.ID)
	if err != nil || got.Name != "go-dev" {
		t.Errorf("Get = %+v, %v", got, err)
	}
	if _, err := e.svc.Get(ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Errorf("Get(nope) = %v", err)
	}
	if found, err := e.svc.Find(ctx, "Go-Dev"); err != nil || found.ID != tpl.ID {
		t.Errorf("Find by name = %+v, %v", found, err)
	}
	if found, err := e.svc.Find(ctx, tpl.ID); err != nil || found.ID != tpl.ID {
		t.Errorf("Find by id = %+v, %v", found, err)
	}
	if _, err := e.svc.Find(ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Errorf("Find(nope) = %v", err)
	}
	if a := e.audit(); len(a) != 2 || !strings.HasPrefix(a[0], "anonymous template.create go-dev") || !strings.Contains(a[0], `"idle_timeout":"2h"`) {
		t.Errorf("audit = %q", a)
	}
}

func TestUpdate(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	ctx := context.Background()
	tpl, err := e.svc.Create(ctx, "u1", "go-dev", spec(t, `{"provider":"docker"}`))
	if err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(time.Minute)
	next := spec(t, `{"provider":"docker","idle_action":"terminate","image":"go"}`)
	pub, err := e.svc.Update(ctx, "u1", tpl.ID, Change{Spec: &next, ApplyPolicy: true})
	if err != nil {
		t.Fatal(err)
	}
	if pub.Template.Version != 2 || pub.Template.Settings.Image != "go" || fmt.Sprint(pub.Changed) != "[idle_action image]" ||
		fmt.Sprint(pub.PolicyChanged) != "[idle_action]" || !pub.Template.UpdatedAt.Equal(start.Add(time.Minute)) {
		t.Errorf("published = %+v", pub)
	}
	// Publishing the same spec makes no version.
	pub, err = e.svc.Update(ctx, "u1", tpl.ID, Change{Spec: &next})
	if err != nil || pub.Template.Version != 2 || len(pub.Changed) != 0 {
		t.Errorf("same spec = %+v, %v", pub, err)
	}
	// A rename and a publish together.
	name, third := "golang", spec(t, `{"provider":"docker"}`)
	pub, err = e.svc.Update(ctx, "u1", tpl.ID, Change{Name: &name, Spec: &third})
	if err != nil || pub.Template.Name != "golang" || pub.Template.Version != 3 {
		t.Errorf("rename and publish = %+v, %v", pub, err)
	}
	upper := "GOLANG"
	if pub, err = e.svc.Update(ctx, "u1", tpl.ID, Change{Name: &upper}); err != nil || pub.Template.Name != "GOLANG" || pub.Template.Version != 3 {
		t.Errorf("a change of case = %+v, %v", pub, err)
	}
	versions, err := e.svc.Versions(ctx, tpl.ID)
	if err != nil || len(versions) != 3 || versions[0].Version != 3 || !versions[1].ApplyPolicy || versions[2].ApplyPolicy ||
		versions[1].PublishedByName != "ada" || versions[1].Settings.IdleAction != "terminate" {
		t.Errorf("versions = %+v, %v", versions, err)
	}
	v, err := e.svc.Version(ctx, tpl.ID, 2)
	if err != nil || v.Spec != next {
		t.Errorf("version 2 = %+v, %v", v, err)
	}
	if _, err := e.svc.Version(ctx, tpl.ID, 9); !errors.Is(err, ErrNotFound) {
		t.Errorf("version 9 = %v", err)
	}
	if _, err := e.svc.Version(ctx, "nope", 1); !errors.Is(err, ErrNotFound) {
		t.Errorf("version of nothing = %v", err)
	}
	if _, err := e.svc.Versions(ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Errorf("versions of nothing = %v", err)
	}
	other, err := e.svc.Create(ctx, "u1", "other", spec(t, `{"provider":"docker"}`))
	if err != nil {
		t.Fatal(err)
	}
	bad, empty, badSpec := "no spaces", "golang", spec(t, `{}`)
	for _, tc := range []struct {
		id   string
		c    Change
		want string
	}{
		{other.ID, Change{Name: &empty}, "name taken"},
		{other.ID, Change{Name: &bad}, "name: must be"},
		{other.ID, Change{Spec: &badSpec}, "provider: must be set"},
		{"nope", Change{Name: &bad}, "name: must be"},
		{"nope", Change{Spec: &next}, "not found"},
	} {
		if _, err := e.svc.Update(ctx, "u1", tc.id, tc.c); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%+v: err = %v, want %q", tc.c, err, tc.want)
		}
	}
	a := e.audit()
	joined := strings.Join(a, "\n")
	if !strings.Contains(joined, "template.publish go-dev") || !strings.Contains(joined, `"apply_policy_to_running":true`) ||
		!strings.Contains(joined, "template.rename golang") || strings.Count(joined, "template.publish") != 2 {
		t.Errorf("audit = %s", joined)
	}
	if e.sharing.Load() != 0 {
		t.Errorf("SharingChanged called %d times by versions that left sharing alone", e.sharing.Load())
	}
	// Only a version that turns sharing off or on tells of it.
	for i, body := range []string{`{"provider":"docker","sharing":false}`, `{"provider":"docker","sharing":false,"description":"x"}`,
		`{"provider":"docker","description":"x"}`} {
		sp := spec(t, body)
		if _, err := e.svc.Update(ctx, "u1", tpl.ID, Change{Spec: &sp}); err != nil {
			t.Fatal(err)
		}
		if want := []int32{1, 1, 2}[i]; e.sharing.Load() != want {
			t.Errorf("after %s: SharingChanged called %d times, want %d", body, e.sharing.Load(), want)
		}
	}
	if e.changed.Load() != 4 {
		t.Errorf("Changed called %d times", e.changed.Load())
	}
}

func TestPublishRules(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	ctx := context.Background()
	tpl, err := e.svc.Create(ctx, "u1", "go", spec(t, `{"provider":"docker","idle_timeout":"2h","setup_script":"export TOKEN=hunter2\r\n"}`))
	if err != nil {
		t.Fatal(err)
	}
	// The same settings in another spelling publish nothing.
	same := spec(t, `{"provider":"docker","idle_timeout":"120m","setup_script":"export TOKEN=hunter2\n"}`)
	pub, err := e.svc.Update(ctx, "u1", tpl.ID, Change{Spec: &same})
	if err != nil || pub.NewVersion || pub.Changed != nil || pub.Template.Version != 1 {
		t.Errorf("same settings = %+v, %v", pub, err)
	}
	// Setting a field to the value it inherits is a change.
	pinned := spec(t, `{"provider":"docker","idle_timeout":"2h","setup_script":"export TOKEN=hunter2\n","recording":"output"}`)
	base := 1
	pub, err = e.svc.Update(ctx, "u1", tpl.ID, Change{Spec: &pinned, BaseVersion: &base})
	if err != nil || !pub.NewVersion || fmt.Sprint(pub.Changed) != "[recording]" || fmt.Sprint(pub.PolicyChanged) != "[recording]" {
		t.Errorf("pinned = %+v, %v", pub, err)
	}
	// A page made from version 1 can't publish over version 2.
	if _, err := e.svc.Update(ctx, "u1", tpl.ID, Change{Spec: &same, BaseVersion: &base}); !errors.Is(err, ErrVersionConflict) {
		t.Errorf("stale publish = %v", err)
	}
	// The audit log has the script's digest, not the script.
	joined := strings.Join(e.audit(), "\n")
	if err := e.svc.Delete(ctx, tpl.ID); err != nil {
		t.Fatal(err)
	}
	var specs string
	if err := e.st.ReadDB().QueryRow(`SELECT group_concat(COALESCE(details, '')) FROM audit_events`).Scan(&specs); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(specs, "hunter2") || strings.Count(specs, `"sha256"`) != 4 || !strings.Contains(joined, "template.publish") {
		t.Errorf("audit = %s", specs)
	}
	if f := (&InvalidError{}).Field(); f != "" {
		t.Errorf("field = %q", f)
	}
}

func TestDelete(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	ctx := context.Background()
	tpl, err := e.svc.Create(ctx, "u1", "go-dev", spec(t, `{"provider":"docker"}`))
	if err != nil {
		t.Fatal(err)
	}
	// A server that isn't terminated keeps it.
	if _, err := e.st.DB().Exec(`INSERT INTO vms (id, seq, owner_id, name, template_id, template_version, provider_id, region, arch, state,
		created_at, updated_at) VALUES ('v1', 1, 'u1', 'web', ?, 1, 'config:docker', 'local', 'amd64', 'stopped', ?, ?)`, tpl.ID, time.Now(), time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Delete(ctx, tpl.ID); !errors.Is(err, ErrInUse) {
		t.Fatalf("delete in use = %v", err)
	}
	if _, err := e.st.DB().Exec(`ALTER TABLE vms RENAME TO vms_away`); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Delete(ctx, tpl.ID); err == nil || errors.Is(err, ErrInUse) {
		t.Fatalf("delete without a vms table = %v", err)
	}
	if _, err := e.st.DB().Exec(`ALTER TABLE vms_away RENAME TO vms`); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.DB().Exec(`UPDATE vms SET state = 'terminated'`); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Delete(ctx, tpl.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Delete(ctx, tpl.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("second delete = %v", err)
	}
	var n int
	if err := e.st.ReadDB().QueryRow(`SELECT COUNT(*) FROM template_versions`).Scan(&n); err != nil || n != 0 {
		t.Errorf("versions left: %d, %v", n, err)
	}
	if a := e.audit(); len(a) != 2 || !strings.Contains(a[1], "template.delete go-dev") {
		t.Errorf("audit = %q", a)
	}
}

func TestDeclaredTemplates(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(c *config.Config) {
		declare(c, "Go-Dev", `{"provider":"docker"}`)
		declare(c, "rust", `{"provider":"docker"}`)
	})
	ctx := context.Background()
	// A database template made before the file declared the name.
	e.setConfig(nil)
	hidden, err := e.svc.Create(ctx, "u1", "go-dev", spec(t, `{"provider":"docker","image":"old"}`))
	if err != nil {
		t.Fatal(err)
	}
	e.setConfig(func(c *config.Config) {
		declare(c, "Go-Dev", `{"provider":"docker"}`)
		declare(c, "rust", `{"provider":"docker"}`)
	})
	if _, err := e.svc.SyncConfig(ctx); err != nil {
		t.Fatal(err)
	}
	list, err := e.svc.List(ctx)
	if err != nil || len(list) != 3 || list[0].ID != "config:go-dev" || list[0].Name != "Go-Dev" || list[1].ID != "config:rust" ||
		!list[2].HiddenByConfig || !list[0].ReadOnly() || list[0].PublishedBy != PublishedByConfig || list[2].Usable() {
		t.Fatalf("list = %+v, %v", list, err)
	}
	refs, err := e.svc.Refs(ctx)
	if err != nil || len(refs) != 3 || !refs[2].Hidden || refs[0].Name != "Go-Dev" {
		t.Errorf("refs = %+v, %v", refs, err)
	}
	// A name finds the declared template, not the one it hides.
	if found, err := e.svc.Find(ctx, "go-dev"); err != nil || found.ID != "config:go-dev" {
		t.Errorf("Find = %+v, %v", found, err)
	}
	// The hidden one can't be used, even by its id, nor published to, even
	// with its own spec.
	any := permissions.Permissions{Templates: []string{permissions.Any}}
	if _, err := e.svc.CheckUsable(ctx, any, hidden.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("CheckUsable(hidden) = %v", err)
	}
	if _, err := e.svc.Update(ctx, "u1", hidden.ID, Change{Spec: &hidden.Spec}); !errors.Is(err, ErrConfigManaged) {
		t.Errorf("publishing the same spec to a hidden template = %v", err)
	}
	next := spec(t, `{"provider":"podman"}`)
	newName := "go"
	for _, tc := range []struct {
		id string
		c  Change
	}{
		{"config:go-dev", Change{Spec: &next}},
		{"config:go-dev", Change{Name: &newName}},
		{hidden.ID, Change{Spec: &next}},
	} {
		if _, err := e.svc.Update(ctx, "u1", tc.id, tc.c); !errors.Is(err, ErrConfigManaged) {
			t.Errorf("%s %+v: err = %v", tc.id, tc.c, err)
		}
	}
	if err := e.svc.Delete(ctx, "config:go-dev"); !errors.Is(err, ErrConfigManaged) {
		t.Errorf("deleting a declared template = %v", err)
	}
	if _, err := e.svc.Create(ctx, "u1", "RUST", spec(t, `{"provider":"docker"}`)); !errors.Is(err, ErrNameTaken) {
		t.Errorf("creating a declared name = %v", err)
	}
	rust := "Rust"
	if _, err := e.svc.Update(ctx, "u1", hidden.ID, Change{Name: &rust}); !errors.Is(err, ErrNameTaken) {
		t.Errorf("renaming to a declared name = %v", err)
	}
	// The hidden template can be renamed out of the clash.
	renamed := "go-dev-old"
	if pub, err := e.svc.Update(ctx, "u1", hidden.ID, Change{Name: &renamed}); err != nil || pub.Template.HiddenByConfig {
		t.Errorf("rename out of the clash = %+v, %v", pub, err)
	}

	// Syncing again changes nothing; a changed spec or name is a new version.
	before := len(e.audit())
	if did, err := e.svc.SyncConfig(ctx); err != nil || did || len(e.audit()) != before {
		t.Errorf("a second sync wrote %d entries, %v", len(e.audit())-before, err)
	}
	e.setConfig(func(c *config.Config) {
		declare(c, "go-dev", `{"provider":"docker","image":"new"}`)
	})
	if did, err := e.svc.SyncConfig(ctx); err != nil || !did {
		t.Fatal(err)
	}
	got, err := e.svc.Get(ctx, "config:go-dev")
	if err != nil || got.Version != 2 || got.Name != "go-dev" || got.Settings.Image != "new" {
		t.Errorf("synced = %+v, %v", got, err)
	}
	// rust is no longer declared: not listed or found, but kept.
	if _, err := e.svc.Get(ctx, "config:rust"); !errors.Is(err, ErrNotFound) {
		t.Errorf("an undeclared template = %v", err)
	}
	var n int
	if err := e.st.ReadDB().QueryRow(`SELECT COUNT(*) FROM template_versions WHERE template_id = 'config:rust'`).Scan(&n); err != nil || n != 1 {
		t.Errorf("rust's versions = %d, %v", n, err)
	}
	e.setConfig(func(c *config.Config) {
		declare(c, "GO-DEV", `{"provider":"docker","image":"new"}`)
	})
	if _, err := e.svc.SyncConfig(ctx); err != nil {
		t.Fatal(err)
	}
	if got, _ := e.svc.Get(ctx, "config:go-dev"); got.Name != "GO-DEV" || got.Version != 2 {
		t.Errorf("a new case = %+v", got)
	}
	joined := strings.Join(e.audit(), "\n")
	if strings.Count(joined, "system template.create") != 2 || !strings.Contains(joined, "system template.rename GO-DEV") || !strings.Contains(joined, `system template.publish go-dev`) {
		t.Errorf("audit = %s", joined)
	}
}

func TestUsable(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	ctx := context.Background()
	goTpl, err := e.svc.Create(ctx, "u1", "go", spec(t, `{"provider":"docker","warnings":["30m"]}`))
	if err != nil {
		t.Fatal(err)
	}
	rust, err := e.svc.Create(ctx, "u1", "rust", spec(t, `{"provider":"docker"}`))
	if err != nil {
		t.Fatal(err)
	}
	perms := permissions.Permissions{Templates: []string{goTpl.ID}}
	list, err := e.svc.Usable(ctx, perms)
	if err != nil || len(list) != 1 || list[0].ID != goTpl.ID {
		t.Errorf("usable = %+v, %v", list, err)
	}
	if _, err := e.svc.CheckUsable(ctx, perms, "go"); err != nil {
		t.Errorf("CheckUsable(go) = %v", err)
	}
	if _, err := e.svc.CheckUsable(ctx, perms, rust.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("CheckUsable(rust) = %v", err)
	}
	if _, err := e.svc.CheckUsable(ctx, perms, "java"); !errors.Is(err, ErrNotFound) {
		t.Errorf("CheckUsable(java) = %v", err)
	}
	// A default changed so the template's warning outlasts its idle
	// timeout: it can no longer be used.
	e.setConfig(func(c *config.Config) { c.Defaults.IdleTimeout = config.Duration(20 * time.Minute) })
	got, err := e.svc.Get(ctx, goTpl.ID)
	if err != nil || got.Usable() || len(got.Problems) == 0 {
		t.Errorf("a template with problems = %+v, %v", got, err)
	}
	if _, err := e.svc.CheckUsable(ctx, perms, "go"); err == nil {
		t.Error("an unusable template was usable")
	}
	if list, _ := e.svc.Usable(ctx, permissions.Permissions{Templates: []string{permissions.Any}}); len(list) != 1 || list[0].ID != rust.ID {
		t.Errorf("usable with any = %+v", list)
	}
}

func TestStoreErrors(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(c *config.Config) { declare(c, "decl", `{"provider":"docker"}`) })
	ctx := context.Background()
	tpl, err := e.svc.Create(ctx, "u1", "go", spec(t, `{"provider":"docker"}`))
	if err != nil {
		t.Fatal(err)
	}
	if err := e.st.Close(); err != nil {
		t.Fatal(err)
	}
	next := spec(t, `{"provider":"podman"}`)
	name := "x"
	checks := map[string]error{}
	_, checks["List"] = e.svc.List(ctx)
	_, checks["Find"] = e.svc.Find(ctx, "go")
	_, checks["Refs"] = e.svc.Refs(ctx)
	_, checks["Usable"] = e.svc.Usable(ctx, permissions.Permissions{})
	_, checks["CheckUsable"] = e.svc.CheckUsable(ctx, permissions.Permissions{}, "go")
	_, checks["Create"] = e.svc.Create(ctx, "u1", "new", next)
	_, checks["Update"] = e.svc.Update(ctx, "u1", tpl.ID, Change{Name: &name, Spec: &next})
	checks["Delete"] = e.svc.Delete(ctx, tpl.ID)
	_, checks["Versions"] = e.svc.Versions(ctx, tpl.ID)
	_, checks["Version"] = e.svc.Version(ctx, tpl.ID, 1)
	_, checks["SyncConfig"] = e.svc.SyncConfig(ctx)
	for name, err := range checks {
		if err == nil || errors.Is(err, ErrNotFound) {
			t.Errorf("%s on a closed store = %v", name, err)
		}
	}
}

func TestDefaults(t *testing.T) {
	t.Parallel()
	svc := New(Options{Config: config.Default})
	if svc.clock == nil || svc.logger == nil || svc.changed == nil {
		t.Error("defaults not filled in")
	}
	svc.changed(context.Background())
	if ConfigID("Go-Dev") != "config:go-dev" {
		t.Error("ConfigID")
	}
}

// TestRenamedSince: a change says which name it was made from, and two made
// from the same name at once can't both rename.
func TestRenamedSince(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	old := spec(t, `{"provider":"docker"}`)
	tpl, err := e.svc.Create(ctx, "u1", "web", old)
	if err != nil {
		t.Fatal(err)
	}
	names := []string{"golang", "rust"}
	web := "web"
	type result struct {
		name string
		err  error
	}
	results := make(chan result, len(names))
	for _, n := range names {
		go func() {
			_, err := e.svc.Update(ctx, "u1", tpl.ID, Change{Name: &n, BaseName: &web})
			results <- result{n, err}
		}()
	}
	var won []string
	for range names {
		select {
		case r := <-results:
			if r.err == nil {
				won = append(won, r.name)
			} else if !errors.Is(r.err, ErrRenamed) {
				t.Errorf("renaming to %s = %v, want ErrRenamed", r.name, r.err)
			}
		case <-ctx.Done():
			t.Fatal("two renames at once didn't end")
		}
	}
	if len(won) != 1 {
		t.Fatalf("of two renames at once %v were done, want one", won)
	}
	now, two, next := won[0], 2, spec(t, `{"provider":"podman"}`)
	one := 1
	for _, c := range []struct {
		what   string
		change Change
		want   error
	}{
		{"the same new name", Change{Name: &now, BaseName: &web}, ErrRenamed},
		{"only a version", Change{Spec: &next, BaseVersion: &one, BaseName: &web}, ErrRenamed},
		{"both from the current name", Change{Name: &web, Spec: &next, BaseVersion: &one, BaseName: &now}, nil},
		{"an old version and name", Change{Spec: &old, BaseVersion: &one, BaseName: &now}, ErrVersionConflict},
		{"no name, as the API", Change{Spec: &old, BaseVersion: &two}, nil},
	} {
		if _, err := e.svc.Update(ctx, "u1", tpl.ID, c.change); !errors.Is(err, c.want) {
			t.Errorf("%s = %v, want %v", c.what, err, c.want)
		}
	}
	if got, err := e.svc.Get(ctx, tpl.ID); err != nil || got.Name != "web" || got.Version != 3 || got.Spec != old {
		t.Errorf("left %s v%d %s, %v; want web v3 %s", got.Name, got.Version, got.Spec, err, old)
	}
}

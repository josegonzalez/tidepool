package hosts

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/enroll"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/pki/pkitest"
	"github.com/josegonzalez/tidepool/internal/store"
	"github.com/josegonzalez/tidepool/internal/store/storetest"
)

var start = time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)

type env struct {
	t     *testing.T
	cfg   atomic.Pointer[config.Config]
	st    *store.Store
	clock *clock.Fake
	rec   *audit.Recorder
	svc   *Service
	tok   *enroll.Service
	pki   *pki.PKI
	// creator is who made every join token; an admin at first.
	creator CreatorFunc
}

func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{t: t, st: storetest.New(t), clock: clock.NewFake(start)}
	c, err := config.LoadWith("", func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatal(err)
	}
	e.cfg.Store(c)
	e.rec = audit.New(audit.Options{Store: e.st, Clock: e.clock})
	keys, err := pki.Load(t.Context(), pki.Options{Source: pkitest.Keys(t), Store: e.st, Clock: e.clock})
	if err != nil {
		t.Fatal(err)
	}
	e.pki = keys
	e.svc = New(Options{Store: e.st, Recorder: e.rec, Config: e.cfg.Load, Clock: e.clock,
		Creator: func(ctx context.Context, id string) (Caller, bool, error) { return e.creator(ctx, id) }})
	e.madeBy(Caller{UserID: "u1", Admin: true}, true, nil)
	e.tok = enroll.New(enroll.Options{Store: e.st, Recorder: e.rec, PKI: keys, Clock: e.clock, Hosts: e.svc})
	e.svc.SetTokens(e.tok)
	if _, err := e.st.DB().Exec(`INSERT INTO users (id, username, role, source, must_change_password, uid, gid, created_at)
		VALUES ('u1', 'ada', 'admin', 'builtin', 0, 10000, 10000, ?)`, start); err != nil {
		t.Fatal(err)
	}
	return e
}

func (e *env) madeBy(by Caller, ok bool, err error) {
	e.creator = func(context.Context, string) (Caller, bool, error) { return by, ok, err }
}

func hspec(t *testing.T, s string) config.HostProfileSpec {
	t.Helper()
	out, err := config.ParseHostProfileSpec([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// actions returns the audit actions recorded, oldest first.
func (e *env) actions() []string {
	e.t.Helper()
	rows, err := e.st.DB().Query(`SELECT action FROM audit_events ORDER BY id`)
	if err != nil {
		e.t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var a string
		if err := rows.Scan(&a); err != nil {
			e.t.Fatal(err)
		}
		out = append(out, a)
	}
	return out
}

func (e *env) profile(name, s string) Profile {
	e.t.Helper()
	p, err := e.svc.CreateProfile(context.Background(), "u1", name, hspec(e.t, s))
	if err != nil {
		e.t.Fatal(err)
	}
	return p
}

func TestProfileLifecycle(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	p := e.profile("web", `{"breakglass":true}`)
	if p.Version != 1 || !p.Settings.Breakglass || p.PublishedByName != "ada" || p.Hosts != 0 || len(p.Problems) != 0 {
		t.Fatalf("created %+v", p)
	}
	if _, err := e.svc.CreateProfile(ctx, "u1", "WEB", config.EmptyHostProfileSpec); !errors.Is(err, ErrNameTaken) {
		t.Errorf("same name: %v", err)
	}
	var ie *InvalidError
	if _, err := e.svc.CreateProfile(ctx, "u1", "-bad", config.EmptyHostProfileSpec); !errors.As(err, &ie) || ie.Field() != "name" {
		t.Errorf("bad name: %v", err)
	}
	if _, err := e.svc.CreateProfile(ctx, "u1", "x", hspec(t, `{"approvals_required":5}`)); !errors.As(err, &ie) ||
		ie.Field() != "approvals_required" || !strings.Contains(ie.Error(), "1 or 2") {
		t.Errorf("bad spec: %v", err)
	}

	// Finding by id or by name in any case.
	for _, ref := range []string{p.ID, "Web"} {
		if got, err := e.svc.FindProfile(ctx, ref); err != nil || got.ID != p.ID {
			t.Errorf("find %s: %+v %v", ref, got, err)
		}
	}
	if _, err := e.svc.FindProfile(ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Errorf("find nope: %v", err)
	}

	// Publishing.
	newSpec := hspec(t, `{"breakglass":true,"approvals_required":2}`)
	base := 1
	e.clock.Advance(time.Minute)
	pub, err := e.svc.UpdateProfile(ctx, "u1", p.ID, ProfileChange{Spec: &newSpec, BaseVersion: &base})
	if err != nil || !pub.NewVersion || pub.Profile.Version != 2 || strings.Join(pub.Changed, ",") != "approvals_required" {
		t.Fatalf("publish: %+v %v", pub, err)
	}
	if _, err := e.svc.UpdateProfile(ctx, "u1", p.ID, ProfileChange{Spec: &newSpec, BaseVersion: &base}); !errors.Is(err, ErrVersionConflict) {
		t.Errorf("stale publish: %v", err)
	}
	same, err := e.svc.UpdateProfile(ctx, "u1", p.ID, ProfileChange{Spec: &newSpec})
	if err != nil || same.NewVersion || same.Profile.Version != 2 {
		t.Errorf("same spec: %+v %v", same, err)
	}
	bad := hspec(t, `{"grant_expiry":"x"}`)
	if _, err := e.svc.UpdateProfile(ctx, "u1", p.ID, ProfileChange{Spec: &bad}); !errors.As(err, &ie) {
		t.Errorf("bad publish: %v", err)
	}

	// Renaming.
	other := e.profile("db", `{}`)
	name := "db"
	if _, err := e.svc.UpdateProfile(ctx, "u1", p.ID, ProfileChange{Name: &name}); !errors.Is(err, ErrNameTaken) {
		t.Errorf("rename to taken: %v", err)
	}
	badName := ""
	if _, err := e.svc.UpdateProfile(ctx, "u1", p.ID, ProfileChange{Name: &badName}); !errors.As(err, &ie) {
		t.Errorf("rename to empty: %v", err)
	}
	name = "web-prod"
	old, none := "web-old", config.HostProfileSpec("")
	if _, err := e.svc.UpdateProfile(ctx, "u1", p.ID, ProfileChange{Name: &name, BaseName: &old}); !errors.Is(err, ErrRenamed) {
		t.Errorf("a change from another name = %v", err)
	}
	if _, err := e.svc.UpdateProfile(ctx, "u1", p.ID, ProfileChange{Spec: &none}); !errors.As(err, &ie) || ie.Field() != "spec" {
		t.Errorf("no spec = %v", err)
	}
	if r, err := e.svc.UpdateProfile(ctx, "u1", p.ID, ProfileChange{Name: &name}); err != nil || r.Profile.Name != "web-prod" || r.NewVersion {
		t.Errorf("rename: %+v %v", r, err)
	}
	if _, err := e.svc.UpdateProfile(ctx, "u1", "nope", ProfileChange{Name: &name}); !errors.Is(err, ErrNotFound) {
		t.Errorf("rename unknown: %v", err)
	}

	// Listing and versions.
	all, err := e.svc.Profiles(ctx)
	if err != nil || len(all) != 2 || all[0].Name != "db" || all[1].Name != "web-prod" {
		t.Errorf("profiles: %+v %v", all, err)
	}
	vs, err := e.svc.Versions(ctx, p.ID)
	if err != nil || len(vs) != 2 || vs[0].Version != 2 || vs[1].Spec != hspec(t, `{"breakglass":true}`) {
		t.Errorf("versions: %+v %v", vs, err)
	}
	if v, err := e.svc.Version(ctx, p.ID, 1); err != nil || v.Version != 1 || v.PublishedByName != "ada" {
		t.Errorf("version 1: %+v %v", v, err)
	}
	if _, err := e.svc.Version(ctx, p.ID, 9); !errors.Is(err, ErrNotFound) {
		t.Errorf("version 9: %v", err)
	}
	if _, err := e.svc.Version(ctx, "nope", 1); !errors.Is(err, ErrNotFound) {
		t.Errorf("version of unknown: %v", err)
	}
	if _, err := e.svc.Versions(ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Errorf("versions of unknown: %v", err)
	}

	// Deleting.
	if err := e.svc.DeleteProfile(ctx, other.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Profile(ctx, other.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("deleted: %v", err)
	}
	if err := e.svc.DeleteProfile(ctx, other.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("delete again: %v", err)
	}
	want := "host_profile.create host_profile.publish host_profile.create host_profile.rename host_profile.delete"
	if got := strings.Join(e.actions(), " "); got != want {
		t.Errorf("audit = %s, want %s", got, want)
	}
}

// TestProfileInUse checks that a profile a live host, a usable join
// token or a permission set names can't be deleted.
func TestProfileInUse(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	p := e.profile("web", `{}`)
	if _, err := e.st.DB().Exec(`INSERT INTO join_tokens (id, token_hash, kind, profile_id, labels, created_by, created_at, expires_at)
		VALUES ('t1', 'h', 'host', ?, '{}', 'u1', ?, ?)`, p.ID, start, start.Add(15*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.DeleteProfile(ctx, p.ID); !errors.Is(err, ErrProfileInUse) {
		t.Errorf("with a token: %v", err)
	}
	e.clock.Advance(16 * time.Minute)
	if _, err := e.st.DB().Exec(`INSERT INTO hosts (id, name, profile_id, mode, state, enrolled_by, enrolled_at, updated_at)
		VALUES ('h1', 'one', ?, 'agent', 'active', 'u1', ?, ?)`, p.ID, start, start); err != nil {
		t.Fatal(err)
	}
	got, _ := e.svc.Profile(ctx, p.ID)
	if got.Hosts != 1 {
		t.Errorf("hosts = %d", got.Hosts)
	}
	if err := e.svc.DeleteProfile(ctx, p.ID); !errors.Is(err, ErrProfileInUse) {
		t.Errorf("with a host: %v", err)
	}
	// A permission set naming the profile keeps it too.
	q := e.profile("db", `{}`)
	if _, err := e.st.DB().Exec(`INSERT INTO permission_sets (id, name, permissions, created_at, updated_at)
		VALUES ('ps1', 'enrollers', json_object('enroll_hosts', json_array(json_object('profiles', json_array('*', ?)))), ?, ?)`,
		q.ID, start, start); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.DeleteProfile(ctx, q.ID); !errors.Is(err, ErrProfileInUse) {
		t.Errorf("with a permission set: %v", err)
	}
	if _, err := e.st.DB().Exec(`DELETE FROM permission_sets`); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.DeleteProfile(ctx, q.ID); err != nil {
		t.Errorf("once the set is gone: %v", err)
	}
}

// TestProfileFreed checks that a profile only a deregistered host or an
// expired join token names can be deleted, and that they keep its id.
func TestProfileFreed(t *testing.T) {
	t.Parallel()
	for what, insert := range map[string]string{
		"hosts": `INSERT INTO hosts (id, name, profile_id, mode, state, enrolled_by, enrolled_at, updated_at, deregistered_at)
			VALUES ('x', 'one', ?1, 'agent', 'deregistered', 'u1', ?2, ?2, ?2)`,
		"join_tokens": `INSERT INTO join_tokens (id, token_hash, kind, profile_id, labels, created_by, created_at, expires_at)
			VALUES ('x', 'h', 'host', ?1, '{}', 'u1', ?2, ?2)`,
	} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			ctx := context.Background()
			p := e.profile("web", `{"sudo":true}`)
			if _, err := e.st.DB().Exec(insert, p.ID, start); err != nil {
				t.Fatal(err)
			}
			if err := e.svc.DeleteProfile(ctx, p.ID); err != nil {
				t.Fatal(err)
			}
			if _, err := e.svc.Profile(ctx, p.ID); !errors.Is(err, ErrNotFound) {
				t.Errorf("after the delete: %v", err)
			}
			var kept string
			if err := e.st.DB().QueryRow(`SELECT profile_id FROM ` + what + ` WHERE id = 'x'`).Scan(&kept); err != nil || kept != p.ID {
				t.Errorf("kept profile id = %q, %v", kept, err)
			}
		})
	}
}

// TestProfileProblems checks that a profile whose spec stops validating
// against host_defaults is listed with its problems.
func TestProfileProblems(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	p := e.profile("web", `{"recording_retention":{"local":"2d"}}`)
	c := *e.cfg.Load()
	c.Retention.Recordings.Floor.Local = config.Duration(72 * time.Hour)
	e.cfg.Store(&c)
	got, err := e.svc.Profile(context.Background(), p.ID)
	if err != nil || len(got.Problems) != 1 || !strings.HasPrefix(got.Problems[0], "recording_retention.local") {
		t.Errorf("problems: %+v %v", got.Problems, err)
	}
}

// TestProfileFailures checks that store errors are returned.
func TestProfileFailures(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	p := e.profile("web", `{}`)
	if err := e.st.Close(); err != nil {
		t.Fatal(err)
	}
	spec := hspec(t, `{"sudo":true}`)
	name := "x"
	for what, err := range map[string]error{
		"create":   func() error { _, err := e.svc.CreateProfile(ctx, "u1", "db", spec); return err }(),
		"update":   func() error { _, err := e.svc.UpdateProfile(ctx, "u1", p.ID, ProfileChange{Name: &name}); return err }(),
		"delete":   e.svc.DeleteProfile(ctx, p.ID),
		"list":     func() error { _, err := e.svc.Profiles(ctx); return err }(),
		"versions": func() error { _, err := e.svc.Versions(ctx, p.ID); return err }(),
		"version":  func() error { _, err := e.svc.Version(ctx, p.ID, 1); return err }(),
		"find":     func() error { _, err := e.svc.FindProfile(ctx, "web"); return err }(),
	} {
		if err == nil || errors.Is(err, ErrNotFound) {
			t.Errorf("%s: %v", what, err)
		}
	}
}

// TestProfileChanged checks that the names' followers hear of a profile
// created, renamed or deleted, and of nothing else.
func TestProfileChanged(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	calls := 0
	e.svc.changed = func(context.Context) { calls++ }
	want := func(what string, n int) {
		t.Helper()
		if calls != n {
			t.Errorf("after %s: %d calls, want %d", what, calls, n)
		}
	}
	p := e.profile("web", `{}`)
	want("creating", 1)
	_, _ = e.svc.CreateProfile(ctx, "u1", "web", config.EmptyHostProfileSpec)
	want("a refused create", 1)
	next, name := hspec(t, `{"sudo":true}`), "web2"
	if _, err := e.svc.UpdateProfile(ctx, "u1", p.ID, ProfileChange{Spec: &next}); err != nil {
		t.Fatal(err)
	}
	want("publishing", 1)
	for range 2 {
		if _, err := e.svc.UpdateProfile(ctx, "u1", p.ID, ProfileChange{Name: &name}); err != nil {
			t.Fatal(err)
		}
	}
	want("renaming, then to the same name", 2)
	if err := e.svc.DeleteProfile(ctx, p.ID); err != nil {
		t.Fatal(err)
	}
	want("deleting", 3)
	_ = e.svc.DeleteProfile(ctx, p.ID)
	want("a refused delete", 3)
}

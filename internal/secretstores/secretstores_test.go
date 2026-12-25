package secretstores

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/secrets"
	"github.com/josegonzalez/tidepool/internal/store"
	"github.com/josegonzalez/tidepool/internal/store/storetest"
)

type env struct {
	st    *store.Store
	cfg   *config.Config
	svc   *Service
	clock *clock.Fake
	// templates are the templates said to name each store.
	templates map[string][]string
	// httpc, when set, is the client stores are logged in to with.
	httpc *http.Client
}

func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{st: storetest.New(t), cfg: config.Default(), clock: clock.NewFake(time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC))}
	e.cfg.SecretStores = config.SecretStores{
		{Name: "Declared", Type: secrets.TypeAWS, Audience: "sts.amazonaws.com", Region: "us-east-1",
			Role: "arn:aws:iam::123456789012:role/tidepool"},
		{Name: "shared", Type: secrets.TypeVault, Audience: "vault", Address: "https://vault.example.com", Role: "users", UserRefs: true},
	}
	rec := audit.New(audit.Options{Store: e.st, Clock: e.clock, Logger: slog.New(slog.DiscardHandler)})
	e.svc = New(Options{Store: e.st, Recorder: rec, Config: func() *config.Config { return e.cfg }, Clock: e.clock,
		Templates: func(context.Context) (map[string][]string, error) { return e.templates, nil }})
	return e
}

// exec runs a statement that takes the time twice.
func (e *env) exec(t *testing.T, query string) {
	t.Helper()
	err := e.st.Tx(t.Context(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(t.Context(), query, e.clock.Now(), e.clock.Now())
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

// audited lists the audit log's actions with their details.
func (e *env) audited(t *testing.T) []string {
	t.Helper()
	rows, err := e.st.ReadDB().QueryContext(t.Context(), `SELECT action, coalesce(details, '') FROM audit_events ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var action, details string
		if err := rows.Scan(&action, &details); err != nil {
			t.Fatal(err)
		}
		out = append(out, action+" "+details)
	}
	return out
}

var vault = secrets.Store{Name: "vault", Type: secrets.TypeVault, Audience: "vault", Address: "https://vault.example.com", Role: "tidepool"}

func TestStores(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	if _, err := e.svc.CreateStore(ctx, secrets.Store{Name: "x", Type: "keychain", Audience: "a"}, nil); !isInput(err, "type") {
		t.Errorf("a bad type: %v", err)
	}
	if _, err := e.svc.CreateStore(ctx, secrets.Store{Name: "DECLARED", Type: secrets.TypeVault, Audience: "a",
		Address: "https://v", Role: "r"}, nil); !errors.Is(err, ErrNameTaken) {
		t.Errorf("a declared store's name: %v", err)
	}
	made, err := e.svc.CreateStore(ctx, vault, nil)
	if err != nil || made.Source != SourceDatabase || made.ReadOnly() {
		t.Fatalf("CreateStore = %+v, %v", made, err)
	}
	other := vault
	other.Name = "VAULT"
	if _, err := e.svc.CreateStore(ctx, other, nil); !errors.Is(err, ErrNameTaken) {
		t.Errorf("a taken name: %v", err)
	}
	list, err := e.svc.List(ctx)
	if err != nil || len(list) != 3 || list[0].ID != "config:declared" || !list[0].ReadOnly() || list[1].Name != "shared" ||
		list[2].ID != made.ID {
		t.Fatalf("List = %+v, %v", list, err)
	}
	for _, id := range []string{made.ID, "config:declared"} {
		if got, err := e.svc.Get(ctx, id); err != nil || got.ID != id {
			t.Errorf("Get(%s) = %+v, %v", id, got, err)
		}
	}
	for _, id := range []string{"nope", "config:nope", "config:Declared"} {
		if _, err := e.svc.Get(ctx, id); !errors.Is(err, ErrNotFound) {
			t.Errorf("Get(%s): %v", id, err)
		}
	}
	if st, ok, err := e.svc.Effective(ctx, "VAULT"); err != nil || !ok || st.Role != "tidepool" {
		t.Errorf("Effective(VAULT) = %+v, %v, %v", st, ok, err)
	}
	if st, ok, _ := e.svc.Effective(ctx, "declared"); !ok || st.Type != secrets.TypeAWS {
		t.Errorf("Effective(declared) = %+v, %v", st, ok)
	}
	if _, ok, err := e.svc.Effective(ctx, "nope"); ok || err != nil {
		t.Errorf("Effective(nope) = %v, %v", ok, err)
	}

	// Changes: only what is given, checked as a whole, and nothing
	// recorded when nothing changed.
	e.clock.Advance(time.Minute)
	changed, err := e.svc.UpdateStore(ctx, made.ID, Change{Role: new("servers"), Mount: new("oidc"), Namespace: new("team"),
		Audience: new("vault-2"), Address: new("https://vault2.example.com"), UserRefs: new(true)})
	if err != nil || changed.Role != "servers" || changed.Mount != "oidc" || !changed.UserRefs || !changed.UpdatedAt.After(made.UpdatedAt) {
		t.Fatalf("UpdateStore = %+v, %v", changed, err)
	}
	if same, err := e.svc.UpdateStore(ctx, made.ID, Change{Role: new("servers")}); err != nil || same.UpdatedAt != changed.UpdatedAt {
		t.Errorf("an unchanged store: %+v, %v", same, err)
	}
	if _, err := e.svc.UpdateStore(ctx, made.ID, Change{Region: new("us-east-1"), Tenant: new("t")}); !isInput(err, "region") {
		t.Errorf("a setting of another type: %v", err)
	}
	for id, want := range map[string]error{"config:declared": ErrConfigManaged, "config:nope": ErrNotFound, "nope": ErrNotFound} {
		if _, err := e.svc.UpdateStore(ctx, id, Change{Role: new("x")}); !errors.Is(err, want) {
			t.Errorf("UpdateStore(%s): %v, want %v", id, err, want)
		}
		if err := e.svc.DeleteStore(ctx, id); !errors.Is(err, want) {
			t.Errorf("DeleteStore(%s): %v, want %v", id, err, want)
		}
	}
	users, err := e.svc.UserStores(ctx)
	if err != nil || len(users) != 2 || users[0].Name != "shared" || users[1].Name != "vault" {
		t.Errorf("UserStores = %+v, %v", users, err)
	}

	// A store that refs name can't be deleted.
	if _, err := e.svc.CreateRef(ctx, "U1", secrets.Ref{Name: "npm", Store: "Vault", Path: "p", Env: "NPM_TOKEN"}); err != nil {
		t.Fatal(err)
	}
	e.templates = map[string][]string{"vault": {"go-dev", "go-dev v2"}}
	err = e.svc.DeleteStore(ctx, made.ID)
	if use, ok := errors.AsType[*InUseError](err); !ok || !errors.Is(err, ErrInUse) || use.Users != 1 || len(use.Templates) != 2 ||
		!strings.Contains(err.Error(), "go-dev") {
		t.Fatalf("deleting a store in use: %v", err)
	}
	// Declaring a store of its name hides it: it can only be deleted,
	// and the refs naming it use the declared one.
	e.cfg.SecretStores = append(e.cfg.SecretStores, secrets.Store{Name: "Vault", Type: secrets.TypeVault, Audience: "v",
		Address: "https://declared.example.com", Role: "r"})
	if got, _ := e.svc.Get(ctx, made.ID); !got.HiddenByConfig || !got.ReadOnly() {
		t.Errorf("a hidden store: %+v", got)
	}
	if users, _ := e.svc.UserStores(ctx); len(users) != 1 {
		t.Errorf("UserStores with a hidden store = %+v", users)
	}
	if _, err := e.svc.UpdateStore(ctx, made.ID, Change{Role: new("x")}); !errors.Is(err, ErrConfigManaged) {
		t.Errorf("changing a hidden store: %v", err)
	}
	if err := e.svc.DeleteStore(ctx, made.ID); err != nil {
		t.Errorf("deleting a hidden store: %v", err)
	}
	got := strings.Join(e.audited(t), "\n")
	for _, want := range []string{"secret_store.create ", "secret_store.update ", "secret_ref.create ", "secret_store.delete ",
		`"role":"servers"`, `"user_refs":true`, `"store":"Vault"`, `"path":"p"`, `"env":"NPM_TOKEN"`} {
		if !strings.Contains(got, want) {
			t.Errorf("the audit log lacks %s:\n%s", want, got)
		}
	}
	if n := strings.Count(got, "secret_store.update"); n != 1 {
		t.Errorf("%d updates recorded, want 1", n)
	}
}

func isInput(err error, field string) bool {
	ie, ok := errors.AsType[*InputError](err)
	return ok && ie.Field == field && strings.HasPrefix(ie.Error(), field+" ")
}

func TestRefs(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	npm := secrets.Ref{Name: "npm", Store: "shared", Path: "users/{{user.username}}/npm", Key: "token", Env: "NPM_TOKEN"}
	made, err := e.svc.CreateRef(ctx, "U1", npm)
	if err != nil || made.UserID != "U1" || made.Ref != npm {
		t.Fatalf("CreateRef = %+v, %v", made, err)
	}
	netrc := secrets.Ref{Name: "netrc", Store: "shared", Path: "netrc", File: ".netrc", Mode: "0400"}
	file, err := e.svc.CreateRef(ctx, "U1", netrc)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := e.svc.CreateRef(ctx, "U1", secrets.Ref{Name: "plain", Store: "shared", Path: "plain"})
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name  string
		ref   secrets.Ref
		field string
	}{
		{"a bad name", secrets.Ref{Name: "Bad", Store: "shared", Path: "p"}, "name"},
		{"a dangerous variable", secrets.Ref{Name: "x", Store: "shared", Path: "p", Env: "LD_PRELOAD"}, "env"},
		{"a store for templates only", secrets.Ref{Name: "x", Store: "declared", Path: "p"}, "store"},
		{"no such store", secrets.Ref{Name: "x", Store: "nope", Path: "p"}, "store"},
		{"a variable set twice", secrets.Ref{Name: "x", Store: "shared", Path: "p", Env: "NPM_TOKEN"}, "env"},
		{"a file written twice", secrets.Ref{Name: "x", Store: "shared", Path: "p", File: ".netrc"}, "file"},
	}
	for _, c := range cases {
		if _, err := e.svc.CreateRef(ctx, "U1", c.ref); !isInput(err, c.field) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	if _, err := e.svc.CreateRef(ctx, "U1", secrets.Ref{Name: "npm", Store: "shared", Path: "p"}); !errors.Is(err, ErrNameTaken) {
		t.Errorf("a taken name: %v", err)
	}
	// Another user has the same name and variable of their own.
	if _, err := e.svc.CreateRef(ctx, "U2", npm); err != nil {
		t.Errorf("another user's ref: %v", err)
	}
	refs, err := e.svc.Refs(ctx, "U1")
	if err != nil || len(refs) != 3 || refs[0].Name != "netrc" || refs[0].File != ".netrc" || refs[1].Env != "NPM_TOKEN" ||
		refs[2].Env != "" || refs[2].File != "" {
		t.Fatalf("Refs = %+v, %v", refs, err)
	}
	if plans, err := e.svc.UserRefs(ctx, "U1"); err != nil || len(plans) != 3 || plans[1] != npm {
		t.Errorf("UserRefs = %+v, %v", plans, err)
	}

	e.clock.Advance(time.Minute)
	npm.Path, npm.Name = "users/npm", ""
	changed, err := e.svc.UpdateRef(ctx, "U1", made.ID, npm)
	if err != nil || changed.Path != "users/npm" || changed.Name != "npm" || !changed.UpdatedAt.After(made.UpdatedAt) {
		t.Fatalf("UpdateRef = %+v, %v", changed, err)
	}
	if same, err := e.svc.UpdateRef(ctx, "U1", made.ID, npm); err != nil || same.UpdatedAt != changed.UpdatedAt {
		t.Errorf("an unchanged ref: %+v, %v", same, err)
	}
	renamed := npm
	renamed.Name = "other"
	if _, err := e.svc.UpdateRef(ctx, "U1", made.ID, renamed); !isInput(err, "name") {
		t.Errorf("renaming a ref: %v", err)
	}
	clash := npm
	clash.Env, clash.File = "", ".netrc"
	if _, err := e.svc.UpdateRef(ctx, "U1", made.ID, clash); !isInput(err, "file") {
		t.Errorf("a ref changed to another's file: %v", err)
	}
	if _, err := e.svc.UpdateRef(ctx, "U2", made.ID, npm); !errors.Is(err, ErrNotFound) {
		t.Errorf("changing another user's ref: %v", err)
	}
	if err := e.svc.DeleteRef(ctx, "U2", made.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("deleting another user's ref: %v", err)
	}

	// A ref one of the user's home files names stays.
	e.exec(t, `INSERT INTO home_files (id, user_id, path, mode, content, secret_ref, created_at, updated_at)
		VALUES ('F1', 'U1', '.config/plain', 384, '', 'plain', ?, ?)`)
	err = e.svc.DeleteRef(ctx, "U1", plain.ID)
	if use, ok := errors.AsType[*InUseError](err); !ok || len(use.Files) != 1 || use.Files[0] != ".config/plain" {
		t.Errorf("deleting a ref a home file names: %v", err)
	}
	if err := e.svc.DeleteRef(ctx, "U1", file.ID); err != nil {
		t.Errorf("DeleteRef: %v", err)
	}

	// The most refs a user may have.
	for i := range secrets.MaxRefs {
		_, err := e.svc.CreateRef(ctx, "U3", secrets.Ref{Name: fmt.Sprintf("r%d", i), Store: "shared", Path: "p"})
		if err != nil {
			t.Fatalf("ref %d: %v", i, err)
		}
	}
	if _, err := e.svc.CreateRef(ctx, "U3", secrets.Ref{Name: "one-more", Store: "shared", Path: "p"}); !errors.Is(err, ErrTooMany) {
		t.Errorf("one ref too many: %v", err)
	}

	// Offboarding deletes a user's refs.
	var names []string
	err = e.st.Tx(ctx, func(tx *sql.Tx) error {
		var err error
		names, err = DeleteUserTx(ctx, tx, "U1")
		return err
	})
	if err != nil || strings.Join(names, ",") != "npm,plain" {
		t.Errorf("DeleteUserTx = %v, %v", names, err)
	}
	if refs, _ := e.svc.Refs(ctx, "U1"); len(refs) != 0 {
		t.Errorf("refs after offboarding: %+v", refs)
	}
	if refs, _ := e.svc.Refs(ctx, "U2"); len(refs) != 1 {
		t.Errorf("another user's refs after offboarding: %+v", refs)
	}
	got := strings.Join(e.audited(t), "\n")
	for _, want := range []string{"secret_ref.update ", "secret_ref.delete ", `"path":"users/npm"`, `"file":".netrc"`} {
		if !strings.Contains(got, want) {
			t.Errorf("the audit log lacks %s", want)
		}
	}
}

// Every read and write answers the store's failure.
func TestStoreFailures(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	made, err := e.svc.CreateStore(ctx, vault, nil)
	if err != nil {
		t.Fatal(err)
	}
	ref, err := e.svc.CreateRef(ctx, "U1", secrets.Ref{Name: "npm", Store: "shared", Path: "p"})
	if err != nil {
		t.Fatal(err)
	}
	// Settings that can't be read fail the store's reads.
	e.exec(t, `INSERT INTO secret_stores (id, name, type, config, created_at, updated_at)
		VALUES ('B1', 'broken', 'vault', 'not json', ?, ?)`)
	if _, err := e.svc.List(ctx); err == nil || !strings.Contains(err.Error(), "broken") {
		t.Errorf("List with broken settings: %v", err)
	}
	if _, err := e.svc.UserStores(ctx); err == nil {
		t.Error("UserStores with broken settings worked")
	}
	if _, _, err := e.svc.Effective(ctx, "broken"); err == nil {
		t.Error("Effective with broken settings worked")
	}
	if _, err := e.svc.CreateRef(ctx, "U1", secrets.Ref{Name: "x", Store: "broken", Path: "p"}); err == nil {
		t.Error("a ref to a store with broken settings was made")
	}
	// A failing template lookup fails the delete.
	boom := errors.New("boom")
	e.svc.tpls = func(context.Context) (map[string][]string, error) { return nil, boom }
	if _, err := e.svc.Problems(ctx); err == nil {
		t.Error("Problems with broken settings worked")
	}
	if err := e.svc.DeleteStore(ctx, made.ID); !errors.Is(err, boom) {
		t.Errorf("DeleteStore with a failing lookup: %v", err)
	}
	e.svc.tpls = nil
	// Tables that are gone fail what reads them inside a write.
	drop := func(table string) {
		t.Helper()
		if err := e.st.Tx(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `DROP TABLE `+table)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	drop("home_files")
	if err := e.svc.DeleteRef(ctx, "U1", ref.ID); err == nil || errors.Is(err, ErrInUse) {
		t.Errorf("DeleteRef without home files: %v", err)
	}
	drop("secret_refs")
	if err := e.svc.DeleteStore(ctx, made.ID); err == nil || errors.Is(err, ErrInUse) {
		t.Errorf("DeleteStore without refs: %v", err)
	}
	if _, err := e.svc.CreateRef(ctx, "U1", secrets.Ref{Name: "z", Store: "shared", Path: "p"}); err == nil {
		t.Error("CreateRef without refs worked")
	}
	if err := e.st.Tx(ctx, func(tx *sql.Tx) error {
		_, err := DeleteUserTx(ctx, tx, "U1")
		return err
	}); err == nil {
		t.Error("DeleteUserTx without refs worked")
	}
	if New(Options{Store: e.st}).clock == nil {
		t.Error("a service without a clock has none")
	}

	if err := e.st.Close(); err != nil {
		t.Fatal(err)
	}
	fails := map[string]func() error{
		"List":        func() error { _, err := e.svc.List(ctx); return err },
		"Get":         func() error { _, err := e.svc.Get(ctx, made.ID); return err },
		"Effective":   func() error { _, _, err := e.svc.Effective(ctx, "vault"); return err },
		"CreateStore": func() error { v := vault; v.Name = "v2"; _, err := e.svc.CreateStore(ctx, v, nil); return err },
		"UpdateStore": func() error { _, err := e.svc.UpdateStore(ctx, made.ID, Change{Role: new("x")}); return err },
		"DeleteStore": func() error { return e.svc.DeleteStore(ctx, made.ID) },
		"Refs":        func() error { _, err := e.svc.Refs(ctx, "U1"); return err },
		"UserRefs":    func() error { _, err := e.svc.UserRefs(ctx, "U1"); return err },
		"CreateRef": func() error {
			_, err := e.svc.CreateRef(ctx, "U1", secrets.Ref{Name: "y", Store: "shared", Path: "p"})
			return err
		},
		"UpdateRef": func() error {
			_, err := e.svc.UpdateRef(ctx, "U1", ref.ID, secrets.Ref{Store: "shared", Path: "q"})
			return err
		},
		"DeleteRef": func() error { return e.svc.DeleteRef(ctx, "U1", ref.ID) },
	}
	for name, fn := range fails {
		if err := fn(); err == nil || errors.Is(err, ErrNotFound) {
			t.Errorf("%s on a closed store: %v", name, err)
		}
	}
}

// TestProblems lists what an admin should fix: stores that share an
// audience but differ in who may name them, an http Vault, and names
// that refs give but no store has.
func TestProblems(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	if p, err := e.svc.Problems(ctx); err != nil || len(p) != 0 {
		t.Fatalf("problems = %+v, %v", p, err)
	}
	// vault has the audience of the declared shared, which users may
	// name, and an http address.
	plain := vault
	plain.Address = "http://vault.example.com"
	if _, err := e.svc.CreateStore(ctx, plain, nil); err != nil {
		t.Fatal(err)
	}
	// A user's ref and templates name stores that are gone: declared
	// ones the file no longer has.
	if _, err := e.svc.CreateRef(ctx, "U1", secrets.Ref{Name: "npm", Store: "shared", Path: "p"}); err != nil {
		t.Fatal(err)
	}
	e.exec(t, `INSERT INTO secret_refs (id, owner_kind, owner_id, name, store, remote_path, target_kind, created_at, updated_at)
		VALUES ('R9', 'user', 'U2', 'npm', 'Gone', 'p', 'none', ?, ?)`)
	e.exec(t, `INSERT INTO secret_refs (id, owner_kind, owner_id, name, store, remote_path, target_kind, created_at, updated_at)
		VALUES ('R8', 'user', 'U3', 'npm', 'gone', 'p', 'none', ?, ?)`)
	e.templates = map[string][]string{"declared": {"go-dev"}, "retired": {"go-dev v1", "rust"}, "gone": {"rust"}}
	got, err := e.svc.Problems(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, p := range got {
		lines = append(lines, fmt.Sprintf("%s missing=%v: %s", p.Store, p.Missing, p.Msg))
	}
	all := strings.Join(lines, "\n")
	for _, want := range []string{
		"shared missing=false: It takes users' own refs but has the audience of vault, which differs",
		"vault missing=false: It doesn't take users' own refs but has the audience of shared, which differs",
		"vault missing=false: The address is http",
		"missing=true: No secret store is named Gone, but the templates rust and the secret refs of 2 users name it.",
		"retired missing=true: No secret store is named retired, but the templates go-dev v1, rust name it.",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("problems lack %q:\n%s", want, all)
		}
	}
	if len(got) != 5 {
		t.Errorf("%d problems:\n%s", len(got), all)
	}
	// One user's refs, and a table that can't be read.
	e.exec(t, `DELETE FROM secret_refs WHERE id = 'R8' AND ? IS NOT NULL AND ? IS NOT NULL`)
	e.templates = nil
	if got, err = e.svc.Problems(ctx); err != nil || !strings.Contains(got[len(got)-1].Msg, "but the secret refs of 1 user name it") {
		t.Errorf("problems = %+v, %v", got, err)
	}
	e.exec(t, `ALTER TABLE secret_refs RENAME TO gone_refs; SELECT ?, ?`)
	if _, err := e.svc.Problems(ctx); err == nil {
		t.Error("Problems without the refs table worked")
	}
}

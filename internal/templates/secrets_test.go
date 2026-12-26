package templates

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/secrets"
)

// TestSecretStoreMustExist checks a template's secret refs name secret
// stores that exist, declared or in the database, and that
// SecretStoreUsers finds the templates naming each, with the earlier
// versions that servers still run.
func TestSecretStoreMustExist(t *testing.T) {
	t.Parallel()
	const refs = `{"provider":"docker","secret_refs":[{"name":"npm","store":"Vault","path":"p","env":"NPM_TOKEN"},` +
		`{"name":"key","store":"stored","path":"k"}]}`
	e := newEnv(t, func(c *config.Config) {
		c.SecretStores = config.SecretStores{{Name: "vault", Type: secrets.TypeVault, Audience: "a", Address: "https://v", Role: "r"}}
		declare(c, "decl", refs)
	})
	ctx := context.Background()
	_, err := e.svc.Create(ctx, "u1", "go", spec(t, refs))
	var ie *InvalidError
	if !errors.As(err, &ie) || !slices.Equal(ie.Problems, []string{`secret_refs[1].store: no secret store is named "stored"`}) {
		t.Fatalf("create: %v", err)
	}
	if _, err := e.st.DB().Exec(`INSERT INTO secret_stores (id, name, type, config, created_at, updated_at)
		VALUES ('S1', 'Stored', 'aws', '{}', ?, ?)`, start, start); err != nil {
		t.Fatal(err)
	}
	tpl, err := e.svc.Create(ctx, "u1", "go", spec(t, refs))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.SyncConfig(ctx); err != nil {
		t.Fatal(err)
	}
	users := func() map[string][]string {
		t.Helper()
		by, err := e.svc.SecretStoreUsers(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return by
	}
	if by := users(); len(by) != 2 || !slices.Equal(by["vault"], []string{"decl", "go"}) || !slices.Equal(by["stored"], []string{"decl", "go"}) {
		t.Errorf("users = %v", by)
	}
	// A version that stops naming a store still counts while a server
	// made from the earlier one isn't terminated.
	servers := func(state string) {
		t.Helper()
		if _, err := e.st.DB().Exec(`DELETE FROM vms`); err != nil {
			t.Fatal(err)
		}
		for i, version := range []int{1, 2} {
			if _, err := e.st.DB().Exec(`INSERT INTO vms (id, seq, owner_id, name, template_id, template_version, provider_id, region, arch,
				state, created_at, updated_at) VALUES (?, ?, 'u1', ?, ?, ?, 'config:docker', 'local', 'amd64', ?, ?, ?)`,
				fmt.Sprint("v", i), i+1, fmt.Sprint("web", i), tpl.ID, version, state, start, start); err != nil {
				t.Fatal(err)
			}
		}
	}
	plain := spec(t, `{"provider":"docker","secret_refs":[{"name":"npm","store":"vault","path":"p","env":"NPM_TOKEN"}]}`)
	one := 1
	if _, err := e.svc.Update(ctx, "u1", tpl.ID, Change{Spec: &plain, BaseVersion: &one}); err != nil {
		t.Fatal(err)
	}
	if by := users(); !slices.Equal(by["stored"], []string{"decl"}) || !slices.Equal(by["vault"], []string{"decl", "go"}) {
		t.Errorf("users after publishing = %v", by)
	}
	servers("stopped")
	if by := users(); !slices.Equal(by["stored"], []string{"decl", "go v1"}) || !slices.Equal(by["vault"], []string{"decl", "go", "go v1"}) {
		t.Errorf("users with a server on v1 = %v", by)
	}
	servers("terminated")
	if by := users(); !slices.Equal(by["stored"], []string{"decl"}) {
		t.Errorf("users with terminated servers = %v", by)
	}
	// Without the secret stores table, nothing that checks them reads.
	if _, err := e.st.DB().Exec(`DROP TABLE secret_stores`); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.svc.Resolve(ctx, spec(t, refs)); err == nil {
		t.Error("resolve without secret stores")
	}
	if _, err := e.svc.SecretStoreUsers(ctx); err == nil {
		t.Error("users without secret stores")
	}
	if _, err := e.st.DB().Exec(`ALTER TABLE vms RENAME TO vms_gone`); err != nil {
		t.Fatal(err)
	}
	e2 := newEnv(t, nil)
	if _, err := e2.st.DB().Exec(`ALTER TABLE vms RENAME TO vms_gone`); err != nil {
		t.Fatal(err)
	}
	if _, err := e2.svc.SecretStoreUsers(ctx); err == nil {
		t.Error("users without servers")
	}
}

// TestSecretStoreRefreshers finds the templates that refresh their servers'
// secrets from each store.
func TestSecretStoreRefreshers(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(c *config.Config) {
		c.SecretStores = config.SecretStores{{Name: "Vault", Type: secrets.TypeVault, Audience: "a", Address: "https://v", Role: "r"},
			{Name: "files", Type: secrets.TypeVault, Audience: "a", Address: "https://v", Role: "r"}}
		const refs = `"secret_refs":[{"name":"npm","store":"vault","path":"p","env":"NPM_TOKEN"},{"name":"key","store":"files","path":"k"}]`
		declare(c, "often", `{"provider":"docker","secrets":{"refresh_interval":"1h"},`+refs+`}`)
		declare(c, "never", `{"provider":"docker",`+refs+`}`)
	})
	if _, err := e.svc.SyncConfig(t.Context()); err != nil {
		t.Fatal(err)
	}
	by, err := e.svc.SecretStoreRefreshers(t.Context())
	if err != nil || len(by) != 1 || !slices.Equal(by["vault"], []string{"often"}) {
		t.Errorf("refreshers = %v, %v", by, err)
	}
}

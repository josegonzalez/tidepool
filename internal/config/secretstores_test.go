package config

import (
	"slices"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/secrets"
)

func TestSecretStoresFromFileAndEnv(t *testing.T) {
	t.Parallel()
	c, err := LoadWith(writeConfig(t, `
secret_stores:
  - name: vault
    type: vault
    audience: vault
    address: https://vault.example.com
    role: tidepool
    user_refs: true
  - name: aws
    type: aws
    audience: sts.amazonaws.com
    region: us-east-1
    role: arn:aws:iam::123456789012:role/tidepool
`), noEnv)
	if err != nil {
		t.Fatal(err)
	}
	if st, ok := c.SecretStores.Find("VAULT"); !ok || !st.UserRefs || st.Address != "https://vault.example.com" || len(c.SecretStores) != 2 {
		t.Errorf("secret stores = %+v", c.SecretStores)
	}
	if _, ok := c.SecretStores.Find("gcp"); ok {
		t.Error("found a store that isn't declared")
	}
	c, err = LoadWith(emptyConfig(t), envMap(map[string]string{
		"TIDEPOOL_SECRET_STORES": `[{"name":"v","type":"vault","audience":"a","address":"https://v","role":"r"}]`}))
	if err != nil || len(c.SecretStores) != 1 || c.SecretStores[0].Role != "r" {
		t.Errorf("secret stores from the environment = %+v, %v", c.SecretStores, err)
	}
	_, err = LoadWith(emptyConfig(t), envMap(map[string]string{"TIDEPOOL_SECRET_STORES": `[{"name":"v","token":"x"}]`}))
	if err == nil || !strings.Contains(err.Error(), "TIDEPOOL_SECRET_STORES") {
		t.Errorf("an unknown field: %v", err)
	}
}

func TestSecretStoresValidation(t *testing.T) {
	t.Parallel()
	c := Default()
	c.finish()
	c.SecretStores = SecretStores{
		{Name: "vault", Type: secrets.TypeVault, Audience: "a", Address: "https://v", Role: "r"},
		{Name: "VAULT", Type: secrets.TypeVault, Audience: "a", Address: "ftp://v", Role: "r"},
		{Name: "kv", Type: secrets.TypeAzure, Audience: "api://AzureADTokenExchange", Address: "https://kv.vault.azure.net",
			Role: "11111111-2222-3333-4444-555555555555", Tenant: "contoso.onmicrosoft.com", UserRefs: true},
		{Name: "gsm", Type: secrets.TypeGCP, Audience: "//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/t",
			Role: "reader@proj.iam.gserviceaccount.com", UserRefs: true},
	}
	got := strings.Join(problems(t, c), "\n")
	for _, want := range []string{"secret_stores[1].address", `secret_stores[1].name: repeats the name "VAULT"`,
		"secret_stores[2].user_refs: can't be on for azure stores", "secret_stores[3].user_refs: can't be on for gcp stores with a role"} {
		if !strings.Contains(got, want) {
			t.Errorf("problems lack %s:\n%s", want, got)
		}
	}
	if strings.Contains(got, "secret_stores[0]") {
		t.Errorf("a valid store has problems:\n%s", got)
	}
}

func TestTemplateSecretRefs(t *testing.T) {
	t.Parallel()
	base, err := SpecFromMap(map[string]any{"provider": "docker", "secret_refs": []any{map[string]any{"name": "old", "store": "s", "path": "p"}}})
	if err != nil {
		t.Fatal(err)
	}
	refs := []secrets.Ref{
		{Name: "npm", Store: "vault", Path: "users/{{user.username}}/npm", Key: "token", Env: "NPM_TOKEN"},
		{Name: "netrc", Store: "vault", Path: "netrc", File: ".netrc", Mode: "0400"},
		{Name: "cert", Store: "vault", Path: "cert"},
	}
	spec := base.WithSecretRefs(refs)
	c := Default()
	c.finish()
	set, probs := c.ResolveTemplate(spec)
	if probs != nil || !slices.Equal(set.SecretRefs, refs) {
		t.Fatalf("settings = %+v, %v", set.SecretRefs, probs)
	}
	if keys := base.WithSecretRefs(nil).Keys(); slices.Contains(keys, "secret_refs") || !slices.Contains(keys, "provider") {
		t.Errorf("keys = %v", keys)
	}
	// The audit log lists the refs and the files that name them, under
	// keys it doesn't take for secrets.
	spec, err = SpecFromMap(map[string]any{"provider": "docker", "secret_refs": spec.Map()["secret_refs"],
		"home_files": []any{map[string]any{"path": ".cert", "secret": "cert"}, map[string]any{"path": ".x", "content": "x"}}})
	if err != nil {
		t.Fatal(err)
	}
	m := spec.AuditMap()
	files := m["home_files"].([]any)
	if _, ok := m["secret_refs"]; ok || len(m["refs"].([]any)) != 3 || files[0].(map[string]any)["ref"] != "cert" ||
		files[0].(map[string]any)["secret"] != nil || files[1].(map[string]any)["ref"] != nil {
		t.Errorf("the audit map = %+v", m)
	}
	if _, probs := c.ResolveTemplate(spec); probs != nil {
		t.Errorf("a home file that names a ref: %v", probs)
	}

	bad, err := SpecFromMap(map[string]any{"provider": "docker",
		"secret_refs": []any{map[string]any{"name": "a", "store": "vault", "path": "p", "env": "LD_PRELOAD"},
			map[string]any{"name": "a", "store": "vault", "path": "p"}},
		"home_files": []any{map[string]any{"path": ".cert", "secret": "missing"}}})
	if err != nil {
		t.Fatal(err)
	}
	_, probs = c.ResolveTemplate(bad)
	if probs == nil {
		t.Fatal("bad refs resolved")
	}
	got := probs.Error()
	for _, want := range []string{"secret_refs[0].env", "secret_refs[1].name", `home_files[0].secret: must name one of the template's secret_refs; got "missing"`} {
		if !strings.Contains(got, want) {
			t.Errorf("problems lack %s:\n%s", want, got)
		}
	}
	many := make([]secrets.Ref, secrets.MaxRefs+1)
	for i := range many {
		many[i] = secrets.Ref{Name: "r" + strings.Repeat("x", i), Store: "vault", Path: "p"}
	}
	if _, probs := c.ResolveTemplate(base.WithSecretRefs(many)); probs == nil || !strings.Contains(probs.Error(), "secret_refs: must have at most") {
		t.Errorf("too many refs: %v", probs)
	}
}

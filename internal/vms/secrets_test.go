package vms_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/homeseed"
	"github.com/josegonzalez/tidepool/internal/secrets"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

const secretsSpec = `{"provider": "fake", "image": "img", "size": "small", "regions": ["local"],
	"secret_refs": [
		{"name": "npm", "store": "Team", "path": "tpl/{{template.name}}/{{user.username}}/{{server.name}}", "key": "token", "env": "NPM_TOKEN"},
		{"name": "netrc", "store": "team", "path": "netrc", "file": ".netrc", "mode": "0400"},
		{"name": "cert", "store": "admins", "path": "cert"}],
	"home_files": [{"path": ".cert", "secret": "cert"}, {"path": ".bashrc", "content": "x"}]}`

// secretStores makes the stores team, which users may use, and admins
// and unused, which they may not.
func secretStores(t *testing.T, e *env) {
	t.Helper()
	for _, st := range []secrets.Store{
		{Name: "team", Type: secrets.TypeVault, Audience: "team-aud", Address: "https://vault.example.com", Role: "r", UserRefs: true},
		{Name: "admins", Type: secrets.TypeAWS, Audience: "sts.amazonaws.com", Region: "us-east-1",
			Role: "arn:aws:iam::123456789012:role/tidepool"},
		{Name: "unused", Type: secrets.TypeVault, Audience: "unused-aud", Address: "https://other.example.com", Role: "r"},
	} {
		if _, err := e.Secrets.CreateStore(t.Context(), st, nil); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSecretsPlan(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	// A server without refs has no secrets step.
	if p := e.plan(e.bootstrapping().ID); slices.Contains(p.Steps, vms.StepSecrets) || p.Secrets != nil {
		t.Errorf("plan without refs = %+v", p)
	}
	secretStores(t, e)
	e.template("secret", secretsSpec)
	v, job := e.create(vms.CreateRequest{Template: "secret"})
	e.runOK(job)
	p := e.plan(v.ID)
	if strings.Join(p.Steps, ",") != "sshd,account,secrets,home_seed" || p.Secrets == nil {
		t.Fatalf("plan = %v, %+v", p.Steps, p.Secrets)
	}
	// The template's refs that go somewhere, with their paths filled in.
	refs := p.Secrets.Refs
	if len(refs) != 2 || refs[0].Name != "npm" || refs[0].Path != "tpl/secret/ada/"+v.Name || refs[0].User || !refs[0].Available ||
		refs[1].File != ".netrc" || refs[1].Mode != "0400" {
		t.Errorf("refs = %+v", refs)
	}
	if st := p.Secrets.Stores; len(st) != 1 || st[0].Name != "team" || st[0].Audience != "team-aud" {
		t.Errorf("stores = %+v", st)
	}

	// The owner's own refs follow. The template's ref for a variable
	// the owner sets too stays in the plan, for the agent to fall back
	// on when the owner's is skipped. One whose store users may not
	// name can't be fetched, and one that goes nowhere isn't in the
	// plan.
	for _, r := range []secrets.Ref{
		{Name: "my-npm", Store: "team", Path: "users/{{user.username}}/npm", Env: "NPM_TOKEN"},
		{Name: "aws", Store: "team", Path: "aws", Env: "AWS_KEY"},
		{Name: "plain", Store: "team", Path: "plain"},
	} {
		if _, err := e.Secrets.CreateRef(t.Context(), vmstest.Ada, r); err != nil {
			t.Fatal(err)
		}
	}
	e.exec(`UPDATE secret_refs SET store = 'admins' WHERE name = 'aws'`)
	refs = e.plan(v.ID).Secrets.Refs
	if len(refs) != 4 || refs[0].Name != "npm" || refs[0].User || refs[1].Name != "netrc" || refs[2].Name != "aws" || !refs[2].User ||
		refs[2].Available || refs[3].Name != "my-npm" || refs[3].Path != "users/ada/npm" || !refs[3].Available || !refs[3].User {
		t.Errorf("refs with the owner's = %+v", refs)
	}

	// The seed's files that hold a secret name where it is: a
	// template's file a template ref, the owner's one of their own.
	for _, f := range []homeseed.File{{Path: ".plain", Secret: "plain"}, {Path: ".gone", Secret: "plain"}} {
		if _, err := e.Homes.CreateFile(t.Context(), vmstest.Ada, f); err != nil {
			t.Fatal(err)
		}
	}
	e.exec(`UPDATE home_files SET secret_ref = 'gone' WHERE path = '.gone'`)
	seed, err := e.svc.HomeSeed(t.Context(), v.ID)
	if err != nil || len(seed.Files) != 4 || len(seed.Sources) != 3 {
		t.Fatalf("seed = %+v, %v", seed, err)
	}
	cert, gone, plain := seed.Sources[0], seed.Sources[2], seed.Sources[3]
	if seed.Files[0].Path != ".cert" || seed.Files[0].Content != "" || cert.Store != "admins" || cert.User || !cert.Available ||
		gone.Name != "gone" || !gone.User || gone.Available || plain.Path != "plain" || !plain.User || !plain.Available {
		t.Errorf("sources = %+v", seed.Sources)
	}
	if names := storeNames(seed.Stores); names != "admins,team" {
		t.Errorf("the seed's stores = %s", names)
	}

	// The agent gets identity tokens only for the stores its server
	// uses.
	for name, want := range map[string]string{"team": "team-aud", "ADMINS": "sts.amazonaws.com", "unused": "", "nope": ""} {
		aud, ok, err := e.svc.SecretStoreAudience(t.Context(), v.ID, name)
		if err != nil || aud != want || ok != (want != "") {
			t.Errorf("audience of %s = %q, %v, %v", name, aud, ok, err)
		}
	}
	if _, ok, err := e.svc.SecretStoreAudience(t.Context(), "nope", "team"); ok || err != nil {
		t.Errorf("a server that isn't there: %v, %v", ok, err)
	}
	// A store with a stored credential gets no identity tokens: its
	// servers get sessions instead (§7.19.4).
	e.exec(`UPDATE secret_stores SET credential = 'sealed' WHERE name = 'admins'`)
	if _, ok, err := e.svc.SecretStoreAudience(t.Context(), v.ID, "admins"); ok || err != nil {
		t.Errorf("a stored credential's audience: %v, %v", ok, err)
	}
	if st, ok, err := e.svc.SecretStoreFor(t.Context(), v.ID, "Admins"); !ok || err != nil || !st.StoredCredential || st.Name != "admins" {
		t.Errorf("SecretStoreFor = %+v, %v, %v", st, ok, err)
	}
	if _, ok, err := e.svc.SecretStoreFor(t.Context(), v.ID, "unused"); ok || err != nil {
		t.Errorf("SecretStoreFor an unused store: %v, %v", ok, err)
	}
	if seed, err := e.svc.HomeSeed(t.Context(), v.ID); err != nil || len(seed.Stores) != 2 || !seed.Stores[0].StoredCredential {
		t.Errorf("seed stores = %+v, %v", seed.Stores, err)
	}
	e.exec(`UPDATE secret_stores SET credential = NULL WHERE name = 'admins'`)

	// What can't be read fails, saying so.
	fails := func(what string) {
		t.Helper()
		if _, err := e.svc.Plan(t.Context(), v.ID, ""); err == nil || !strings.Contains(err.Error(), "secret refs") {
			t.Errorf("plan %s: %v", what, err)
		}
		if _, err := e.svc.HomeSeed(t.Context(), v.ID); err == nil || !strings.Contains(err.Error(), "secret refs") {
			t.Errorf("seed %s: %v", what, err)
		}
		if _, _, err := e.svc.SecretStoreAudience(t.Context(), v.ID, "team"); err == nil {
			t.Errorf("audience %s", what)
		}
	}
	e.exec(`ALTER TABLE secret_refs RENAME TO away`)
	fails("without the owner's refs")
	e.exec(`ALTER TABLE away RENAME TO secret_refs`)
	e.exec(`UPDATE secret_stores SET config = 'not json' WHERE name = 'team'`)
	fails("with a store that can't be read")
	e.exec(`UPDATE secret_stores SET config = '{}' WHERE name = 'team'`)
	e.exec(`ALTER TABLE template_versions RENAME TO away`)
	if _, _, err := e.svc.SecretStoreAudience(t.Context(), v.ID, "team"); err == nil || !strings.Contains(err.Error(), "template") {
		t.Errorf("audience without the template: %v", err)
	}
	e.exec(`ALTER TABLE away RENAME TO template_versions`)
	e.exec(`ALTER TABLE vms RENAME COLUMN template_version TO away`)
	if _, _, err := e.svc.SecretStoreAudience(t.Context(), v.ID, "team"); err == nil || !strings.Contains(err.Error(), "reading") {
		t.Errorf("audience without servers: %v", err)
	}
}

func storeNames(stores []secrets.Store) string {
	names := make([]string, len(stores))
	for i, st := range stores {
		names[i] = st.Name
	}
	slices.Sort(names)
	return strings.Join(names, ",")
}

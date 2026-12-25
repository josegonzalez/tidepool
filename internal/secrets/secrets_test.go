package secrets

import (
	"strings"
	"testing"
)

var (
	vaultStore = Store{Name: "vault", Type: TypeVault, Audience: "vault", Address: "https://vault.example.com", Role: "tidepool"}
	awsStore   = Store{Name: "aws", Type: TypeAWS, Audience: "sts.amazonaws.com", Region: "us-east-1",
		Role: "arn:aws:iam::123456789012:role/tidepool"}
	gcpStore = Store{Name: "gcp", Type: TypeGCP,
		Audience: "//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/tidepool"}
	azureStore = Store{Name: "azure", Type: TypeAzure, Audience: "api://AzureADTokenExchange", Address: "https://kv.vault.azure.net",
		Role: "11111111-2222-3333-4444-555555555555", Tenant: "contoso.onmicrosoft.com"}
)

func TestCheckStore(t *testing.T) {
	t.Parallel()
	for _, s := range []Store{vaultStore, awsStore, gcpStore, azureStore} {
		if p := CheckStore(s); len(p) != 0 {
			t.Errorf("%s: %v", s.Name, p)
		}
	}
	with := func(s Store, change func(*Store)) Store {
		change(&s)
		return s
	}
	plainVault := with(vaultStore, func(s *Store) { s.Address, s.Mount, s.Namespace = "http://vault:8200", "auth/jwt", "team/dev" })
	if p := CheckStore(plainVault); len(p) != 0 {
		t.Errorf("a plain HTTP Vault with a mount and a namespace: %v", p)
	}
	if p := CheckStore(with(gcpStore, func(s *Store) { s.UserRefs = true })); len(p) != 0 {
		t.Errorf("a GCP store without a role, for users' refs: %v", p)
	}
	withAccount := with(gcpStore, func(s *Store) { s.Role = "reader@proj.iam.gserviceaccount.com" })
	if p := CheckStore(withAccount); len(p) != 0 {
		t.Errorf("a GCP store with a service account: %v", p)
	}
	cases := []struct {
		name  string
		store Store
		field string
	}{
		{"name", with(vaultStore, func(s *Store) { s.Name = "-x" }), "name"},
		{"audience", with(vaultStore, func(s *Store) { s.Audience = "" }), "audience"},
		{"control character", with(vaultStore, func(s *Store) { s.Audience = "a\nb" }), "audience"},
		{"type", with(vaultStore, func(s *Store) { s.Type = "keychain" }), "type"},
		{"vault address", with(vaultStore, func(s *Store) { s.Address = "ftp://vault" }), "address"},
		{"vault address query", with(vaultStore, func(s *Store) { s.Address = "https://vault?x=1" }), "address"},
		{"vault role", with(vaultStore, func(s *Store) { s.Role = "a/b" }), "role"},
		{"vault mount", with(vaultStore, func(s *Store) { s.Mount = "/jwt" }), "mount"},
		{"vault namespace", with(vaultStore, func(s *Store) { s.Namespace = "a b" }), "namespace"},
		{"vault region", with(vaultStore, func(s *Store) { s.Region = "us-east-1" }), "region"},
		{"aws role", with(awsStore, func(s *Store) { s.Role = "tidepool" }), "role"},
		{"aws region", with(awsStore, func(s *Store) { s.Region = "virginia" }), "region"},
		{"aws china role", with(awsStore, func(s *Store) { s.Role = "arn:aws-cn:iam::123456789012:role/tidepool" }), "role"},
		{"aws china region", with(awsStore, func(s *Store) { s.Region = "cn-north-1" }), "region"},
		{"azure user refs", with(azureStore, func(s *Store) { s.UserRefs = true }), "user_refs"},
		{"gcp user refs with a role", with(gcpStore, func(s *Store) {
			s.UserRefs, s.Role = true, "reader@proj.iam.gserviceaccount.com"
		}), "user_refs"},
		{"aws address", with(awsStore, func(s *Store) { s.Address = "https://aws" }), "address"},
		{"gcp audience", with(gcpStore, func(s *Store) { s.Audience = "tidepool" }), "audience"},
		{"gcp role", with(gcpStore, func(s *Store) { s.Role = "me@example.com" }), "role"},
		{"gcp tenant", with(gcpStore, func(s *Store) { s.Tenant = "t" }), "tenant"},
		{"azure address", with(azureStore, func(s *Store) { s.Address = "http://kv.vault.azure.net" }), "address"},
		{"azure role", with(azureStore, func(s *Store) { s.Role = "" }), "role"},
		{"azure tenant", with(azureStore, func(s *Store) { s.Tenant = "a b" }), "tenant"},
		{"azure mount", with(azureStore, func(s *Store) { s.Mount = "jwt" }), "mount"},
	}
	for _, c := range cases {
		p := CheckStore(c.store)
		if len(p) != 1 || p[0].Field != c.field {
			t.Errorf("%s: %+v, want one problem with %s", c.name, p, c.field)
		}
	}
}

func TestCheckRefs(t *testing.T) {
	t.Parallel()
	dangerous := func(name string) bool { return name == "LD_PRELOAD" }
	good := []Ref{
		{Name: "npm", Store: "vault", Path: "secret/data/npm", Key: "token", Env: "NPM_TOKEN"},
		{Name: "netrc", Store: "vault", Path: "secret/data/netrc", File: ".netrc", Mode: "0400"},
		{Name: "for-a-file", Store: "aws", Path: "prod/key"},
	}
	if p := CheckRefs(good, dangerous); len(p) != 0 {
		t.Fatalf("good refs: %+v", p)
	}
	if got := good[1].FileMode() + " " + good[0].FileMode(); got != "0400 0600" {
		t.Errorf("file modes = %s", got)
	}
	cases := []struct {
		name  string
		ref   Ref
		field string
	}{
		{"name", Ref{Name: "NPM", Store: "vault", Path: "p"}, "name"},
		{"store", Ref{Name: "a", Store: "", Path: "p"}, "store"},
		{"path", Ref{Name: "a", Store: "vault", Path: ""}, "path"},
		{"path control", Ref{Name: "a", Store: "vault", Path: "a\x00b"}, "path"},
		{"key", Ref{Name: "a", Store: "vault", Path: "p", Key: strings.Repeat("k", MaxKeyBytes+1)}, "key"},
		{"both", Ref{Name: "a", Store: "vault", Path: "p", Env: "A", File: "f"}, "file"},
		{"env name", Ref{Name: "a", Store: "vault", Path: "p", Env: "1A"}, "env"},
		{"reserved", Ref{Name: "a", Store: "vault", Path: "p", Env: "Path"}, "env"},
		{"tidepool's", Ref{Name: "a", Store: "vault", Path: "p", Env: "TIDEPOOL_TOKEN"}, "env"},
		{"dangerous", Ref{Name: "a", Store: "vault", Path: "p", Env: "LD_PRELOAD"}, "env"},
		{"path leading slash", Ref{Name: "a", Store: "vault", Path: "/p"}, "path"},
		{"path empty part", Ref{Name: "a", Store: "vault", Path: "a//b"}, "path"},
		{"path dot", Ref{Name: "a", Store: "vault", Path: "a/./b"}, "path"},
		{"path dot dot", Ref{Name: "a", Store: "vault", Path: "a/../b"}, "path"},
		{"path trailing slash", Ref{Name: "a", Store: "vault", Path: "a/"}, "path"},
		{"file outside", Ref{Name: "a", Store: "vault", Path: "p", File: "../x"}, "file"},
		{"absolute file", Ref{Name: "a", Store: "vault", Path: "p", File: "/etc/x"}, "file"},
		{"mode without file", Ref{Name: "a", Store: "vault", Path: "p", Env: "A", Mode: "0600"}, "mode"},
		{"mode", Ref{Name: "a", Store: "vault", Path: "p", File: "f", Mode: "4755"}, "mode"},
	}
	for _, c := range cases {
		p := CheckRef(c.ref, dangerous)
		if len(p) != 1 || p[0].Field != c.field {
			t.Errorf("%s: %+v, want one problem with %s", c.name, p, c.field)
		}
	}
	twice := []Ref{good[0], {Name: "npm", Store: "vault", Path: "x", Env: "NPM_TOKEN"}, good[1],
		{Name: "other", Store: "vault", Path: "x", File: ".netrc"}}
	p := CheckRefs(twice, nil)
	if len(p) != 3 || p[0].Index != 1 || p[0].Field != "name" || p[1].Field != "env" || p[2].Index != 3 || p[2].Field != "file" {
		t.Errorf("refs listed twice: %+v", p)
	}
	many := make([]Ref, MaxRefs+1)
	for i := range many {
		many[i] = Ref{Name: "r" + strings.Repeat("x", i), Store: "vault", Path: "p"}
	}
	if p := CheckRefs(many, nil); len(p) != 1 || p[0].Index != -1 {
		t.Errorf("too many refs: %+v", p)
	}
}

func TestRenderPathAndLookups(t *testing.T) {
	t.Parallel()
	v := Vars{Username: "vera", ServerName: "dev-1", ServerID: "VM1", TemplateName: "go"}
	got := RenderPath("users/{{user.username}}/{{ server.name }}/{{server.id}}/{{template.name}}/{{user.email}}", v)
	if got != "users/vera/dev-1/VM1/go/{{user.email}}" {
		t.Errorf("RenderPath = %q", got)
	}
	if w := StoreWarnings(vaultStore); len(w) != 0 {
		t.Errorf("warnings of an https Vault: %v", w)
	}
	plain := vaultStore
	plain.Address = "HTTP://vault:8200"
	if w := StoreWarnings(plain); len(w) != 1 || !strings.Contains(w[0], "unencrypted") {
		t.Errorf("warnings of an http Vault: %v", w)
	}
	refs := []Ref{{Name: "a", Store: "Vault"}, {Name: "b", Store: "aws"}}
	if names := StoreNames(refs); len(names) != 2 || !names["vault"] || !names["aws"] {
		t.Errorf("StoreNames = %v", names)
	}
	if r, ok := Find(refs, "b"); !ok || r.Store != "aws" {
		t.Errorf("Find(b) = %+v, %v", r, ok)
	}
	if _, ok := Find(refs, "c"); ok {
		t.Error("Find found a ref that isn't there")
	}
}

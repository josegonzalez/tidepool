package commands

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// testSecretsCLI runs the secret stores and secrets commands against
// TestCLI's server, as its admin token and as vera, whose read token is
// in veraFile and whose browser session is vera.
func testSecretsCLI(t *testing.T, vera *apiSession, veraFile string) {
	t.Helper()
	if out := ok(t, "secret-stores", "list"); strings.Contains(out, "vault") {
		t.Errorf("secret-stores list = %q", out)
	}
	fail(t, "secret-stores", "list", "--token-file", veraFile)
	fail(t, "secret-stores", "create", "vault")
	fail(t, "secret-stores", "create", "vault", "--type", "vault", "--audience", "vault")
	out := ok(t, "secret-stores", "create", "vault", "--type", "vault", "--audience", "vault", "--address", "https://vault.example.com",
		"--role", "tidepool", "--mount", "oidc", "--namespace", "team")
	if !strings.Contains(out, "Created secret store vault") {
		t.Errorf("secret-stores create = %q", out)
	}
	if out := ok(t, "secret-stores", "create", "aws", "--type", "aws", "--audience", "sts.amazonaws.com", "--region", "us-east-1",
		"--role", "arn:aws:iam::123456789012:role/tidepool", "--user-refs", "--json"); !strings.Contains(out, `"user_refs": true`) {
		t.Errorf("secret-stores create --json = %q", out)
	}
	ok(t, "secret-stores", "create", "azure", "--type", "azure", "--audience", "api://AzureADTokenExchange",
		"--address", "https://kv.vault.azure.net", "--role", "11111111-2222-3333-4444-555555555555", "--tenant", "contoso.onmicrosoft.com")
	if out := ok(t, "secret-stores", "list"); !strings.Contains(out, "vault") || !strings.Contains(out, "sts.amazonaws.com") ||
		!strings.Contains(out, "database") {
		t.Errorf("secret-stores list = %q", out)
	}
	if out := ok(t, "secret-stores", "list", "--json"); !strings.Contains(out, `"audience": "vault"`) {
		t.Errorf("secret-stores list --json = %q", out)
	}
	if out := ok(t, "secret-stores", "show", "VAULT"); !strings.Contains(out, "Mount:      oidc") || !strings.Contains(out, "User refs:  false") ||
		strings.Contains(out, "Region:") {
		t.Errorf("secret-stores show = %q", out)
	}
	ok(t, "secret-stores", "show", "aws", "--json")
	fail(t, "secret-stores", "show", "nothing")
	fail(t, "secret-stores", "edit", "vault")
	fail(t, "secret-stores", "edit", "nothing", "--role", "x")
	fail(t, "secret-stores", "edit", "vault", "--region", "us-east-1")
	if out := ok(t, "secret-stores", "edit", "vault", "--role", "servers", "--user-refs", "--audience", "vault-2",
		"--address", "https://vault2.example.com", "--mount", "jwt", "--namespace", "dev"); !strings.Contains(out, "Saved secret store vault") {
		t.Errorf("secret-stores edit = %q", out)
	}
	if out := ok(t, "secret-stores", "edit", "azure", "--tenant", "fabrikam.onmicrosoft.com", "--json"); !strings.Contains(out, "fabrikam") {
		t.Errorf("secret-stores edit --json = %q", out)
	}
	if out := ok(t, "secret-stores", "edit", "aws", "--region", "eu-west-1", "--user-refs=false"); !strings.Contains(out, "Saved") {
		t.Errorf("secret-stores edit = %q", out)
	}

	// A user's refs are made at a browser and listed anywhere.
	if out := ok(t, "secrets", "list", "--token-file", veraFile); strings.Contains(out, "npm") {
		t.Errorf("secrets list = %q", out)
	}
	for _, ref := range []gen.SecretRefInput{
		{Name: new("npm"), Store: "vault", Path: "users/vera/npm", Key: new("token"), Env: new("NPM_TOKEN")},
		{Name: new("netrc"), Store: "vault", Path: "netrc", File: new(".netrc")},
		{Name: new("plain"), Store: "vault", Path: "plain"},
	} {
		vera.do(http.MethodPost, "/api/me/secret-refs", ref, nil, http.StatusCreated)
	}
	out = ok(t, "secrets", "list", "--token-file", veraFile)
	for _, want := range []string{"npm", "users/vera/npm", "$NPM_TOKEN", "~/.netrc", "for home files"} {
		if !strings.Contains(out, want) {
			t.Errorf("secrets list lacks %q: %q", want, out)
		}
	}
	if out := ok(t, "secrets", "list", "--token-file", veraFile, "--json"); !strings.Contains(out, `"env": "NPM_TOKEN"`) {
		t.Errorf("secrets list --json = %q", out)
	}
	if out := fail(t, "secret-stores", "delete", "vault"); !strings.Contains(out, "store") {
		t.Errorf("deleting a store in use = %q", out)
	}
	fail(t, "secret-stores", "delete", "nothing")
	if out := ok(t, "secret-stores", "delete", "azure"); !strings.Contains(out, "Deleted secret store azure") {
		t.Errorf("secret-stores delete = %q", out)
	}
	testStoreCredentialCLI(t)
}

// testStoreCredentialCLI sets, replaces and removes a store's stored
// credential, read from a file and never printed.
func testStoreCredentialCLI(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	good := write("approle.json", `{"role_id":"role","secret_id":"s3cret-id"}`)
	bad := write("bad.json", `{"secret_id":"s3cret-id","extra":1}`)
	big := write("big.json", strings.Repeat(" ", 129<<10))
	missing := filepath.Join(dir, "missing.json")
	for _, args := range [][]string{
		{"--credential-file", missing},
		{"--credential-file", big},
	} {
		fail(t, append([]string{"secret-stores", "create", "legacy", "--type", "vault", "--address", "https://vault.example.com"}, args...)...)
	}
	if out := fail(t, "secret-stores", "create", "legacy", "--type", "vault", "--address", "https://vault.example.com",
		"--credential-file", bad); strings.Contains(out, "s3cret-id") || !strings.Contains(out, "isn't a JSON object") {
		t.Errorf("a bad credential file = %q", out)
	}
	out := ok(t, "secret-stores", "create", "legacy", "--type", "vault", "--address", "https://vault.example.com", "--credential-file", good)
	if !strings.Contains(out, "Created secret store legacy") {
		t.Errorf("create with a credential = %q", out)
	}
	if out := ok(t, "secret-stores", "list"); !strings.Contains(out, "stored credential") || strings.Contains(out, "s3cret-id") {
		t.Errorf("list = %q", out)
	}
	if out := ok(t, "secret-stores", "show", "legacy"); !strings.Contains(out, "Credential: stored, set ") || strings.Contains(out, "s3cret-id") {
		t.Errorf("show = %q", out)
	}
	if out := ok(t, "secret-stores", "show", "legacy", "--json"); strings.Contains(out, "s3cret-id") || !strings.Contains(out, `"credential_set": true`) {
		t.Errorf("show --json = %q", out)
	}
	fail(t, "secret-stores", "edit", "legacy", "--credential-file", good, "--federate")
	fail(t, "secret-stores", "edit", "legacy", "--credential-file", missing)
	ok(t, "secret-stores", "edit", "legacy", "--credential-file", good)
	if out := fail(t, "secret-stores", "edit", "legacy", "--federate"); !strings.Contains(out, "audience") {
		t.Errorf("removing without an audience = %q", out)
	}
	ok(t, "secret-stores", "edit", "legacy", "--federate", "--audience", "legacy", "--role", "tidepool")
	if out := ok(t, "secret-stores", "show", "legacy"); strings.Contains(out, "Credential:") {
		t.Errorf("show after removing = %q", out)
	}
	ok(t, "secret-stores", "delete", "legacy")
}

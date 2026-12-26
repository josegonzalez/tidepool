package commands

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/activity"
	"github.com/josegonzalez/tidepool/internal/exectest"
	"github.com/josegonzalez/tidepool/internal/providers"
)

// testProvidersCLI runs the providers commands against TestCLI's server,
// which declares the provider docker and keeps its data in dataDir, as
// TestCLI's admin token and as vera's read token (veraFile).
func testProvidersCLI(t *testing.T, dataDir, veraFile string) {
	t.Helper()
	if out := ok(t, "providers", "list"); !strings.Contains(out, "docker") || !strings.Contains(out, "healthy") ||
		!strings.Contains(out, filepath.Join("providers", "docker.sh")) || !strings.Contains(out, "config:docker") {
		t.Errorf("providers list = %q", out)
	}
	if out := ok(t, "providers", "list", "--json"); !strings.Contains(out, `"health": "healthy"`) {
		t.Errorf("providers list --json = %q", out)
	}
	// The startup reconciliation lists docker, whose script isn't
	// there, so its last error is that call's; one failure leaves it
	// healthy.
	if out := ok(t, "providers", "show", "DOCKER"); !strings.Contains(out, "Timeout:      10m") || !strings.Contains(out, "Health:       healthy") ||
		!strings.Contains(out, "Unsupported:  none") || !strings.Contains(out, "Environment:  none") {
		t.Errorf("providers show = %q", out)
	}
	ok(t, "providers", "show", "config:docker", "--json")
	fail(t, "providers", "show", "nothing")
	fail(t, "providers", "list", "--token-file", veraFile)

	// Database providers run scripts from the scripts folder.
	if out := ok(t, "providers", "scripts"); !strings.Contains(out, "No scripts in") {
		t.Errorf("providers scripts = %q", out)
	}
	dir := filepath.Join(dataDir, "providers")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	exectest.Write(t, filepath.Join(dir, "aws.sh"), "#!/bin/sh\n")
	if out := ok(t, "providers", "scripts"); !strings.HasPrefix(out, "aws.sh\n\n") {
		t.Errorf("providers scripts = %q", out)
	}
	if out := ok(t, "providers", "scripts", "--json"); !strings.Contains(out, `"aws.sh"`) {
		t.Errorf("providers scripts --json = %q", out)
	}
	if out := ok(t, "providers", "scripts"); !strings.Contains(out, "Variables providers in the database may set: KEY, OTHER, PEM") {
		t.Errorf("providers scripts lacks the allowed variables: %q", out)
	}
	fail(t, "providers", "create", "aws")
	fail(t, "providers", "create", "aws", "--script", "none.sh")
	fail(t, "providers", "create", "aws", "--script", "aws.sh", "--env-file", filepath.Join(dir, "missing.env"))
	// Variables that make a script run other code are refused.
	for _, env := range []string{"BASH_ENV=/tmp/x\n", "SHELLOPTS=xtrace\n", "AWS_REGION=r\n"} {
		name, _, _ := strings.Cut(env, "=")
		if r := runCLIInput(t, env, "providers", "create", "aws", "--script", "aws.sh", "--env-file", "-"); r.code == 0 ||
			!strings.Contains(r.stdout+r.stderr, `"`+name+`"`) {
			t.Errorf("%s: %d %q %q", name, r.code, r.stdout, r.stderr)
		}
	}
	pem := "-----BEGIN KEY-----\nline one\nline two\n-----END KEY-----"
	r := runCLIInput(t, "KEY = s3cret\n\n# a comment\nexport OTHER='x'\nPEM=\""+pem+"\"\n", "providers", "create", "aws",
		"--script", "aws.sh", "--timeout", "20m", "--env-file", "-")
	if r.code != 0 || !strings.Contains(r.stdout, "Created provider aws") {
		t.Fatalf("providers create = %d %q %q", r.code, r.stdout, r.stderr)
	}
	if r := runCLIInput(t, "", "providers", "create", "x", "--script", "aws.sh", "--pass-env", "AWS_PROFILE"); r.code == 0 {
		t.Error("--pass-env was taken")
	}
	out := ok(t, "providers", "show", "aws")
	for _, want := range []string{"Environment:  KEY (set), OTHER (set), PEM (set)", "Passed:       none", "Timeout:      20m", "Source:       database"} {
		if !strings.Contains(out, want) {
			t.Errorf("providers show aws lacks %q: %q", want, out)
		}
	}
	if strings.Contains(out, "s3cret") || strings.Contains(out, "line one") {
		t.Errorf("providers show aws shows a value: %q", out)
	}
	if r := runCLIInput(t, "not a pair\n", "providers", "edit", "aws", "--env-file", "-"); r.code == 0 || !strings.Contains(r.stderr, "line 1") {
		t.Errorf("a bad env file = %d %q", r.code, r.stderr)
	}
	if r := runCLIInput(t, "SHELLOPTS=xtrace\n", "providers", "edit", "aws", "--env-file", "-"); r.code == 0 ||
		!strings.Contains(r.stdout+r.stderr, "run other code") {
		t.Errorf("edit SHELLOPTS: %d %q %q", r.code, r.stdout, r.stderr)
	}
	fail(t, "providers", "edit", "aws")
	fail(t, "providers", "edit", "nothing", "--timeout", "1m")
	if out := ok(t, "providers", "edit", "aws", "--unset-env", "OTHER", "--timeout", "30m", "--script", "aws.sh"); !strings.Contains(out, "Saved provider aws") {
		t.Errorf("providers edit = %q", out)
	}
	if r := runCLIInput(t, "KEY=new\n", "providers", "edit", "aws", "--env-file", "-", "--json"); r.code != 0 ||
		!strings.Contains(r.stdout, `"pass_env": []`) {
		t.Errorf("providers edit --json = %d %q %q", r.code, r.stdout, r.stderr)
	}
	if out := ok(t, "providers", "show", "aws"); !strings.Contains(out, "Environment:  KEY (set), PEM (set)\n") || !strings.Contains(out, "Timeout:      30m") {
		t.Errorf("after edit: %q", out)
	}
	if out := ok(t, "providers", "create", "gcp", "--script", "aws.sh", "--json"); !strings.Contains(out, `"name": "gcp"`) {
		t.Errorf("providers create --json = %q", out)
	}
	if out := fail(t, "providers", "delete", "docker"); !strings.Contains(out, "Change it in the configuration file") {
		t.Errorf("delete docker = %q", out)
	}
	fail(t, "providers", "delete", "nothing")
	if out := ok(t, "providers", "delete", "gcp"); !strings.Contains(out, "Deleted provider gcp") {
		t.Errorf("providers delete = %q", out)
	}
	ok(t, "providers", "delete", "aws")
	fail(t, "providers", "show", "aws")

	// OpenTofu providers in the database use module folders from it.
	if out := ok(t, "providers", "modules"); !strings.Contains(out, "No modules in") ||
		!strings.Contains(out, "Variables providers in the database may set: KEY, OTHER, PEM") {
		t.Errorf("providers modules = %q", out)
	}
	for _, mod := range []string{"do", "do2"} {
		if err := os.MkdirAll(filepath.Join(dir, mod), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, mod, "main.tf"), []byte("# module\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if out := ok(t, "providers", "modules"); !strings.HasPrefix(out, "do\ndo2\n\n") {
		t.Errorf("providers modules = %q", out)
	}
	if out := ok(t, "providers", "modules", "--json"); !strings.Contains(out, `"do2"`) {
		t.Errorf("providers modules --json = %q", out)
	}
	fail(t, "providers", "create", "do", "--type", "pulumi", "--module", "do")
	fail(t, "providers", "create", "do", "--type", "opentofu")
	fail(t, "providers", "create", "do", "--type", "opentofu", "--module", "do", "--script", "aws.sh")
	fail(t, "providers", "create", "do", "--script", "aws.sh", "--module", "do")
	if out := ok(t, "providers", "create", "do", "--type", "opentofu", "--module", "do", "--timeout", "30m"); !strings.Contains(out, "Created provider do") {
		t.Errorf("providers create opentofu = %q", out)
	}
	fail(t, "providers", "edit", "do", "--script", "aws.sh")
	if out := ok(t, "providers", "edit", "do", "--module", "do2"); !strings.Contains(out, "Saved provider do") {
		t.Errorf("providers edit opentofu = %q", out)
	}
	if out := ok(t, "providers", "show", "do"); !strings.Contains(out, "Module:       do2\n") || !strings.Contains(out, "Type:         opentofu") ||
		!strings.Contains(out, "Timeout:      30m") {
		t.Errorf("providers show do = %q", out)
	}
	if out := ok(t, "providers", "list"); !strings.Contains(out, "do2") {
		t.Errorf("providers list = %q", out)
	}
	ok(t, "providers", "delete", "do")
}

func TestProviderHealthEntry(t *testing.T) {
	t.Parallel()
	e := providerHealthEntry("aws", providers.HealthDegraded, errors.New("provider aws: create: timed out"))
	if e.Kind != activity.KindLifecycle || e.Action != "provider.degraded" || e.TargetName != "aws" || e.OwnerID != "" || e.ActorID != "" ||
		e.Summary != "degraded: provider aws: create: timed out" {
		t.Errorf("degraded = %+v", e)
	}
	if e := providerHealthEntry("aws", providers.HealthDegraded, nil); e.Summary != "degraded" {
		t.Errorf("degraded without an error = %+v", e)
	}
	if e := providerHealthEntry("aws", providers.HealthHealthy, nil); e.Action != "provider.healthy" || e.Summary != "healthy again" {
		t.Errorf("healthy = %+v", e)
	}
}

// TestServerWarnsOfUnusableDeclaredTemplates checks a declared template
// naming a provider that doesn't exist is logged at startup, and that
// the server still starts.
func TestServerWarnsOfUnusableDeclaredTemplates(t *testing.T) {
	t.Parallel()
	st := newServerTest(t, "server:\n  metrics_listen: \"off\"\ntemplates:\n  - name: go\n    provider: gcp\n")
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- st.cmd.run(ctx) }()
	st.nextListen(done)
	if err := st.logs.WaitFor(t.Context(), `the declared template \"go\" can't be used: provider: no provider is named \"gcp\"`); err != nil {
		t.Fatal(err)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// TestProvidersShowDegraded shows a provider with a health history, and
// one a declared provider hides, served by a fake API.
func TestProvidersShowDegraded(t *testing.T) {
	const aws = `{"id":"config:aws","name":"aws","type":"script","source":"config","hidden_by_config":false,"health":"degraded",
		"health_since":"2026-01-02T03:04:05Z","last_error":"provider aws: create: timed out",
		"script":{"path":"/aws.sh","timeout":"10m"},"env":[{"name":"K","set":false}],"pass_env":[],"unsupported_modes":["sizes","regions"]}`
	const hidden = `{"id":"P1","name":"AWS","type":"script","source":"database","hidden_by_config":true,"health":"healthy",
		"script":{"path":"aws.sh","timeout":"10m"},"env":[],"pass_env":[],"unsupported_modes":[]}`
	const registry = `{"id":"config:reg","name":"reg","type":"opentofu","source":"config","hidden_by_config":false,"health":"healthy",
		"module":{"path":"","source":"example/mod/aws","timeout":"5m"},"env":[],"pass_env":[],"unsupported_modes":[]}`
	const broken = `{"id":"config:none","name":"none","type":"script","source":"config","hidden_by_config":false,"health":"healthy",
		"env":[],"pass_env":[],"unsupported_modes":[]}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/admin/providers":
			_, _ = io.WriteString(w, `{"items":[`+aws+`,`+hidden+`,`+registry+`,`+broken+`]}`)
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer srv.Close()
	file := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(file, []byte("t"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TIDEPOOL_SERVER", srv.URL)
	t.Setenv("TIDEPOOL_TOKEN_FILE", file)
	out := ok(t, "providers", "show", "AWS")
	for _, want := range []string{"degraded since 2026-01-02T03:04:05Z", "Last error:   provider aws: create: timed out", "Unsupported:  sizes, regions",
		"Environment:  K (not set)"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in %q", want, out)
		}
	}
	if out := ok(t, "providers", "show", "P1"); !strings.Contains(out, "hidden by a declared provider") {
		t.Errorf("hidden = %q", out)
	}
	if out := ok(t, "providers", "show", "reg"); !strings.Contains(out, "Module:       example/mod/aws\n") || !strings.Contains(out, "Timeout:      5m") {
		t.Errorf("declared module = %q", out)
	}
	if out := ok(t, "providers", "show", "none"); !strings.Contains(out, "Script:       \n") {
		t.Errorf("no script = %q", out)
	}
	fail(t, "providers", "modules")
	if out := ok(t, "providers", "list"); !strings.Contains(out, "database (hidden by config)") {
		t.Errorf("list = %q", out)
	}
	fail(t, "providers", "scripts")
	fail(t, "providers", "delete", "P1")
	// A declared name can't be changed; the error names the id of the
	// database provider it hides.
	for _, args := range [][]string{{"providers", "delete", "aws"}, {"providers", "edit", "AWS", "--timeout", "1m"}} {
		if out := fail(t, args...); !strings.Contains(out, "aws is declared in the configuration file") || !strings.Contains(out, "has the id P1") {
			t.Errorf("%v = %q", args, out)
		}
	}
}

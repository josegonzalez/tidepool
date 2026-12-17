package commands

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// testProvidersCLI runs the providers commands against TestCLI's server,
// which declares the provider docker, as TestCLI's admin token and as
// vera's read token (veraFile).
func testProvidersCLI(t *testing.T, veraFile string) {
	t.Helper()
	if out := ok(t, "providers", "list"); !strings.Contains(out, "docker") || !strings.Contains(out, "healthy") ||
		!strings.Contains(out, filepath.Join("providers", "docker.sh")) {
		t.Errorf("providers list = %q", out)
	}
	if out := ok(t, "providers", "list", "--json"); !strings.Contains(out, `"health": "healthy"`) {
		t.Errorf("providers list --json = %q", out)
	}
	if out := ok(t, "providers", "show", "DOCKER"); !strings.Contains(out, "Timeout:      10m") || !strings.Contains(out, "Last error:   none") ||
		!strings.Contains(out, "Unsupported:  none") {
		t.Errorf("providers show = %q", out)
	}
	ok(t, "providers", "show", "docker", "--json")
	fail(t, "providers", "show", "nothing")
	fail(t, "providers", "list", "--token-file", veraFile)
}

// TestServerWarnsOfUnusableDeclaredTemplates checks a declared template
// naming a provider the file doesn't declare is logged at startup, and
// that the server still starts.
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

// TestProvidersShowDegraded shows a provider with a health history,
// served by a fake API.
func TestProvidersShowDegraded(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/admin/providers/aws" {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"name":"aws","type":"script","source":"config","health":"degraded",
			"health_since":"2026-01-02T03:04:05Z","last_error":"provider aws: create: timed out",
			"script":{"path":"/aws.sh","timeout":"10m"},"unsupported_modes":["sizes","regions"]}`)
	}))
	defer srv.Close()
	file := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(file, []byte("t"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TIDEPOOL_SERVER", srv.URL)
	t.Setenv("TIDEPOOL_TOKEN_FILE", file)
	out := ok(t, "providers", "show", "aws")
	for _, want := range []string{"degraded since 2026-01-02T03:04:05Z", "Last error:   provider aws: create: timed out", "Unsupported:  sizes, regions"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in %q", want, out)
		}
	}
	fail(t, "providers", "list")
}

package commands

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// testHostProfilesCLI runs the host-profiles commands as TestCLI's admin
// token, and as vera's read token (veraFile), against TestCLI's server.
func testHostProfilesCLI(t *testing.T, veraFile string) {
	t.Helper()
	dir := t.TempDir()
	spec := filepath.Join(dir, "web.yml")
	write := func(body string) {
		t.Helper()
		if err := os.WriteFile(spec, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("breakglass: true\njit_max_duration: 120m\n")
	if out := ok(t, "host-profiles", "create", "web", "--spec-file", spec); !strings.Contains(out, "Created host profile web") ||
		!strings.Contains(out, "v1") {
		t.Errorf("host-profiles create = %q", out)
	}
	ok(t, "host-profiles", "create", "plain", "--json")
	if out := fail(t, "host-profiles", "create", "web"); !strings.Contains(out, "name") {
		t.Errorf("a taken name = %q", out)
	}
	write("approvals_required: 3\n")
	if out := fail(t, "host-profiles", "create", "bad", "--spec-file", spec); !strings.Contains(out, "approvals_required") {
		t.Errorf("an invalid spec = %q", out)
	}
	fail(t, "host-profiles", "create", "bad", "--spec-file", filepath.Join(dir, "missing.yml"))

	if out := ok(t, "host-profiles", "list"); !strings.Contains(out, "web") || !strings.Contains(out, "plain") || !strings.Contains(out, "ok") {
		t.Errorf("host-profiles list = %q", out)
	}
	ok(t, "host-profiles", "list", "--json")
	if out := ok(t, "host-profiles", "show", "web"); !strings.Contains(out, "* jit_max_duration: 2h") ||
		!strings.Contains(out, "  enforcement: gateway_only") || !strings.Contains(out, "Hosts:        0") {
		t.Errorf("host-profiles show = %q", out)
	}
	ok(t, "host-profiles", "show", "web", "--json")
	fail(t, "host-profiles", "show", "nothing")

	write("breakglass: true\njit_max_duration: 2h\napprovals_required: 2\n")
	if out := ok(t, "host-profiles", "publish", "web", "--spec-file", spec); !strings.Contains(out, "Published web v2") ||
		!strings.Contains(out, "approvals_required") {
		t.Errorf("host-profiles publish = %q", out)
	}
	if out := ok(t, "host-profiles", "publish", "web", "--spec-file", spec); !strings.Contains(out, "Nothing to publish") {
		t.Errorf("publishing the same spec = %q", out)
	}
	ok(t, "host-profiles", "publish", "web", "--spec-file", spec, "--json")
	fail(t, "host-profiles", "publish", "web")

	// --base-version refuses to publish over someone else's version, 0
	// included.
	write("breakglass: true\n")
	for _, stale := range []string{"0", "1"} {
		if out := fail(t, "host-profiles", "publish", "web", "--spec-file", spec, "--base-version", stale); !strings.Contains(out, "new version") {
			t.Errorf("publishing from v%s = %q", stale, out)
		}
	}
	if out := ok(t, "host-profiles", "publish", "web", "--spec-file", spec, "--base-version", "2"); !strings.Contains(out, "Published web v3") {
		t.Errorf("publishing from v2 = %q", out)
	}

	// A file that says nothing, or more than one thing, clears no field.
	for body, want := range map[string]string{
		"":                               "the spec is empty",
		"# breakglass: true\n":           "the spec is empty",
		"null\n":                         "the spec is empty",
		"---\n":                          "the spec is empty",
		"---\n---\nbreakglass: true\n":   "the spec is empty",
		"sudo: true\n---\nsudo: false\n": "one YAML or JSON document",
		"{} {}":                          "",
	} {
		write(body)
		for _, args := range [][]string{{"host-profiles", "publish", "web"}, {"host-profiles", "create", "blank"}, {"templates", "create", "blank"}} {
			if out := fail(t, append(args, "--spec-file", spec)...); !strings.Contains(out, want) {
				t.Errorf("%s with %q = %q, want %q", args, body, out, want)
			}
		}
	}
	if out := ok(t, "host-profiles", "show", "web"); !strings.Contains(out, "* breakglass: true") {
		t.Errorf("after the refused files = %q", out)
	}
	write("{}\n")
	if out := ok(t, "host-profiles", "publish", "web", "--spec-file", spec); !strings.Contains(out, "Published web v4") {
		t.Errorf("publishing {} = %q", out)
	}
	fail(t, "host-profiles", "publish", "web", "--spec-file", filepath.Join(dir, "missing.yml"))
	fail(t, "host-profiles", "publish", "nothing", "--spec-file", spec)

	if out := ok(t, "host-profiles", "versions", "web"); !strings.Contains(out, "v2") || !strings.Contains(out, "v1") {
		t.Errorf("host-profiles versions = %q", out)
	}
	ok(t, "host-profiles", "versions", "web", "--json")
	fail(t, "host-profiles", "versions", "nothing")
	if out := ok(t, "host-profiles", "show", "web", "--version", "1"); !strings.Contains(out, "Version:      1") ||
		!strings.Contains(out, "* breakglass: true") {
		t.Errorf("host-profiles show --version = %q", out)
	}
	ok(t, "host-profiles", "show", "web", "--version", "1", "--json")
	fail(t, "host-profiles", "show", "web", "--version", "9")

	if out := ok(t, "host-profiles", "edit", "web", "--name", "web-prod"); !strings.Contains(out, "Renamed host profile web to web-prod") {
		t.Errorf("host-profiles edit = %q", out)
	}
	ok(t, "host-profiles", "edit", "web-prod", "--name", "web-prod", "--json")
	fail(t, "host-profiles", "edit", "web-prod")
	fail(t, "host-profiles", "edit", "nothing", "--name", "x")

	fail(t, "host-profiles", "list", "--token-file", veraFile)
	fail(t, "host-profiles", "delete", "web-prod", "--token-file", veraFile)

	if out := ok(t, "host-profiles", "delete", "web-prod"); !strings.Contains(out, "Deleted host profile web-prod") {
		t.Errorf("host-profiles delete = %q", out)
	}
	ok(t, "host-profiles", "delete", "plain")
	fail(t, "host-profiles", "delete", "plain")
}

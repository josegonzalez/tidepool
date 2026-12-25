package commands

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// testTemplatesCLI runs the templates commands, as TestCLI's admin token
// and as vera's read token (veraFile), against TestCLI's server, which
// declares the template go.
func testTemplatesCLI(t *testing.T, veraFile, veraID string) {
	t.Helper()
	dir := t.TempDir()
	spec := filepath.Join(dir, "go-dev.yml")
	write := func(body string) {
		t.Helper()
		if err := os.WriteFile(spec, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	write("provider: docker\nimage: tidepool-go\nidle_timeout: 2h\nregions: [nyc3, sfo3]\nrecording_retention: { local: 60d }\n")
	if out := ok(t, "templates", "create", "go-dev", "--spec-file", spec); !strings.Contains(out, "Created template go-dev") || !strings.Contains(out, "v1") {
		t.Errorf("templates create = %q", out)
	}
	if r := runCLIInput(t, "provider: docker\n", "templates", "create", "empty", "--spec-file", "-", "--json"); r.code != 0 || !strings.Contains(r.stdout, `"problems": []`) {
		t.Errorf("templates create --json = %d %q %q", r.code, r.stdout, r.stderr)
	}
	if out := fail(t, "templates", "create", "nothing-set"); !strings.Contains(out, "provider: must be set") {
		t.Errorf("a template that sets nothing = %q", out)
	}
	write("provider: docker\nidle_timeout: soon\nrecording: 5\n")
	if out := fail(t, "templates", "create", "bad", "--spec-file", spec); !strings.Contains(out, "idle_timeout") || !strings.Contains(out, "recording: must be text") {
		t.Errorf("an invalid spec = %q", out)
	}
	write("- a list\n")
	if out := fail(t, "templates", "create", "bad", "--spec-file", spec); !strings.Contains(out, "isn't a YAML or JSON object") {
		t.Errorf("a list spec = %q", out)
	}
	fail(t, "templates", "create", "bad", "--spec-file", filepath.Join(dir, "missing.yml"))
	if out := fail(t, "templates", "create", "GO"); !strings.Contains(out, "name") {
		t.Errorf("a declared name = %q", out)
	}

	if out := ok(t, "templates", "list", "--all"); !strings.Contains(out, "config:go") || !strings.Contains(out, "go-dev") ||
		!strings.Contains(out, "usable (config)") {
		t.Errorf("templates list --all = %q", out)
	}
	if out := ok(t, "templates", "list", "--json"); !strings.Contains(out, `"go-dev"`) {
		t.Errorf("templates list --json = %q", out)
	}
	if out := ok(t, "templates", "show", "go-dev"); !strings.Contains(out, "* idle_timeout: 2h") || !strings.Contains(out, "  max_lifetime:") ||
		!strings.Contains(out, "* regions: [nyc3, sfo3]") || !strings.Contains(out, "* recording_retention.local: 60d") ||
		!strings.Contains(out, "  recording_retention.archive: 1y") {
		t.Errorf("templates show = %q", out)
	}
	ok(t, "templates", "show", "go-dev", "--json")
	fail(t, "templates", "show", "nothing")

	write("provider: docker\nimage: tidepool-go\nidle_timeout: 3h\nrecording: output_input\n")
	if out := ok(t, "templates", "publish", "go-dev", "--spec-file", spec, "--apply-policy"); !strings.Contains(out, "Published go-dev v2") ||
		!strings.Contains(out, "idle_timeout") || !strings.Contains(out, "regions") {
		t.Errorf("templates publish = %q", out)
	}
	if out := ok(t, "templates", "publish", "go-dev", "--spec-file", spec); !strings.Contains(out, "Nothing to publish") {
		t.Errorf("publishing the same spec = %q", out)
	}
	ok(t, "templates", "publish", "go-dev", "--spec-file", spec, "--json")
	fail(t, "templates", "publish", "go-dev")
	fail(t, "templates", "publish", "go-dev", "--spec-file", filepath.Join(dir, "missing.yml"))
	fail(t, "templates", "publish", "nothing", "--spec-file", spec)
	if out := fail(t, "templates", "publish", "go", "--spec-file", spec); !strings.Contains(out, "configuration file") {
		t.Errorf("publishing a declared template = %q", out)
	}
	if out := ok(t, "templates", "versions", "go-dev"); !strings.Contains(out, "v2") || !strings.Contains(out, "ada") || !strings.Contains(out, "true") {
		t.Errorf("templates versions = %q", out)
	}
	ok(t, "templates", "versions", "go-dev", "--json")
	fail(t, "templates", "versions", "nothing")
	if out := ok(t, "templates", "show", "go-dev", "--version", "1"); !strings.Contains(out, "Version:      1") || !strings.Contains(out, "* idle_timeout: 2h") {
		t.Errorf("templates show --version = %q", out)
	}
	ok(t, "templates", "show", "go-dev", "--version", "1", "--json")
	fail(t, "templates", "show", "go-dev", "--version", "9")
	fail(t, "templates", "show", "nothing", "--version", "1")

	// A permission set names templates by name; it keeps the template
	// through a rename.
	doc := filepath.Join(dir, "builders.yml")
	if err := os.WriteFile(doc, []byte("templates: [go-dev, go]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ok(t, "permission-sets", "create", "builders", "--permissions-file", doc)
	ok(t, "permission-sets", "grant", "builders", "--user", veraID)
	if out := ok(t, "templates", "edit", "go-dev", "--name", "golang"); !strings.Contains(out, "Renamed template go-dev to golang") {
		t.Errorf("templates edit = %q", out)
	}
	ok(t, "templates", "edit", "golang", "--name", "golang", "--json")
	fail(t, "templates", "edit", "golang")
	fail(t, "templates", "edit", "nothing", "--name", "x")
	if out := ok(t, "permission-sets", "show", "builders"); !strings.Contains(out, "golang") {
		t.Errorf("permission-sets show = %q", out)
	}

	// vera sees the templates her sets allow, not the admins' list.
	if out := ok(t, "templates", "list", "--token-file", veraFile); !strings.Contains(out, "golang") || !strings.Contains(out, "config:go") ||
		strings.Contains(out, "empty") {
		t.Errorf("vera's templates = %q", out)
	}
	// A developer sees a template's summary: no script, publisher or
	// problems.
	if out := ok(t, "templates", "show", "golang", "--token-file", veraFile); !strings.Contains(out, "golang") ||
		!strings.Contains(out, "idle_timeout: 3h") || strings.Contains(out, "setup_script") || strings.Contains(out, "Published") ||
		strings.Contains(out, "Problems") {
		t.Errorf("vera's templates show = %q", out)
	}
	if out := ok(t, "templates", "show", "config:go", "--json", "--token-file", veraFile); !strings.Contains(out, `"config:go"`) ||
		strings.Contains(out, "setup_script") {
		t.Errorf("vera's templates show --json = %q", out)
	}
	if out := ok(t, "templates", "list", "--json", "--token-file", veraFile); strings.Contains(out, "setup_script") {
		t.Errorf("vera's templates list --json = %q", out)
	}
	fail(t, "templates", "show", "empty", "--token-file", veraFile)
	fail(t, "templates", "list", "--all", "--token-file", veraFile)
	fail(t, "templates", "delete", "golang", "--token-file", veraFile)

	if out := fail(t, "templates", "delete", "go"); !strings.Contains(out, "configuration file") {
		t.Errorf("deleting a declared template = %q", out)
	}
	ok(t, "templates", "delete", "golang")
	ok(t, "templates", "delete", "empty")
	fail(t, "templates", "delete", "golang")
	if out := ok(t, "permission-sets", "show", "builders", "--json"); !strings.Contains(out, `"config:go"`) {
		t.Errorf("a set after its template is deleted = %q", out)
	}
	ok(t, "permission-sets", "delete", "builders")
}

func TestTemplateStatus(t *testing.T) {
	t.Parallel()
	hidden := true
	for want, tpl := range map[string]gen.Template{
		"hidden by config": {HiddenByConfig: &hidden},
		"2 problem(s)":     {Problems: []string{"a", "b"}},
		"usable (config)":  {Source: gen.TemplateSourceConfig},
		"usable":           {Source: gen.TemplateSourceDatabase},
	} {
		if got := templateStatus(tpl); got != want {
			t.Errorf("templateStatus = %q, want %q", got, want)
		}
	}
	if got := templateRefsText(nil); got != "none" {
		t.Errorf("no refs = %q", got)
	}
	id, name := "T1", "go"
	refs := []gen.TemplateRef{{Name: &name}, {Id: &id}, {Id: &id, Name: &name}}
	if got := templateRefsText(&refs); got != "go (no such template), T1 (deleted), go (T1)" {
		t.Errorf("refs = %q", got)
	}
}

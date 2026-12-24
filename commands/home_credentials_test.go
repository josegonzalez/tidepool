package commands

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/homecreds"
)

// testHomeCredentialsCLI runs the home-credentials commands against
// TestCLI's server as its admin token, and as vera's read token
// (veraFile), which may not.
func testHomeCredentialsCLI(t *testing.T, veraFile string) {
	t.Helper()
	dir := t.TempDir()
	keytab := filepath.Join(dir, "vera.keytab")
	if err := os.WriteFile(keytab, []byte{5, 2, 0, 1, 0xff}, 0o600); err != nil {
		t.Fatal(err)
	}
	if out := ok(t, "home-credentials", "list", "vera"); !strings.Contains(out, "NAME") || strings.Contains(out, "keytab") {
		t.Errorf("list before = %q", out)
	}
	if out := ok(t, "home-credentials", "set", "vera", "keytab", "--file", keytab); !strings.Contains(out, "Set vera's home credential keytab") {
		t.Errorf("set = %q", out)
	}
	if out := ok(t, "home-credentials", "list", "vera"); !strings.Contains(out, "keytab") || !strings.Contains(out, "set 20") ||
		!strings.Contains(out, "by ada") {
		t.Errorf("list = %q", out)
	}
	if out := ok(t, "home-credentials", "list", "vera", "--json"); !strings.Contains(out, `"set": true`) || strings.Contains(out, "BQIA") {
		t.Errorf("list --json = %q", out)
	}
	if out := fail(t, "home-credentials", "set", "vera", "keytab"); !strings.Contains(out, "no value given") {
		t.Errorf("no file = %q", out)
	}
	if out := fail(t, "home-credentials", "set", "vera", "keytab", "--file", filepath.Join(dir, "missing")); !strings.Contains(out, "can't read the value") {
		t.Errorf("missing file = %q", out)
	}
	empty := filepath.Join(dir, "empty")
	big := filepath.Join(dir, "big")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(big, make([]byte, homecreds.MaxValue+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if out := fail(t, "home-credentials", "set", "vera", "keytab", "--file", empty); !strings.Contains(out, "the value is empty") {
		t.Errorf("empty = %q", out)
	}
	if out := fail(t, "home-credentials", "set", "vera", "keytab", "--file", big); !strings.Contains(out, "is over") {
		t.Errorf("big = %q", out)
	}
	if out := fail(t, "home-credentials", "set", "vera", "Key-Tab", "--file", keytab); !strings.Contains(out, "name must be") {
		t.Errorf("bad name = %q", out)
	}
	fail(t, "home-credentials", "set", "nobody", "keytab", "--file", keytab)
	fail(t, "home-credentials", "list", "nobody")
	fail(t, "home-credentials", "remove", "nobody", "keytab")
	fail(t, "home-credentials", "list", "vera", "--token-file", veraFile)
	if out := ok(t, "home-credentials", "remove", "vera", "keytab"); !strings.Contains(out, "Removed vera's home credential keytab") {
		t.Errorf("remove = %q", out)
	}
	fail(t, "home-credentials", "remove", "vera", "keytab")
}

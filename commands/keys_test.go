package commands

import (
	"strings"
	"testing"
)

// testKeysCLI runs the keys commands against TestCLI's server, as its
// admin token and as vera's read token (veraFile).
func testKeysCLI(t *testing.T, veraFile string) {
	t.Helper()
	if out := ok(t, "keys", "list"); !strings.Contains(out, "ssh-ca") || !strings.Contains(out, "tls-ca") ||
		!strings.Contains(out, "oidc") || !strings.Contains(out, "active") {
		t.Errorf("keys list = %q", out)
	}
	if out := ok(t, "keys", "rotate", "tls-ca"); !strings.Contains(out, "Rotating tls-ca: generation 2") ||
		!strings.Contains(out, "is next; active at ") {
		t.Errorf("keys rotate = %q", out)
	}
	if out := ok(t, "keys", "list"); !strings.Contains(out, "next") || !strings.Contains(out, "active at ") {
		t.Errorf("keys list during a rotation = %q", out)
	}
	fail(t, "keys", "rotate", "tls-ca")
	fail(t, "keys", "rotate", "tls-ca", "--immediate")
	if out := ok(t, "keys", "rotate", "tls-ca", "--cancel"); !strings.Contains(out, "Cancelled the rotation of tls-ca") {
		t.Errorf("keys rotate --cancel = %q", out)
	}
	fail(t, "keys", "rotate", "tls-ca", "--cancel")
	if out := ok(t, "keys", "rotate", "ssh-ca", "--immediate", "--json"); !strings.Contains(out, `"state": "active"`) {
		t.Errorf("keys rotate --immediate --json = %q", out)
	}
	if out := ok(t, "keys", "list", "--json"); !strings.Contains(out, `"state": "retired"`) || !strings.Contains(out, `"retired_at"`) {
		t.Errorf("keys list --json = %q", out)
	}
	ok(t, "keys", "rotate", "ssh-ca", "--json")
	if out := ok(t, "keys", "list"); !strings.Contains(out, "active at ") {
		t.Errorf("keys list = %q", out)
	}
	ok(t, "keys", "rotate", "ssh-ca", "--cancel", "--json")
	fail(t, "keys", "rotate", "gateway")
	fail(t, "keys", "rotate", "ssh-ca", "--immediate", "--cancel")
	fail(t, "keys", "list", "--token-file", veraFile)
}

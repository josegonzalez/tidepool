package commands

import (
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/clock"
)

// testKeysCLI runs the keys commands against TestCLI's server, whose
// clock is clk, as its admin token and as vera's read token (veraFile).
func testKeysCLI(t *testing.T, clk *clock.Fake, veraFile string) {
	t.Helper()
	if out := ok(t, "keys", "list"); !strings.Contains(out, "ssh-ca") || !strings.Contains(out, "tls-ca") ||
		!strings.Contains(out, "oidc") || !strings.Contains(out, "active") {
		t.Errorf("keys list = %q", out)
	}
	if out := ok(t, "keys", "rotate", "tls-ca"); !strings.Contains(out, "Rotating tls-ca: generation 2") ||
		!strings.Contains(out, "is next; activate from ") {
		t.Errorf("keys rotate = %q", out)
	}
	if out := ok(t, "keys", "list"); !strings.Contains(out, "next") || !strings.Contains(out, "activate from ") {
		t.Errorf("keys list during a rotation = %q", out)
	}
	fail(t, "keys", "rotate", "tls-ca")
	fail(t, "keys", "rotate", "tls-ca", "--immediate")
	// The steps are refused until their periods pass.
	fail(t, "keys", "activate", "tls-ca")
	fail(t, "keys", "retire-old", "tls-ca")
	clk.Advance(time.Hour)
	if out := ok(t, "keys", "activate", "tls-ca"); !strings.Contains(out, "tls-ca generation 2") || !strings.Contains(out, "signs now") {
		t.Errorf("keys activate = %q", out)
	}
	if out := ok(t, "keys", "list"); !strings.Contains(out, "retiring") || !strings.Contains(out, "retire from ") {
		t.Errorf("keys list after activation = %q", out)
	}
	fail(t, "keys", "retire-old", "tls-ca")
	clk.Advance(24*time.Hour + 5*time.Minute)
	if out := ok(t, "keys", "retire-old", "tls-ca"); !strings.Contains(out, "tls-ca generation 1") || !strings.Contains(out, "retired") {
		t.Errorf("keys retire = %q", out)
	}

	// Cancel, and the JSON output.
	ok(t, "keys", "rotate", "oidc")
	if out := ok(t, "keys", "rotate", "oidc", "--cancel"); !strings.Contains(out, "Cancelled the rotation of oidc") {
		t.Errorf("keys rotate --cancel = %q", out)
	}
	fail(t, "keys", "rotate", "oidc", "--cancel")
	if out := ok(t, "keys", "rotate", "ssh-ca", "--immediate", "--json"); !strings.Contains(out, `"state": "active"`) {
		t.Errorf("keys rotate --immediate --json = %q", out)
	}
	if out := ok(t, "keys", "list", "--json"); !strings.Contains(out, `"state": "retired"`) || !strings.Contains(out, `"retired_at"`) {
		t.Errorf("keys list --json = %q", out)
	}
	ok(t, "keys", "rotate", "ssh-ca", "--json")
	clk.Advance(time.Hour)
	if out := ok(t, "keys", "activate", "ssh-ca", "--json"); !strings.Contains(out, `"state": "active"`) {
		t.Errorf("keys activate --json = %q", out)
	}
	clk.Advance(time.Hour + time.Minute)
	if out := ok(t, "keys", "retire-old", "ssh-ca", "--json"); !strings.Contains(out, `"state": "retired"`) {
		t.Errorf("keys retire --json = %q", out)
	}
	ok(t, "keys", "rotate", "ssh-ca", "--json")
	ok(t, "keys", "rotate", "ssh-ca", "--cancel", "--json")
	fail(t, "keys", "rotate", "gateway")
	fail(t, "keys", "activate", "gateway")
	fail(t, "keys", "rotate", "ssh-ca", "--immediate", "--cancel")
	fail(t, "keys", "list", "--token-file", veraFile)
}

package commands

import (
	"strings"
	"testing"
	"time"
)

// TestQuotasCLI runs the quotas commands, and the quota refusals and
// warnings of create and start, against the servers API. It sets the
// environment and swaps stdout, so it isn't parallel.
func TestQuotasCLI(t *testing.T) {
	s := newServersAPI(t)
	s.Fake.SetHourlyCents(40)
	s.useToken(t, "bob")
	ok(t, "create", "one", "--no-wait")
	// The next request runs the create's job; the server bootstraps.
	ok(t, "list")
	s.Clock.Advance(90 * time.Minute)

	out := ok(t, "quotas", "show")
	for _, want := range []string{"concurrent servers", "unlimited", "server hours / month", "1.5", "est. cost / month ($)", "0.60",
		"job hours / month", "default", "USED (2026-12)"} {
		if !strings.Contains(out, want) {
			t.Errorf("quotas show lacks %q: %q", want, out)
		}
	}
	if out := ok(t, "quotas", "show", "--json"); !strings.Contains(out, `"cost_known": true`) {
		t.Errorf("quotas show --json = %q", out)
	}
	if out := fail(t, "quotas", "list"); !strings.Contains(out, "admin") {
		t.Errorf("quotas list as bob = %q", out)
	}

	s.useToken(t, "ada")
	if out := ok(t, "quotas", "set", "user", "bob", "concurrent_vms", "1", "--action", "warn"); !strings.Contains(out, "Set concurrent_vms for user bob to 1 (warn)") {
		t.Errorf("quotas set = %q", out)
	}
	if out := ok(t, "quotas", "set", "user", "bob", "vm_hours", "unlimited", "--json"); !strings.Contains(out, `"unlimited": true`) {
		t.Errorf("quotas set --json = %q", out)
	}
	if out := ok(t, "quotas", "set", "user", "bob", "job_hours", "unlimited"); !strings.Contains(out, "to unlimited") || strings.Contains(out, "(") {
		t.Errorf("quotas set unlimited = %q", out)
	}
	fail(t, "quotas", "set", "team", "bob", "cost", "1", "--action", "warn")
	if out := fail(t, "quotas", "set", "user", "bob", "cost", "1"); !strings.Contains(out, "action") {
		t.Errorf("a set without an action = %q", out)
	}
	if out := ok(t, "quotas", "list"); !strings.Contains(out, "bob") || !strings.Contains(out, "1 / 1") || !strings.Contains(out, "0.60") {
		t.Errorf("quotas list = %q", out)
	}
	if out := ok(t, "quotas", "list", "--json"); !strings.Contains(out, `"username": "bob"`) {
		t.Errorf("quotas list --json = %q", out)
	}
	out = ok(t, "quotas", "settings")
	for _, want := range []string{"default", "500G", "user", "bob", "concurrent_vms", "warn"} {
		if !strings.Contains(out, want) {
			t.Errorf("quotas settings lacks %q: %q", want, out)
		}
	}
	if out := ok(t, "quotas", "settings", "--json"); !strings.Contains(out, `"overrides"`) || !strings.Contains(out, `"warn_at": 80`) {
		t.Errorf("quotas settings --json = %q", out)
	}

	// Warnings show on create and start, and a block refuses with a hint.
	s.useToken(t, "bob")
	r := runCLI(t, "create", "two", "--no-wait")
	if r.code != 0 || !strings.Contains(r.stderr+r.stdout, "Quota warning: you are past your quota of 1 concurrent servers.") {
		t.Errorf("a create past a warn quota = %d %q %q", r.code, r.stdout, r.stderr)
	}
	ok(t, "stop", "two")
	r = runCLI(t, "start", "two")
	if r.code != 0 || !strings.Contains(r.stderr+r.stdout, "Quota warning:") {
		t.Errorf("a start past a warn quota = %d %q %q", r.code, r.stdout, r.stderr)
	}
	s.useToken(t, "ada")
	ok(t, "quotas", "set", "user", "bob", "concurrent_vms", "2", "--action", "block")
	s.useToken(t, "bob")
	out = fail(t, "create", "three", "--no-wait")
	if !strings.Contains(out, "you have 2 of your 2 concurrent servers running or starting") || !strings.Contains(out, "tidepool quotas show") {
		t.Errorf("a create past a block quota = %q", out)
	}

	s.useToken(t, "ada")
	if out := ok(t, "quotas", "clear", "user", "bob", "concurrent_vms"); !strings.Contains(out, "Removed the concurrent_vms setting of user bob") {
		t.Errorf("quotas clear = %q", out)
	}
	fail(t, "quotas", "clear", "user", "bob", "concurrent_vms")
	fail(t, "quotas", "clear", "team", "bob", "concurrent_vms")
}

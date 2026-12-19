package commands

import (
	"strings"
	"testing"
)

// TestPauseCLI runs pause, resume, extend and create --pause against the
// servers API. It sets the environment and swaps stdout, so it isn't
// parallel.
func TestPauseCLI(t *testing.T) {
	s := newServersAPI(t)
	s.useToken(t, "bob")
	ok(t, "create", "calm-heron", "--template", "go-dev", "--no-wait")
	var id string
	if err := s.Store.DB().QueryRow(`SELECT id FROM vms WHERE name = 'calm-heron'`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	_ = s.Drain()
	if err := s.Bootstrap(id); err != nil {
		t.Fatal(err)
	}

	if out := ok(t, "pause", "calm-heron", "--for", "2h"); !strings.Contains(out, "Paused server calm-heron until ") ||
		strings.Contains(out, "override") {
		t.Errorf("pause = %q", out)
	}
	out := ok(t, "info", "calm-heron")
	for _, want := range []string{"Idle:         ", " then stop", "Lifetime:     ", " then terminate", "Paused until: ", " by bob"} {
		if !strings.Contains(out, want) {
			t.Errorf("info lacks %q: %q", want, out)
		}
	}
	if out := ok(t, "pause", "calm-heron", "--until", "2026-12-17T13:00:00Z", "--json"); !strings.Contains(out, `"expires_at": "2026-12-17T13:00:00Z"`) {
		t.Errorf("pause --until = %q", out)
	}
	if out := fail(t, "pause", "calm-heron", "--for", "2d"); !strings.Contains(out, "longest pause of 1d") {
		t.Errorf("a pause past the longest = %q", out)
	}
	if out := fail(t, "pause", "calm-heron", "--for", "1h", "--until", "2026-12-17T13:00:00Z"); !strings.Contains(out, "not both") {
		t.Errorf("both = %q", out)
	}
	if out := fail(t, "pause", "calm-heron", "--until", "tomorrow"); !strings.Contains(out, "RFC 3339") {
		t.Errorf("a bad --until = %q", out)
	}
	if out := fail(t, "pause", "nobody"); !strings.Contains(out, `no server "nobody"`) {
		t.Errorf("pause nobody = %q", out)
	}
	if out := ok(t, "resume", "calm-heron"); !strings.Contains(out, "Resumed the timers of server calm-heron") {
		t.Errorf("resume = %q", out)
	}
	if out := fail(t, "resume", "calm-heron"); !strings.Contains(out, "isn't paused") {
		t.Errorf("resuming twice = %q", out)
	}
	if out := fail(t, "resume", "nobody"); !strings.Contains(out, `no server "nobody"`) {
		t.Errorf("resume nobody = %q", out)
	}
	if out := fail(t, "extend", "nobody", "1h"); !strings.Contains(out, `no server "nobody"`) {
		t.Errorf("extend nobody = %q", out)
	}
	ok(t, "pause", "calm-heron")
	if out := ok(t, "resume", "calm-heron", "--json"); !strings.Contains(out, `"name": "calm-heron"`) {
		t.Errorf("resume --json = %q", out)
	}

	if out := ok(t, "extend", "calm-heron", "3h"); !strings.Contains(out, "Extended server calm-heron's lifetime by 3h, to end at ") {
		t.Errorf("extend = %q", out)
	}
	if out := ok(t, "info", "calm-heron"); !strings.Contains(out, "(extended by 3h)") {
		t.Errorf("info after extend = %q", out)
	}
	if out := fail(t, "extend", "calm-heron", "22h"); !strings.Contains(out, "extend.max_total") {
		t.Errorf("extending past the total = %q", out)
	}
	if out := ok(t, "extend", "calm-heron", "1h", "--json"); !strings.Contains(out, `"override": false`) {
		t.Errorf("extend --json = %q", out)
	}

	// An admin's override says so.
	s.useToken(t, "ada")
	if out := ok(t, "pause", id, "--for", "2d"); !strings.Contains(out, "(admin override of the template's pause.max=1d)") {
		t.Errorf("admin pause = %q", out)
	}
	if out := ok(t, "info", id); !strings.Contains(out, "(admin override)") {
		t.Errorf("info of an override = %q", out)
	}
	if out := ok(t, "extend", id, "1d"); !strings.Contains(out, "admin override of the template's extend.max_total=1d") {
		t.Errorf("admin extend = %q", out)
	}

	s.useToken(t, "bob")
	if out := ok(t, "create", "--pause", "4h", "--no-wait", "--json"); !strings.Contains(out, `"pause"`) {
		t.Errorf("create --pause = %q", out)
	}
}

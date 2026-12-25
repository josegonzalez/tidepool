package commands

import (
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/permissions"
)

// TestSharingCLI runs sharing add, remove and list, and the commands
// that name a shared server, against the servers API. It sets the
// environment and swaps stdout, so it isn't parallel.
func TestSharingCLI(t *testing.T) {
	s := newServersAPIWith(t, nil, true)
	for name, p := range map[string]permissions.Permissions{
		"pairing": {Server: []string{permissions.ServerConnect, permissions.ServerStop}},
		"seeing":  {},
		"owners":  {Grantable: []string{"pairing"}},
	} {
		ps, err := s.auth.CreatePermissionSet(s.Ctx, auth.PermissionSetInput{Name: &name, Permissions: &p})
		if err != nil {
			t.Fatal(err)
		}
		if name == "owners" {
			if err := s.auth.SetAssigned(s.Ctx, auth.SubjectUser, "u2", ps.ID, true); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := s.auth.CreateGroup(s.Ctx, auth.GroupInput{Name: new("team")}); err != nil {
		t.Fatal(err)
	}
	s.useToken(t, "bob")
	ok(t, "create", "brave-otter", "--template", "go-dev", "--no-wait")
	var id string
	if err := s.Store.DB().QueryRow(`SELECT id FROM vms WHERE name = 'brave-otter'`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	_ = s.Drain()
	if err := s.Bootstrap(id); err != nil {
		t.Fatal(err)
	}

	// What the commands refuse before asking the server.
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"sharing", "add", "brave-otter", "--set", "pairing"}, "give --user or --group"},
		{[]string{"sharing", "add", "brave-otter", "--user", "gus", "--group", "team", "--set", "pairing"}, "give --user or --group"},
		{[]string{"sharing", "add", "brave-otter", "--user", "gus"}, "give the permission set with --set"},
		{[]string{"sharing", "add", "nobody", "--user", "gus", "--set", "pairing"}, `no server "nobody"`},
		{[]string{"sharing", "remove", "brave-otter"}, "give --user or --group"},
		{[]string{"sharing", "remove", "nobody", "--user", "gus"}, `no server "nobody"`},
		{[]string{"sharing", "list", "nobody"}, `no server "nobody"`},
		// And what the server refuses.
		{[]string{"sharing", "add", "brave-otter", "--user", "gus", "--set", "seeing"}, "grantable"},
		{[]string{"sharing", "add", "brave-otter", "--user", "nobody", "--set", "pairing"}, "No such user"},
		{[]string{"sharing", "remove", "brave-otter", "--user", "gus"}, "No such user"},
	} {
		if out := fail(t, c.args...); !strings.Contains(out, c.want) {
			t.Errorf("%v = %q, want %q", c.args, out, c.want)
		}
	}

	if out := ok(t, "sharing", "add", "brave-otter", "--user", "gus", "--set", "pairing"); !strings.Contains(out,
		"Shared server brave-otter with user gus as pairing: connect, stop") {
		t.Errorf("sharing add = %q", out)
	}
	if out := ok(t, "sharing", "add", id, "--group", "team", "--set", "pairing", "--json"); !strings.Contains(out, `"kind": "group"`) ||
		!strings.Contains(out, `"permission_set": "pairing"`) {
		t.Errorf("sharing add --json = %q", out)
	}
	out := ok(t, "sharing", "list", "brave-otter")
	for _, want := range []string{"PERMISSION SET", "user", "gus", "group", "team", "pairing", "connect, stop", "bob"} {
		if !strings.Contains(out, want) {
			t.Errorf("sharing list lacks %q: %q", want, out)
		}
	}
	if out := ok(t, "sharing", "list", "brave-otter", "--json"); strings.Count(out, `"permission_set": "pairing"`) != 2 {
		t.Errorf("sharing list --json = %q", out)
	}
	// The owner's info lists the grants.
	if out := ok(t, "info", "brave-otter"); !strings.Contains(out, "Shared with:  user gus: pairing (connect, stop), by bob") ||
		!strings.Contains(out, "Shared with:  group team: pairing") || strings.Contains(out, "Shared with you") {
		t.Errorf("the owner's info = %q", out)
	}
	if out := ok(t, "list"); strings.Contains(out, "(shared with you)") {
		t.Errorf("the owner's list = %q", out)
	}

	// The guest sees it, marked, and names it alone or with its owner.
	s.useToken(t, "gus")
	if out := ok(t, "list"); !strings.Contains(out, "brave-otter") || !strings.Contains(out, "(shared with you)") {
		t.Errorf("the guest's list = %q", out)
	}
	for _, name := range []string{"brave-otter", "bob+brave-otter", id} {
		if out := ok(t, "info", name); !strings.Contains(out, "Shared with you: connect, stop") || strings.Contains(out, "Shared with:") {
			t.Errorf("the guest's info %s = %q", name, out)
		}
	}
	if out := fail(t, "info", "ada+brave-otter"); !strings.Contains(out, `no server "ada+brave-otter"`) {
		t.Errorf("another owner's name = %q", out)
	}
	// A server of their own with the name comes first; the shared one
	// keeps its owner's name.
	ok(t, "create", "brave-otter", "--template", "go-dev", "--no-wait")
	if out := ok(t, "info", "brave-otter"); !strings.Contains(out, "Owner:        gus") {
		t.Errorf("the guest's own server = %q", out)
	}
	if out := ok(t, "info", "bob+brave-otter"); !strings.Contains(out, "Owner:        bob") {
		t.Errorf("the shared server by its owner = %q", out)
	}
	// What their grant holds they may do, and no more.
	if out := ok(t, "stop", "bob+brave-otter"); !strings.Contains(out, "brave-otter") {
		t.Errorf("a guest's stop = %q", out)
	}
	if out := fail(t, "terminate", "bob+brave-otter"); !strings.Contains(out, "shared with you") {
		t.Errorf("a guest's terminate = %q", out)
	}
	if out := fail(t, "sharing", "list", "bob+brave-otter"); !strings.Contains(out, "shared with you") {
		t.Errorf("a guest's sharing list = %q", out)
	}
	// Leaving takes the grant made to them.
	if out := ok(t, "sharing", "remove", "bob+brave-otter", "--user", "gus"); !strings.Contains(out,
		"Stopped sharing server brave-otter with user gus") {
		t.Errorf("leaving = %q", out)
	}

	// Two servers of the name shared with one user need their owner.
	s.useToken(t, "ada")
	ok(t, "create", "calm-heron", "--template", "go-dev", "--no-wait")
	ok(t, "sharing", "add", "calm-heron", "--user", "gus", "--set", "seeing")
	s.useToken(t, "bob")
	ok(t, "create", "calm-heron", "--template", "go-dev", "--no-wait")
	if out := ok(t, "sharing", "remove", "brave-otter", "--group", "team", "--json"); !strings.Contains(out, `"kind": "group"`) {
		t.Errorf("sharing remove --json = %q", out)
	}
	s.useToken(t, "ada")
	ok(t, "sharing", "add", "bob+calm-heron", "--user", "gus", "--set", "seeing")
	s.useToken(t, "gus")
	if out := fail(t, "info", "calm-heron"); !strings.Contains(out, `more than one server is named "calm-heron"`) ||
		!strings.Contains(out, "<owner>+<name>") {
		t.Errorf("an ambiguous name = %q", out)
	}
	if out := ok(t, "info", "ada+calm-heron"); !strings.Contains(out, "Owner:        ada") || !strings.Contains(out, "Shared with you: -") {
		t.Errorf("by its owner = %q", out)
	}
}

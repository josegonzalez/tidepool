package commands

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/josegonzalez/cli-skeleton/command"
	"github.com/mitchellh/cli"
	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/hostkeys"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

func hostKey(t *testing.T) (string, ssh.PublicKey) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, _ := ssh.NewPublicKey(pub)
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))), k
}

// TestHostKeysCLI: the owner lists a server's host keys, and an admin
// accepts or dismisses one it presented (§7.11.7).
func TestHostKeysCLI(t *testing.T) {
	s := newServersAPI(t)
	s.useToken(t, "bob")
	ok(t, "create", "brave-otter", "--template", "go-dev", "--region", "remote", "--no-wait")
	r := runCLI(t, "info", "brave-otter", "--json")
	id := between(r.stdout, `"id": "`, `"`)
	vm := pki.Identity{Kind: pki.KindVM, ID: id}
	pinned, _ := hostKey(t)
	if err := s.keys.Report(t.Context(), vm, []string{pinned}); err != nil {
		t.Fatal(err)
	}
	_, presented := hostKey(t)
	_, other := hostKey(t)
	_ = s.keys.Check(t.Context(), vm, presented)
	_ = s.keys.Check(t.Context(), vm, other)
	keys, err := s.keys.List(t.Context(), pki.KindVM, id)
	if err != nil || len(keys) != 3 {
		t.Fatalf("keys = %v, %v", keys, err)
	}
	var presentedID, otherID string
	for _, k := range keys {
		switch k.Fingerprint {
		case hostkeys.Fingerprint(presented):
			presentedID = k.ID
		case hostkeys.Fingerprint(other):
			otherID = k.ID
		}
	}

	if out := ok(t, "host-keys", "list", "brave-otter"); !strings.Contains(out, "pinned") || !strings.Contains(out, "changed") ||
		!strings.Contains(out, hostkeys.Fingerprint(presented)) {
		t.Errorf("host-keys list = %q", out)
	}
	if out := ok(t, "host-keys", "list", "brave-otter", "--json"); strings.Count(out, `"fingerprint"`) != 3 {
		t.Errorf("host-keys list --json = %q", out)
	}
	fail(t, "host-keys", "list", "nobody")
	// Deciding is an admin's.
	fail(t, "host-keys", "accept", "brave-otter", presentedID)

	s.useToken(t, "ada")
	if out := ok(t, "host-keys", "accept", "brave-otter", presentedID); !strings.Contains(out, "Pinned ssh-ed25519 host key "+
		hostkeys.Fingerprint(presented)+" of server brave-otter") {
		t.Errorf("host-keys accept = %q", out)
	}
	if out := ok(t, "host-keys", "dismiss", "brave-otter", otherID, "--json"); !strings.Contains(out, `"state": "retired"`) {
		t.Errorf("host-keys dismiss = %q", out)
	}
	fail(t, "host-keys", "dismiss", "brave-otter", otherID)
	fail(t, "host-keys", "accept", "nobody", otherID)
	if err := s.keys.Check(t.Context(), vm, presented); err != nil {
		t.Errorf("the accepted key = %v", err)
	}
}

// TestRegisteredHostKeysCLI: an admin lists, accepts, dismisses and pins
// a registered host's keys.
func TestRegisteredHostKeysCLI(t *testing.T) {
	s := newServersAPI(t)
	if _, err := s.Store.DB().Exec(`INSERT INTO host_profiles (id, name, current_version, created_at, updated_at) VALUES ('p', 'web', 1, ?1, ?1);
		INSERT INTO host_profile_versions (profile_id, version, spec, published_by, published_at) VALUES ('p', 1, '{}', 'u1', ?1)`, vmstest.Start); err != nil {
		t.Fatal(err)
	}
	for _, h := range []struct{ id, mode, address string }{{"h1", "agentless", "10.0.0.5"}, {"h2", "agent", ""}} {
		if _, err := s.Store.DB().Exec(`INSERT INTO hosts (id, name, profile_id, mode, address, state, enrolled_by, enrolled_at, updated_at,
			enrolled_by_admin) VALUES (?, 'db-' || ?, 'p', ?, ?, 'active', ?, ?, ?, 1)`, h.id, h.id, h.mode, h.address, vmstest.Ada,
			vmstest.Start, vmstest.Start); err != nil {
			t.Fatal(err)
		}
	}
	one, two := pki.Identity{Kind: pki.KindHost, ID: "h1"}, pki.Identity{Kind: pki.KindHost, ID: "h2"}
	line, key := hostKey(t)
	_, other := hostKey(t)
	_ = s.keys.Check(t.Context(), one, key)
	_ = s.keys.Check(t.Context(), one, other)
	idOf := func(who pki.Identity, k ssh.PublicKey) string {
		t.Helper()
		ks, err := s.keys.List(t.Context(), pki.KindHost, who.ID)
		if err != nil {
			t.Fatal(err)
		}
		for _, have := range ks {
			if have.Fingerprint == hostkeys.Fingerprint(k) {
				return have.ID
			}
		}
		t.Fatalf("%s doesn't have the key", who)
		return ""
	}
	s.useToken(t, "ada")
	if out := ok(t, "host-keys", "list", "db-h1", "--registered-host"); strings.Count(out, "pending") != 2 {
		t.Errorf("host-keys list = %q", out)
	}
	if out := ok(t, "hosts", "show", "db-h1"); !strings.Contains(out, "waits for an admin (tidepool host-keys list --registered-host db-h1)") {
		t.Errorf("hosts show = %q", out)
	}
	fail(t, "host-keys", "list", "nobody", "--registered-host")
	fp := hostkeys.Fingerprint(key)
	// Without a terminal to ask on, the checked fingerprints are named.
	if out := fail(t, "host-keys", "accept", "db-h1", idOf(one, key), "--registered-host"); !strings.Contains(out, "Accepting this pins for host db-h1:") ||
		!strings.Contains(out, fp) || !strings.Contains(out, "Pass --fingerprint for each of them.") {
		t.Errorf("accepting without a terminal = %q", out)
	}
	fail(t, "host-keys", "accept", "db-h1", idOf(one, key), "--registered-host", "--fingerprint", hostkeys.Fingerprint(other))
	fail(t, "host-keys", "accept", "db-h1", idOf(one, key), "--fingerprint", fp)
	fail(t, "host-keys", "accept", "db-h1", "nope", "--registered-host")
	fail(t, "host-keys", "accept", "nobody", "nope", "--registered-host")
	if out := ok(t, "host-keys", "accept", "db-h1", idOf(one, key), "--registered-host", "--fingerprint", fp); !strings.Contains(out, "of host db-h1") {
		t.Errorf("host-keys accept = %q", out)
	}
	ok(t, "host-keys", "dismiss", "db-h1", idOf(one, other), "--registered-host")

	// The other host's agent reports the same key.
	if err := s.keys.Report(t.Context(), two, []string{line}); err != nil {
		t.Fatal(err)
	}
	id := idOf(two, key)
	out := fail(t, "host-keys", "accept", "db-h2", id, "--registered-host")
	if !strings.Contains(out, "also on host db-h1, enrolled by ada (pinned)") || !strings.Contains(out, "Whoever is root on one of the hosts") {
		t.Errorf("accepting a shared key = %q", out)
	}
	sharing := between(out, "--sharing ", " for")
	fail(t, "host-keys", "accept", "db-h2", id, "--registered-host", "--sharing", sharing)
	if out := fail(t, "host-keys", "accept", "db-h2", id, "--registered-host", "--fingerprint", fp); !strings.Contains(out, "--sharing "+sharing) {
		t.Errorf("accepting it without the code = %q", out)
	}
	// Asked, the user's answer decides.
	accept := func(answer string) (int, string) {
		ui := cli.NewMockUi()
		ui.InputReader = strings.NewReader(answer + "\n")
		meta := command.NewMeta(t.Context(), "tidepool", "dev")
		meta.Ui = ui
		c := &HostKeysAcceptCommand{apiCommand: apiCommand{Meta: *meta}}
		code := c.Run([]string{"db-h2", id, "--registered-host"})
		return code, ui.OutputWriter.String() + ui.ErrorWriter.String()
	}
	if code, out := accept("n"); code == 0 || !strings.Contains(out, "nothing was accepted") {
		t.Errorf("declining = %d, %q", code, out)
	}
	if code, out := accept("y"); code != 0 || !strings.Contains(out, "of host db-h2") {
		t.Errorf("agreeing = %d, %q", code, out)
	}

	// Confirming a host accepts the keys reported since.
	line3, key3 := hostKey(t)
	s.Clock.Advance(hostkeys.ReportInterval)
	if err := s.keys.Report(t.Context(), two, []string{line, line3}); err != nil {
		t.Fatal(err)
	}
	fp3 := hostkeys.Fingerprint(key3)
	fail(t, "hosts", "confirm-gateway-only", "db-h2", "--fingerprint", fp3)
	for _, args := range [][]string{nil, {"--yes"}} {
		out := fail(t, append([]string{"hosts", "confirm-gateway-only", "db-h2"}, args...)...)
		if !strings.Contains(out, "backups, deploys") || !strings.Contains(out, "\n  "+fp3+" ") || !strings.Contains(out, "--yes --fingerprint "+fp3) {
			t.Errorf("confirming %v without the keys = %q", args, out)
		}
	}
	confirm := func(answer string) (int, string) {
		ui := cli.NewMockUi()
		ui.InputReader = strings.NewReader(answer + "\n")
		meta := command.NewMeta(t.Context(), "tidepool", "dev")
		meta.Ui = ui
		c := &HostsConfirmCommand{apiCommand: apiCommand{Meta: *meta}}
		code := c.Run([]string{"db-h2"})
		return code, ui.OutputWriter.String() + ui.ErrorWriter.String()
	}
	if code, out := confirm("n"); code == 0 || !strings.Contains(out, "nothing was confirmed") {
		t.Errorf("declining = %d, %q", code, out)
	}
	if code, out := confirm("y"); code != 0 || !strings.Contains(out, "Confirmed db-h2") {
		t.Errorf("agreeing = %d, %q", code, out)
	}
	if out := ok(t, "hosts", "confirm-gateway-only", "db-h2", "--yes"); strings.Contains(out, "hasn't reported") {
		t.Errorf("confirming again = %q", out)
	}
	fail(t, "hosts", "confirm-gateway-only", "db-h2", "--yes", "--fingerprint", fp3, "--sharing", "x")
	if _, err := s.Store.DB().Exec(`INSERT INTO hosts (id, name, profile_id, mode, state, enrolled_by, enrolled_at, updated_at)
		VALUES ('h4', 'db-h4', 'p', 'agent', 'active', ?, ?, ?)`, vmstest.Ada, vmstest.Start, vmstest.Start); err != nil {
		t.Fatal(err)
	}
	if r := runCLI(t, "hosts", "confirm-gateway-only", "db-h4", "--yes"); r.code != 0 || !strings.Contains(r.stderr, "hasn't reported an SSH host key yet") {
		t.Errorf("confirming a host without a key = %+v", r)
	}

	// Registering or pinning a host with it takes the code too.
	shared := filepath.Join(t.TempDir(), "shared.pub")
	if err := os.WriteFile(shared, []byte(line+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Store.DB().Exec(`INSERT INTO hosts (id, name, profile_id, mode, address, state, enrolled_by, enrolled_at, updated_at,
		enrolled_by_admin) VALUES ('h3', 'db-h3', 'p', 'agentless', '10.0.0.6', 'active', ?, ?, ?, 1)`, vmstest.Ada, vmstest.Start, vmstest.Start); err != nil {
		t.Fatal(err)
	}
	out = fail(t, "host-keys", "pin", "db-h3", "--host-key-file", shared)
	if !strings.Contains(out, "db-h1, db-h2") {
		t.Errorf("pinning a shared key = %q", out)
	}
	ok(t, "host-keys", "pin", "db-h3", "--host-key-file", shared, "--sharing", between(out, "with --sharing ", "."))

	// Who can't decide isn't told who else has it.
	s.useToken(t, "bob")
	fail(t, "host-keys", "accept", "db-h2", id, "--registered-host")
	fail(t, "hosts", "confirm-gateway-only", "db-h2", "--yes")
	s.useToken(t, "ada")

	next, _ := hostKey(t)
	file := filepath.Join(t.TempDir(), "next.pub")
	if err := os.WriteFile(file, []byte(next+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out := ok(t, "host-keys", "pin", "db-h1", "--host-key-file", file); !strings.Contains(out, "Pinned the host key of host db-h1") {
		t.Errorf("host-keys pin = %q", out)
	}
	if out := ok(t, "host-keys", "pin", "db-h1", "--host-key-file", file, "--replace", "--json"); strings.Count(out, `"fingerprint"`) != 1 {
		t.Errorf("host-keys pin --replace --json = %q", out)
	}
	fail(t, "host-keys", "pin", "db-h1")
	fail(t, "host-keys", "pin", "db-h1", "--host-key-file", file+".gone")
	fail(t, "host-keys", "pin", "nobody", "--host-key-file", file)
	fail(t, "host-keys", "pin", "db-h2", "--host-key-file", file)
}

func TestKnownText(t *testing.T) {
	t.Parallel()
	for want, k := range map[string]gen.KnownHostKey{
		"server one, owned by bob (pinned)":                {Kind: gen.KnownHostKeyKindVm, Name: "one", By: "bob", State: "pinned"},
		"deregistered host db, enrolled by vera (retired)": {Kind: gen.KnownHostKeyKindHost, Name: "db", By: "vera", State: "retired", Deregistered: true},
	} {
		if got := knownText(k); got != want {
			t.Errorf("knownText = %q, want %q", got, want)
		}
	}
}

func TestHostKeyText(t *testing.T) {
	t.Parallel()
	pinned, changed, pending := gen.HostHostKeyStatePinned, gen.HostHostKeyStateChanged, gen.HostHostKeyStatePending
	for want, h := range map[string]gen.Host{
		"pinned": {HostKeyState: &pinned},
		"pinned, and another one waits for an admin":                             {HostKeyState: &changed},
		"waits for an admin (tidepool host-keys list --registered-host db)":      {Name: "db", HostKeyState: &pending},
		"not reported by its agent yet":                                          {Mode: gen.HostModeAgent},
		"not known; the first connection shows it, and an admin then accepts it": {Mode: gen.HostModeAgentless},
	} {
		if got := hostKeyText(h); got != want {
			t.Errorf("hostKeyText = %q, want %q", got, want)
		}
	}
}

// between is the text of s after the first before and up to after.
func between(s, before, after string) string {
	_, rest, _ := strings.Cut(s, before)
	out, _, _ := strings.Cut(rest, after)
	return out
}

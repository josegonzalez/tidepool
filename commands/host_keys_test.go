package commands

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/hostkeys"
	"github.com/josegonzalez/tidepool/internal/pki"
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

// between is the text of s after the first before and up to after.
func between(s, before, after string) string {
	_, rest, _ := strings.Cut(s, before)
	out, _, _ := strings.Cut(rest, after)
	return out
}

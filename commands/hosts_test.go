package commands

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// testHostsCLI runs the hosts commands as TestCLI's admin token, and as
// vera with a vm_control token (veraFile) and an enroll_hosts permission
// set for the web profile.
func testHostsCLI(t *testing.T, veraFile string) {
	t.Helper()
	dir := t.TempDir()
	ok(t, "host-profiles", "create", "web")
	ok(t, "host-profiles", "create", "storage")
	doc := filepath.Join(dir, "enrollers.yml")
	if err := os.WriteFile(doc, []byte("enroll_hosts:\n  - profiles: [web]\n    labels: {env: \"*\"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ok(t, "permission-sets", "create", "web-enrollers", "--permissions-file", doc)
	ok(t, "permission-sets", "grant", "web-enrollers", "--user", "vera")
	// The set names the profile by id, so a rename keeps it.
	ok(t, "host-profiles", "edit", "web", "--name", "web-servers")
	if out := ok(t, "permission-sets", "show", "web-enrollers", "--json"); !strings.Contains(out, `"web-servers"`) {
		t.Errorf("the set after the rename = %q", out)
	}

	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	k, _ := ssh.NewPublicKey(pub)
	keyFile := filepath.Join(dir, "nas.pub")
	if err := os.WriteFile(keyFile, ssh.MarshalAuthorizedKey(k), 0o600); err != nil {
		t.Fatal(err)
	}
	if out := ok(t, "hosts", "add", "nas", "--address", "10.0.0.5", "--profile", "web-servers", "--label", "env=prod",
		"--host-key-file", keyFile); !strings.Contains(out, "Registered nas") || !strings.Contains(out, "SHA256:") {
		t.Errorf("hosts add = %q", out)
	} else if !strings.Contains(out, "It refuses every login") || !strings.Contains(out, "\n  AuthorizedPrincipalsCommandUser nobody") {
		t.Errorf("hosts add without the lines: %q", out)
	}
	if out := ok(t, "hosts", "edit", "nas", "--certificate-names", "login"); !strings.Contains(out, "Warning: also good for other hosts") {
		t.Errorf("hosts edit = %q", out)
	}
	if out := ok(t, "hosts", "show", "nas"); !strings.Contains(out, "Warning: also good for other hosts") || !strings.Contains(out, "--certificate-names host") ||
		!strings.Contains(out, "  AuthorizedPrincipalsCommand /bin/echo tidepool:host:") {
		t.Errorf("hosts show = %q", out)
	}
	if out := ok(t, "hosts", "add", "tmp", "--address", "10.0.0.7", "--profile", "storage", "--certificate-names", "login"); !strings.Contains(out, "Warning: also good for other hosts") ||
		!strings.Contains(out, "  AuthorizedPrincipalsCommandUser nobody") {
		t.Errorf("hosts add with login = %q", out)
	}
	fail(t, "hosts", "add", "tmp2", "--address", "10.0.0.7", "--profile", "storage", "--certificate-names", "x")
	ok(t, "hosts", "add", "vault", "--address", "10.0.0.6", "--port", "2222", "--profile", "storage", "--json")
	fail(t, "hosts", "add", "x", "--address", "a.b")
	fail(t, "hosts", "add", "x", "--address", "a.b", "--profile", "storage", "--label", "nokey")
	fail(t, "hosts", "add", "x", "--address", "a.b", "--profile", "storage", "--host-key-file", filepath.Join(dir, "missing"))
	fail(t, "hosts", "add", "nas", "--address", "a.b", "--profile", "storage")

	if out := ok(t, "hosts", "list"); !strings.Contains(out, "agentless 10.0.0.5:22") || !strings.Contains(out, "env=prod") ||
		!strings.Contains(out, "vault") || !strings.Contains(out, "HEALTH") {
		t.Errorf("hosts list = %q", out)
	}
	ok(t, "hosts", "list", "--json")
	if out := ok(t, "hosts", "list", "--token-file", veraFile); !strings.Contains(out, "nas") || strings.Contains(out, "vault") {
		t.Errorf("vera's hosts = %q", out)
	}
	if out := ok(t, "hosts", "show", "NAS"); !strings.Contains(out, "web-servers") || !strings.Contains(out, "Labels:       env=prod") {
		t.Errorf("hosts show = %q", out)
	}
	ok(t, "hosts", "show", "nas", "--json")
	fail(t, "hosts", "show", "nothing")
	fail(t, "hosts", "show", "vault", "--token-file", veraFile)

	if out := ok(t, "hosts", "labels", "nas", "--label", "env=staging", "--token-file", veraFile); !strings.Contains(out, "staging") ||
		!strings.Contains(out, "ui") {
		t.Errorf("hosts labels --label = %q", out)
	}
	fail(t, "hosts", "labels", "nas", "--label", "zone=a", "--token-file", veraFile)
	fail(t, "hosts", "labels", "nas", "--label", "bad")
	ok(t, "hosts", "labels", "nas", "--unset-label", "gone", "--json")
	if out := ok(t, "hosts", "labels", "nas"); !strings.Contains(out, "env") {
		t.Errorf("hosts labels = %q", out)
	}
	fail(t, "hosts", "labels", "nothing")

	if out := ok(t, "hosts", "edit", "vault", "--address", "vault.internal", "--port", "22"); !strings.Contains(out, "vault.internal:22") {
		t.Errorf("hosts edit = %q", out)
	}
	ok(t, "hosts", "edit", "vault", "--profile", "web-servers", "--json")
	for _, a := range [][]string{{"--direct-address", "vault.internal"}, {"--direct-port", "2222"}, {"--direct-address="}} {
		if out := fail(t, append([]string{"hosts", "edit", "vault"}, a...)...); !strings.Contains(out, "no agent") {
			t.Errorf("hosts edit vault %q = %q", a, out)
		}
	}
	fail(t, "hosts", "edit", "vault")
	fail(t, "hosts", "edit", "nothing", "--port", "22")
	fail(t, "hosts", "edit", "nas", "--port", "22", "--token-file", veraFile)

	out := ok(t, "hosts", "enroll-token", "--profile", "web-servers", "--label", "env=dev", "--token-file", veraFile)
	id := regexp.MustCompile(`ID:\s+(\S+)`).FindStringSubmatch(out)
	if !strings.Contains(out, "  tidepool agent enroll --agent-url https://") || strings.Count(out, "tpj_") != 1 || !strings.Contains(out, "BEGIN CERTIFICATE") || id == nil {
		t.Fatalf("hosts enroll-token = %q", out)
	}
	ok(t, "hosts", "enroll-token", "--profile", "storage", "--json")
	fail(t, "hosts", "enroll-token", "--profile", "storage", "--token-file", veraFile)
	if out := ok(t, "hosts", "enroll-token", "--profile", "storage", "--name", "tape", "--json"); !strings.Contains(out, `"tape"`) {
		t.Errorf("hosts enroll-token --name = %q", out)
	}
	fail(t, "hosts", "enroll-token", "--profile", "storage", "--name", "nas")
	fail(t, "hosts", "enroll-token")
	fail(t, "hosts", "enroll-token", "--profile", "web-servers", "--label", "x")
	fail(t, "hosts", "enroll-token", "--profile", "web-servers", "--host", "nas")
	fail(t, "hosts", "enroll-token", "--profile", "web-servers", "--host", "nothing")
	if out := ok(t, "hosts", "tokens"); !strings.Contains(out, id[1]) || !strings.Contains(out, "vera") || !strings.Contains(out, "env=dev") ||
		!strings.Contains(out, "new, tape") || strings.Contains(out, "tpj_") {
		t.Errorf("hosts tokens = %q", out)
	}
	ok(t, "hosts", "tokens", "--json")
	fail(t, "hosts", "tokens", "--token-file", veraFile)
	if out := ok(t, "hosts", "revoke-token", id[1], "--token-file", veraFile); !strings.Contains(out, "Revoked host join token") {
		t.Errorf("hosts revoke-token = %q", out)
	}
	fail(t, "hosts", "revoke-token", "nothing")

	// nas has no agent, so there is nothing to confirm.
	if out := fail(t, "hosts", "confirm-gateway-only", "nas"); !strings.Contains(out, "deploys, Ansible and git over SSH") || !strings.Contains(out, "--yes") {
		t.Errorf("hosts confirm-gateway-only = %q", out)
	}
	fail(t, "hosts", "confirm-gateway-only", "nas", "--yes")
	fail(t, "hosts", "confirm-gateway-only", "nothing", "--yes")
	if r := runCLI(t, "hosts", "enroll-token", "--profile", "web-servers", "--confirm-gateway-only"); r.code != 0 || !strings.Contains(r.stderr, closedWarning) || !strings.Contains(r.stderr, "No admin has accepted") {
		t.Errorf("hosts enroll-token --confirm-gateway-only = %+v", r)
	}
	fail(t, "hosts", "enroll-token", "--profile", "web-servers", "--confirm-gateway-only", "--token-file", veraFile)

	testAccessCLI(t, veraFile)
	testBreakglassCLI(t, veraFile)

	if out := ok(t, "hosts", "deregister", "nas"); !strings.Contains(out, "Deregistered nas") ||
		!strings.Contains(out, "Take these lines out of its settings and reload it:\n  TrustedUserCAKeys\n") {
		t.Errorf("hosts deregister = %q", out)
	}
	ok(t, "hosts", "deregister", "vault", "--force", "--json")
	fail(t, "hosts", "deregister", "nas")
	ok(t, "permission-sets", "delete", "web-enrollers")
}

func TestHostText(t *testing.T) {
	t.Parallel()
	seen := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	h := gen.Host{Name: "web1", Mode: gen.HostModeAgent, AgentLastSeenAt: &seen,
		Labels: []gen.HostLabel{{Key: "os", Value: "linux", Source: gen.HostLabelSourceAgent}}}
	if out := hostText(h); !strings.Contains(out, "Agent seen:   2026-12-25T12:00:00Z") || !strings.Contains(out, "os=linux (agent)") ||
		!strings.Contains(out, "Mode:         agent") {
		t.Errorf("hostText = %q", out)
	}
	h.AgentLastSeenAt = nil
	if out := hostText(h); !strings.Contains(out, "Agent seen:   never") {
		t.Errorf("hostText = %q", out)
	}
	host := "h1"
	if got := strings.Join(tokenRow(gen.HostJoinTokenInfo{Id: "t1", ProfileId: "p1", HostId: &host, CreatedBy: "u1", ExpiresAt: seen}), "|"); got !=
		"t1|p1|none|h1|u1|2026-12-25T12:00:00Z" {
		t.Errorf("tokenRow = %q", got)
	}
	if got := labelsText(nil); got != "none" {
		t.Errorf("labelsText(nil) = %q", got)
	}
}

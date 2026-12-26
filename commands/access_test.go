package commands

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// testAccessCLI asks for access to the host nas as vera with a vm_control
// token (veraFile), decides as TestCLI's admin and ends the grant.
func testAccessCLI(t *testing.T, veraFile string) {
	t.Helper()
	doc := filepath.Join(t.TempDir(), "askers.yml")
	if err := os.WriteFile(doc, []byte("request_access:\n  - labels: {env: staging}\n    logins: [deploy, root]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ok(t, "permission-sets", "create", "askers", "--permissions-file", doc)
	ok(t, "permission-sets", "grant", "askers", "--user", "vera")
	if out := ok(t, "hosts", "show", "nas", "--token-file", veraFile); !strings.Contains(out, "You can use:  nothing\nYou can ask:  deploy, root") {
		t.Errorf("hosts show = %q", out)
	}

	asked := func(out string) string {
		t.Helper()
		m := regexp.MustCompile(`access approve (\S+)`).FindStringSubmatch(out)
		if m == nil {
			t.Fatalf("access request = %q", out)
		}
		return m[1]
	}
	for _, args := range [][]string{
		{"--duration", "1h", "--reason", "x"},
		{"nas", "--label", "env=staging", "--duration", "1h", "--reason", "x"},
		{"nas", "--login", "deploy", "--reason", "x"},
		{"nas", "--login", "deploy", "--duration", "1h"},
		{"nas", "--login", "deploy", "--duration", "soon", "--reason", "x"},
		{"nas", "--login", "deploy", "--duration", "1500ms", "--reason", "x"},
		{"--label", "bad", "--login", "deploy", "--duration", "1h", "--reason", "x"},
		{"nas", "--login", "backup", "--duration", "1h", "--reason", "x"},
	} {
		fail(t, append([]string{"access", "request", "--token-file", veraFile}, args...)...)
	}
	out := ok(t, "access", "request", "nas", "--login", "deploy", "--duration", "1h", "--reason", "INC-412", "--token-file", veraFile)
	if !strings.Contains(out, "Asked for deploy on nas") {
		t.Errorf("access request = %q", out)
	}
	id := asked(out)
	if out := ok(t, "access", "list"); !strings.Contains(out, id) || !strings.Contains(out, "you can decide") || !strings.Contains(out, "INC-412") {
		t.Errorf("access list = %q", out)
	}
	ok(t, "access", "list", "--json", "--token-file", veraFile)
	if out := ok(t, "access", "show", id); !strings.Contains(out, "0 of 1 approvals") || !strings.Contains(out, "labels env=staging") {
		t.Errorf("access show = %q", out)
	}
	ok(t, "access", "show", id, "--json")
	fail(t, "access", "show", "nothing")
	fail(t, "access", "approve", id, "--token-file", veraFile)
	out = ok(t, "access", "approve", id, "--reason", "go ahead")
	m := regexp.MustCompile(`Approved deploy for vera; the grant (\S+) runs for 1h`).FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("access approve = %q", out)
	}
	if out := ok(t, "hosts", "show", "nas", "--token-file", veraFile); !strings.Contains(out, "You can use:  deploy (until ") {
		t.Errorf("hosts show with a grant = %q", out)
	}
	if out := ok(t, "access", "grants"); !strings.Contains(out, m[1]) || !strings.Contains(out, "nas until ") {
		t.Errorf("access grants = %q", out)
	}
	ok(t, "access", "grants", "--json", "--token-file", veraFile)
	if out := ok(t, "access", "revoke", m[1], "--token-file", veraFile); !strings.Contains(out, "Ended grant "+m[1]) {
		t.Errorf("access revoke = %q", out)
	}
	fail(t, "access", "revoke", m[1])

	id = asked(ok(t, "access", "request", "--label", "env=staging", "--login", "root", "--duration", "30m", "--reason", "INC-413", "--token-file", veraFile))
	fail(t, "access", "deny", id)
	if out := ok(t, "access", "deny", id, "--reason", "use the runbook"); !strings.Contains(out, "Denied root for vera") {
		t.Errorf("access deny = %q", out)
	}
	fail(t, "access", "deny", id, "--reason", "again")
	id = asked(ok(t, "access", "request", "nas", "--login", "root", "--duration", "30m", "--reason", "INC-414", "--token-file", veraFile))
	if out := ok(t, "access", "cancel", id, "--token-file", veraFile); !strings.Contains(out, "Cancelled access request "+id) {
		t.Errorf("access cancel = %q", out)
	}
	fail(t, "access", "cancel", id, "--token-file", veraFile)
	ok(t, "access", "request", "nas", "--login", "root", "--duration", "30m", "--reason", "INC-415", "--json", "--token-file", veraFile)
	ok(t, "permission-sets", "delete", "askers")
}

func TestAccessTexts(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	grant, lapsed, reason := "g1", "the host is gone", "ok"
	r := gen.AccessRequest{Id: "r1", Username: "ivy", Login: "@self", Sudo: true, DurationSeconds: 5400, Reason: "INC-412", State: gen.AccessRequestStateApproved,
		CreatedAt: at, ExpiresAt: at, GrantId: &grant, HiddenHosts: 2,
		Hosts: []gen.AccessRequestHost{
			{Name: "db-1", ProfileName: "strict", Labels: map[string]string{"os": "linux", "env": "prod"}, Approvals: 2, ApprovalsRequired: 2},
			{Name: "db-2", ProfileName: "strict", ApprovalsRequired: 2, Lapsed: &lapsed}},
		Decisions: []gen.AccessRequestDecision{
			{Username: "ann", Decision: gen.Approve, At: at, Counts: true, Reason: &reason},
			{Username: "bob", Decision: gen.Approve, At: at},
			{Username: "cat", Decision: gen.Deny, At: at}}}
	out := requestText(r)
	for _, want := range []string{"@self with sudo", "1h30m0s", "Grant:     g1", "labels env=prod os=linux: 2 of 2", "db-2, profile strict, labels none: 0 of 2 approvals; not covered, as the host is gone",
		"2 more you can't approve for", "ann approved at 2026-12-25T12:00:00Z: ok", "bob approved, which no longer counts", "cat denied"} {
		if !strings.Contains(out, want) {
			t.Errorf("requestText lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "Expires:") {
		t.Errorf("a decided request expires:\n%s", out)
	}
	if got := requestHosts(r); got != "db-1, db-2, 2 more you can't approve for" {
		t.Errorf("requestHosts = %q", got)
	}
	if got := hostLoginsText([]gen.HostAccessLogin{{Login: "ivy", Own: true, Sudo: true, EndsAt: &at}, {Login: "deploy"}}, true); got !=
		"ivy (your own account, with sudo, until 2026-12-25T12:00:00Z), deploy, any other account of the host" {
		t.Errorf("hostLoginsText = %q", got)
	}
}

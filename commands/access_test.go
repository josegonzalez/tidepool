package commands

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/josegonzalez/cli-skeleton/command"
	"github.com/mitchellh/cli"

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
		m := regexp.MustCompile(`access show (\S+)`).FindStringSubmatch(out)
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
	fail(t, "access", "approve", id, "--yes", "--token-file", veraFile)
	if out := fail(t, "access", "approve", id); !strings.Contains(out, "Host:      nas") || !strings.Contains(out, `"INC-412"`) || !strings.Contains(out, "Give --yes") {
		t.Errorf("access approve without a terminal = %q", out)
	}
	out = ok(t, "access", "approve", id, "--yes", "--reason", "go ahead")
	if !strings.Contains(out, "Host:      nas") {
		t.Errorf("access approve doesn't show the request: %q", out)
	}
	m := regexp.MustCompile(`Approved deploy on nas for vera; the grant (\S+) runs for 1h`).FindStringSubmatch(out)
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
	if out := ok(t, "access", "deny", id, "--reason", "use the runbook"); !strings.Contains(out, "Denied root on nas for vera") {
		t.Errorf("access deny = %q", out)
	}
	fail(t, "access", "deny", id, "--reason", "again")
	id = asked(ok(t, "access", "request", "nas", "--login", "root", "--duration", "30m", "--reason", "INC-414", "--token-file", veraFile))
	if out := ok(t, "access", "cancel", id, "--token-file", veraFile); !strings.Contains(out, "Cancelled access request "+id) {
		t.Errorf("access cancel = %q", out)
	}
	fail(t, "access", "cancel", id, "--token-file", veraFile)
	var asJSON gen.AccessRequest
	if err := json.Unmarshal([]byte(ok(t, "access", "request", "nas", "--login", "root", "--duration", "30m", "--reason", "INC-415", "--json", "--token-file", veraFile)), &asJSON); err != nil {
		t.Fatal(err)
	}
	r := runCLI(t, "access", "approve", asJSON.Id, "--yes", "--json")
	if err := json.Unmarshal([]byte(r.stdout), &asJSON); err != nil || asJSON.State != gen.AccessRequestStateApproved || !strings.Contains(r.stderr, "Host:      nas") {
		t.Errorf("access approve --json = %+v, %v", r, err)
	}
	ok(t, "permission-sets", "delete", "askers")
}

func TestAccessTexts(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	grant, lapsed, reason, labels := "g1", "the host is gone", "ok    Host:  web", gen.Labels{"env": "prod"}
	r := gen.AccessRequest{Id: "r1", Username: "ivy", Login: "@self", Sudo: true, DurationSeconds: 5400, Reason: "x \u202e\u200b\u2800\u2003   Host:   dev-1\x1b[1m\nID: \"y\"", Labels: &labels, State: gen.AccessRequestStateApproved,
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
		"2 more that you aren't shown", "Asked for: hosts with the labels env=prod then",
		"aren't shown\nReason:    \"x \\u202e\\u200b\\u2800\u2003   Host:   dev-1\\u001b[1m\\nID: \\\"y\\\"\"\n", "ann approved at 2026-12-25T12:00:00Z: \"ok    Host:  web\"", "bob approved, which no longer counts", "cat denied"} {
		if !strings.Contains(out, want) {
			t.Errorf("requestText lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "Expires:") {
		t.Errorf("a decided request expires:\n%s", out)
	}
	if got := requestHosts(r); got != "db-1, db-2, 2 more that you aren't shown" {
		t.Errorf("requestHosts = %q", got)
	}
	if got := hostLoginsText([]gen.HostAccessLogin{{Login: "ivy", Own: true, Sudo: true, EndsAt: &at}, {Login: "deploy"}}, true); got !=
		"ivy (your own account, with sudo, until 2026-12-25T12:00:00Z), deploy, any other account of the host" {
		t.Errorf("hostLoginsText = %q", got)
	}
}

// TestAccessApproveAsks checks that an approver sees a request before they
// approve it, for the hosts they saw, and sees it again when those changed.
func TestAccessApproveAsks(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		input   string
		args    []string
		changes int
		code    int
		// bodies are the approvals sent, and says is in the output.
		bodies []string
		says   string
	}{
		"yes":               {"y\n", nil, 0, 0, []string{`{"host_ids":["h1"]}`}, "Approved root on web-1 for ivy; the request needs more approvals"},
		"no":                {"n\n", nil, 0, 1, nil, "nothing was approved"},
		"changed":           {"y\ny\n", nil, 1, 0, []string{`{"host_ids":["h1"]}`, `{"host_ids":["h2"]}`}, "Approved root on web-2"},
		"changed, then no":  {"y\nn\n", nil, 1, 1, []string{`{"host_ids":["h1"]}`}, "nothing was approved"},
		"changed, with yes": {"", []string{"--yes"}, 1, 1, []string{`{"host_ids":["h1"]}`}, "Host:      web-2"},
		"json":              {"", []string{"--yes", "--json"}, 0, 0, []string{`{"host_ids":["h1"]}`}, "Host:      web-1"},
		"none left":         {"y\n", nil, 0, 1, nil, "covers none of the hosts you may approve for"},
		"theirs only":       {"n\n", nil, 0, 1, nil, "Approve root on web-1 for ivy"},
		"others' shown":     {"n\n", nil, 0, 1, nil, "0 of 0 approvals; not yours to approve for"},
		"not theirs":        {"y\n", nil, -1, 1, nil, "you can't approve this request"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var bodies []string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				id := "1"
				if len(bodies) > 0 && tc.changes > 0 {
					id = "2"
				}
				if r.Method == http.MethodPost {
					b, _ := io.ReadAll(r.Body)
					if bodies = append(bodies, string(b)); len(bodies) <= tc.changes {
						w.WriteHeader(http.StatusConflict)
						_, _ = w.Write([]byte(`{"error":{"code":"request_changed","message":"changed"}}`))
						return
					}
				}
				gone := "the host is gone"
				hosts := []gen.AccessRequestHost{{Id: "h" + id, Name: "web-" + id, CanDecide: true}, {Id: "h8", Name: "other"}, {Id: "h9", Name: "old", CanDecide: true, Lapsed: &gone}}
				if name == "none left" {
					hosts = append(hosts[1:], gen.AccessRequestHost{Id: "h1", Name: "web-1", CanDecide: true, Lapsed: &gone})
				}
				_ = json.NewEncoder(w).Encode(gen.AccessRequest{Id: "r1", Username: "ivy", Login: "root", State: gen.AccessRequestStatePending, CanDecide: tc.changes >= 0,
					Hosts: hosts, Decisions: []gen.AccessRequestDecision{}})
			}))
			defer srv.Close()
			ui := cli.NewMockUi()
			// Each question reads its own line.
			ui.InputReader = iotest.OneByteReader(strings.NewReader(tc.input))
			meta := command.NewMeta(t.Context(), "tidepool", "dev")
			meta.Ui = ui
			c := &AccessApproveCommand{apiCommand: apiCommand{Meta: *meta, token: "x"}}
			code := c.Run(append([]string{"r1", "--server", srv.URL}, tc.args...))
			out := ui.OutputWriter.String() + ui.ErrorWriter.String()
			if code != tc.code || !slices.Equal(bodies, tc.bodies) || !strings.Contains(out, tc.says) || !strings.Contains(out, "Host:      web-1") {
				t.Errorf("exit %d, sent %q, printed %s", code, bodies, out)
			}
		})
	}
}

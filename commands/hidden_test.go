package commands

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/visible"
)

// TestCommandsShowWhatIsHidden: what a host, a job or a user wrote can't
// hide anything in what the commands print.
func TestCommandsShowWhatIsHidden(t *testing.T) {
	t.Parallel()
	const sent, seen = "a\u202eb\n\x1b[2Kc \\u200b", `a\u202eb\u000a\u001b[2Kc \u005cu200b`
	text := sent
	policy, problem := gen.HostEnforcementPolicyGatewayOnly, gen.HostEnforcementProblemFailed
	notTrusted := gen.HostCaTrustOk
	h := gen.Host{Mode: gen.HostModeAgent, SshdWarning: &text, CaTrust: &notTrusted, CaTrustMatchFile: &text,
		Health: &gen.HostHealth{Error: &text}, Enforcement: &gen.HostEnforcement{Policy: &policy, Problem: &problem, Error: &text},
		Cleanup: &gen.HostCleanup{Removed: []string{sent}, Left: []string{sent, "x"}}}
	name := sent
	for what, c := range map[string]struct {
		text string
		n    int
	}{
		"hosts show": {hostText(h), 6},
		"cleanup":    {cleanupText(h), 2},
		"job":        {jobText(gen.RunJob{Command: sent, Error: &text, Signal: &text, ArtifactPath: &text, Artifacts: gen.RunJobArtifacts{State: "collected"}}), 4},
		"job's end":  {jobLine(gen.RunJob{State: "errored", Error: &text}), 1},
		"key":        {sshKeyLabel(gen.SSHKey{Name: &name, Fingerprint: "SHA256:x"}), 1},
		"template":   {listOrNone([]string{sent}), 1},
		"info":       {printable(vmText(gen.VM{InstanceId: &text, Error: &text, Addresses: gen.VMAddresses{Public: []string{sent}}, SecretsRefresh: &gen.SecretsRefreshHealth{Failures: 2, Error: &text}})), 4},
		"names":      {certNamesText(gen.Host{CertificateNamesError: &text}), 1},
	} {
		if n := strings.Count(c.text, seen); n != c.n || strings.ContainsAny(c.text, "\u202e\x1b") {
			t.Errorf("%s has it %d times, want %d: %q", what, n, c.n, c.text)
		}
	}
	if got := valuesText(map[string]any{"image": "a\u202eb \\u200b"}, nil, nil); got != `   image: a\u202eb \u005cu200b` {
		t.Errorf("setting = %q", got)
	}
	// Each line after the first of a script or a step's output is below a bar.
	if got := valuesText(map[string]any{"setup_script": "echo\n * image: x"}, nil, nil); got != "   setup_script: echo\n      |  * image: x" {
		t.Errorf("a script = %q", got)
	}
}

// TestMatchedCommandKeepsItsLines: two commands in a match don't read as one,
// while a recording's output goes on one line.
func TestMatchedCommandKeepsItsLines(t *testing.T) {
	t.Parallel()
	hit := true
	for source, want := range map[gen.SearchMatchSource]string{gen.SearchMatchCommands: `0s [make]\u000anext`, gen.SearchMatchOutput: "0s [make] next"} {
		s := gen.SessionSearch{Indexed: true, Matches: []gen.SearchMatch{{Source: source, Parts: []gen.SearchPart{{Text: "make", Hit: &hit}, {Text: "\nnext"}}}}}
		if got := visible.Line(firstMatch(&s)); got != want {
			t.Errorf("a match in the %s = %q, want %q", source, got, want)
		}
	}
}

// TestStoreShowsItsFields: a store's fields can't pass for one another, or
// for another line. It changes the environment, so it isn't parallel.
func TestStoreShowsItsFields(t *testing.T) {
	srv := httptest.NewServer(answerAll(`{"items":[{"id":"st1","name":"vault","type":"vault","audience":"a\u202e b\\u202e","namespace":"n\nRole: x"}]}`))
	t.Cleanup(srv.Close)
	token := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(token, []byte("bob"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TIDEPOOL_SERVER", srv.URL)
	t.Setenv("TIDEPOOL_TOKEN_FILE", token)
	const audience = `a\u202e b\u005cu202e`
	if got := ok(t, "secret-stores", "list"); !strings.Contains(got, audience) {
		t.Errorf("list = %q", got)
	}
	if got := ok(t, "secret-stores", "show", "vault"); !strings.Contains(got, audience) || !strings.Contains(got, `n\u000aRole: x`) {
		t.Errorf("show = %q", got)
	}
}

// TestNamesOfGroupsAndSets: names that differ in how many spaces they have
// don't look the same. It changes the environment, so it isn't parallel.
func TestNamesOfGroupsAndSets(t *testing.T) {
	name, seen := "ops"+strings.Repeat(" ", 20)+"team", "ops"+strings.Repeat(" ", 16)+strings.Repeat(`\u0020`, 4)+"team"
	item := `"id":"x1","name":"` + name + `"`
	srv := httptest.NewServer(answerAll(`{` + item + `,"items":[{` + item + `}],"group":{` + item + `},"members":[],"permission_sets":[{` + item + `}],
		"quota":"concurrent_vms","subject_kind":"group","subject":"` + name + `","limit":"3","kind":"group","permission_set":"` + name + `"}`))
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	token, doc := filepath.Join(dir, "token"), filepath.Join(dir, "set.yml")
	for file, text := range map[string]string{token: "bob", doc: "server: [connect]\n"} {
		if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("TIDEPOOL_SERVER", srv.URL)
	t.Setenv("TIDEPOOL_TOKEN_FILE", token)
	// The answer names the server like the group, which a server can't be.
	for _, c := range []struct {
		n    int
		args []string
	}{
		{1, []string{"groups", "list"}},
		{2, []string{"groups", "show", name}},
		{1, []string{"groups", "create", name}},
		{1, []string{"groups", "edit", name, "--description", "d"}},
		{1, []string{"groups", "add-member", name, "x1"}},
		{1, []string{"groups", "remove-member", name, "x1"}},
		{1, []string{"groups", "delete", name}},
		{1, []string{"permission-sets", "list"}},
		{1, []string{"permission-sets", "show", name}},
		{1, []string{"permission-sets", "create", name, "--permissions-file", doc}},
		{1, []string{"permission-sets", "edit", name, "--description", "d"}},
		{2, []string{"permission-sets", "grant", name, "--group", name}},
		{2, []string{"permission-sets", "revoke", name, "--group", name}},
		{1, []string{"permission-sets", "delete", name}},
		{1, []string{"quotas", "set", "group", name, "concurrent_vms", "3"}},
		{1, []string{"quotas", "clear", "group", name, "concurrent_vms"}},
		{2, []string{"sharing", "add", "x1", "--group", name, "--set", name}},
		{1, []string{"sharing", "remove", "x1", "--group", name}},
	} {
		if got := ok(t, c.args...); strings.Count(got, seen) != c.n || c.args[0] != "sharing" && strings.Contains(got, name) {
			t.Errorf("%q = %q, want the name %d times as %q", c.args, got, c.n, seen)
		}
	}
	grants := []gen.VMGrant{{Kind: "group", Subject: name, PermissionSet: name}}
	if got := printable(vmText(gen.VM{Grants: &grants})); strings.Count(got, seen) != 2 {
		t.Errorf("info = %q", got)
	}
}

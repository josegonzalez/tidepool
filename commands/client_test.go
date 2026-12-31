package commands

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/josegonzalez/cli-skeleton/command"
	"github.com/posener/complete"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/clock"
)

// cliResult is what a CLI run printed and returned.
type cliResult struct {
	code   int
	stdout string
	stderr string
}

// runCLI runs the tidepool CLI with args, capturing stdout and stderr.
// It swaps os.Stdout and os.Stderr, so its callers can't run in
// parallel.
func runCLI(t *testing.T, args ...string) cliResult {
	t.Helper()
	return runCLIInput(t, "", args...)
}

// runCLIInput is runCLI with input on stdin.
func runCLIInput(t *testing.T, input string, args ...string) cliResult {
	t.Helper()
	dir := t.TempDir()
	in := filepath.Join(dir, "stdin")
	if err := os.WriteFile(in, []byte(input), 0o600); err != nil {
		t.Fatal(err)
	}
	inFile, err := os.Open(in)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = inFile.Close() }()
	stdin := os.Stdin
	os.Stdin = inFile
	defer func() { os.Stdin = stdin }()
	out, err := os.Create(filepath.Join(dir, "stdout"))
	if err != nil {
		t.Fatal(err)
	}
	errOut, err := os.Create(filepath.Join(dir, "stderr"))
	if err != nil {
		t.Fatal(err)
	}
	stdout, stderr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = out, errOut
	code := command.Main(t.Context(), "tidepool", "dev", args, Commands)
	os.Stdout, os.Stderr = stdout, stderr
	_ = out.Close()
	_ = errOut.Close()
	o, _ := os.ReadFile(out.Name())
	e, _ := os.ReadFile(errOut.Name())
	return cliResult{code: code, stdout: string(o), stderr: string(e)}
}

// ok runs the CLI and fails the test unless it succeeds.
func ok(t *testing.T, args ...string) string {
	t.Helper()
	r := runCLI(t, args...)
	if r.code != 0 {
		t.Fatalf("tidepool %s = %d\nstdout: %s\nstderr: %s", strings.Join(args, " "), r.code, r.stdout, r.stderr)
	}
	return r.stdout
}

// fail runs the CLI, fails the test if it succeeds, and returns what it
// printed.
func fail(t *testing.T, args ...string) string {
	t.Helper()
	r := runCLI(t, args...)
	if r.code == 0 {
		t.Fatalf("tidepool %s succeeded\nstdout: %s", strings.Join(args, " "), r.stdout)
	}
	return r.stdout + r.stderr
}

// apiSession is a signed-in browser session against a running server.
type apiSession struct {
	t       *testing.T
	base    string
	cookies []*http.Cookie
}

func (s *apiSession) do(method, path string, in, out any, want int) {
	s.t.Helper()
	var body io.Reader = http.NoBody
	if in != nil {
		data, _ := json.Marshal(in)
		body = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(s.t.Context(), method, s.base+path, body)
	if err != nil {
		s.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	for _, c := range s.cookies {
		req.AddCookie(c)
	}
	resp, err := newClient(nil).Do(req)
	if err != nil {
		s.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != want {
		s.t.Fatalf("%s %s = %d, want %d: %s", method, path, resp.StatusCode, want, data)
	}
	if c := resp.Cookies(); len(c) > 0 {
		s.cookies = c
	}
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			s.t.Fatal(err)
		}
	}
}

// stream opens a stream with the session and returns a channel that
// gets its whole body once it ends.
func (s *apiSession) stream(path string) <-chan string {
	s.t.Helper()
	req, err := http.NewRequestWithContext(s.t.Context(), http.MethodGet, s.base+path, nil)
	if err != nil {
		s.t.Fatal(err)
	}
	for _, c := range s.cookies {
		req.AddCookie(c)
	}
	resp, err := newClient(nil).Do(req)
	if err != nil {
		s.t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		s.t.Fatalf("GET %s = %d", path, resp.StatusCode)
	}
	out := make(chan string, 1)
	go func() {
		defer func() { _ = resp.Body.Close() }()
		data, _ := io.ReadAll(resp.Body)
		out <- string(data)
	}()
	return out
}

// token creates an API token and writes it to a file, returning the
// file's path and the token's id.
func (s *apiSession) token(path, scope string) (string, string) {
	s.t.Helper()
	days := 30
	var created gen.TokenCreated
	s.do(http.MethodPost, path, gen.TokenCreate{Name: "cli", Scope: gen.TokenScope(scope), ExpiresInDays: &days}, &created, http.StatusCreated)
	file := filepath.Join(s.t.TempDir(), "token")
	if err := os.WriteFile(file, []byte(created.Value+"\n"), 0o600); err != nil {
		s.t.Fatal(err)
	}
	return file, created.Token.Id
}

// TestCLI runs the API commands against a real server. It sets the
// environment and swaps stdout, so it isn't parallel.
func TestCLI(t *testing.T) {
	st := newServerTest(t, `server:
  http_listen: ":8484"
  metrics_listen: "off"
auth:
  bootstrap_admin: "ada:the first long password"
permission_sets:
  - name: ops
    permissions:
      break_glass: true
providers:
  - name: docker
    type: script
    script: { path: docker.sh }
providers_allowed_env: [KEY, OTHER, PEM]
templates:
  - name: go
    provider: docker
`)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- st.cmd.run(ctx) }()
	st.nextListen(done)
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("run = %v", err)
		}
	}()
	base := "http://" + st.addr(":8484")

	admin := &apiSession{t: t, base: base}
	admin.do(http.MethodPost, "/api/session", gen.SignInRequest{Username: "ada", Password: "the first long password"}, nil, http.StatusOK)
	current := "the first long password"
	admin.do(http.MethodPost, "/api/me/password", gen.PasswordChange{CurrentPassword: &current, NewPassword: "a second long password"}, nil, http.StatusNoContent)
	var vera gen.User
	admin.do(http.MethodPost, "/api/users", gen.UserCreate{Username: "vera", Password: "vera's long password", Role: gen.RoleDeveloper}, &vera, http.StatusCreated)
	veraSession := &apiSession{t: t, base: base}
	veraSession.do(http.MethodPost, "/api/session", gen.SignInRequest{Username: "vera", Password: "vera's long password"}, nil, http.StatusOK)
	veraSession.do(http.MethodPost, "/api/me/password", gen.PasswordChange{NewPassword: "vera's own long password"}, nil, http.StatusNoContent)
	tokenFile, _ := admin.token("/api/me/tokens", "admin")
	readFile, _ := admin.token("/api/me/tokens", "read")
	_, veraToken := admin.token("/api/users/"+vera.Id+"/tokens", "read")

	t.Setenv("TIDEPOOL_SERVER", base)
	t.Setenv("TIDEPOOL_TOKEN_FILE", tokenFile)

	// Groups.
	if out := ok(t, "groups", "create", "platform", "--description", "Platform team"); !strings.Contains(out, "Created group platform") {
		t.Errorf("groups create = %q", out)
	}
	if out := ok(t, "groups", "create", "data", "--proxy-group", "cn=data", "--json"); !strings.Contains(out, `"proxy_group": "cn=data"`) {
		t.Errorf("groups create --json = %q", out)
	}
	ok(t, "groups", "add-member", "platform", "vera")
	ok(t, "groups", "link-proxy", "platform", "cn=platform")
	if out := ok(t, "groups", "list"); !strings.Contains(out, "cn=platform") || !strings.Contains(out, "Platform team") {
		t.Errorf("groups list = %q", out)
	}
	ok(t, "groups", "link-proxy", "platform", "--unlink")
	fail(t, "groups", "link-proxy", "platform")
	fail(t, "groups", "link-proxy", "platform", "cn=x", "--unlink")
	if out := ok(t, "groups", "edit", "platform", "--name", "infra", "--json"); !strings.Contains(out, `"name": "infra"`) {
		t.Errorf("groups edit = %q", out)
	}
	fail(t, "groups", "edit", "infra")
	if out := fail(t, "groups", "edit", "nope", "--name", "x"); !strings.Contains(out, `no group "nope"`) {
		t.Errorf("unknown group = %q", out)
	}
	if out := fail(t, "groups", "edit", "infra", "--name", "DATA"); !strings.Contains(out, "name") {
		t.Errorf("a taken name = %q", out)
	}

	// Permission sets.
	if out := ok(t, "permission-sets", "list"); !strings.Contains(out, "co-owner") || !strings.Contains(out, "config") {
		t.Errorf("permission-sets list = %q", out)
	}
	if out := ok(t, "permission-sets", "list", "--json"); !strings.Contains(out, `"read_only": true`) {
		t.Errorf("permission-sets list --json = %q", out)
	}
	doc := filepath.Join(t.TempDir(), "go-devs.yml")
	if err := os.WriteFile(doc, []byte("templates: [go]\nserver: [connect]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ok(t, "permission-sets", "create", "go-devs", "--description", "Go developers", "--permissions-file", doc)
	if out := ok(t, "permission-sets", "show", "go-devs"); !strings.Contains(out, `"connect"`) || !strings.Contains(out, "Go developers") {
		t.Errorf("permission-sets show = %q", out)
	}
	if out := ok(t, "permission-sets", "show", "go-devs", "--json"); !strings.Contains(out, `"source": "database"`) {
		t.Errorf("permission-sets show --json = %q", out)
	}
	ok(t, "permission-sets", "edit", "go-devs", "--name", "gophers", "--permissions-file", doc)
	if out := ok(t, "permission-sets", "edit", "gophers", "--description", "d", "--json"); !strings.Contains(out, `"description": "d"`) {
		t.Errorf("permission-sets edit --json = %q", out)
	}
	fail(t, "permission-sets", "edit", "gophers")
	if err := os.WriteFile(doc, []byte("bogus: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out := fail(t, "permission-sets", "create", "bad", "--permissions-file", doc); !strings.Contains(out, "isn't valid") {
		t.Errorf("an unknown key = %q", out)
	}
	if err := os.WriteFile(doc, []byte("server: [fly]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fail(t, "permission-sets", "edit", "gophers", "--permissions-file", doc)
	fail(t, "permission-sets", "create", "bad", "--permissions-file", filepath.Join(t.TempDir(), "missing.yml"))
	if out := fail(t, "permission-sets", "delete", "ops"); !strings.Contains(out, "configuration file") {
		t.Errorf("deleting a configuration set = %q", out)
	}
	if out := ok(t, "permission-sets", "grant", "gophers", "--user", "vera"); !strings.Contains(out, "Assigned gophers to vera") {
		t.Errorf("grant = %q", out)
	}
	ok(t, "permission-sets", "grant", "ops", "--group", "infra")
	if out := ok(t, "groups", "show", "infra"); !strings.Contains(out, "vera") || !strings.Contains(out, "ops") {
		t.Errorf("groups show = %q", out)
	}
	if out := ok(t, "groups", "show", "infra", "--json"); !strings.Contains(out, `"members"`) {
		t.Errorf("groups show --json = %q", out)
	}
	ok(t, "permission-sets", "revoke", "ops", "--group", "infra")
	ok(t, "permission-sets", "revoke", "gophers", "--user", "vera")
	fail(t, "permission-sets", "grant", "gophers")
	fail(t, "permission-sets", "grant", "gophers", "--user", "vera", "--group", "infra")
	fail(t, "permission-sets", "grant", "gophers", "--user", "nobody")
	fail(t, "permission-sets", "grant", "gophers", "--group", "nobody")
	fail(t, "permission-sets", "show", "nothing")
	ok(t, "permission-sets", "delete", "gophers")

	veraFile, _ := veraSession.token("/api/me/tokens", "read")
	testTemplatesCLI(t, veraFile, vera.Id)
	testHostProfilesCLI(t, veraFile)
	veraControl, _ := veraSession.token("/api/me/tokens", "vm_control")
	testHostsCLI(t, veraControl)
	testProvidersCLI(t, filepath.Join(st.dir, "data"), veraFile)
	testKeysCLI(t, st.cmd.clock.(*clock.Fake), veraFile)
	testSSHKeysCLI(t, veraSession, veraFile)
	testHomeCredentialsCLI(t, veraFile)
	testSecretsCLI(t, veraSession, veraFile)
	testOffboardingCLI(t, admin)

	ok(t, "groups", "remove-member", "infra", "vera")
	fail(t, "groups", "remove-member", "infra", "vera")
	fail(t, "groups", "add-member", "infra", "nobody")
	ok(t, "groups", "delete", "infra")
	fail(t, "groups", "delete", "infra")
	if out := ok(t, "groups", "list", "--json"); strings.Contains(out, "infra") || !strings.Contains(out, "cn=data") {
		t.Errorf("groups list --json = %q", out)
	}

	// Tokens.
	if out := ok(t, "tokens", "list"); !strings.Contains(out, "admin") || !strings.Contains(out, "tp_") {
		t.Errorf("tokens list = %q", out)
	}
	if out := ok(t, "tokens", "list", "--user", "vera", "--json"); !strings.Contains(out, veraToken) {
		t.Errorf("tokens list --user = %q", out)
	}
	ok(t, "tokens", "revoke", veraToken, "--user", "vera")
	fail(t, "tokens", "revoke", veraToken, "--user", "vera")
	fail(t, "tokens", "list", "--user", "nobody")
	fail(t, "tokens", "revoke", "x", "--user", "nobody")

	// A read token can list its own tokens but can't change groups.
	if out := fail(t, "groups", "create", "x", "--token-file", readFile); !strings.Contains(out, "wider scope") {
		t.Errorf("a read token = %q", out)
	}
	_, readID := admin.token("/api/me/tokens", "read")
	ok(t, "tokens", "revoke", readID, "--token-file", readFile)

	// A token on stdin is read once, for the lookups and the write.
	ok(t, "groups", "create", "stdin-group")
	token, err := os.ReadFile(tokenFile)
	if err != nil {
		t.Fatal(err)
	}
	if r := runCLIInput(t, string(token), "groups", "add-member", "stdin-group", "vera", "--token-file", "-"); r.code != 0 {
		t.Errorf("a token on stdin = %d %s %s", r.code, r.stdout, r.stderr)
	}
	if r := runCLIInput(t, "\n", "groups", "list", "--token-file", "-"); r.code == 0 || !strings.Contains(r.stderr+r.stdout, "empty") {
		t.Errorf("an empty token = %d %s", r.code, r.stderr)
	}
	// A token file others can read is used, with a warning.
	loose := filepath.Join(t.TempDir(), "loose")
	if err := os.WriteFile(loose, token, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(loose, 0o644); err != nil {
		t.Fatal(err)
	}
	if r := runCLI(t, "groups", "list", "--token-file", loose); r.code != 0 || !strings.Contains(r.stderr+r.stdout, "chmod 600") {
		t.Errorf("a readable token file = %d %s", r.code, r.stderr)
	}
	// Plain HTTP only to this machine, and no redirects.
	if out := fail(t, "groups", "list", "--server", "http://tidepool.example.com"); !strings.Contains(out, "plain HTTP") {
		t.Errorf("plain HTTP = %q", out)
	}
	moved := httptest.NewServer(http.RedirectHandler("https://elsewhere.example.com/api/admin/groups", http.StatusFound))
	defer moved.Close()
	if out := fail(t, "groups", "list", "--server", moved.URL); !strings.Contains(out, "redirecting") {
		t.Errorf("a redirect = %q", out)
	}
	if out := fail(t, "groups", "list", "--server", "http://localhost:1"); !strings.Contains(out, "can't reach") {
		t.Errorf("localhost = %q", out)
	}

	// Bad flags and servers.
	if out := fail(t, "groups", "list", "--server", ""); !strings.Contains(out, "no server") {
		t.Errorf("no server = %q", out)
	}
	if out := fail(t, "groups", "list", "--server", "ftp://x"); !strings.Contains(out, "isn't a server URL") {
		t.Errorf("bad server = %q", out)
	}
	if out := fail(t, "groups", "list", "--token-file", ""); !strings.Contains(out, "no API token") {
		t.Errorf("no token = %q", out)
	}
	if out := fail(t, "groups", "list", "--token-file", filepath.Join(t.TempDir(), "missing")); !strings.Contains(out, "can't read the API token") {
		t.Errorf("missing token file = %q", out)
	}
	// Without a server, the token isn't sent to the saved one.
	if out := fail(t, "groups", "list", "--server", ""); !strings.Contains(out, "--server is empty") {
		t.Errorf("an empty flag = %q", out)
	}
	bogus := filepath.Join(t.TempDir(), "bogus")
	if err := os.WriteFile(bogus, []byte("tp_"+strings.Repeat("0", 48)), 0o600); err != nil {
		t.Fatal(err)
	}
	if out := fail(t, "tokens", "list", "--token-file", bogus); !strings.Contains(out, "expired or been revoked") ||
		!strings.Contains(out, "`tidepool login --server "+base+"`") {
		t.Errorf("unknown token = %q", out)
	}
	if out := fail(t, "groups", "list", "--server", "http://127.0.0.1:1"); !strings.Contains(out, "can't reach the server") {
		t.Errorf("unreachable = %q", out)
	}
	// Something that isn't a Tidepool server.
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/admin/groups" {
			_, _ = io.WriteString(w, "<html>")
			return
		}
		http.Error(w, "nope", http.StatusTeapot)
	}))
	defer other.Close()
	if out := fail(t, "groups", "list", "--server", other.URL); !strings.Contains(out, "response isn't valid") {
		t.Errorf("not JSON = %q", out)
	}
	if out := fail(t, "permission-sets", "list", "--server", other.URL); !strings.Contains(out, "418") {
		t.Errorf("not an API error = %q", out)
	}
}

func TestAPICommandText(t *testing.T) {
	t.Parallel()
	for name, factory := range Commands(t.Context(), *command.NewMeta(t.Context(), "tidepool", "dev")) {
		if name == "server" || name == "agent" || name == "agent enroll" || name == "mosh-attach" || name == "session-record" || name == "home-sync" ||
			name == "home-write" || name == "guest-kill" || name == "container-socket" || name == "job-run" || name == "version" ||
			// They make and revoke the saved token, so they take none.
			name == "login" || name == "logout" {
			continue
		}
		c, _ := factory()
		help := c.Help()
		if c.Synopsis() == "" || !strings.Contains(help, "TIDEPOOL_SERVER") || !strings.Contains(help, "TIDEPOOL_TOKEN_FILE") {
			t.Errorf("%s: help is incomplete:\n%s", name, help)
		}
	}
}

// TestCLIServerErrors runs commands against a server that answers the
// lookups and fails everything else. It swaps stdout, so it isn't
// parallel.
func TestCLIServerErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/admin/groups" && r.Method == http.MethodGet:
			_, _ = io.WriteString(w, `{"items":[{"id":"g1","name":"g","member_count":0,"created_at":"2026-01-01T00:00:00Z"}]}`)
		case r.URL.Path == "/api/admin/permission-sets" && r.Method == http.MethodGet:
			_, _ = io.WriteString(w, `{"items":[{"id":"s1","name":"s","source":"database","read_only":false,"permissions":{}}]}`)
		case r.URL.Path == "/api/users" && r.URL.Query().Get("cursor") == "":
			_, _ = io.WriteString(w, `{"items":[],"next_cursor":"c2"}`)
		case r.URL.Path == "/api/users":
			_, _ = io.WriteString(w, `{"items":[{"id":"u1","username":"u"}]}`)
		default:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(w, `{"error":{"code":"internal","message":"boom"}}`)
		}
	}))
	defer srv.Close()
	file := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(file, []byte("t"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TIDEPOOL_SERVER", srv.URL)
	t.Setenv("TIDEPOOL_TOKEN_FILE", file)
	for _, args := range [][]string{
		{"tokens", "list"},
		{"tokens", "list", "--user", "u"},
		{"tokens", "revoke", "t1", "--user", "u"},
		{"groups", "show", "g"},
		{"groups", "create", "g"},
		{"groups", "edit", "g", "--name", "h"},
		{"groups", "delete", "g"},
		{"groups", "add-member", "g", "u"},
		{"permission-sets", "create", "s"},
		{"permission-sets", "edit", "s", "--name", "t"},
		{"permission-sets", "delete", "s"},
		{"permission-sets", "grant", "s", "--group", "g"},
		// A set the configuration no longer declares is taken away by id.
		{"permission-sets", "revoke", "config:gone", "--group", "g"},
	} {
		if out := fail(t, args...); !strings.Contains(out, "boom") {
			t.Errorf("%v = %q", args, out)
		}
	}
	t.Setenv("TIDEPOOL_SERVER", srv.URL+"/nothing")
	for _, args := range [][]string{
		{"groups", "show", "g"},
		{"permission-sets", "show", "s"},
		{"tokens", "list", "--user", "u"},
	} {
		if out := fail(t, args...); !strings.Contains(out, "boom") {
			t.Errorf("%v = %q", args, out)
		}
	}
}

func TestAPIErrorHints(t *testing.T) {
	t.Parallel()
	for code, want := range map[string]string{"session_required": "web UI", "config_managed": "configuration file", "other": ""} {
		body, _ := json.Marshal(gen.Error{Error: gen.ErrorBody{Code: code, Message: "m"}})
		err := apiError("https://x.example.com", http.StatusForbidden, body)
		ue, ok := errors.AsType[*command.UserError](err)
		if !ok || !strings.Contains(ue.Hint, want) || (want == "") != (ue.Hint == "") {
			t.Errorf("%s: %+v", code, err)
		}
	}
}

func TestCallBodyErrors(t *testing.T) {
	t.Parallel()
	file := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(file, []byte("t"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := &apiCommand{Meta: *command.NewMeta(t.Context(), "tidepool", "dev"), server: "http://x", tokenFile: file}
	if err := c.call(http.MethodPost, "/", func() {}, nil); err == nil {
		t.Error("an unencodable body was sent")
	}
	if err := c.call(http.MethodGet, "/\x7f", nil, nil); err == nil {
		t.Error("a bad path was requested")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "10")
		_, _ = io.WriteString(w, "short")
	}))
	defer srv.Close()
	c.server, c.httpClient = srv.URL, srv.Client()
	if err := c.call(http.MethodGet, "/", nil, &struct{}{}); err == nil || !strings.Contains(err.Error(), "can't read") {
		t.Errorf("a cut-off response = %v", err)
	}
	if timeValue(nil) != "-" || stringValue(nil) != "" || boolValue(nil) {
		t.Error("zero helpers")
	}
	if c.AutocompleteArgs() != complete.PredictNothing || c.AutocompleteFlags()["--server"] == nil {
		t.Error("autocomplete")
	}
}

// TestTableCellsAreClean: what a server lists can't act on the terminal or
// reorder the text around it, but a program reading JSON gets it as it is.
func TestTableCellsAreClean(t *testing.T) {
	const name = "lap\x1b]0;owned\x07\u202etop\nnext\trow"
	key := `{"items":[{"id":"K1","name":"lap\u001b]0;owned\u0007\u202etop\nnext\trow","type":"ssh-ed25519","fingerprint":"SHA256:A","created_at":"2026-01-01T00:00:00Z"}]}`
	hs := httptest.NewServer(answerAll(key))
	t.Cleanup(hs.Close)
	token := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(token, []byte("bob"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TIDEPOOL_SERVER", hs.URL)
	t.Setenv("TIDEPOOL_TOKEN_FILE", token)
	for _, args := range [][]string{{"ssh-keys", "list"}, {"ssh-keys", "list", "--plain"}, {"tokens", "list"}} {
		out := ok(t, args...)
		if !strings.Contains(out, `lap\u001b]0;owned\u0007\u202etop\u000anext\u0009row`) || strings.ContainsAny(out, "\x1b\x07\u202e") {
			t.Errorf("%v = %q", args, out)
		}
	}
	var keys []gen.SSHKey
	if err := json.Unmarshal([]byte(ok(t, "ssh-keys", "list", "--json")), &keys); err != nil || len(keys) != 1 || stringValue(keys[0].Name) != name {
		t.Errorf("--json = %+v, %v", keys, err)
	}
	var c apiCommand
	c.Meta = *command.NewMeta(t.Context(), "tidepool", "dev")
	if err := c.flagSet("x", true).Parse([]string{"--json"}); err != nil {
		t.Fatal(err)
	}
	if out := stdoutOf(t, func() {
		if err := c.OutputTable([]string{"Name"}, [][]string{{name}}); err != nil {
			t.Error(err)
		}
	}); !strings.Contains(out, "\u202e") {
		t.Errorf("a table as JSON = %q", out)
	}
}

func answerAll(body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) { answer(http.StatusOK, body)(w) }
}

package commands

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/josegonzalez/cli-skeleton/command"
	"github.com/mitchellh/cli"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/clock"
)

const (
	testUserCode  = "BCDF-GHJK"
	testCheckCode = "WXZT"
)

// fakeLoginServer answers tidepool login's requests, as the test says.
type fakeLoginServer struct {
	*httptest.Server

	mu sync.Mutex
	// start is the last request to start, and collects how many times the
	// token was asked for.
	start    gen.CLILoginStart
	collects int
	// pending is how many collections answer that nobody decided yet.
	pending int
	// startReply and collectReply replace the usual answers.
	startReply, collectReply func(w http.ResponseWriter)
	// revoked are the tokens revoked, as "<id> <bearer>", and
	// revokeStatus what a revocation answers.
	revoked      []string
	revokeStatus int
	// canceled is how many requests were withdrawn with their verifier.
	canceled int
	// username approves, and revokeReply replaces a revocation's answer.
	username    string
	revokeReply func(w http.ResponseWriter)
	// bearers are the Authorization headers seen.
	bearers []string
	made    int
}

func testToken(n int) string { return fmt.Sprintf("tp_%048x", n) }

func newFakeLoginServer(t *testing.T) *fakeLoginServer {
	t.Helper()
	f := &fakeLoginServer{revokeStatus: http.StatusNoContent, username: "ve\x1b[31mra"}
	f.Server = httptest.NewServer(f)
	t.Cleanup(f.Close)
	return f
}

func (f *fakeLoginServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.bearers = append(f.bearers, r.Header.Get("Authorization"))
	reply := func(status int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	switch {
	case r.URL.Path == "/api/cli-login":
		_ = json.NewDecoder(r.Body).Decode(&f.start)
		if f.startReply != nil {
			f.startReply(w)
			return
		}
		req := gen.CLILogin{Id: "REQ1", ExpiresIn: 600, Interval: 2}
		if !f.start.Device {
			code := testCheckCode
			req.CheckCode = &code
		} else {
			code := testUserCode
			req.UserCode = &code
		}
		reply(http.StatusCreated, req)
	case r.URL.Path == "/api/cli-login/REQ1/cancel":
		var in gen.CLILoginCancel
		_ = json.NewDecoder(r.Body).Decode(&in)
		sum := sha256.Sum256([]byte(in.CodeVerifier))
		if base64.RawURLEncoding.EncodeToString(sum[:]) == f.start.CodeChallenge {
			f.canceled++
		}
		w.WriteHeader(http.StatusNoContent)
	case r.URL.Path == "/api/cli-login/REQ1/token":
		f.collects++
		var in gen.CLILoginCollect
		_ = json.NewDecoder(r.Body).Decode(&in)
		sum := sha256.Sum256([]byte(in.CodeVerifier))
		if base64.RawURLEncoding.EncodeToString(sum[:]) != f.start.CodeChallenge || (!f.start.Device && stringValue(in.Code) != "one-time") {
			http.Error(w, "bad proof", http.StatusTeapot)
			return
		}
		if f.collects <= f.pending {
			reply(http.StatusAccepted, gen.CLILoginPending{})
			return
		}
		if f.collectReply != nil {
			f.collectReply(w)
			return
		}
		f.made++
		reply(http.StatusOK, gen.CLILoginToken{Value: testToken(f.made), Username: f.username, Token: gen.Token{Id: fmt.Sprintf("T%d", f.made),
			Name: "cli", Scope: f.start.Scope, ExpiresAt: time.Date(2027, 1, 24, 0, 0, 0, 0, time.UTC)}})
	case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/api/me/tokens/"):
		if f.revokeReply != nil {
			f.revokeReply(w)
			return
		}
		if f.revokeStatus == http.StatusNoContent {
			f.revoked = append(f.revoked, strings.TrimPrefix(r.URL.Path, "/api/me/tokens/")+" "+r.Header.Get("Authorization"))
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if f.revokeStatus == http.StatusFound {
			w.Header().Set("Location", "https://elsewhere.example.com/")
		}
		reply(f.revokeStatus, gen.Error{Error: gen.ErrorBody{Code: "x", Message: "no \x1b[2Jthanks"}})
	default:
		reply(http.StatusOK, map[string]any{"items": []any{}})
	}
}

// answer makes a reply with a status and body.
func answer(status int, body string) func(http.ResponseWriter) {
	return func(w http.ResponseWriter) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}
}

// loginEnv is a home without saved tokens, and a browser that hands the
// test the pages it is sent to.
type loginEnv struct {
	t     *testing.T
	creds string
	// pages gets a line for each page the browser is sent to.
	pages *bufio.Reader
	clk   *clock.Fake
	// tmp is the folder of temporary files.
	tmp string
	// input is what the user answers questions with.
	input string
	// noInput makes questions fail, as without a terminal.
	noInput bool
}

// noInputUI is a Ui without a terminal to ask on.
type noInputUI struct{ *cli.MockUi }

func (noInputUI) Ask(string) (string, error) {
	return "", &command.NoInputError{Reason: "stdin is not a terminal"}
}

func newLoginEnv(t *testing.T) *loginEnv {
	t.Helper()
	dir := t.TempDir()
	e := &loginEnv{t: t, creds: filepath.Join(dir, "tidepool", "credentials.json"),
		clk: clock.NewFake(time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC))}
	opened := filepath.Join(dir, "opened")
	if err := os.Mkdir(opened, 0o700); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(opened, "pages")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	// Open for writing too, so the page waits in the FIFO: on macOS, an
	// open that waits for a writer can miss one that is gone at once.
	pages, err := os.OpenFile(fifo, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		// Nothing waits for a browser, so one can start only now. With the
		// folder gone it finds no FIFO to open, which would wait forever,
		// and makes no file in its place while the folder is removed.
		if err := os.Rename(opened, opened+"-done"); err != nil {
			t.Error(err)
		}
		_ = pages.Close()
	})
	e.pages = bufio.NewReader(pages)
	script := filepath.Join(dir, "browser")
	if err := os.WriteFile(script, []byte("printf '%s\\n' \"$1\" > '"+fifo+"'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	e.tmp = filepath.Join(dir, "tmp")
	if err := os.Mkdir(e.tmp, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]string{"XDG_CONFIG_HOME": dir, "BROWSER": "/bin/sh " + script, "DISPLAY": ":0", "TMPDIR": e.tmp,
		"SSH_CONNECTION": "", "SSH_TTY": "", "TIDEPOOL_SERVER": "", "TIDEPOOL_TOKEN_FILE": ""} {
		t.Setenv(name, value)
	}
	// Setenv puts these back; a variable that is set but empty is refused.
	for _, name := range []string{"TIDEPOOL_SERVER", "TIDEPOOL_TOKEN_FILE"} {
		if err := os.Unsetenv(name); err != nil {
			t.Fatal(err)
		}
	}
	return e
}

// loginRun is a tidepool login that runs in the background.
type loginRun struct {
	ui   *cli.MockUi
	done chan int
	// polled gets a value each time the run has asked for its token.
	polled pollSignal
}

// pollSignal is a transport that says when a request for a token, or for
// the user's SSH keys, was answered.
type pollSignal chan struct{}

func (p pollSignal) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := http.DefaultTransport.RoundTrip(r)
	if strings.HasSuffix(r.URL.Path, "/token") || r.URL.Path == "/api/me/keys" {
		p <- struct{}{}
	}
	return resp, err
}

// start runs tidepool login, or logout when that is the first argument.
func (e *loginEnv) start(ctx context.Context, args ...string) *loginRun {
	r := &loginRun{ui: cli.NewMockUi(), done: make(chan int, 1), polled: make(pollSignal, 100)}
	meta := command.NewMeta(ctx, "tidepool", "dev")
	r.ui.InputReader = strings.NewReader(e.input)
	meta.Ui = r.ui
	if e.noInput {
		meta.Ui = noInputUI{r.ui}
	}
	var c cli.Command = &LoginCommand{apiCommand: apiCommand{Meta: *meta, httpClient: &http.Client{Transport: r.polled}}, clock: e.clk}
	if len(args) > 0 && args[0] == "logout" {
		c, args = &LogoutCommand{apiCommand: apiCommand{Meta: *meta}}, args[1:]
	}
	go func() { r.done <- c.Run(args) }()
	return r
}

// end waits for the run, and returns its exit code and all it printed.
func (r *loginRun) end() (int, string) {
	code := <-r.done
	return code, r.ui.OutputWriter.String() + r.ui.ErrorWriter.String()
}

func (e *loginEnv) run(args ...string) (int, string) {
	return e.start(e.t.Context(), args...).end()
}

// opened returns the page the browser was sent to.
func (e *loginEnv) opened() string {
	e.t.Helper()
	page, err := e.pages.ReadString('\n')
	if err != nil {
		e.t.Fatal(err)
	}
	return e.redirect(strings.TrimSuffix(page, "\n"))
}

// redirect returns where the file the browser was given goes on to. Only
// the user may be able to read it, and the page isn't an argument.
func (e *loginEnv) redirect(file string) string {
	e.t.Helper()
	path, ok := strings.CutPrefix(file, "file://")
	if !ok || strings.Contains(file, "REQ1") {
		e.t.Fatalf("the browser was given %q", file)
	}
	for p, want := range map[string]fs.FileMode{path: 0o600, filepath.Dir(path): 0o700} {
		if info, err := os.Stat(p); err != nil || info.Mode().Perm() != want {
			e.t.Fatalf("%s = %v, %v", p, info, err)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		e.t.Fatal(err)
	}
	m := regexp.MustCompile(`http-equiv="refresh" content="0; url=([^"]*)"`).FindSubmatch(data)
	if m == nil {
		e.t.Fatalf("page = %s", data)
	}
	return html.UnescapeString(string(m[1]))
}

func (e *loginEnv) saved() credentials {
	e.t.Helper()
	var c credentials
	data, err := os.ReadFile(e.creds)
	if errors.Is(err, fs.ErrNotExist) {
		return c
	}
	if err != nil {
		e.t.Fatal(err)
	}
	if err := json.Unmarshal(data, &c); err != nil {
		e.t.Fatal(err)
	}
	return c
}

// comeBack sends the browser back to the CLI's listener.
func comeBack(t *testing.T, port int, host, method, pathQuery string) (int, http.Header, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, fmt.Sprintf("http://127.0.0.1:%d%s", port, pathQuery), nil)
	if err != nil {
		t.Fatal(err)
	}
	if host != "" {
		req.Host = host
	}
	resp, err := newClient(nil).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, string(body)
}

// signInBrowser runs tidepool login through the browser to its end.
func (e *loginEnv) signInBrowser(f *fakeLoginServer, args ...string) (int, string) {
	e.t.Helper()
	r := e.start(e.t.Context(), append([]string{"--server", f.URL}, args...)...)
	if page := e.opened(); page != f.URL+"/cli/REQ1" {
		e.t.Fatalf("opened %q", page)
	}
	if code, _, _ := comeBack(e.t, *f.start.Port, "", http.MethodGet, "/callback?code=one-time&state="+*f.start.State); code != http.StatusOK {
		e.t.Fatalf("callback = %d", code)
	}
	return r.end()
}

func TestLoginBrowser(t *testing.T) {
	e := newLoginEnv(t)
	f := newFakeLoginServer(t)
	r := e.start(t.Context(), "--server", f.URL+"/")
	if page := e.opened(); page != f.URL+"/cli/REQ1" {
		t.Fatalf("opened %q", page)
	}
	port, state := *f.start.Port, *f.start.State
	good := "/callback?code=one-time&state=" + state
	// None of these end the wait or say what is listening.
	for name, try := range map[string][3]string{
		"no state":         {"", http.MethodGet, "/callback?code=evil"},
		"wrong state":      {"", http.MethodGet, "/callback?code=evil&state=" + strings.Repeat("x", 43)},
		"another host":     {"evil.example.com", http.MethodGet, good},
		"localhost":        {fmt.Sprintf("localhost:%d", port), http.MethodGet, good},
		"a post":           {"", http.MethodPost, good},
		"another path":     {"", http.MethodGet, "/?code=one-time&state=" + state},
		"neither answer":   {"", http.MethodGet, "/callback?state=" + state},
		"a bad query":      {"", http.MethodGet, good + "&x=%zz"},
		"denied, no state": {"", http.MethodGet, "/callback?error=access_denied"},
	} {
		if code, h, body := comeBack(t, port, try[0], try[1], try[2]); code != http.StatusNotFound || body != "" || h.Get("Content-Type") != "" {
			t.Errorf("%s = %d %q %v", name, code, body, h)
		}
	}
	code, h, body := comeBack(t, port, "", http.MethodGet, good)
	if code != http.StatusOK || !strings.Contains(body, "close this page") || strings.Contains(body, "one-time") ||
		h.Get("Cache-Control") != "no-store" || !strings.Contains(h.Get("Content-Security-Policy"), "default-src 'none'") {
		t.Errorf("callback = %d %v %q", code, h, body)
	}
	status, out := r.end()
	if status != 0 || !strings.Contains(out, "Signed in to "+f.URL+" as ve[31mra, with the vm_control scope until 2027-01-24") ||
		strings.Contains(out, "\x1b[31m") || strings.Contains(out, testToken(1)) {
		t.Errorf("login = %d %q", status, out)
	}
	if !strings.Contains(out, testCheckCode) {
		t.Errorf("no check code in %q", out)
	}
	if left, err := os.ReadDir(e.tmp); err != nil || len(left) != 0 {
		t.Errorf("left %v, %v", left, err)
	}
	if _, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d%s", port, good)); err == nil { //nolint:bodyclose,noctx // it fails
		t.Error("still listening")
	}
	for _, b := range f.bearers {
		if b != "" {
			t.Errorf("signing in sent %q", b)
		}
	}
	saved := e.saved()
	if s := saved.Servers[f.URL]; saved.Default != f.URL || s.Token != testToken(1) || s.TokenID != "T1" {
		t.Errorf("saved = %+v", saved)
	}
	for path, want := range map[string]fs.FileMode{e.creds: 0o600, filepath.Dir(e.creds): 0o700} {
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != want {
			t.Errorf("%s = %v, %v", path, info.Mode(), err)
		}
	}

	// Commands use the server and its token without being told.
	ok(t, "groups", "list")
	if last := f.bearers[len(f.bearers)-1]; last != "Bearer "+testToken(1) {
		t.Errorf("groups list sent %q", last)
	}
	// Another server never gets it.
	other := newFakeLoginServer(t)
	if out := fail(t, "groups", "list", "--server", other.URL); !strings.Contains(out, "no API token for "+other.URL) || !strings.Contains(out, "`tidepool login --server "+other.URL+"`") || len(other.bearers) != 0 {
		t.Errorf("another server = %q, %v", out, other.bearers)
	}

	// Signing in again replaces the token and revokes the old one, with
	// the old one.
	t.Setenv("TIDEPOOL_TOKEN_FILE", "/some/file")
	if status, out := e.signInBrowser(f, "--scope", "admin"); status != 0 || !strings.Contains(out, "TIDEPOOL_TOKEN_FILE is set") {
		t.Errorf("again = %d %q", status, out)
	}
	if len(f.revoked) != 1 || f.revoked[0] != "T1 Bearer "+testToken(1) {
		t.Errorf("revoked = %q", f.revoked)
	}
	f.revokeStatus = http.StatusInternalServerError
	if status, out := e.signInBrowser(f); status != 0 || !strings.Contains(out, "replaces couldn't be revoked") || strings.Contains(out, "\x1b[2J") {
		t.Errorf("an old token that stays = %d %q", status, out)
	}
	if got := e.saved().Servers[f.URL].TokenID; got != "T3" {
		t.Errorf("saved %s", got)
	}
}

func TestLoginBrowserEnds(t *testing.T) {
	e := newLoginEnv(t)
	f := newFakeLoginServer(t)
	args := []string{"--server", f.URL}

	r := e.start(t.Context(), args...)
	e.opened()
	comeBack(t, *f.start.Port, "", http.MethodGet, "/callback?error=access_denied&state="+*f.start.State)
	if code, out := r.end(); code == 0 || !strings.Contains(out, "denied") {
		t.Errorf("denied = %d %q", code, out)
	}

	r = e.start(t.Context(), args...)
	e.opened()
	if err := e.clk.BlockUntil(t.Context(), 1); err != nil {
		t.Fatal(err)
	}
	e.clk.Advance(10 * time.Minute)
	if code, out := r.end(); code == 0 || !strings.Contains(out, "in time") {
		t.Errorf("timeout = %d %q", code, out)
	}

	ctx, cancel := context.WithCancel(t.Context())
	r = e.start(ctx, args...)
	e.opened()
	cancel()
	if code, _ := r.end(); code != command.ExitCodeInterrupt {
		t.Errorf("interrupted = %d", code)
	}
	if f.canceled != 1 {
		t.Errorf("%d requests were withdrawn", f.canceled)
	}

	f.pending = 1 << 30
	if code, out := e.signInBrowser(f); code == 0 || !strings.Contains(out, "isn't approved yet") {
		t.Errorf("pending = %d %q", code, out)
	}
	if len(e.saved().Servers) != 0 {
		t.Errorf("saved = %+v", e.saved())
	}

	// A browser that doesn't start leaves the link to open by hand.
	t.Setenv("BROWSER", "/nonexistent/browser")
	r = e.start(t.Context(), args...)
	if err := e.clk.BlockUntil(t.Context(), 1); err != nil {
		t.Fatal(err)
	}
	e.clk.Advance(10 * time.Minute)
	if code, out := r.end(); code == 0 || !strings.Contains(out, "Can't open the browser") || !strings.Contains(out, "/cli/REQ1") {
		t.Errorf("no browser = %d %q", code, out)
	}
}

// poll lets the device flow ask the server once more.
func (e *loginEnv) poll() {
	e.t.Helper()
	if err := e.clk.BlockUntil(e.t.Context(), 2); err != nil {
		e.t.Fatal(err)
	}
	e.clk.Advance(2 * time.Second)
}

func TestLoginDevice(t *testing.T) {
	e := newLoginEnv(t)
	f := newFakeLoginServer(t)
	f.pending = 2
	// SSH picks the code by itself.
	t.Setenv("SSH_CONNECTION", "192.0.2.1 1 192.0.2.2 22")
	r := e.start(t.Context(), "--server", f.URL, "--scope", "read")
	code, out := e.pollUntilDone(r)
	if code != 0 || !strings.Contains(out, f.URL+"/cli\n") || !strings.Contains(out, testUserCode) || f.collects != 3 {
		t.Errorf("login = %d %q after %d", code, out, f.collects)
	}
	if f.start.Port != nil || f.start.State != nil || !f.start.Device || f.start.Scope != gen.TokenScopeRead {
		t.Errorf("start = %+v", f.start)
	}
	if code, out := e.run("--server", f.URL, "--scope", "admin"); code == 0 || !strings.Contains(out, "takes a browser on this machine") {
		t.Errorf("admin over SSH = %d %q", code, out)
	}

	f.pending = 1 << 30
	r = e.start(t.Context(), "--server", f.URL, "--device")
	if err := e.clk.BlockUntil(t.Context(), 2); err != nil {
		t.Fatal(err)
	}
	e.clk.Advance(10 * time.Minute)
	if code, out := r.end(); code == 0 || !strings.Contains(out, "in time") {
		t.Errorf("timeout = %d %q", code, out)
	}

	f.pending = 0
	for body, want := range map[string]string{
		`{"error":{"code":"access_denied","message":"The \u001b[2Jrequest was denied"}}`: "The [2Jrequest was denied",
		`{"error":{"code":"cli_login_invalid","message":"no longer valid"}}`:             "no longer valid",
	} {
		f.collectReply = answer(http.StatusForbidden, body)
		if code, out := e.pollUntilDone(e.start(t.Context(), "--server", f.URL, "--device")); code == 0 || !strings.Contains(out, want) {
			t.Errorf("refused = %d %q", code, out)
		}
	}
	// A token that isn't one is never saved.
	f.collectReply = answer(http.StatusOK, `{"value":"tp_\nx","username":"u","token":{"id":"T","scope":"read","expires_at":"2027-01-01T00:00:00Z"}}`)
	if code, out := e.pollUntilDone(e.start(t.Context(), "--server", f.URL, "--device")); code == 0 || !strings.Contains(out, "response isn't valid") {
		t.Errorf("a bad token = %d %q", code, out)
	}
	if e.saved().Servers[f.URL].TokenID != "T1" {
		t.Errorf("saved = %+v", e.saved())
	}

	ctx, cancel := context.WithCancel(t.Context())
	r = e.start(ctx, "--server", f.URL, "--device")
	if err := e.clk.BlockUntil(ctx, 2); err != nil {
		t.Fatal(err)
	}
	cancel()
	if code, _ := r.end(); code != command.ExitCodeInterrupt {
		t.Errorf("interrupted = %d", code)
	}
	if f.canceled != 1 {
		t.Errorf("%d requests were withdrawn", f.canceled)
	}
}

// pollUntilDone moves the clock on by one poll at a time, each once the
// one before was answered, until the run ends.
func (e *loginEnv) pollUntilDone(r *loginRun) (int, string) {
	e.t.Helper()
	stop, cancel := context.WithCancel(e.t.Context())
	defer cancel()
	go func() {
		for e.clk.BlockUntil(stop, 2) == nil {
			e.clk.Advance(2 * time.Second)
			select {
			case <-r.polled:
			case <-stop.Done():
			}
		}
	}()
	return r.end()
}

// TestLoginDeviceOffline checks that a network that goes away and comes
// back doesn't end the wait.
func TestLoginDeviceOffline(t *testing.T) {
	e := newLoginEnv(t)
	f := newFakeLoginServer(t)
	drops := 0
	f.collectReply = func(w http.ResponseWriter) {
		drops++
		if drops > 2 {
			f.collectReply = nil
			answer(http.StatusBadGateway, "<html>")(w)
			return
		}
		conn, _, err := http.NewResponseController(w).Hijack()
		if err == nil {
			_ = conn.Close()
		}
	}
	if code, out := e.pollUntilDone(e.start(t.Context(), "--server", f.URL, "--device")); code != 0 || drops != 3 {
		t.Errorf("login = %d %q after %d", code, out, drops)
	}
}

func TestLoginInterruptedWithToken(t *testing.T) {
	e := newLoginEnv(t)
	f := newFakeLoginServer(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	f.collectReply = func(w http.ResponseWriter) {
		cancel()
		answer(http.StatusOK, `{"value":"`+testToken(9)+`","username":"u","token":{"id":"T9","scope":"read","expires_at":"2027-01-01T00:00:00Z"}}`)(w)
	}
	r := e.start(ctx, "--server", f.URL, "--device")
	e.poll()
	if code, _ := r.end(); code != command.ExitCodeInterrupt {
		t.Errorf("login = %d", code)
	}
	if len(f.revoked) != 1 || f.revoked[0] != "T9 Bearer "+testToken(9) || len(e.saved().Servers) != 0 {
		t.Errorf("revoked %q, saved %+v", f.revoked, e.saved())
	}
}

func TestLoginRefuses(t *testing.T) {
	e := newLoginEnv(t)
	f := newFakeLoginServer(t)
	for args, want := range map[string]string{
		"logout --all --server " + f.URL: "not both",
		"--scope everything":             "--scope must be",
		"--device --scope admin":         "can't ask for the admin scope",
		"--no-input --server " + f.URL:   "takes a person at a browser",
		"":                               "no server given",
		"--server http://example.com":    "plain HTTP",
		"logout":                         "no server given",
		"logout --all":                   "no tokens are saved",
		"logout --server " + f.URL:       "no token is saved for " + f.URL,
	} {
		if code, out := e.run(strings.Fields(args)...); code == 0 || !strings.Contains(out, want) {
			t.Errorf("%q = %d %q", args, code, out)
		}
	}
	for name, c := range map[string]struct {
		reply func(http.ResponseWriter)
		want  string
	}{
		"an older server": {answer(http.StatusNotFound, ""), "doesn't take tidepool login"},
		"an auth proxy":   {answer(http.StatusUnauthorized, ""), "let /api/cli-login through"},
		"a full server":   {answer(http.StatusTooManyRequests, `{"error":{"code":"rate_limited","message":"Too many"}}`), "Too many"},
		"a redirect": {func(w http.ResponseWriter) {
			w.Header().Set("Location", "https://x.example.com")
			w.WriteHeader(http.StatusFound)
		}, "doesn't follow"},
		"a path as id":  {answer(http.StatusCreated, `{"id":"../../x","user_code":"BCDF-GHJK","expires_in":600,"interval":2}`), "response isn't valid"},
		"no check code": {answer(http.StatusCreated, `{"id":"REQ1","user_code":"BCDF-GHJK","expires_in":600,"interval":2}`), "response isn't valid"},
		"a bad code":    {answer(http.StatusCreated, `{"id":"REQ1","user_code":"\u001b[2J","expires_in":600,"interval":2}`), "response isn't valid"},
	} {
		f.startReply = c.reply
		for _, args := range [][]string{{"--server", f.URL, "--device"}, {"--server", f.URL}} {
			// The browser's flow has no code to type, and the device's no
			// check code.
			if (name == "a bad code" && len(args) == 2) || (name == "no check code" && len(args) == 3) {
				continue
			}
			if code, out := e.run(args...); code == 0 || !strings.Contains(out, c.want) {
				t.Errorf("%s = %d %q", name, code, out)
			}
		}
	}
}

// TestLoginSaveFails checks that a token that can't be saved is revoked.
func TestLoginSaveFails(t *testing.T) {
	e := newLoginEnv(t)
	f := newFakeLoginServer(t)
	dir := filepath.Dir(e.creds)
	if err := os.WriteFile(dir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	// A folder that can't be made is found before asking for a token.
	if code, out := e.run("--server", f.URL, "--device"); code == 0 || !strings.Contains(out, "can't read the saved tokens") || f.start.Device {
		t.Errorf("a file in the folder's place = %d %q", code, out)
	}
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	spoil := func(w http.ResponseWriter) {
		if err := os.RemoveAll(dir); err != nil {
			t.Error(err)
		}
		if err := os.WriteFile(dir, nil, 0o600); err != nil {
			t.Error(err)
		}
		answer(http.StatusOK, `{"value":"`+testToken(9)+`","username":"u","token":{"id":"T9","name":"n","scope":"read","expires_at":"2027-01-01T00:00:00Z"}}`)(w)
	}
	f.collectReply = spoil
	if code, out := e.pollUntilDone(e.start(t.Context(), "--server", f.URL, "--device")); code == 0 || strings.Contains(out, "Signed in") {
		t.Errorf("login = %d %q", code, out)
	}
	if len(f.revoked) != 1 || f.revoked[0] != "T9 Bearer "+testToken(9) {
		t.Errorf("revoked = %q", f.revoked)
	}
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	f.revokeStatus = http.StatusInternalServerError
	if code, out := e.pollUntilDone(e.start(t.Context(), "--server", f.URL, "--device")); code == 0 || !strings.Contains(out, `Revoke "n" on the Account page of u`) {
		t.Errorf("a token that stays = %d %q", code, out)
	}
}

func (e *loginEnv) write(creds credentials) {
	e.t.Helper()
	if err := writeCredentials(e.creds, creds); err != nil {
		e.t.Fatal(err)
	}
}

func TestLogout(t *testing.T) {
	e := newLoginEnv(t)
	f, g := newFakeLoginServer(t), newFakeLoginServer(t)
	expires := time.Date(2027, 1, 24, 0, 0, 0, 0, time.UTC)
	both := func() credentials {
		return credentials{Default: f.URL, Servers: map[string]savedToken{
			f.URL: {Token: testToken(1), TokenID: "F1", ExpiresAt: expires},
			g.URL: {Token: testToken(2), TokenID: "G1", ExpiresAt: expires},
		}}
	}
	e.write(both())
	if code, out := e.run("logout"); code != 0 || !strings.Contains(out, "Revoked and forgot the token for "+f.URL) {
		t.Errorf("revoke = %d %q", code, out)
	}
	if len(f.revoked) != 1 || f.revoked[0] != "F1 Bearer "+testToken(1) || len(g.bearers) != 0 {
		t.Errorf("revoked %q, and the other server saw %q", f.revoked, g.bearers)
	}
	// The server that is left is the default.
	if s := e.saved(); s.Default != g.URL || len(s.Servers) != 1 {
		t.Errorf("saved = %+v", s)
	}

	e.write(both())
	if code, out := e.run("logout", "--local", "--server", g.URL); code != 0 || !strings.Contains(out, "stays valid there until 2027-01-24") || len(g.bearers) != 0 {
		t.Errorf("local = %d %q", code, out)
	}
	if s := e.saved(); s.Default != f.URL || len(s.Servers) != 1 {
		t.Errorf("saved = %+v", s)
	}

	for status, want := range map[int]struct {
		text string
		kept bool
	}{
		http.StatusNotFound:            {"Revoked and forgot", false},
		http.StatusUnauthorized:        {"refused the token (no [2Jthanks)", false},
		http.StatusInternalServerError: {"are still saved", true},
		// The token isn't sent where a redirect points.
		http.StatusFound: {"doesn't follow", true},
	} {
		e.write(both())
		f.revokeStatus = status
		code, out := e.run("logout")
		if _, kept := e.saved().Servers[f.URL]; !strings.Contains(out, want.text) || kept != want.kept || (code != 0) != want.kept || strings.Contains(out, "\x1b[2J") {
			t.Errorf("%d = %d %q, kept %v", status, code, out, kept)
		}
	}

	// Only 204 says the token is revoked: a proxy's sign-in page doesn't.
	e.write(both())
	f.revokeReply = func(w http.ResponseWriter) { _, _ = io.WriteString(w, "<html>Sign in") }
	if code, out := e.run("logout"); code == 0 || !strings.Contains(out, "200 OK, isn't a Tidepool server's") || e.saved().Servers[f.URL].TokenID != "F1" {
		t.Errorf("a proxy's page = %d %q", code, out)
	}

	// A proxy's own answer says nothing about the token.
	for _, status := range []int{http.StatusNotFound, http.StatusUnauthorized} {
		e.write(both())
		f.revokeReply = func(w http.ResponseWriter) { w.WriteHeader(status) }
		if code, out := e.run("logout"); code == 0 || e.saved().Servers[f.URL].TokenID != "F1" {
			t.Errorf("a proxy's %d = %d %q", status, code, out)
		}
	}
	f.revokeReply = nil

	// One that fails doesn't stop the others.
	e.write(both())
	f.revokeStatus = http.StatusInternalServerError
	if code, out := e.run("logout", "--all"); code == 0 || !strings.Contains(out, "Revoked and forgot the token for "+g.URL) {
		t.Errorf("all = %d %q", code, out)
	}
	if s := e.saved(); len(s.Servers) != 1 || s.Servers[f.URL].TokenID != "F1" {
		t.Errorf("saved = %+v", s)
	}

	// A token saved meanwhile stays.
	c := &LogoutCommand{apiCommand: apiCommand{Meta: *command.NewMeta(t.Context(), "tidepool", "dev")}}
	if err := c.forget(t.Context(), f.URL, "older"); err != nil || len(e.saved().Servers) != 1 {
		t.Errorf("forget = %v, %+v", err, e.saved())
	}
	// Forgetting that can't be saved is an error.
	f.revokeStatus = http.StatusNoContent
	t.Setenv("XDG_CACHE_HOME", "/dev/null")
	if code, _ := e.run("logout"); code == 0 {
		t.Error("revoked without the lock")
	}
}

func TestCredentialsFile(t *testing.T) {
	e := newLoginEnv(t)
	c := &apiCommand{Meta: *command.NewMeta(t.Context(), "tidepool", "dev")}
	read := func() string {
		_, err := c.readCredentials()
		if err == nil {
			return ""
		}
		return err.Error()
	}
	if got := read(); got != "" {
		t.Errorf("no file = %q", got)
	}
	e.write(credentials{})
	if got, err := c.readCredentials(); err != nil || got.Servers == nil {
		t.Errorf("an empty file = %+v, %v", got, err)
	}
	chmod := func(path string, mode fs.FileMode) {
		t.Helper()
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
	}
	dir := filepath.Dir(e.creds)
	chmod(e.creds, 0o640)
	if got := read(); !strings.Contains(got, "other users can read") {
		t.Errorf("a readable file = %q", got)
	}
	for _, args := range [][]string{{"logout"}, {"--device", "--server", "https://x.example.com"}} {
		if code, out := e.run(args...); code == 0 || !strings.Contains(out, "other users can read") {
			t.Errorf("login %v = %d %q", args, code, out)
		}
	}
	if out := fail(t, "groups", "list", "--server", "https://x.example.com"); !strings.Contains(out, "other users can read") {
		t.Errorf("a command = %q", out)
	}
	if out := fail(t, "groups", "list"); !strings.Contains(out, "other users can read") {
		t.Errorf("a command without a server = %q", out)
	}
	chmod(e.creds, 0o600)
	chmod(dir, 0o770)
	if got := read(); !strings.Contains(got, "other users can change") {
		t.Errorf("a writable folder = %q", got)
	}
	chmod(dir, 0o700)
	if err := os.WriteFile(e.creds, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := read(); !strings.Contains(got, "can't read the saved tokens in") {
		t.Errorf("a broken file = %q", got)
	}
	if err := os.Remove(e.creds); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(e.creds, "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := writeCredentials(e.creds, credentials{}); err == nil {
		t.Error("replaced a folder")
	}
	if left, _ := filepath.Glob(filepath.Join(dir, ".credentials-*")); len(left) != 0 {
		t.Errorf("left %v", left)
	}
	if err := os.RemoveAll(e.creds); err != nil {
		t.Fatal(err)
	}
	chmod(dir, 0o500)
	defer chmod(dir, 0o700)
	if os.Geteuid() != 0 {
		if err := c.changeCredentials(t.Context(), func(*credentials) {}); err == nil || !strings.Contains(err.Error(), "can't save the tokens") {
			t.Errorf("a read-only folder = %v", err)
		}
	}
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("HOME", "")
	if got := read(); !strings.Contains(got, "can't find where") {
		t.Errorf("no home = %q", got)
	}
	if err := c.changeCredentials(t.Context(), nil); err == nil {
		t.Error("changed without a home")
	}
}

func TestServerKey(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"HTTPS://Tidepool.Example.com:443/": "https://tidepool.example.com",
		"https://x:8443/team//":             "https://x:8443/team",
		"http://localhost:80":               "http://localhost",
		"https://x:80":                      "https://x:80",
		"http://[::1]:8484":                 "http://[::1]:8484",
		"%":                                 "%",
	} {
		if got := serverKey(in); got != want {
			t.Errorf("serverKey(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestBrowserCommands(t *testing.T) {
	t.Parallel()
	look := func(name string) (string, error) { return "/bin/" + name, nil }
	missing := func(string) (string, error) { return "", errors.New("missing") }
	for name, c := range map[string]struct {
		goos string
		env  map[string]string
		look func(string) (string, error)
		want string
	}{
		"macOS":                     {"darwin", nil, look, "/bin/open"},
		"BROWSER":                   {"linux", map[string]string{"DISPLAY": ":0", "BROWSER": "firefox --new-window"}, look, "firefox --new-window"},
		"a list":                    {"darwin", map[string]string{"BROWSER": "firefox %s: :w3m"}, look, "firefox %s|w3m"},
		"an empty list":             {"darwin", map[string]string{"BROWSER": ":"}, look, "/bin/open"},
		"SSH":                       {"darwin", map[string]string{"BROWSER": "firefox", "SSH_CONNECTION": "x"}, look, ""},
		"SSH with a tty":            {"darwin", map[string]string{"SSH_TTY": "/dev/ttys1"}, look, ""},
		"Linux, X11":                {"linux", map[string]string{"DISPLAY": ":0"}, look, "/bin/xdg-open"},
		"Linux, Wayland":            {"linux", map[string]string{"WAYLAND_DISPLAY": "w"}, look, "/bin/xdg-open"},
		"Linux, no display":         {"linux", nil, look, ""},
		"BROWSER without a display": {"linux", map[string]string{"BROWSER": "firefox"}, look, ""},
		"no xdg-open":               {"linux", map[string]string{"DISPLAY": ":0"}, missing, ""},
	} {
		var got []string
		for _, argv := range browserCommands(c.goos, func(k string) string { return c.env[k] }, c.look) {
			got = append(got, strings.Join(argv, " "))
		}
		if strings.Join(got, "|") != c.want {
			t.Errorf("%s = %q", name, got)
		}
	}
}

func TestBrowserArgs(t *testing.T) {
	t.Parallel()
	const target = "file:///a;$(b)%s"
	for in, want := range map[string]string{
		"firefox":             "firefox|" + target,
		"firefox --url=%s -x": "firefox|--url=" + target + "|-x",
		"firefox 100%% %s":    "firefox|100%|" + target,
		"firefox %%s":         "firefox|%s|" + target,
	} {
		argv := strings.Fields(in)
		if got := strings.Join(browserArgs(argv, target), "|"); got != want {
			t.Errorf("%q = %q, want %q", in, got, want)
		}
		if strings.Join(argv, " ") != in {
			t.Errorf("%q was changed", in)
		}
	}
}

// TestLoginBrowserList checks that a browser that isn't there is passed
// over for the next one.
func TestLoginBrowserList(t *testing.T) {
	e := newLoginEnv(t)
	f := newFakeLoginServer(t)
	t.Setenv("BROWSER", "/nonexistent/browser %s:"+os.Getenv("BROWSER")+" %s")
	if code, out := e.signInBrowser(f); code != 0 || strings.Contains(out, "Can't open") {
		t.Errorf("login = %d %q", code, out)
	}
	// Without a folder for the page there is only the printed link: the
	// link isn't put on a command line.
	t.Setenv("TMPDIR", "/nonexistent")
	r := e.start(t.Context(), "--server", f.URL)
	if err := e.clk.BlockUntil(t.Context(), 1); err != nil {
		t.Fatal(err)
	}
	e.clk.Advance(10 * time.Minute)
	if code, out := r.end(); code == 0 || !strings.Contains(out, "Can't open the browser") || !strings.Contains(out, "/cli/REQ1") {
		t.Errorf("no folder = %d %q", code, out)
	}
	if n := e.pages.Buffered(); n != 0 {
		t.Errorf("a browser was started")
	}
}

// TestTokenFileNeedsServer checks that a token of the user's own never
// goes to the server last signed in to.
func TestTokenFileNeedsServer(t *testing.T) {
	e := newLoginEnv(t)
	f := newFakeLoginServer(t)
	e.write(credentials{Default: f.URL, Servers: map[string]savedToken{f.URL: {Token: testToken(1), TokenID: "F1"}}})
	file := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(file, []byte(testToken(7)), 0o600); err != nil {
		t.Fatal(err)
	}
	if out := fail(t, "groups", "list", "--token-file", file); !strings.Contains(out, "isn't sent to the saved server") {
		t.Errorf("--token-file = %q", out)
	}
	t.Setenv("TIDEPOOL_TOKEN_FILE", file)
	if out := fail(t, "groups", "list"); !strings.Contains(out, "Name the token's server with --server") {
		t.Errorf("TIDEPOOL_TOKEN_FILE = %q", out)
	}
	if len(f.bearers) != 0 {
		t.Fatalf("the saved server got %q", f.bearers)
	}
	ok(t, "groups", "list", "--server", f.URL)
	if len(f.bearers) != 1 || f.bearers[0] != "Bearer "+testToken(7) {
		t.Errorf("the named server got %q", f.bearers)
	}
}

// TestEmptyFlags checks that a flag or variable that is given empty isn't
// taken for one left out.
func TestEmptyFlags(t *testing.T) {
	e := newLoginEnv(t)
	f := newFakeLoginServer(t)
	e.write(credentials{Default: f.URL, Servers: map[string]savedToken{f.URL: {Token: testToken(1), TokenID: "F1"}}})
	if out := fail(t, "groups", "list", "--server", ""); !strings.Contains(out, "no server given: --server is empty") {
		t.Errorf("--server = %q", out)
	}
	if out := fail(t, "groups", "list", "--token-file", ""); !strings.Contains(out, "no API token given: --token-file is empty") {
		t.Errorf("--token-file = %q", out)
	}
	for _, args := range [][]string{{"--server", ""}, {"logout", "--server", ""}} {
		if code, out := e.run(args...); code == 0 || !strings.Contains(out, "--server is empty") {
			t.Errorf("%v = %d %q", args, code, out)
		}
	}
	for name, want := range map[string]string{"TIDEPOOL_SERVER": "no server given", "TIDEPOOL_TOKEN_FILE": "no API token given"} {
		t.Setenv(name, "")
		if out := fail(t, "groups", "list"); !strings.Contains(out, want) || !strings.Contains(out, "from "+name+" is empty") {
			t.Errorf("%s = %q", name, out)
		}
		if err := os.Unsetenv(name); err != nil {
			t.Fatal(err)
		}
	}
	if len(f.bearers) != 0 {
		t.Errorf("the saved server got %q", f.bearers)
	}
	ok(t, "groups", "list")
}

// TestLoginChecksSavingFirst checks that nobody is asked to approve a
// token that couldn't be saved.
func TestLoginChecksSavingFirst(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can write anywhere")
	}
	e := newLoginEnv(t)
	f := newFakeLoginServer(t)
	e.write(credentials{})
	dir := filepath.Dir(e.creds)
	if err := os.Chmod(dir, 0o500); err != nil { //nolint:gosec // G302: a folder
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(dir, 0o700) }() //nolint:gosec // G302: a folder
	for _, args := range [][]string{{"--server", f.URL}, {"--server", f.URL, "--device"}} {
		if code, out := e.run(args...); code == 0 || !strings.Contains(out, "can't save the tokens") {
			t.Errorf("login = %d %q", code, out)
		}
	}
	if len(f.bearers) != 0 {
		t.Errorf("the server got %d requests", len(f.bearers))
	}
}

func TestLoginOtherServerWarning(t *testing.T) {
	e := newLoginEnv(t)
	f := newFakeLoginServer(t)
	for value, want := range map[string]bool{f.URL + "/": false, "https://user:pw@other.example.com": true, "": true} {
		t.Setenv("TIDEPOOL_SERVER", value)
		code, out := e.signInBrowser(f)
		if code != 0 || strings.Contains(out, "other commands don't use this server") != want || strings.Contains(out, "pw") {
			t.Errorf("%q = %d %q", value, code, out)
		}
	}
}

// TestLoginOtherUser checks that a sign-in approved by someone else
// doesn't quietly take the place of the user's.
func TestLoginOtherUser(t *testing.T) {
	e := newLoginEnv(t)
	f := newFakeLoginServer(t)
	mine := credentials{Default: f.URL, Servers: map[string]savedToken{f.URL: {Token: testToken(8), TokenID: "MINE", Username: "vera"}}}
	f.username = "mallory"
	for name, c := range map[string]struct {
		input   string
		noInput bool
		want    string
		taken   bool
	}{
		"no":          {"n\n", false, "nothing was changed", false},
		"just enter":  {"\n", false, "nothing was changed", false},
		"no terminal": {"", true, "Confirmation required", false},
		"yes":         {"y\n", false, "Signed in to " + f.URL + " as mallory", true},
	} {
		e.write(mine)
		e.input, e.noInput, f.revoked = c.input, c.noInput, nil
		code, out := e.signInBrowser(f)
		if (code == 0) != c.taken || !strings.Contains(out, c.want) {
			t.Errorf("%s = %d %q", name, code, out)
		}
		id, made := e.saved().Servers[f.URL].TokenID, fmt.Sprintf("T%d", f.made)
		revoked := made
		if c.taken {
			revoked = "MINE"
		}
		if (id == "MINE") == c.taken || len(f.revoked) != 1 || !strings.HasPrefix(f.revoked[0], revoked+" ") {
			t.Errorf("%s: saved %s and revoked %q", name, id, f.revoked)
		}
	}
	// The same user isn't asked.
	e.write(mine)
	e.noInput, f.username = true, "vera"
	if code, out := e.signInBrowser(f); code != 0 {
		t.Errorf("the same user = %d %q", code, out)
	}
}

// TestLoginOldTokenStays checks that login says so when the token it
// replaces may still be valid, whatever refused to revoke it.
func TestLoginOldTokenStays(t *testing.T) {
	e := newLoginEnv(t)
	f := newFakeLoginServer(t)
	for name, reply := range map[string]func(http.ResponseWriter){
		"proxy_sign_in_stale": answer(http.StatusUnauthorized, `{"error":{"code":"proxy_sign_in_stale","message":"Sign in through the proxy"}}`),
		"a proxy's 401":       answer(http.StatusUnauthorized, ""),
		"a proxy's page":      answer(http.StatusOK, "<html>"),
	} {
		e.write(credentials{Servers: map[string]savedToken{f.URL: {Token: testToken(8), TokenID: "OLD", Username: f.username}}})
		f.revokeReply = reply
		if code, out := e.signInBrowser(f); code != 0 || !strings.Contains(out, "replaces couldn't be revoked") {
			t.Errorf("%s = %d %q", name, code, out)
		}
	}

	// So does an interrupt that comes with the token.
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	f.collectReply = func(w http.ResponseWriter) {
		cancel()
		answer(http.StatusOK, `{"value":"`+testToken(9)+`","username":"u","token":{"id":"T9","name":"n","scope":"read","expires_at":"2027-01-01T00:00:00Z"}}`)(w)
	}
	r := e.start(ctx, "--server", f.URL, "--device")
	e.poll()
	if code, out := r.end(); code != command.ExitCodeInterrupt || !strings.Contains(out, `Revoke "n" on the Account page of u`) {
		t.Errorf("interrupted = %d %q", code, out)
	}
}

func TestLoginText(t *testing.T) {
	t.Parallel()
	c := &LoginCommand{apiCommand: apiCommand{Meta: *command.NewMeta(t.Context(), "tidepool", "dev")}}
	help := c.Help()
	for _, want := range []string{"TIDEPOOL_SERVER", "--device", "--scope"} {
		if !strings.Contains(help, want) {
			t.Errorf("help lacks %s:\n%s", want, help)
		}
	}
	if c.Synopsis() == "" || c.AutocompleteFlags()["--scope"] == nil {
		t.Error("no synopsis or completion")
	}
	out := &LogoutCommand{apiCommand: apiCommand{Meta: *command.NewMeta(t.Context(), "tidepool", "dev")}}
	help = out.Help()
	for _, want := range []string{"TIDEPOOL_SERVER", "--local", "--all"} {
		if !strings.Contains(help, want) {
			t.Errorf("logout's help lacks %s:\n%s", want, help)
		}
	}
	if out.Synopsis() == "" || out.AutocompleteFlags()["--server"] == nil {
		t.Error("logout has no synopsis or completion")
	}
}

// TestLoginAgainstServer signs in to a real server, approving the
// request on its page.
func TestLoginAgainstServer(t *testing.T) {
	st := newServerTest(t, `server:
  http_listen: ":8484"
  metrics_listen: "off"
auth:
  bootstrap_admin: "ada:the first long password"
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
	submit := func(page string, form url.Values) *http.Response {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, page, strings.NewReader(form.Encode()))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		for _, c := range admin.cookies {
			req.AddCookie(c)
		}
		client := newClient(nil)
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp
	}
	approve := url.Values{"answer": {"approve"}, "name": {"laptop"}, "scope": {"admin"}, "expires_in_days": {"30"}}

	e := newLoginEnv(t)
	r := e.start(t.Context(), "--server", base, "--scope", "admin")
	resp := submit(e.opened(), approve)
	back, err := url.Parse(resp.Header.Get("Location"))
	if err != nil || resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("approve = %d %v", resp.StatusCode, err)
	}
	if code, _, _ := comeBack(t, mustPort(t, back), "", http.MethodGet, back.RequestURI()); code != http.StatusOK {
		t.Fatalf("callback = %d", code)
	}
	if code, out := r.end(); code != 0 || !strings.Contains(out, "as ada, with the admin scope") {
		t.Fatalf("login = %d %q", code, out)
	}
	if out := ok(t, "tokens", "list"); !strings.Contains(out, "laptop") {
		t.Errorf("tokens list = %q", out)
	}

	// With a code, which replaces the first token.
	r = e.start(t.Context(), "--device")
	if err := e.clk.BlockUntil(t.Context(), 2); err != nil {
		t.Fatal(err)
	}
	code := regexp.MustCompile(`[A-Z]{4}-[A-Z]{4}`).FindString(r.ui.OutputWriter.String())
	if resp := submit(base+"/cli", url.Values{"answer": {"approve"}, "name": {"box"}, "scope": {"read"}, "expires_in_days": {"30"}, "code": {code}}); resp.StatusCode != http.StatusOK {
		t.Fatalf("approve %q = %d", code, resp.StatusCode)
	}
	if code, out := e.pollUntilDone(r); code != 0 || strings.Contains(out, "couldn't be revoked") {
		t.Fatalf("login = %d %q", code, out)
	}
	if out := ok(t, "tokens", "list"); !strings.Contains(out, "box") || strings.Contains(out, "laptop") {
		t.Errorf("tokens list = %q", out)
	}
	if code, out := e.run("logout"); code != 0 {
		t.Errorf("revoke = %d %q", code, out)
	}
	var left gen.TokenList
	admin.do(http.MethodGet, "/api/me/tokens", nil, &left, http.StatusOK)
	if len(left.Items) != 0 {
		t.Errorf("tokens left = %+v", left.Items)
	}
}

func mustPort(t *testing.T, u *url.URL) int {
	t.Helper()
	port, err := parsePort(u.Port())
	if err != nil {
		t.Fatal(err)
	}
	return port
}

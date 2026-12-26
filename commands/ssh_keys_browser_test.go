package commands

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/josegonzalez/cli-skeleton/command"
	"github.com/mitchellh/cli"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/auth"
)

// fakeKeysServer answers what the ssh-keys commands ask, and records
// every request.
type fakeKeysServer struct {
	*httptest.Server
	mu       sync.Mutex
	keys     []gen.SSHKey
	requests []string
	// reply answers the lists of keys instead, once each.
	reply []func(http.ResponseWriter)
	// offline is whether each request for the keys, before it is sent,
	// finds no network.
	offline []bool
}

func newFakeKeysServer(t *testing.T, keys ...gen.SSHKey) *fakeKeysServer {
	t.Helper()
	f := &fakeKeysServer{keys: keys}
	f.Server = httptest.NewServer(f)
	t.Cleanup(f.Close)
	return f
}

func (f *fakeKeysServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, r.Method+" "+r.URL.String())
	if r.URL.Path == "/api/me/keys" && len(f.reply) > 0 {
		next := f.reply[0]
		f.reply = f.reply[1:]
		if next != nil {
			next(w)
			return
		}
	}
	w.Header().Set("Content-Type", "application/json")
	if r.URL.Path == "/api/me" {
		_ = json.NewEncoder(w).Encode(gen.User{Username: "ve\x1b[31mra"})
		return
	}
	_ = json.NewEncoder(w).Encode(gen.SSHKeyList{Items: f.keys})
}

func (f *fakeKeysServer) set(keys ...gen.SSHKey) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.keys = keys
}

// unplugged is pollSignal on a machine without a network for each true in
// offline, a request for the keys at a time. A server that closes the
// connection wouldn't do, as Go's client sends a GET again by itself.
type unplugged struct {
	pollSignal
	offline *[]bool
}

func (u *unplugged) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Path == "/api/me/keys" && len(*u.offline) > 0 {
		off := (*u.offline)[0]
		*u.offline = (*u.offline)[1:]
		if off {
			u.pollSignal <- struct{}{}
			return nil, errors.New("network is unreachable")
		}
	}
	return u.pollSignal.RoundTrip(r)
}

// keysRun runs ssh-keys add or rm in the background with e's clock and
// browser.
func (e *loginEnv) keysRun(ctx context.Context, f *fakeKeysServer, args ...string) *loginRun {
	e.t.Helper()
	token := filepath.Join(e.tmp, "token")
	if err := os.WriteFile(token, []byte(testToken(1)), 0o600); err != nil {
		e.t.Fatal(err)
	}
	r := &loginRun{ui: cli.NewMockUi(), done: make(chan int, 1), polled: make(pollSignal, 100)}
	meta := command.NewMeta(ctx, "tidepool", "dev")
	meta.Ui = r.ui
	base := sshKeysCommand{apiCommand: apiCommand{Meta: *meta, httpClient: &http.Client{Transport: &unplugged{r.polled, &f.offline}}}, clock: e.clk}
	var c cli.Command = &SSHKeysAddCommand{sshKeysCommand: base}
	if args[0] == "rm" {
		c = &SSHKeysRmCommand{sshKeysCommand: base}
	}
	args = append(args[1:], "--server", f.URL, "--token-file", token)
	go func() { r.done <- c.Run(args) }()
	return r
}

// page returns the address the browser was sent to.
func (e *loginEnv) page() string {
	e.t.Helper()
	page, err := e.pages.ReadString('\n')
	if err != nil {
		e.t.Fatal(err)
	}
	return strings.TrimSuffix(page, "\n")
}

// tick moves the clock on, each time once the keys were asked for, until
// the run ends.
func (e *loginEnv) tick(r *loginRun, by time.Duration) (int, string) {
	e.t.Helper()
	stop, cancel := context.WithCancel(e.t.Context())
	defer cancel()
	go func() {
		for e.clk.BlockUntil(stop, 2) == nil {
			e.clk.Advance(by)
			select {
			case <-r.polled:
			case <-stop.Done():
			}
		}
	}()
	return r.end()
}

// stdoutOf returns what run writes to os.Stdout, where --json goes.
func stdoutOf(t *testing.T, run func()) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "stdout")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = f
	run()
	os.Stdout = old
	_ = f.Close()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// testKeyFile writes a new public key to a file and returns the file and
// the key as the server lists it.
func testKeyFile(t *testing.T) (string, gen.SSHKey) {
	t.Helper()
	line, _ := testKeyPair(t)
	_, fingerprint, _, err := auth.ParsePublicKey(line)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "id.pub")
	if err := os.WriteFile(path, []byte(line+" lap\x1b[31mtop\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	name := "laptop"
	return path, gen.SSHKey{Id: "K1", Name: &name, Type: "ssh-ed25519", Fingerprint: fingerprint, PublicKey: line}
}

func TestSSHKeysAdd(t *testing.T) {
	e := newLoginEnv(t)
	path, key := testKeyFile(t)
	f := newFakeKeysServer(t)
	// The first list, then a network that goes away for a while, and a
	// proxy whose server does.
	f.offline = []bool{false, true, true}
	f.reply = []func(http.ResponseWriter){nil, answer(http.StatusBadGateway, "<html>"), answer(http.StatusServiceUnavailable, ""),
		answer(http.StatusTooManyRequests, `{"error":{"code":"rate_limited","message":"slow down"}}`), answer(http.StatusGatewayTimeout, "")}
	r := e.keysRun(t.Context(), f, "add", path)
	if page := e.page(); page != f.URL+"/account/keys" {
		t.Errorf("opened %q", page)
	}
	f.set(key)
	code, out := e.tick(r, sshKeysPoll)
	if code != 0 {
		t.Fatalf("add = %d %q", code, out)
	}
	if len(f.offline) != 0 || len(f.reply) != 0 {
		t.Errorf("the wait ended before %v and %d answers", f.offline, len(f.reply))
	}
	for _, want := range []string{key.PublicKey, key.Fingerprint, "signed in as ve", f.URL + "/account/keys", "Added the SSH key laptop"} {
		if !strings.Contains(out, want) {
			t.Errorf("add doesn't say %q: %q", want, out)
		}
	}
	if strings.Contains(out, "\x1b") {
		t.Errorf("add printed an escape: %q", out)
	}
	// Nothing but reads, none of which carry the key.
	for _, got := range f.requests {
		if got != "GET /api/me" && got != "GET /api/me/keys" {
			t.Errorf("add asked for %q", got)
		}
	}

	// One that is there already needs no browser.
	if code, out := e.keysRun(t.Context(), f, "add", path).end(); code != 0 || !strings.Contains(out, "already has the SSH key laptop") {
		t.Errorf("add again = %d %q", code, out)
	}
	if out := stdoutOf(t, func() { code, _ = e.keysRun(t.Context(), f, "add", path, "--json").end() }); code != 0 || !strings.Contains(out, `"id": "K1"`) {
		t.Errorf("add again --json = %d %q", code, out)
	}
}

func TestSSHKeysAddJSON(t *testing.T) {
	e := newLoginEnv(t)
	// Over SSH there is no browser here, and the page's address is
	// printed.
	t.Setenv("SSH_CONNECTION", "192.0.2.1 1 192.0.2.2 22")
	path, key := testKeyFile(t)
	f := newFakeKeysServer(t)
	f.reply = []func(http.ResponseWriter){answer(http.StatusOK, `{"items":[]}`)}
	f.set(key)
	var r *loginRun
	var code int
	stdout := stdoutOf(t, func() {
		r = e.keysRun(t.Context(), f, "add", path, "--json")
		code, _ = e.tick(r, sshKeysPoll)
	})
	stderr := r.ui.ErrorWriter.String()
	var got gen.SSHKey
	if err := json.Unmarshal([]byte(stdout), &got); code != 0 || err != nil || got.Id != "K1" {
		t.Errorf("add --json = %d, %v, %q", code, err, stdout)
	}
	if !strings.Contains(stderr, f.URL+"/account/keys") {
		t.Errorf("add --json said %q on stderr", stderr)
	}
}

func TestSSHKeysAddRefuses(t *testing.T) {
	e := newLoginEnv(t)
	path, _ := testKeyFile(t)
	f := newFakeKeysServer(t)

	// A private key reaches no server.
	_, private := testKeyPair(t)
	secret := filepath.Join(t.TempDir(), "id")
	if err := os.WriteFile(secret, private, 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out := e.keysRun(t.Context(), f, "add", secret).end(); code == 0 || !strings.Contains(out, "holds a private key, which was not sent anywhere") {
		t.Errorf("a private key = %d %q", code, out)
	}
	if code, out := e.keysRun(t.Context(), f, "add", path, "--no-input").end(); code == 0 || !strings.Contains(out, "takes a person at a browser") {
		t.Errorf("--no-input = %d %q", code, out)
	}
	if len(f.requests) != 0 {
		t.Errorf("requests = %q", f.requests)
	}

	refuse := answer(http.StatusForbidden, `{"error":{"code":"forbidden","message":"no more"}}`)
	f.reply = []func(http.ResponseWriter){refuse}
	if code, out := e.keysRun(t.Context(), f, "add", path).end(); code == 0 || !strings.Contains(out, "no more") {
		t.Errorf("a refused list = %d %q", code, out)
	}
	// The token is revoked while the command waits.
	f.reply = []func(http.ResponseWriter){nil, refuse}
	r := e.keysRun(t.Context(), f, "add", path)
	_ = e.page()
	if code, out := e.tick(r, sshKeysPoll); code == 0 || !strings.Contains(out, "no more") {
		t.Errorf("refused while waiting = %d %q", code, out)
	}
}

func TestSSHKeysWaitEnds(t *testing.T) {
	e := newLoginEnv(t)
	path, key := testKeyFile(t)
	f := newFakeKeysServer(t)
	t.Setenv("BROWSER", filepath.Join(t.TempDir(), "none"))
	code, out := e.tick(e.keysRun(t.Context(), f, "add", path), sshKeysWait)
	if code == 0 || !strings.Contains(out, "Can't open the browser") || !strings.Contains(out, "the key wasn't added in time") {
		t.Errorf("add without an answer = %d %q", code, out)
	}
	f.set(key)
	if code, out := e.tick(e.keysRun(t.Context(), f, "rm", "K1"), sshKeysWait); code == 0 || !strings.Contains(out, "the key wasn't deleted in time") {
		t.Errorf("rm without an answer = %d %q", code, out)
	}
	ctx, cancel := context.WithCancel(t.Context())
	r := e.keysRun(ctx, f, "rm", "K1")
	if err := e.clk.BlockUntil(t.Context(), 2); err != nil {
		t.Fatal(err)
	}
	cancel()
	if code, _ := r.end(); code != command.ExitCodeInterrupt {
		t.Errorf("interrupted = %d", code)
	}
}

func TestSSHKeysRm(t *testing.T) {
	e := newLoginEnv(t)
	_, key := testKeyFile(t)
	unnamed := gen.SSHKey{Id: "K2", Fingerprint: "SHA256:other"}
	f := newFakeKeysServer(t, key, unnamed)
	r := e.keysRun(t.Context(), f, "rm", "laptop")
	if page := e.page(); page != f.URL+"/account/keys" {
		t.Errorf("opened %q", page)
	}
	f.set(unnamed)
	code, out := e.tick(r, sshKeysPoll)
	if code != 0 || !strings.Contains(out, "Deleted the SSH key laptop ("+key.Fingerprint+")") ||
		!strings.Contains(out, "This closes the connections through the gateway that were opened with this key, and all your direct SSH connections to your servers, whichever key opened them.") {
		t.Errorf("rm = %d %q", code, out)
	}
	for _, got := range f.requests {
		if !strings.HasPrefix(got, "GET ") {
			t.Errorf("rm asked for %q", got)
		}
	}

	if out := stdoutOf(t, func() {
		r = e.keysRun(t.Context(), f, "rm", "SHA256:other", "--json")
		_ = e.page()
		f.set()
		code, _ = e.tick(r, sshKeysPoll)
	}); code != 0 || !strings.Contains(out, `"id": "K2"`) {
		t.Errorf("rm --json = %d %q", code, out)
	}

	if code, out := e.keysRun(t.Context(), f, "rm", "nope").end(); code == 0 || !strings.Contains(out, "you have no SSH key") {
		t.Errorf("rm of an unknown key = %d %q", code, out)
	}
	if code, _ := e.keysRun(t.Context(), f, "rm", "nope", "--no-input").end(); code == 0 {
		t.Error("rm --no-input worked")
	}
	f.reply = []func(http.ResponseWriter){answer(http.StatusForbidden, `{"error":{"code":"forbidden","message":"no more"}}`)}
	if code, out := e.keysRun(t.Context(), f, "rm", "K1").end(); code == 0 || !strings.Contains(out, "no more") {
		t.Errorf("a refused list = %d %q", code, out)
	}
	f.Close()
	if code, _ := e.keysRun(t.Context(), f, "rm", "K1").end(); code == 0 {
		t.Error("rm without a server worked")
	}
}

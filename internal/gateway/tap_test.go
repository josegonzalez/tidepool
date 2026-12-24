package gateway

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// fakeTap records what its sessions see, and fails as told.
type fakeTap struct {
	mu        sync.Mutex
	info      []TapInfo
	calls     []string
	nilTap    bool
	stderr    bool   // sessions tell stderr apart (StderrTap)
	failReq   string // a request type to refuse
	failOut   error
	failIn    error
	closed    chan string
	reqFailed error
	// owner, when set, is the server owner's id its sessions name for
	// live view (LiveTap); the session's user's otherwise. ids are the
	// ids of the sessions that started, in order.
	owner string
	ids   []string
}

func newFakeTap() *fakeTap {
	return &fakeTap{closed: make(chan string, 8), reqFailed: errors.New("no")}
}

func (f *fakeTap) Open(_ context.Context, info TapInfo) SessionTap {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.info = append(f.info, info)
	if f.nilTap {
		return nil
	}
	if f.stderr {
		return &fakeStderrTap{fakeSessionTap{f: f, info: info}}
	}
	return &fakeSessionTap{f: f, info: info}
}

// sessionID waits for the nth session (from 1) to start and returns its id.
func (f *fakeTap) sessionID(t *testing.T, n int) string {
	t.Helper()
	var id string
	eventually(t, "a session starting", func() bool {
		f.mu.Lock()
		defer f.mu.Unlock()
		if len(f.ids) < n {
			return false
		}
		id = f.ids[n-1]
		return true
	})
	return id
}

// fakeStderrTap is a fakeSessionTap that sees stderr apart.
type fakeStderrTap struct{ fakeSessionTap }

func (s *fakeStderrTap) Stderr(p []byte) error {
	s.f.record("err " + string(p))
	return s.f.failOut
}

func (f *fakeTap) record(s string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, s)
}

func (f *fakeTap) seen() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.calls)
}

type fakeSessionTap struct {
	f    *fakeTap
	info TapInfo
	mu   sync.Mutex
	id   string
}

func (s *fakeSessionTap) Request(fromUser bool, typ string, _ []byte) error {
	dir := "server"
	if fromUser {
		dir = "user"
	}
	s.f.record(dir + " " + typ)
	if fromUser && typ == s.f.failReq {
		return s.f.reqFailed
	}
	if fromUser && (typ == "shell" || typ == "exec") {
		s.mu.Lock()
		if s.id == "" {
			s.id = strings.ToLower(rand.Text())
			s.f.mu.Lock()
			s.f.ids = append(s.f.ids, s.id)
			s.f.mu.Unlock()
		}
		s.mu.Unlock()
	}
	return nil
}

func (s *fakeSessionTap) LiveSession() (id, ownerID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.f.mu.Lock()
	owner := s.f.owner
	s.f.mu.Unlock()
	if owner == "" {
		owner = s.info.User.ID
	}
	return s.id, owner
}

func (s *fakeSessionTap) LiveRecording() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.id == "" {
		return ""
	}
	return "r-" + s.id
}

func (s *fakeSessionTap) Marker(text string) error {
	s.f.record("marker " + text)
	return nil
}

func (s *fakeSessionTap) Output(p []byte) error {
	s.f.record("out " + string(p))
	return s.f.failOut
}

func (s *fakeSessionTap) Input(p []byte) error {
	s.f.record("in " + string(p))
	return s.f.failIn
}

func (s *fakeSessionTap) Close(reason string) { s.f.closed <- reason }

func (f *fakeTap) waitClosed(t *testing.T) string {
	t.Helper()
	select {
	case r := <-f.closed:
		return r
	case <-time.After(10 * time.Second):
		t.Fatal("the tap wasn't closed")
	}
	return ""
}

func tapEnv(t *testing.T, tap *fakeTap) (*env, *ssh.Client) {
	t.Helper()
	e := newEnv(t, func(c *envConfig) { c.tap = tap })
	vera := e.user("vera", auth.RoleDeveloper)
	key := e.key(vera)
	e.server(vera, "brave-otter", vms.StateRunning)
	return e, e.mustDial("brave-otter", key)
}

func TestTapSeesTheSession(t *testing.T) {
	t.Parallel()
	tap := newFakeTap()
	_, c := tapEnv(t, tap)
	if out, _, status := run(t, c, "whoami"); out != "vera\n" || status != 0 {
		t.Errorf("whoami = %q, %d", out, status)
	}
	if r := tap.waitClosed(t); r != EndTarget {
		t.Errorf("closed %q", r)
	}
	if got := tap.seen(); !slices.Equal(got, []string{"user exec", "out vera\n", "server exit-status"}) {
		t.Errorf("seen %q", got)
	}
	if len(tap.info) != 1 || tap.info[0].User.Username != "vera" || tap.info[0].Target.Name != "brave-otter" ||
		tap.info[0].ClientIP != "127.0.0.1" {
		t.Errorf("info %+v", tap.info)
	}

	// The client leaving first. Its input stays open, so the server
	// waits for the channel to close.
	s, _ := c.NewSession()
	_, _ = s.StdinPipe()
	if err := s.Start("hang"); err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	if r := tap.waitClosed(t); r != EndClient {
		t.Errorf("closed %q", r)
	}
}

// Who closed the connection first names why its sessions ended.
func TestTapNamesWhoClosedTheConnection(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		close func(e *env, u auth.User, c *ssh.Client)
		want  string
	}{
		"gateway": {func(e *env, u auth.User, _ *ssh.Client) { e.gw.ProxyUnlinked(u.ID) }, EndGateway},
		"user":    {func(_ *env, _ auth.User, c *ssh.Client) { _ = c.Close() }, EndClient},
	} {
		tap := newFakeTap()
		e := newEnv(t, func(c *envConfig) { c.tap = tap })
		vera := e.user("vera", auth.RoleDeveloper)
		key := e.key(vera)
		e.server(vera, "brave-otter", vms.StateRunning)
		cl := e.mustDial("brave-otter", key)
		s, _ := cl.NewSession()
		_, _ = s.StdinPipe()
		if err := s.Start("hang"); err != nil {
			t.Fatal(err)
		}
		c.close(e, vera, cl)
		if r := tap.waitClosed(t); r != c.want {
			t.Errorf("%s: closed %q, want %q", name, r, c.want)
		}
	}
}

func TestTapRefusesARequest(t *testing.T) {
	t.Parallel()
	tap := newFakeTap()
	tap.failReq = "exec"
	tap.reqFailed = &Refusal{Code: "recording_failed", Message: "can't record"}
	e, c := tapEnv(t, tap)
	out, errOut, status := run(t, c, "whoami")
	if out != "" || errOut != "tidepool: can't record\r\n" || status != 1 {
		t.Errorf("whoami = %q, %q, %d", out, errOut, status)
	}
	tap.waitClosed(t)
	if _, reqs, _ := e.sshd.recorded(); slices.Contains(reqs, "exec") {
		t.Errorf("the server got the refused request: %q", reqs)
	}
}

func TestTapErrorsEndTheSession(t *testing.T) {
	t.Parallel()
	tap := newFakeTap()
	tap.failOut = errors.New("disk full")
	_, c := tapEnv(t, tap)
	out, errOut, status := run(t, c, "whoami")
	if out != "" || errOut != "tidepool: "+tapMessage+"\r\n" || status != 1 {
		t.Errorf("whoami = %q, %q, %d", out, errOut, status)
	}
	tap.waitClosed(t)

	tap2 := newFakeTap()
	tap2.failIn = errors.New("disk full")
	_, c2 := tapEnv(t, tap2)
	s, _ := c2.NewSession()
	in, _ := s.StdinPipe()
	var errOut2 strings.Builder
	s.Stderr = &errOut2
	s.Stdout = io.Discard
	if err := s.Shell(); err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(in, "typed")
	err := s.Wait()
	var ee *ssh.ExitError
	if !errors.As(err, &ee) || ee.ExitStatus() != 1 || errOut2.String() != "tidepool: "+tapMessage+"\r\n" {
		t.Errorf("Wait = %v, stderr %q", err, errOut2.String())
	}
	tap2.waitClosed(t)
}

// A session that waited for its server first is seen and refused the
// same way: the tap sees the requests the client made while it waited.
func TestTapAfterWaiting(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		fail   error
		status int
		stderr string
	}{
		{nil, 0, ""},
		{&Refusal{Code: "recording_failed", Message: "can't record"}, 1, "tidepool: can't record"},
		{errors.New("disk full"), 1, "tidepool: " + tapMessage},
	} {
		tap := newFakeTap()
		tap.failReq, tap.reqFailed = "exec", c.fail
		if c.fail == nil {
			tap.failReq = ""
		}
		e := newEnv(t, func(ec *envConfig) { ec.tap = tap })
		vera := e.user("vera", auth.RoleDeveloper)
		key := e.key(vera)
		e.server(vera, "brave-otter", vms.StatePending)
		tm := command(t, e.mustDial("brave-otter", key), "whoami")
		tm.expect("Waiting for server")
		e.servers.boot(vmID)
		if status := tm.status(); status != c.status || !strings.Contains(tm.err.String(), c.stderr) {
			t.Errorf("%v: status %d, stderr %q", c.fail, status, tm.err.String())
		}
		tap.waitClosed(t)
		if got := tap.seen(); len(got) == 0 || got[0] != "user exec" {
			t.Errorf("%v: seen %q", c.fail, got)
		}
	}
}

func TestNilSessionTapWatchesNothing(t *testing.T) {
	t.Parallel()
	tap := newFakeTap()
	tap.nilTap = true
	_, c := tapEnv(t, tap)
	if out, _, status := run(t, c, "whoami"); out != "vera\n" || status != 0 {
		t.Errorf("whoami = %q, %d", out, status)
	}
	var n noTap
	if n.Request(true, "x", nil) != nil || n.Output(nil) != nil || n.Input(nil) != nil {
		t.Error("noTap failed")
	}
	n.Close("")
}

// A watch that tells stderr apart sees it through Stderr; one that
// doesn't, through Output.
func TestTapSeesStderr(t *testing.T) {
	t.Parallel()
	for _, apart := range []bool{false, true} {
		tap := newFakeTap()
		tap.stderr = apart
		_, c := tapEnv(t, tap)
		if _, errOut, status := run(t, c, "fail"); errOut != "boom\n" || status != 3 {
			t.Errorf("fail = %q, %d", errOut, status)
		}
		tap.waitClosed(t)
		want := "out boom\n"
		if apart {
			want = "err boom\n"
		}
		if got := tap.seen(); !slices.Contains(got, want) {
			t.Errorf("apart %v: seen %q", apart, got)
		}
	}
}

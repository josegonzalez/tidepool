package gateway

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/hosts"
	"github.com/josegonzalez/tidepool/internal/permissions"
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
	// hold, when set, keeps a signal from the user until it is closed.
	hold chan struct{}
	// ended are the ids of the sessions that closed.
	ended []string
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
	if s.f.hold != nil && typ == "signal" {
		<-s.f.hold
	}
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

// Answered notes what became of a request for a remote forward.
func (s *fakeSessionTap) Answered(answer string, port uint32) {
	s.f.record(fmt.Sprintf("answer %s %d", answer, port))
}

func (s *fakeSessionTap) Close(reason string) {
	s.mu.Lock()
	id := s.id
	s.mu.Unlock()
	s.f.mu.Lock()
	s.f.ended = append(s.f.ended, id)
	s.f.mu.Unlock()
	s.f.closed <- reason
}

// hasClosed reports whether the session with the id closed.
func (f *fakeTap) hasClosed(id string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Contains(f.ended, id)
}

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

// TestRequestsBeforeTheStart: what sshd writes to its log, or nothing takes
// yet, isn't passed on before a session starts, and the watch doesn't see
// it, whether or not something starts later.
func TestRequestsBeforeTheStart(t *testing.T) {
	t.Parallel()
	tap := newFakeTap()
	e := newEnv(t, func(c *envConfig) { c.tap = tap })
	vera := e.user("vera", auth.RoleDeveloper)
	e.server(vera, "brave-otter", vms.StateRunning)
	c := e.mustDial("brave-otter", e.key(vera))
	s, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	signal := ssh.Marshal(struct{ Name string }{"id;"})
	for typ, payload := range map[string][]byte{"signal": signal, "break": {0, 0, 0, 1}, "window-change": []byte("id;")} {
		if ok, err := s.SendRequest(typ, true, payload); ok || err != nil {
			t.Errorf("%s before the start = %v, %v", typ, ok, err)
		}
	}
	size := ssh.Marshal(winchReq{Columns: 100, Rows: 30})
	if ok, err := s.SendRequest("window-change", true, size); !ok || err != nil {
		t.Errorf("a size before the start = %v, %v", ok, err)
	}
	// An open stdin keeps the shell running: without one the client sends
	// EOF at once, and the echo shell can exit before it gets the signal.
	if _, err := s.StdinPipe(); err != nil {
		t.Fatal(err)
	}
	if err := s.Shell(); err != nil {
		t.Fatal(err)
	}
	// The test's sshd refuses it, once it has it.
	if ok, err := s.SendRequest("signal", true, signal); ok || err != nil {
		t.Errorf("a signal after the start = %v, %v, want sshd's refusal", ok, err)
	}
	_ = s.Close()
	if _, requests, _ := e.sshd.recorded(); !slices.Equal(requests, []string{"window-change", "shell", "signal"}) {
		t.Errorf("sshd got %q", requests)
	}
	if got := tap.seen(); !slices.Equal(got[:3], []string{"user window-change", "user shell", "user signal"}) {
		t.Errorf("the tap saw %q", got)
	}
}

// TestRefusedForwardUnderBreakGlass: sshd logs the address of a forward it
// refuses, so under break-glass the watch has it too, and sshd doesn't get
// one that the watch can't record. Others are seen once they are open.
func TestRefusedForwardUnderBreakGlass(t *testing.T) {
	t.Parallel()
	for name, glass := range map[string]bool{"break-glass": true, "standing access": false} {
		tap := newFakeTap()
		h := newHostEnv(t, func(c *envConfig) { c.tap = tap })
		h.publish(`{"breakglass": true}`)
		p := prodLogins("root")
		if glass {
			p = permissions.Permissions{BreakGlass: true, RequestAccess: []permissions.HostLogin{{Labels: permissions.Labels{"env": "prod"}, Logins: []string{"root"}}}}
		}
		p.PortForwarding = true
		h.allow(p)
		if glass {
			if _, err := h.svc.BreakGlass(h.ctx, hosts.Caller{UserID: h.ivy.ID}, hosts.NewRequest{Host: "db-1", Login: "root",
				Duration: time.Hour, Reason: "the disk is full"}, ""); err != nil {
				t.Fatal(err)
			}
		}
		c := h.mustDial("root+db-1", h.key)
		h.forwardOpen(c)
		h.sshd.mu.Lock()
		h.sshd.denyDirect = true
		h.sshd.mu.Unlock()
		if _, err := c.Dial("tcp", "refused.example:80"); err == nil {
			t.Fatalf("%s: a forward that sshd refuses opened", name)
		}
		if got := slices.Contains(tap.forwards(), "forward direct-tcpip refused.example:80 from 0.0.0.0:0"); got != glass {
			t.Errorf("%s: seen %v", name, got)
		}
		if !glass {
			_, _, _ = c.SendRequest(reqStreamForward, true, ssh.Marshal(struct{ Path string }{"/run/x"}))
			if got := tap.forwards(); slices.Contains(got, "forward "+reqStreamForward+" /run/x") {
				t.Errorf("an ordinary remote forward was seen: %q", got)
			}
			continue
		}
		if r := tap.waitClosed(t); r != EndTarget {
			t.Errorf("closed %q", r)
		}
		_, _, before := h.sshd.recorded()
		tap.mu.Lock()
		tap.failReq = chanDirectTCPIP
		tap.mu.Unlock()
		if _, err := c.Dial("tcp", "unseen.example:80"); err == nil || !strings.Contains(err.Error(), "can't be recorded") {
			t.Errorf("a forward that the watch refuses = %v", err)
		}
		if _, _, after := h.sshd.recorded(); len(after) != len(before) {
			t.Errorf("sshd got it: %q", after[len(before):])
		}
		remote := func(typ string, payload any) {
			t.Helper()
			_, _, _ = c.SendRequest(typ, true, ssh.Marshal(payload))
		}
		type listen struct {
			Addr string
			Port uint32
		}
		remote(reqTCPIPForward, listen{"id;", 0})
		remote(reqStreamForward, struct{ Path string }{"/x;id"})
		remote(reqStreamForward, struct{ Path string }{strings.Repeat("x", maxNoted)})
		for range 2 {
			if r := tap.waitClosed(t); r != EndGateway && r != EndTarget {
				t.Errorf("a remote forward's row closed %q", r)
			}
		}
		got := tap.forwards()
		if !slices.Contains(got, "forward "+reqTCPIPForward+" id;:0") || !slices.Contains(got, "forward "+reqStreamForward+" /x;id") {
			t.Errorf("remote forwards seen: %q", got)
		}
		_, requests, _ := h.sshd.recorded()
		tap.mu.Lock()
		tap.failReq = reqTCPIPForward
		tap.mu.Unlock()
		remote(reqTCPIPForward, listen{"unseen", 0})
		if _, after, _ := h.sshd.recorded(); len(after) != len(requests) {
			t.Errorf("sshd got a remote forward that the watch refuses: %q", after[len(requests):])
		}
		// Nor one that only sshd can read.
		h.waitAudited("gateway.connect success  ivy "+h.host.ID, "gateway.refuse failure forwarding_not_allowed ivy "+h.host.ID)
		tap.mu.Lock()
		tap.failReq = ""
		tap.mu.Unlock()
		seen := len(tap.forwards())
		remote(reqTCPIPForward, struct {
			Addr string
			Port uint32
			More byte
		}{"id;", 0, 1})
		if ch, _, err := c.OpenChannel(chanDirectTCPIP, ssh.Marshal(struct {
			Addr     string
			Port     uint32
			OrigAddr string
			OrigPort uint32
			More     byte
		}{"id;", 80, "", 0, 1})); err == nil {
			_ = ch.Close()
			t.Error("a forward that the gateway can't read opened")
		}
		if _, now, channels := h.sshd.recorded(); len(now) != len(requests) || len(channels) != len(before) || len(tap.forwards()) != seen {
			t.Errorf("sshd got what the gateway can't read: %q, %q", now[len(requests):], channels[len(before):])
		}
		if n := strings.Count(strings.Join(requests, " "), reqStreamForward); n != 1 {
			t.Errorf("sshd got %d socket forwards, want the short one alone", n)
		}
	}
}

// patience is how long a test waits for what should come at once.
const patience = 10 * time.Second

// next is what comes from c, which fails the test when nothing does.
func next[T any](t *testing.T, what string, c <-chan T) (v T) {
	t.Helper()
	limit := clock.New().NewTimer(patience)
	defer limit.Stop()
	select {
	case v = <-c:
	case <-limit.C():
		t.Fatalf("%s: nothing came", what)
	}
	return v
}

// TestRemoteForwardAnswers: under break-glass the watch of a request for a
// remote forward learns what the host answered, before the user does, and
// ends with the request. The gateway doesn't ask the host for an answer that
// the client doesn't want, and cancels concern no watch.
func TestRemoteForwardAnswers(t *testing.T) {
	t.Parallel()
	tap := newFakeTap()
	h := newHostEnv(t, func(c *envConfig) {
		c.tap = tap
		c.reply = func(req *ssh.Request, ok bool, payload []byte) error {
			tap.record("reply")
			return req.Reply(ok, payload)
		}
	})
	h.publish(`{"breakglass": true}`)
	h.allow(permissions.Permissions{PortForwarding: true, BreakGlass: true,
		RequestAccess: []permissions.HostLogin{{Labels: permissions.Labels{"env": "prod"}, Logins: []string{"root"}}}})
	if _, err := h.svc.BreakGlass(h.ctx, hosts.Caller{UserID: h.ivy.ID}, hosts.NewRequest{Host: "db-1", Login: "root",
		Duration: time.Hour, Reason: "the disk is full"}, ""); err != nil {
		t.Fatal(err)
	}
	c := h.mustDial("root+db-1", h.key)
	type listen struct {
		Addr string
		Port uint32
	}
	type path struct{ Path string }
	type port struct{ Port uint32 }
	type says struct {
		ok    bool
		reply []byte
		err   error
	}
	// A request that wants an answer reaches the host through asked, which
	// then takes its answer from answers. over ends what the host waits for.
	answers, asked, over := make(chan says), make(chan struct{}), make(chan struct{})
	defer close(over)
	h.sshd.mu.Lock()
	h.sshd.answer = func(*ssh.Request) (bool, []byte) {
		select {
		case asked <- struct{}{}:
		case <-over:
			return false, nil
		}
		select {
		case a := <-answers:
			return a.ok, a.reply
		case <-over:
			return false, nil
		}
	}
	h.sshd.mu.Unlock()
	// ask sends a request, and returns once the host has it and waits to
	// answer. What the user hears comes from the channel.
	ask := func(name, typ string, payload any) <-chan says {
		t.Helper()
		heard := make(chan says, 1)
		go func() {
			ok, reply, err := c.SendRequest(typ, true, ssh.Marshal(payload))
			heard <- says{ok, reply, err}
		}()
		next(t, name+": the host's request", asked)
		return heard
	}
	answer := func(name string, a says) {
		t.Helper()
		limit := clock.New().NewTimer(patience)
		defer limit.Stop()
		select {
		case answers <- a:
		case <-limit.C():
			t.Fatalf("%s: the host doesn't take its answer", name)
		}
	}
	asks := func() (answers []string) {
		tap.mu.Lock()
		defer tap.mu.Unlock()
		for _, i := range tap.info {
			answers = append(answers, i.Answer)
		}
		return answers
	}
	for _, x := range []struct {
		name, typ string
		payload   any
		host      says
		want      string
	}{
		{"a fixed port", reqTCPIPForward, listen{"localhost", 8080}, says{ok: true}, "answer granted 8080"},
		{"the same port again", reqTCPIPForward, listen{"localhost", 8080}, says{ok: true}, "answer granted 8080"},
		{"a fixed port, and another in the reply", reqTCPIPForward, listen{"", 8080}, says{ok: true, reply: ssh.Marshal(port{9})}, "answer granted 8080"},
		{"any port", reqTCPIPForward, listen{"localhost", 0}, says{ok: true, reply: ssh.Marshal(port{40123})}, "answer granted 40123"},
		{"the highest port", reqTCPIPForward, listen{"localhost", 0}, says{ok: true, reply: ssh.Marshal(port{65535})}, "answer granted 65535"},
		{"any port, none named", reqTCPIPForward, listen{"localhost", 0}, says{ok: true}, "answer granted 0"},
		{"half a port named", reqTCPIPForward, listen{"localhost", 0}, says{ok: true, reply: []byte{0, 0}}, "answer granted 0"},
		{"an impossible port named", reqTCPIPForward, listen{"localhost", 0}, says{ok: true, reply: ssh.Marshal(port{65536})}, "answer granted 0"},
		{"an impossible port asked for", reqTCPIPForward, listen{"localhost", 70000}, says{ok: true}, "answer granted 0"},
		{"refused", reqTCPIPForward, listen{"localhost", 22}, says{}, "answer refused 0"},
		{"a socket", reqStreamForward, path{"/run/x"}, says{ok: true}, "answer granted 0"},
		{"a socket without a path", reqStreamForward, path{""}, says{}, "answer refused 0"},
	} {
		before := len(tap.seen())
		heard := ask(x.name, x.typ, x.payload)
		// However long the host takes, nothing is claimed before.
		if got := tap.seen()[before:]; !slices.Equal(got, []string{"user " + x.typ}) || len(tap.closed) != 0 {
			t.Errorf("%s: before the answer: %q, %d closed", x.name, got, len(tap.closed))
		}
		answer(x.name, x.host)
		if got := next(t, x.name+": what the user hears", heard); got.err != nil || got.ok != x.host.ok || !bytes.Equal(got.reply, x.host.reply) {
			t.Errorf("%s: the user heard %+v, want %+v", x.name, got, x.host)
		}
		if got, want := tap.seen()[before:], []string{"user " + x.typ, x.want, "reply"}; !slices.Equal(got, want) {
			t.Errorf("%s: %q, want %q", x.name, got, want)
		}
		if r := next(t, x.name+": the end of its watch", tap.closed); r != EndTarget {
			t.Errorf("%s: closed %q", x.name, r)
		}
		if a := asks(); a[len(a)-1] != AnswerUnrecorded {
			t.Errorf("%s: asked as %q", x.name, a[len(a)-1])
		}
	}

	// Cancels, those that the host refuses or that name something else too.
	watches, before := len(asks()), len(tap.seen())
	for _, x := range []struct {
		listen
		ok bool
	}{{listen{"localhost", 8080}, true}, {listen{"127.0.0.1", 8080}, true}, {listen{"other", 1}, false}} {
		name := fmt.Sprintf("the cancel of %v", x.listen)
		heard := ask(name, reqTCPIPCancel, x.listen)
		answer(name, says{ok: x.ok})
		if got := next(t, name, heard); got.ok != x.ok || got.err != nil {
			t.Errorf("%s: the user heard %+v", name, got)
		}
	}
	if got := tap.seen()[before:]; len(asks()) != watches || !slices.Equal(got, []string{"reply", "reply", "reply"}) || len(tap.closed) != 0 {
		t.Errorf("a cancel changed a watch: %q", got)
	}

	// No answer wanted: the host isn't asked for one.
	before = len(tap.seen())
	if _, _, err := c.SendRequest(reqTCPIPForward, false, ssh.Marshal(listen{"localhost", 0})); err != nil {
		t.Fatal(err)
	}
	if r := next(t, "the end of the watch without an answer", tap.closed); r != EndTarget {
		t.Errorf("no answer wanted: closed %q", r)
	}
	if a, got := asks(), tap.seen()[before:]; a[len(a)-1] != AnswerNotWanted || !slices.Equal(got, []string{"user " + reqTCPIPForward}) {
		t.Errorf("no answer wanted: asked as %q, %q", a[len(a)-1], got)
	}

	// A host that never answers, until the connection ends.
	before = len(tap.seen())
	heard := ask("a silent host", reqTCPIPForward, listen{"localhost", 0})
	_ = c.Close()
	if r := next(t, "the end of the watch of a silent host", tap.closed); r != EndTarget {
		t.Errorf("a silent host: closed %q", r)
	}
	if got := next(t, "what the user hears of a silent host", heard); got.ok || got.err == nil {
		t.Errorf("a silent host: the user heard %+v", got)
	}
	if got, want := tap.seen()[before:], []string{"user " + reqTCPIPForward, "answer no_answer 0", "reply"}; !slices.Equal(got, want) {
		t.Errorf("a silent host: %q, want %q", got, want)
	}
}

// holdSignals has the tap keep each signal from the user until the function
// it returns is called, or the test ends. Call it before a session opens.
func (f *fakeTap) holdSignals(t *testing.T) (release func()) {
	hold := make(chan struct{})
	f.hold = hold
	release = sync.OnceFunc(func() { close(hold) })
	t.Cleanup(release)
	return release
}

// TestRequestsBeforeTheEnd: a request that the user sent before the end of
// their input, or before they closed the channel, reaches sshd before that
// end does, so a shell that ends with its input still gets it.
func TestRequestsBeforeTheEnd(t *testing.T) {
	t.Parallel()
	for name, end := range map[string]func(ssh.Channel) error{"end": ssh.Channel.CloseWrite, "close": ssh.Channel.Close} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tap := newFakeTap()
			e := newEnv(t, func(c *envConfig) { c.tap = tap })
			release := tap.holdSignals(t)
			events := make(chan string, 8)
			e.sshd.events = events
			vera := e.user("vera", auth.RoleDeveloper)
			e.server(vera, "brave-otter", vms.StateRunning)
			ch, reqs, err := e.mustDial("brave-otter", e.key(vera)).OpenChannel("session", nil)
			if err != nil {
				t.Fatal(err)
			}
			go ssh.DiscardRequests(reqs)
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			next := func() string {
				t.Helper()
				select {
				case got := <-events:
					return got
				case <-ctx.Done():
					t.Fatal("sshd got nothing more")
					return ""
				}
			}
			if ok, err := ch.SendRequest("shell", true, nil); !ok || err != nil {
				t.Fatalf("shell = %v, %v", ok, err)
			}
			if got := next(); got != "shell" {
				t.Fatalf("sshd got %q, want the shell", got)
			}
			if _, err := ch.SendRequest("signal", false, ssh.Marshal(struct{ Name string }{"TERM"})); err != nil {
				t.Fatal(err)
			}
			if err := end(ch); err != nil {
				t.Fatal(err)
			}
			// The watch keeps the signal until the end waits for it.
			waits := make(chan error, 1)
			go func() { waits <- e.clock.BlockUntilDue(ctx, inputWait) }()
			select {
			case got := <-events:
				t.Fatalf("sshd got %q before the signal", got)
			case err := <-waits:
				if err != nil {
					t.Fatalf("the end of the input didn't wait: %v", err)
				}
			}
			// The output's end waits as long, once the input's is at sshd.
			select {
			case got := <-events:
				t.Fatalf("sshd got %q before the signal", got)
			default:
			}
			release()
			// The test's sshd takes requests and input apart too, so it can
			// tell of the two in either order.
			got := []string{next(), next()}
			slices.Sort(got)
			if !slices.Equal(got, []string{"signal", sawInputEnd}) {
				t.Errorf("sshd got %q, want the signal and the input's end", got)
			}
		})
	}
}

// TestRequestsQueuedBeforeTheEnd: the end of the input waits for every
// request that came before it, also those still queued when it ends.
func TestRequestsQueuedBeforeTheEnd(t *testing.T) {
	t.Parallel()
	const queued = 32
	reqs := make(chan *ssh.Request, queued)
	for range queued {
		reqs <- &ssh.Request{Type: "signal"}
	}
	close(reqs)
	from := readRequests(reqs)
	close(from.over)
	handled, atEnd := 0, -1
	for range requestsOf(from.next, func() {
		if atEnd < 0 {
			atEnd = handled
		}
	}) {
		handled++
	}
	if atEnd != queued {
		t.Errorf("the end came after %d of %d requests", atEnd, queued)
	}
}

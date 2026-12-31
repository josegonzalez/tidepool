package directsession

import (
	"context"
	"log/slog"
	"net"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/gateway"
	"github.com/josegonzalez/tidepool/internal/pki"
)

// leasedTap is a resumed session of the lease l1.
type leasedTap struct{ *resumableTap }

func (leasedTap) Lease() string { return "l1" }

type leasedResumer struct{ *resumer }

func (r leasedResumer) Resume(ctx context.Context, id, token, login string) (gateway.SessionTap, uint64, error) {
	t, n, err := r.resumer.Resume(ctx, id, token, login)
	if err != nil {
		return nil, 0, err
	}
	return leasedTap{t.(*resumableTap)}, n, nil
}

// serveHost serves a registered host's Server, on which the lease l1 is of the
// account deploy, uid 1000. ended says whether it is over.
func serveHost(t *testing.T, taps Tapper, ended *atomic.Bool, change ...func(*ServerOptions)) (*Server, string) {
	t.Helper()
	path := filepath.Join(socketDir(t), "s.sock")
	o := ServerOptions{Path: path, ServerID: func() string { return "h1" }, ServerName: func() string { return "web1" }, Taps: taps,
		Accounts: func() []Account { return nil }, Logger: slog.New(slog.DiscardHandler),
		Lease: func(_ context.Context, lease string, uid int) (Account, string) {
			if lease != "l1" {
				return Account{}, "no such lease"
			}
			return Account{Login: "deploy", UID: uid}, ""
		},
		Ended:   func(lease string) bool { return lease == "l1" && ended.Load() },
		LoginOf: func(context.Context, int) string { return "deploy" },
		Known:   func(_ context.Context, uid int) bool { return uid == 1000 },
		peer:    func(*net.UnixConn) (int, error) { return 1000, nil }}
	for _, c := range change {
		c(&o)
	}
	srv, err := NewServer(o)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Listen(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { srv.Serve(ctx); close(done) }()
	t.Cleanup(func() {
		cancel()
		recv(t, done, "the server's stop")
	})
	return srv, path
}

func TestServerLeases(t *testing.T) {
	t.Parallel()
	var over atomic.Bool
	taps := &tapper{taps: make(chan *fakeTap, 4)}
	srv, path := serveHost(t, taps, &over)
	c := dialT(t, path)
	_ = WriteJSON(c, FrameHello, Hello{Request: RequestShell, Lease: "l2"})
	if b := expect(t, c, FrameRefuse); !strings.Contains(string(b), "no such lease") {
		t.Errorf("another lease = %s", b)
	}
	c = dialT(t, path)
	_ = WriteJSON(c, FrameHello, Hello{Request: RequestShell, Lease: "l1"})
	expect(t, c, FrameAccept)
	tap := recv(t, taps.taps, "the session's tap")
	if i := tap.info; i.Lease != "l1" || i.Target.Agent != (pki.Identity{Kind: pki.KindHost, ID: "h1"}) || i.Target.Login != "deploy" || i.Target.Name != "web1" {
		t.Errorf("info = %+v", i)
	}
	if n := srv.EndLeases(func(l string) bool { return l == "l2" }, "no"); n != 0 {
		t.Errorf("ended %d of another lease", n)
	}
	if n := srv.EndLeases(func(l string) bool { return l == "l1" }, MsgLeaseEnded); n != 1 {
		t.Errorf("ended %d", n)
	}
	if b := expect(t, c, FrameEnd); !strings.Contains(string(b), MsgLeaseEnded) {
		t.Errorf("end = %s", b)
	}
	_ = c.Close()
	if r := recv(t, tap.closed, "the session's end"); r != EndedReason {
		t.Errorf("reason = %q", r)
	}
	// One whose lease ended as it started.
	over.Store(true)
	c = dialT(t, path)
	_ = WriteJSON(c, FrameHello, Hello{Request: RequestShell, Lease: "l1"})
	if b := expect(t, c, FrameRefuse); !strings.Contains(string(b), MsgLeaseEnded) {
		t.Errorf("refusal = %s", b)
	}
	if r := recv(t, recv(t, taps.taps, "the tap").closed, "the session's end"); r != EndedReason {
		t.Errorf("reason = %q", r)
	}
}

// TestServerKeepsOthersOut: whoever has no login gets no further than
// connecting, and one login leaves room for the others.
func TestServerKeepsOthersOut(t *testing.T) {
	t.Parallel()
	var over atomic.Bool
	var uid atomic.Int64
	uid.Store(1001)
	clk := clock.NewFake(time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC))
	taps := &tapper{taps: make(chan *fakeTap, 4)}
	srv, path := serveHost(t, taps, &over, func(o *ServerOptions) {
		o.Clock = clk
		o.peer = func(*net.UnixConn) (int, error) { return int(uid.Load()), nil }
	})
	refused := func(what, want string, send func(c net.Conn)) {
		t.Helper()
		c := dialT(t, path)
		_ = c.SetDeadline(time.Now().Add(20 * time.Second))
		send(c)
		if b := expect(t, c, FrameRefuse); !strings.Contains(string(b), want) {
			t.Errorf("%s: refused with %s, want %s", what, b, want)
		}
	}
	silent := func(net.Conn) {}
	refused("a stranger that says nothing", "no direct login", silent)
	fill := func(n, peer int, u use) {
		srv.mu.Lock()
		defer srv.mu.Unlock()
		clear(srv.conns)
		for range n {
			srv.conns[&net.UnixConn{}] = &live{peer: peer, use: u}
		}
	}
	uid.Store(1000)
	hello := func(c net.Conn) { _ = WriteJSON(c, FrameHello, Hello{Request: RequestShell, Lease: "l1"}) }
	fill(maxLoginConns, 1000, useUnknown)
	refused("a login with many connections", "too many direct sessions", silent)
	fill(maxLoginSessions, 1000, useSession)
	refused("a login with many sessions", "this account has too many", hello)
	fill(maxLoginConns, 1002, useSession)
	c := dialT(t, path)
	hello(c)
	expect(t, c, FrameAccept)
	recv(t, taps.taps, "the tap")
	// It lost its login and may still have to resume the session.
	srv.mu.Lock()
	for _, l := range srv.conns {
		if l.use == useSession && l.peer == 1000 {
			l.state.Lock()
			l.uid = 1003
			l.state.Unlock()
		}
	}
	srv.mu.Unlock()
	uid.Store(1003)
	refused("one with a session", "no such lease", func(c net.Conn) { _ = WriteJSON(c, FrameHello, Hello{Request: RequestShell, Lease: "l2"}) })
	fill(0, 0, useUnknown)
}

// TestServerStartsWait: on a registered host, whose accounts several users can
// share, a session past the limit waits for its turn before it's refused.
func TestServerStartsWait(t *testing.T) {
	t.Parallel()
	var over atomic.Bool
	clk := clock.NewFake(time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC))
	taps := &tapper{taps: make(chan *fakeTap, 4)}
	srv, path := serveHost(t, taps, &over, func(o *ServerOptions) { o.Clock = clk })
	for range helloBurst {
		if !srv.allow(t.Context(), 1000) {
			t.Fatal("refused within the burst")
		}
	}
	hello := func() net.Conn {
		c := dialT(t, path)
		_ = WriteJSON(c, FrameHello, Hello{Request: RequestShell, Lease: "l1"})
		return c
	}
	c := hello()
	if err := clk.BlockUntil(t.Context(), 1); err != nil {
		t.Fatal(err)
	}
	clk.Advance(helloEvery)
	expect(t, c, FrameAccept)
	recv(t, taps.taps, "the tap")
	// As many as get their turn in time wait, and the next is refused.
	for range int(maxStartWait / helloEvery) {
		if _, ok := srv.reserve(srv.starts, 1000, helloBurst, helloEvery, maxStartWait); !ok {
			t.Fatal("refused one that may wait")
		}
	}
	if b := expect(t, hello(), FrameRefuse); !strings.Contains(string(b), "too many direct sessions started") {
		t.Errorf("refused with %s", b)
	}
	clk.Advance(helloEvery)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if srv.allow(ctx, 1000) {
		t.Error("let in after the end")
	}
}

// TestServerLimitsResumes: an account is looked up only for a session that
// waits, and only so often.
func TestServerLimitsResumes(t *testing.T) {
	t.Parallel()
	var over atomic.Bool
	var looked atomic.Int64
	clk := clock.NewFake(time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC))
	rs := newResumer()
	_, path := serveHost(t, leasedResumer{rs}, &over, func(o *ServerOptions) {
		o.Clock = clk
		o.LoginOf = func(context.Context, int) string { looked.Add(1); return "deploy" }
	})
	resume := func(id string) string {
		t.Helper()
		c := dialT(t, path)
		_ = WriteJSON(c, FrameResume, Resume{ID: id, Token: "tok"})
		b := expect(t, c, FrameRefuse)
		_ = c.Close()
		return string(b)
	}
	for range maxLoginSessions {
		if got := resume("gone"); !strings.Contains(got, "can't be resumed") {
			t.Fatalf("refused with %s", got)
		}
	}
	if got := resume("s-1"); !strings.Contains(got, "too many direct sessions resumed") || looked.Load() != 0 {
		t.Errorf("refused with %s, looked up %d", got, looked.Load())
	}
	clk.Advance(resumeEvery)
	c := dialT(t, path)
	_ = WriteJSON(c, FrameResume, Resume{ID: "s-1", Token: "tok"})
	expect(t, c, FrameAccept)
	if looked.Load() != 1 {
		t.Errorf("looked up %d", looked.Load())
	}
	recv(t, rs.logins, "the resume")
	_ = c.Close()
	recv(t, recv(t, rs.taps, "the resumed tap").closed, "the session's end")
}

// TestServerIgnoresLeases: a server's sessions have none, whatever the
// recorder says.
func TestServerIgnoresLeases(t *testing.T) {
	t.Parallel()
	h := newHarness(t, 1000)
	c := h.dial()
	_ = WriteJSON(c, FrameHello, Hello{Request: RequestShell, Lease: "l1"})
	expect(t, c, FrameAccept)
	if tap := recv(t, h.taps.taps, "the tap"); tap.info.Lease != "" {
		t.Errorf("info = %+v", tap.info)
	}
	if n := h.srv.EndLeases(func(string) bool { return true }, "no"); n != 0 {
		t.Errorf("ended %d", n)
	}
	if _, err := NewServer(ServerOptions{Taps: h.taps, ServerID: func() string { return "" }, Accounts: func() []Account { return nil },
		Lease: func(context.Context, string, int) (Account, string) { return Account{}, "" }}); err == nil {
		t.Error("leases without what they need")
	}
}

func TestServerResumesALease(t *testing.T) {
	t.Parallel()
	var over atomic.Bool
	rs := newResumer()
	srv, path := serveHost(t, leasedResumer{rs}, &over)
	c := dialT(t, path)
	_ = WriteJSON(c, FrameResume, Resume{ID: "s-1", Token: "tok"})
	expect(t, c, FrameAccept)
	if l := recv(t, rs.logins, "the resume"); l != "deploy" {
		t.Errorf("resumed as %q", l)
	}
	tap := recv(t, rs.taps, "the resumed tap")
	if n := srv.EndLeases(func(l string) bool { return l == "l1" }, MsgLeaseEnded); n != 1 {
		t.Errorf("ended %d", n)
	}
	expect(t, c, FrameEnd)
	_ = c.Close()
	if r := recv(t, tap.closed, "the session's end"); r != EndedReason {
		t.Errorf("reason = %q", r)
	}
	over.Store(true)
	c = dialT(t, path)
	_ = WriteJSON(c, FrameResume, Resume{ID: "s-1", Token: "tok"})
	expect(t, c, FrameRefuse)
}

// TestWrapLease: a direct login to a registered host runs the shell sshd
// names, tells its lease, and has no mosh.
func TestWrapLease(t *testing.T) {
	t.Parallel()
	var over atomic.Bool
	taps := &tapper{taps: make(chan *fakeTap, 4)}
	_, path := serveHost(t, taps, &over)
	run := func(env map[string]string) (*session, int) {
		t.Helper()
		s := newSession(t, path, env)
		s.o.Lease, s.o.Shell = "l1", ""
		return s, s.run()
	}
	s, code := run(map[string]string{"SSH_ORIGINAL_COMMAND": "echo $SHELL", "SHELL": "/bin/bash"})
	if code != 0 || !s.stdout.waitFor("/bin/bash\n") {
		t.Errorf("code = %d, stdout %q, stderr %q", code, s.stdout.String(), s.stderr.String())
	}
	if tap := recv(t, taps.taps, "the tap"); tap.info.Lease != "l1" || tap.command != "echo $SHELL" {
		t.Errorf("tap = %+v, %q", tap.info, tap.command)
	}
	// A shell that isn't one falls back to the system's.
	for _, shell := range []string{"sh", t.TempDir(), "/nope"} {
		s, code := run(map[string]string{"SSH_ORIGINAL_COMMAND": "echo $SHELL", "SHELL": shell})
		if code != 0 || strings.TrimSpace(s.stdout.String()) == shell || !strings.HasPrefix(s.stdout.String(), "/bin/") {
			t.Errorf("SHELL=%s: %d, %q, %q", shell, code, s.stdout.String(), s.stderr.String())
		}
		recv(t, taps.taps, "the tap")
	}
	for _, cmd := range []string{"mosh-server new -c 8",
		`sh -c '[ -n "$SSH_CONNECTION" ] && printf "\nMOSH SSH_CONNECTION %s\n" "$SSH_CONNECTION"' ; mosh-server 'new' '-c' '8'`} {
		s, code := run(map[string]string{"SSH_ORIGINAL_COMMAND": cmd})
		if code != 1 || !strings.Contains(s.stderr.String(), msgNoMosh) || s.stdout.String() != "" {
			t.Errorf("%s = %d, %q, %q", cmd, code, s.stdout.String(), s.stderr.String())
		}
	}
}

package gateway

import (
	"bytes"
	"context"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// stallTap is a Tap that counts what its session with a terminal sees,
// and starts failing when told to, as a recording does.
type stallTap struct {
	failReq, failIn, failOut atomic.Bool

	mu     sync.Mutex
	in     bytes.Buffer
	out    int
	closed chan string
}

var errStallTap = &Refusal{Message: "it can't be recorded"}

func (s *stallTap) Open(context.Context, TapInfo) SessionTap { return s }

func (s *stallTap) Request(fromUser bool, typ string, _ []byte) error {
	if fromUser && typ == "window-change" && s.failReq.Load() {
		return errStallTap
	}
	return nil
}

func (s *stallTap) Output(p []byte) error {
	if s.failOut.Load() {
		return errStallTap
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.out += len(p)
	return nil
}

func (s *stallTap) Input(p []byte) error {
	if s.failIn.Load() {
		return errStallTap
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.in.Write(p)
	return nil
}

func (s *stallTap) Close(reason string) { s.closed <- reason }

func (s *stallTap) saw() (in string, out int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.in.String(), s.out
}

// clientWindow is how much output golang.org/x/crypto/ssh takes for a
// channel nobody reads.
const clientWindow = 64 * 32 << 10

// flood is a command that fills its client's window, then notes what it
// is sent until it is closed.
type flood struct {
	// size is how much it writes at once, and more has it write again.
	size int
	more chan struct{}
	// failOut is set for a test whose watch fails to record what more
	// brings.
	failOut bool
	// left is closed once its channel ended.
	left chan struct{}

	mu  sync.Mutex
	got bytes.Buffer
}

func (f *flood) run(command string, ch ssh.Channel) uint32 {
	var writer sync.WaitGroup
	// The test's sshd ends the output once this returns.
	defer writer.Wait()
	writer.Go(func() {
		b := make([]byte, 32<<10)
		for n := f.size; n > 0; n -= len(b) {
			if _, err := ch.Write(b); err != nil {
				return
			}
		}
		select {
		case <-f.more:
			_, _ = ch.Write([]byte("more"))
		case <-f.left:
		}
	})
	b := make([]byte, 1024)
	for {
		n, err := ch.Read(b)
		f.mu.Lock()
		f.got.Write(b[:n])
		f.mu.Unlock()
		if err != nil {
			close(f.left)
			return 0
		}
	}
}

func (f *flood) read() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.got.String()
}

// unreadSession is a session whose client reads nothing.
type unreadSession struct {
	*env
	host   *hostEnv
	user   auth.User
	tap    *stallTap
	flood  *flood
	typed  func(string) error
	resize func()
}

// Whatever ends a session ends it at the server or host at once, and its
// recording soon, however long its client reads nothing.
func TestEndASessionWhoseClientDoesNotRead(t *testing.T) {
	t.Parallel()
	limits := SessionPolicy{MaxPerUser: 5, MaxDuration: time.Hour}
	idle := SessionPolicy{MaxPerUser: 5, IdleDisconnect: time.Hour}
	none := SessionPolicy{MaxPerUser: 5}
	for name, r := range map[string]struct {
		policy SessionPolicy
		// host is set for a reason only registered hosts have.
		host   bool
		end    func(s *unreadSession)
		reason string
	}{
		"time limit": {limits, false, func(s *unreadSession) { s.clock.Advance(time.Hour) }, EndMaxDuration},
		"idle":       {idle, false, func(s *unreadSession) { s.clock.Advance(time.Hour) }, EndIdle},
		"a request that can't be recorded": {none, false, func(s *unreadSession) {
			s.tap.failReq.Store(true)
			s.resize()
		}, EndTarget},
		"input that can't be recorded": {none, false, func(s *unreadSession) {
			s.tap.failIn.Store(true)
			_ = s.typed("lost")
		}, EndTarget},
		"output that can't be recorded": {none, false, func(s *unreadSession) {
			s.tap.failOut.Store(true)
			close(s.flood.more)
		}, EndTarget},
		"the user disabled":      {none, false, func(s *unreadSession) { s.gw.UserDisabled(s.user.ID) }, EndGateway},
		"the key deleted":        {none, false, func(s *unreadSession) { s.gw.KeyDeleted(s.user.ID, "") }, EndGateway},
		"the identity unlinked":  {none, false, func(s *unreadSession) { s.gw.ProxyUnlinked(s.user.ID) }, EndGateway},
		"the gateway stopping":   {none, false, func(s *unreadSession) { s.stopGateway() }, EndGateway},
		"access to a host ended": {none, true, func(s *unreadSession) { s.host.allow(prodLogins("ubuntu")) }, EndGateway},
		"sudo on a host ended":   {none, true, func(s *unreadSession) { s.clock.Advance(time.Hour) }, EndGateway},
	} {
		for how, open := range map[string]func(t *testing.T, p SessionPolicy, f *flood, reason string) *unreadSession{
			"a server's session, its window full": func(t *testing.T, p SessionPolicy, f *flood, _ string) *unreadSession {
				return unreadServer(t, p, f, "flood", nil)
			},
			"a server's session, its connection unread": func(t *testing.T, p SessionPolicy, f *flood, _ string) *unreadSession {
				return unreadServer(t, p, f, "flood", newUnread())
			},
			"a file transfer": func(t *testing.T, p SessionPolicy, f *flood, _ string) *unreadSession {
				return unreadServer(t, p, f, "scp -f big", nil)
			},
			"a web terminal": unreadWeb,
			"a host's session, its window full": func(t *testing.T, p SessionPolicy, f *flood, reason string) *unreadSession {
				return unreadHost(t, p, f, reason, nil)
			},
			"a host's session, its connection unread": func(t *testing.T, p SessionPolicy, f *flood, reason string) *unreadSession {
				return unreadHost(t, p, f, reason, newUnread())
			},
		} {
			onHost := how == "a host's session, its window full" || how == "a host's session, its connection unread"
			if r.host && !onHost {
				continue
			}
			t.Run(name+"/"+how, func(t *testing.T) {
				t.Parallel()
				f := &flood{size: clientWindow + 64<<10, more: make(chan struct{}), left: make(chan struct{})}
				if strings.HasSuffix(how, "its connection unread") {
					// Its client's window doesn't have to be full.
					f.size = 64 << 10
				}
				if name == "output that can't be recorded" {
					// All of it is delivered, so the output that fails is
					// seen, and the message is what finds no room.
					f.size, f.failOut = min(f.size, clientWindow), true
				}
				s := open(t, r.policy, f, name)
				if err := s.typed("before"); err != nil {
					t.Fatal(err)
				}
				eventually(t, "the input to reach the session", func() bool { return f.read() == "before" })
				ended := make(chan struct{})
				go func() { r.end(s); close(ended) }()
				recv(t, "the session to end at the server or host", f.left)
				_ = s.typed("after")
				var reason string
				eventually(t, "the session's recording to end", func() bool {
					select {
					case reason = <-s.tap.closed:
						return true
					default:
						s.clock.Advance(time.Second)
						return false
					}
				})
				if reason != r.reason {
					t.Errorf("ended for %q, want %q", reason, r.reason)
				}
				eventually(t, "the user's session to be given back", func() bool { return s.gw.Sessions(s.user.ID) == 0 })
				recv(t, "the end", ended)
				if in, _ := s.tap.saw(); f.read() != "before" || in != "before" {
					t.Errorf("the session got %q, and %q was recorded", f.read(), in)
				}
			})
		}
	}
}

func unreadServer(t *testing.T, p SessionPolicy, f *flood, command string, u *unread) *unreadSession {
	t.Helper()
	tap := &stallTap{closed: make(chan string, 1)}
	e, vera, c := policyEnv(t, p, func(c *envConfig) {
		c.tap = tap
		if u != nil {
			c.listen = u.listen
		}
	})
	return unreadOver(t, &unreadSession{env: e, user: vera, tap: tap, flood: f}, c, command, u)
}

func unreadHost(t *testing.T, p SessionPolicy, f *flood, reason string, u *unread) *unreadSession {
	t.Helper()
	tap := &stallTap{closed: make(chan string, 1)}
	mod := func(c *envConfig) {
		c.tap = tap
		c.policy = func(context.Context, Target) (SessionPolicy, error) { return p, nil }
		if u != nil {
			c.listen = u.listen
		}
	}
	var h *hostEnv
	login := "deploy+db-1"
	switch reason {
	case "lapsed":
		h, login = newAccountEnv(t, false, mod), "ivy+db-1"
		h.publish(`{"standing_access": false, "login_mode": "both", "sudo": true, "grant_expiry": "continue"}`)
		h.grant("g1", "@self", false, time.Hour)
	case "sudo on a host ended":
		h, login = newAccountEnv(t, false, mod), "db-1"
		h.publish(`{"login_mode": "both", "sudo": true, "grant_expiry": "end"}`)
		h.mayAskForSudo(ownLogins(false, "@self"))
		h.grant("g1", "@self", true, time.Hour)
	default:
		h = newHostEnv(t, mod)
		h.allow(prodLogins("deploy"))
	}
	return unreadOver(t, &unreadSession{env: h.env, host: h, user: h.ivy, tap: tap, flood: f}, h.mustDial(login, h.key), "flood", u)
}

// unreadOver opens the command over c, whose output nobody reads.
func unreadOver(t *testing.T, s *unreadSession, c *ssh.Client, command string, u *unread) *unreadSession {
	t.Helper()
	s.sshd.mu.Lock()
	s.sshd.exec = s.flood.run
	s.sshd.mu.Unlock()
	ch, reqs, err := c.OpenChannel("session", nil)
	if err != nil {
		t.Fatal(err)
	}
	go ssh.DiscardRequests(reqs)
	if ok, err := ch.SendRequest("pty-req", true, ssh.Marshal(ptyReq{Term: "xterm", Columns: 80, Rows: 24})); err != nil || !ok {
		t.Fatalf("the terminal: %v %v", ok, err)
	}
	if ok, err := ch.SendRequest("exec", true, ssh.Marshal(struct{ Command string }{command})); err != nil || !ok {
		t.Fatalf("the command: %v %v", ok, err)
	}
	s.typed = func(p string) error { _, err := io.WriteString(ch, p); return err }
	s.resize = func() {
		_, _ = ch.SendRequest("window-change", false, ssh.Marshal(struct{ Columns, Rows, Width, Height uint32 }{100, 30, 0, 0}))
	}
	s.filled(t)
	if u != nil {
		// Once it has it all, none of it is stuck, and what comes next is
		// seen.
		if _, err := io.CopyN(io.Discard, ch, int64(s.flood.size)); err != nil {
			t.Fatal(err)
		}
		u.stop()
		if !s.flood.failOut {
			// Its output is stuck too.
			close(s.flood.more)
			eventually(t, "more output", func() bool { _, out := s.tap.saw(); return out > s.flood.size })
		}
	}
	return s
}

func unreadWeb(t *testing.T, p SessionPolicy, f *flood, _ string) *unreadSession {
	t.Helper()
	tap := &stallTap{closed: make(chan string, 1)}
	e := newEnv(t, func(c *envConfig) {
		c.tap = tap
		c.policy = func(context.Context, Target) (SessionPolicy, error) { return p, nil }
	})
	s := &unreadSession{env: e, user: e.user("vera", auth.RoleDeveloper), tap: tap, flood: f}
	e.server(s.user, "brave-otter", vms.StateRunning)
	e.sshd.exec = f.run
	w, err := e.gw.openMem(e.ctx, memRequest{via: viaWeb, user: s.user, ip: "127.0.0.1", server: vmID, cols: 80, rows: 24, command: "flood"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = w.Close() })
	s.typed = func(p string) error { _, err := io.WriteString(w, p); return err }
	s.resize = func() { _ = w.Resize(100, 30) }
	s.filled(t)
	return s
}

// filled waits until the client's window is full.
func (s *unreadSession) filled(t *testing.T) {
	t.Helper()
	eventually(t, "the client's window to fill", func() bool {
		_, out := s.tap.saw()
		return out >= min(s.flood.size, clientWindow+1)
	})
}

// A forward at its longest closes at the server at once and ends soon,
// though its client reads nothing.
func TestEndAForwardWhoseClientDoesNotRead(t *testing.T) {
	t.Parallel()
	for name, u := range map[string]*unread{"its window full": nil, "its connection unread": newUnread()} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tap := &stallTap{closed: make(chan string, 1)}
			e, _, c := policyEnv(t, SessionPolicy{MaxPerUser: 5, MaxDuration: time.Hour}, grant(permissions.Permissions{PortForwarding: true}),
				func(c *envConfig) {
					c.tap = tap
					if u != nil {
						c.listen = u.listen
					}
				})
			left := make(chan struct{}, 1)
			e.sshd.mu.Lock()
			e.sshd.directEnded = left
			e.sshd.mu.Unlock()
			ch, reqs, err := c.OpenChannel(chanDirectTCPIP, ssh.Marshal(struct {
				Addr     string
				Port     uint32
				OrigAddr string
				OrigPort uint32
			}{"127.0.0.1", 80, "127.0.0.1", 1}))
			if err != nil {
				t.Fatal(err)
			}
			go ssh.DiscardRequests(reqs)
			// What it sends comes back until there is no room for it.
			go func() {
				b := make([]byte, 32<<10)
				for {
					if _, err := ch.Write(b); err != nil {
						return
					}
				}
			}()
			eventually(t, "the client's window to fill", func() bool { _, out := tap.saw(); return out > clientWindow })
			if u != nil {
				u.stop()
			}
			// Its limit's function runs in Advance, unlike on a real clock.
			go e.clock.Advance(time.Hour)
			recv(t, "the forward to end at the server", left)
			var reason string
			eventually(t, "the forward to end", func() bool {
				select {
				case reason = <-tap.closed:
					return true
				default:
					e.clock.Advance(time.Second)
					return false
				}
			})
			if reason != EndMaxDuration {
				t.Errorf("ended for %q", reason)
			}
		})
	}
}

// A connection that goes on after its grant ended closes with its last
// session, though that session's client reads nothing.
func TestALapsedConnectionClosesWithAnUnreadSession(t *testing.T) {
	t.Parallel()
	f := &flood{size: 64 << 10, more: make(chan struct{}), left: make(chan struct{})}
	s := unreadHost(t, SessionPolicy{MaxPerUser: 5, MaxDuration: 2 * time.Hour}, f, "lapsed", newUnread())
	s.clock.Advance(time.Hour)
	if n := s.gw.Conns(); n != 1 {
		t.Fatalf("%d connections once the grant ended", n)
	}
	// Its limit's function runs in Advance, unlike on a real clock.
	go s.clock.Advance(time.Hour)
	recv(t, "the session to end at the host", f.left)
	eventually(t, "the connection to close", func() bool {
		s.clock.Advance(time.Second)
		return s.gw.Conns() == 0
	})
}

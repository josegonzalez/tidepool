package gateway

import (
	"context"
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// stalled is a machine whose agent stopped reading its tunnel: closing a
// connection to it hangs until resume.
type stalled struct {
	resume func()
	until  chan struct{}
}

func newStalled(t *testing.T) *stalled {
	s := &stalled{until: make(chan struct{})}
	s.resume = sync.OnceFunc(func() { close(s.until) })
	t.Cleanup(s.resume)
	return s
}

func (s *stalled) hop(nc net.Conn) net.Conn { return stalledConn{nc, s} }

type stalledConn struct {
	net.Conn
	s *stalled
}

func (c stalledConn) Close() error {
	<-c.s.until
	return c.Conn.Close()
}

// stalledEnv is a hostEnv where closing a connection to any host or
// server hangs.
func stalledEnv(t *testing.T, mods ...func(*envConfig)) (*hostEnv, *stalled) {
	t.Helper()
	var s *stalled
	h := newHostEnv(t, append(mods, func(c *envConfig) {
		dial := c.dial
		c.dial = func(ctx context.Context, t Target) (net.Conn, error) {
			nc, err := dial(ctx, t)
			if err != nil {
				return nil, err
			}
			return s.hop(nc), nil
		}
	})...)
	// After the env's own cleanup is set, so it runs before: the gateway
	// waits for its connections.
	s = newStalled(t)
	h.hop = s.hop
	return h, s
}

// forwarding is prodLogins with port forwarding.
func forwarding(logins ...string) permissions.Permissions {
	p := prodLogins(logins...)
	p.PortForwarding = true
	return p
}

// Whatever ends a user's connections ends them all at once, and returns,
// however long the machines they go to take to close.
func TestAStalledMachineDelaysNoOther(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		change func(h *hostEnv)
		// sam and server are whether sam's connections and the one to
		// ivy's server end too.
		sam, server bool
	}{
		"a login taken away":    {func(h *hostEnv) { h.allow(forwarding("ubuntu")) }, true, false},
		"forwarding taken away": {func(h *hostEnv) { h.allow(prodLogins("deploy")) }, true, true},
		"the user disabled":     {func(h *hostEnv) { h.gw.UserDisabled(h.ivy.ID) }, false, true},
		"the gateway stopped":   {func(h *hostEnv) { h.gw.shutdown() }, true, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h, s := stalledEnv(t)
			h.allow(forwarding("deploy"))
			h.register("db-2", map[string]string{"env": "prod"})
			sam := h.user("sam", auth.RoleDeveloper)
			if err := h.auth.SetAssigned(h.ctx, auth.SubjectUser, sam.ID, h.set.ID, true); err != nil {
				t.Fatal(err)
			}
			h.serverID(h.ivy, vmID, "web", vms.StateRunning)
			samKey := h.env.key(sam)
			ivys := []*ssh.Client{h.mustDial("db-1", h.key), h.mustDial("db-2", h.key)}
			sams := []*ssh.Client{h.mustDial("db-1", samKey), h.mustDial("db-2", samKey)}
			web := h.mustDial("web", h.key)
			for _, cl := range append(append(slices.Clone(ivys), sams...), web) {
				if _, _, status := run(t, cl, "whoami"); status != 0 {
					t.Fatalf("whoami = %d", status)
				}
			}
			c.change(h)
			ends := ivys
			if c.sam {
				ends = append(ends, sams...)
			}
			if c.server {
				ends = append(ends, web)
			}
			for _, cl := range ends {
				waitClosed(t, cl)
			}
			s.resume()
			if !c.server {
				if _, _, status := run(t, web, "whoami"); status != 0 {
					t.Errorf("the server's connection: %d", status)
				}
			}
		})
	}
}

// Nothing passes either way once the connection is cut off, though closing
// the way there hangs and the client doesn't read why.
func TestNothingPassesOnceCutOff(t *testing.T) {
	t.Parallel()
	h, machine := stalledEnv(t)
	h.allow(forwarding("deploy"))
	more, wrote := make(chan struct{}), make(chan struct{})
	h.sshd.mu.Lock()
	h.sshd.exec = func(_ string, ch ssh.Channel) uint32 {
		_, _ = io.WriteString(ch, "early\n")
		<-more
		_, _ = io.WriteString(ch, "late\n")
		close(wrote)
		_, _ = io.Copy(io.Discard, ch)
		return 0
	}
	h.sshd.mu.Unlock()
	c := h.mustDial("db-1", h.key)
	tm := shell(t, c)
	tm.send("before\r")
	tm.expect("before")
	fwd, err := c.Dial("tcp", "127.0.0.1:80")
	if err != nil {
		t.Fatal(err)
	}
	echo(t, fwd, "before")
	idle, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	talks, creqs, err := c.OpenChannel("session", nil)
	if err != nil {
		t.Fatal(err)
	}
	go ssh.DiscardRequests(creqs)
	if ok, err := talks.SendRequest("exec", true, ssh.Marshal(struct{ Command string }{"talk"})); err != nil || !ok {
		t.Fatalf("exec = %v, %v", ok, err)
	}
	if _, err := io.ReadFull(talks, make([]byte, len("early\n"))); err != nil {
		t.Fatal(err)
	}
	conn := h.gw.userConns(h.ivy.ID, "")[0]
	eventually(t, "the sessions", func() bool { return len(conn.sessions()) == 3 })
	taps := conn.sessions()
	stop := make(chan struct{})
	defer close(stop)
	defer conn.addHostSession(&tapped{down: blockedChannel{stop: stop}})()
	_, reqs, chans := h.sshd.recorded()
	h.allow(prodLogins("ubuntu"))

	close(more)
	<-wrote
	tm.send("after\r")
	_, _ = fwd.Write([]byte("after"))
	if _, err := io.ReadAll(fwd); err != nil {
		t.Errorf("the open forward: %v", err)
	}
	if err := idle.Start("whoami"); err == nil {
		t.Error("an open session started a command")
	}
	if ok, _, err := c.SendRequest(reqTCPIPForward, true, ssh.Marshal(struct {
		Addr string
		Port uint32
	}{"127.0.0.1", 0})); ok || err != nil {
		t.Errorf("a remote forward: %v, %v", ok, err)
	}
	if _, err := c.NewSession(); err == nil || !strings.Contains(err.Error(), cutRefused) {
		t.Errorf("a new session: %v", err)
	}
	if _, err := h.jumpTo(c, "deploy+db-1:22", h.key); err == nil || !strings.Contains(err.Error(), cutRefused) {
		t.Errorf("a jump: %v", err)
	}
	// The shell's input ends at what came after.
	eventually(t, "the end of the shell's input", func() bool {
		return slices.ContainsFunc(taps, func(t *tapped) bool {
			t.upMu.Lock()
			defer t.upMu.Unlock()
			return t.upEOF
		})
	})
	if strings.Contains(tm.out.String(), "after") {
		t.Error("the open shell ran what was typed")
	}
	machine.resume()
	if out, _ := io.ReadAll(talks); len(out) != 0 {
		t.Errorf("the host's output %q still came", out)
	}
	if _, r, ch := h.sshd.recorded(); !slices.Equal(r, reqs) || len(ch) != len(chans) {
		t.Errorf("the host got more: %q, %q", r[len(reqs):], ch[len(chans):])
	}
}

// sessions are the connection's open sessions to its registered host.
func (c *conn) sessions() []*tapped {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []*tapped
	for t := range c.hostSessions {
		out = append(out, t)
	}
	return out
}

// A read-write joiner's keys don't reach a session whose connection was
// cut off.
func TestJoinerOfACutOffSession(t *testing.T) {
	t.Parallel()
	l := newLiveEnv(t)
	w := l.webWatch(l.vera, true)
	if err := w.ls.input([]byte("before\r")); err != nil {
		t.Fatal(err)
	}
	c := l.gw.userConns(l.vera.ID, "")[0]
	c.cutOff()
	if err := w.ls.input([]byte("after\r")); !errors.Is(err, io.ErrClosedPipe) {
		t.Errorf("input = %v", err)
	}
	if got := l.tap.seen(); slices.ContainsFunc(got, func(s string) bool { return strings.Contains(s, "after") }) {
		t.Errorf("the session saw %q", got)
	}
}

// A session whose output or input the cut-off dropped a part of ends
// without an exit status, for its client and its recording alike: with
// one, half a dump would pass for a whole. One that passed in full keeps
// its status.
func TestNoExitStatusForACutShortSession(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		// after is what the command writes, and rest what its client
		// does, once the connection is cut off.
		after, rest string
		status      int
	}{
		"output dropped": {"late\n", "", -1},
		"input dropped":  {"", "rest", -1},
		"all passed":     {"", "", 7},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tap := newFakeTap()
			h, machine := stalledEnv(t, func(c *envConfig) { c.tap = tap })
			more := make(chan struct{})
			h.sshd.mu.Lock()
			h.sshd.exec = func(_ string, ch ssh.Channel) uint32 {
				_, _ = io.WriteString(ch, "early\n")
				<-more
				_, _ = io.WriteString(ch, c.after)
				if c.rest != "" {
					_, _ = io.Copy(io.Discard, ch)
				}
				_, _ = ch.SendRequest("eow@openssh.com", false, nil)
				return 7
			}
			h.sshd.mu.Unlock()
			s := shared(t, h.mustDial("db-1", h.key))
			if _, err := io.ReadFull(s, make([]byte, len("early\n"))); err != nil {
				t.Fatal(err)
			}
			// The connection stays up, as a session's client doesn't read
			// why it closes.
			conn := h.gw.userConns(h.ivy.ID, "")[0]
			stop := make(chan struct{})
			defer close(stop)
			defer conn.addHostSession(&tapped{down: blockedChannel{stop: stop}})()
			h.allow(prodLogins("ubuntu"))
			close(more)
			_, _ = io.WriteString(s, c.rest)
			var passed []string
			status := -1
			for req := range s.reqs {
				passed = append(passed, req.Type)
				if req.Type == "exit-status" {
					var m struct{ Status uint32 }
					_ = ssh.Unmarshal(req.Payload, &m)
					status = int(m.Status)
				}
			}
			if status != c.status || slices.Contains(passed, "eow@openssh.com") {
				t.Errorf("status %d; the client got %q", status, passed)
			}
			if out, _ := io.ReadAll(s); len(out) != 0 {
				t.Errorf("more output: %q", out)
			}
			if r := tap.waitClosed(t); r != EndGateway {
				t.Errorf("closed %q", r)
			}
			seen := tap.seen()
			if got := slices.Contains(seen, "server exit-status"); got != (c.status >= 0) {
				t.Errorf("the recording saw %q", seen)
			}
			machine.resume()
		})
	}
}

// What a host opens once its connection is cut off doesn't reach the user.
func TestNoHostChannelsOnceCutOff(t *testing.T) {
	t.Parallel()
	h, _ := stalledEnv(t)
	h.allow(forwarding("deploy"))
	c := h.mustDial("db-1", h.key)
	ln, err := c.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	conn := h.gw.userConns(h.ivy.ID, "")[0]
	conn.cutOff()
	h.sshd.openRemote()
	if _, _, got := h.sshd.recorded(); !slices.ContainsFunc(got, func(s string) bool { return strings.Contains(s, cutRefused) }) {
		t.Errorf("the host's channels: %q", got)
	}
	_ = ln.Close()
}

// unread is a gateway's listener whose clients read nothing once stop is
// called, so what the gateway writes to them hangs until it closes the
// connection.
type unread struct {
	net.Listener
	stopped chan struct{}
	stop    func()
}

func newUnread() *unread {
	u := &unread{stopped: make(chan struct{})}
	u.stop = sync.OnceFunc(func() { close(u.stopped) })
	return u
}

func (u *unread) listen(ln net.Listener) net.Listener {
	u.Listener = ln
	return u
}

func (u *unread) Accept() (net.Conn, error) {
	nc, err := u.Listener.Accept()
	if err != nil {
		return nil, err
	}
	c := &unreadConn{Conn: nc, u: u, closed: make(chan struct{})}
	c.close = sync.OnceFunc(func() { close(c.closed) })
	return c, nil
}

type unreadConn struct {
	net.Conn
	u      *unread
	closed chan struct{}
	close  func()
}

func (c *unreadConn) Write(p []byte) (int, error) {
	select {
	case <-c.u.stopped:
		<-c.closed
		return 0, net.ErrClosed
	default:
		return c.Conn.Write(p)
	}
}

func (c *unreadConn) Close() error {
	c.close()
	return c.Conn.Close()
}

// A ProxyJump whose client stopped reading leaves the host as soon as its
// user loses the login, and its slot after RefusalTimeout, with the
// connection it came through.
func TestCutOffJumpOfAClientThatDoesNotRead(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		session bool
		// cut takes ivy's access away.
		cut func(h *hostEnv)
	}{
		"no session":            {false, func(h *hostEnv) { h.allow(prodLogins("ubuntu")) }},
		"an open session":       {true, func(h *hostEnv) { h.allow(prodLogins("ubuntu")) }},
		"forwarding taken away": {true, func(h *hostEnv) { h.allow(prodLogins("deploy")) }},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			u := newUnread()
			h := newHostEnv(t, func(c *envConfig) { c.listen = u.listen })
			h.allow(forwarding("deploy"))
			nested := h.mustJump(h.mustDial("ivy", h.key), "deploy+db-1:22", h.key)
			if _, _, status := run(t, nested, "whoami"); status != 0 {
				t.Fatalf("whoami = %d", status)
			}
			if c.session {
				shell(t, nested)
			}
			h.sshd.mu.Lock()
			hop := h.sshd.conns[len(h.sshd.conns)-1]
			h.sshd.mu.Unlock()
			u.stop()
			c.cut(h)
			left := make(chan struct{})
			go func() { _ = hop.Wait(); close(left) }()
			recv(t, "the hop to close", left)
			eventually(t, "the slots to be given back", func() bool {
				h.clock.Advance(DefaultRefusalTimeout)
				return h.gw.Conns() == 0
			})
		})
	}
}

// A hop that opens as its connection is cut off closes, though closing the
// user's side hangs.
func TestSetHopOfACutOffConnection(t *testing.T) {
	t.Parallel()
	c := &conn{}
	if c.setHop(nil) {
		t.Error("an open connection's hop closes")
	}
	c.cut.Store(true)
	if !c.setHop(nil) {
		t.Error("a cut-off connection's hop stays")
	}
}

// A connection that someone else began to close, and that still has its
// hop, is cut off too.
func TestCheckHostOfAClosingConnection(t *testing.T) {
	t.Parallel()
	h := newHostEnv(t)
	c := h.mustDial("db-1", h.key)
	if _, _, status := run(t, c, "whoami"); status != 0 {
		t.Fatalf("whoami = %d", status)
	}
	conn := h.gw.userConns(h.ivy.ID, "")[0]
	conn.setClosedBy(byUser)
	h.allow(prodLogins("ubuntu"))
	if !conn.cut.Load() {
		t.Error("the connection isn't cut off")
	}
	waitClosed(t, c)
}

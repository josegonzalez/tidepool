package gateway

import (
	"context"
	"errors"
	"io"
	"net"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// hangingDial is a Dialer whose dials hang until their context ends.
type hangingDial struct {
	// dialing receives once a dial starts, and canceled the context's
	// error once it gives up.
	dialing  chan struct{}
	canceled chan error
}

func newHangingDial() *hangingDial {
	return &hangingDial{dialing: make(chan struct{}, 1), canceled: make(chan error, 1)}
}

func (h *hangingDial) dial(ctx context.Context, _ Target) (net.Conn, error) {
	h.dialing <- struct{}{}
	<-ctx.Done()
	h.canceled <- ctx.Err()
	return nil, ctx.Err()
}

// silentSSHD is a Dialer to an sshd that reads the hop's first byte and
// then says nothing, so the hop's handshake hangs until it gives up.
type silentSSHD struct {
	// handshaking receives once the hop started its handshake, and
	// ended the hop's context's error once it closed the connection.
	handshaking chan struct{}
	ended       chan error
}

func newSilentSSHD() *silentSSHD {
	return &silentSSHD{handshaking: make(chan struct{}, 1), ended: make(chan error, 1)}
}

func (d *silentSSHD) dial(ctx context.Context, _ Target) (net.Conn, error) {
	a, b := net.Pipe()
	go func() {
		defer func() { _ = b.Close() }()
		if _, err := b.Read(make([]byte, 1)); err != nil {
			d.ended <- err
			return
		}
		d.handshaking <- struct{}{}
		_, _ = io.Copy(io.Discard, b)
		d.ended <- ctx.Err()
	}()
	return a, nil
}

// recv waits for a value from ch.
func recv[T any](t *testing.T, what string, ch <-chan T) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(10 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
	var zero T
	return zero
}

// wantCanceled waits for a context's error from ch, which must be
// context.Canceled: the hop gave up because the connection closed, not
// because HopTimeout ran out.
func wantCanceled(t *testing.T, what string, ch <-chan error) {
	t.Helper()
	if err := recv(t, what, ch); !errors.Is(err, context.Canceled) {
		t.Errorf("%s: %v, want context.Canceled", what, err)
	}
}

// refusalsAudited is how many refusals of the user were audited in the
// current minute.
func (e *env) refusalsAudited(userID string) int {
	e.gw.mu.Lock()
	defer e.gw.mu.Unlock()
	return e.gw.refusals[userID].n
}

// countedAgainst reports whether the user has connections counted
// against their limit.
func (e *env) countedAgainst(userID string) bool {
	e.gw.mu.Lock()
	defer e.gw.mu.Unlock()
	return len(e.gw.byUser[userID]) > 0
}

func TestLeavingCancelsTheHop(t *testing.T) {
	t.Parallel()
	t.Run("while the tunnel dial hangs", func(t *testing.T) {
		t.Parallel()
		h := newHangingDial()
		e := newEnv(t, func(c *envConfig) { c.dial = h.dial })
		vera := e.user("vera", auth.RoleDeveloper)
		e.server(vera, "brave-otter", vms.StateRunning)
		cl := e.mustDial("brave-otter", e.key(vera))
		recv(t, "the hop to dial", h.dialing)
		_ = cl.Close()
		// The clock never moves: the client leaving cancels the dial,
		// not HopTimeout.
		if err := recv(t, "the dial to be canceled", h.canceled); !errors.Is(err, context.Canceled) {
			t.Errorf("the dial ended with %v", err)
		}
		// The slots were given back before the dial was canceled.
		if n := e.gw.Conns(); n != 0 || e.countedAgainst(vera.ID) {
			t.Errorf("%d connections open, counted against the user: %v", n, e.countedAgainst(vera.ID))
		}
		e.waitAudited("gateway.refuse failure connection_closed vera " + vmID)
		if n := e.refusalsAudited(vera.ID); n != 1 {
			t.Errorf("%d refusals audited, want 1", n)
		}
	})
	t.Run("while sshd is silent", func(t *testing.T) {
		t.Parallel()
		d := newSilentSSHD()
		e := newEnv(t, func(c *envConfig) { c.dial = d.dial })
		vera := e.user("vera", auth.RoleDeveloper)
		e.server(vera, "brave-otter", vms.StateRunning)
		cl := e.mustDial("brave-otter", e.key(vera))
		recv(t, "the hop's handshake", d.handshaking)
		_ = cl.Close()
		if err := recv(t, "the hop to close its connection", d.ended); !errors.Is(err, context.Canceled) {
			t.Errorf("the hop's connection ended with %v", err)
		}
		if n := e.gw.Conns(); n != 0 || e.countedAgainst(vera.ID) {
			t.Errorf("%d connections open, counted against the user: %v", n, e.countedAgainst(vera.ID))
		}
		e.waitAudited("gateway.refuse failure connection_closed vera " + vmID)
		if n := e.refusalsAudited(vera.ID); n != 1 {
			t.Errorf("%d refusals audited, want 1", n)
		}
		// The handshake failed because the connection closed: that's
		// no failure of the server's to warn about.
		if strings.Contains(e.logs.String(), "couldn't connect") {
			t.Error("the closed hop was logged as a failure")
		}
	})
	t.Run("as the dial fails", func(t *testing.T) {
		t.Parallel()
		// A failure of the hop's own that comes as the connection
		// closes is logged, and the connection audited as closed.
		var e *env
		e = newEnv(t, func(c *envConfig) {
			c.dial = func(context.Context, Target) (net.Conn, error) {
				e.gw.closeUser(e.gwUser(), "", "test")
				return nil, errors.New("no route to the server")
			}
		})
		vera := e.user("vera", auth.RoleDeveloper)
		e.server(vera, "brave-otter", vms.StateRunning)
		if c, err := e.dial("brave-otter", e.key(vera)); err == nil {
			t.Cleanup(func() { _ = c.Close() })
		}
		e.waitAudited("gateway.refuse failure connection_closed vera " + vmID)
		if !strings.Contains(e.logs.String(), "no route to the server") {
			t.Error("the hop's own failure wasn't logged")
		}
	})
	t.Run("as Allow fails", func(t *testing.T) {
		t.Parallel()
		var e *env
		e = newEnv(t, func(c *envConfig) {
			c.allow = func(_ context.Context, u auth.User) error {
				e.gw.closeUser(u.ID, "", "test")
				return errors.New("the policy service is unreachable")
			}
		})
		vera := e.user("vera", auth.RoleDeveloper)
		e.server(vera, "brave-otter", vms.StateRunning)
		if c, err := e.dial("brave-otter", e.key(vera)); err == nil {
			t.Cleanup(func() { _ = c.Close() })
		}
		e.waitAudited("gateway.refuse failure connection_closed vera ")
	})
	t.Run("while the user is read again", func(t *testing.T) {
		t.Parallel()
		looking, gaveUp := make(chan struct{}, 1), make(chan error, 1)
		var e *env
		e = newEnv(t, func(c *envConfig) {
			c.users = func(u Users) Users {
				return usersFunc(func(ctx context.Context, fp string) (auth.User, auth.SSHKey, error) {
					us, k, err := u.UserByKey(ctx, fp)
					if err != nil || !e.countedAgainst(us.ID) {
						return us, k, err
					}
					// The lookup once the connection counts as the
					// user's hangs until the connection closes.
					looking <- struct{}{}
					<-ctx.Done()
					gaveUp <- ctx.Err()
					return auth.User{}, auth.SSHKey{}, ctx.Err()
				})
			}
		})
		vera := e.user("vera", auth.RoleDeveloper)
		e.server(vera, "brave-otter", vms.StateRunning)
		cl := e.mustDial("brave-otter", e.key(vera))
		recv(t, "the user to be read again", looking)
		_ = cl.Close()
		wantCanceled(t, "the lookup to be canceled", gaveUp)
		// Only the user's id is known: the entry names no username, and
		// the audit log fills in a placeholder.
		e.waitAudited("gateway.refuse failure connection_closed user ")
		if n := e.refusalsAudited(vera.ID); n != 1 {
			t.Errorf("%d refusals audited, want 1", n)
		}
	})
	t.Run("before routing", func(t *testing.T) {
		t.Parallel()
		// The user is disabled as the connection authenticates: it is
		// closed before routing, and audited as closed, once.
		release := make(chan struct{})
		var e *env
		e = newEnv(t, func(c *envConfig) {
			c.users = func(u Users) Users {
				return usersFunc(func(ctx context.Context, fp string) (auth.User, auth.SSHKey, error) {
					us, k, err := u.UserByKey(ctx, fp)
					if err == nil && e.countedAgainst(us.ID) {
						// The second lookup, once the connection
						// counts as the user's: close it, as
						// disabling the user does, and go on.
						e.gw.closeUser(us.ID, "", "test")
						close(release)
					}
					return us, k, err
				})
			}
		})
		vera := e.user("vera", auth.RoleDeveloper)
		e.server(vera, "brave-otter", vms.StateRunning)
		// The client may see the connection close before it sees its
		// authentication succeed.
		if c, err := e.dial("brave-otter", e.key(vera)); err == nil {
			t.Cleanup(func() { _ = c.Close() })
		}
		recv(t, "the connection to close", release)
		e.waitAudited("gateway.refuse failure connection_closed vera ")
		if n := e.refusalsAudited(vera.ID); n != 1 {
			t.Errorf("%d refusals audited, want 1", n)
		}
	})
}

// gwUser is the id of the only user with a connection counted as theirs.
func (e *env) gwUser() string {
	e.gw.mu.Lock()
	defer e.gw.mu.Unlock()
	for id := range e.gw.byUser {
		return id
	}
	return ""
}

func TestHandshakeTimeoutCancelsTheKeyLookup(t *testing.T) {
	t.Parallel()
	looking, gaveUp := make(chan struct{}, 1), make(chan error, 1)
	e := newEnv(t, func(c *envConfig) {
		c.users = func(Users) Users {
			return usersFunc(func(ctx context.Context, _ string) (auth.User, auth.SSHKey, error) {
				// The store stalls.
				looking <- struct{}{}
				<-ctx.Done()
				gaveUp <- ctx.Err()
				return auth.User{}, auth.SSHKey{}, ctx.Err()
			})
		}
	})
	vera := e.user("vera", auth.RoleDeveloper)
	key := e.key(vera)
	fp := ssh.FingerprintSHA256(key.PublicKey())
	// As many times as would hold the key back were each a failure.
	for i := range 5 {
		done := make(chan error, 1)
		go func() {
			c, err := e.dial("brave-otter", key)
			if err == nil {
				_ = c.Close()
			}
			done <- err
		}()
		recv(t, "the key to be looked up", looking)
		// The lookup holds no slot past the handshake's time.
		e.clock.Advance(DefaultLoginGraceTime)
		wantCanceled(t, "the lookup to be canceled", gaveUp)
		if err := recv(t, "the client to fail", done); err == nil {
			t.Fatalf("connection %d authenticated", i)
		}
		eventually(t, "the connection to end", func() bool { return e.gw.Conns() == 0 })
	}
	if w := e.gw.limiter.KeyWait(auth.ClientKey("127.0.0.1"), fp, e.clock.Now()); w != 0 {
		t.Errorf("the key is held back for %v", w)
	}
	if got := e.audited(); len(got) != 0 {
		t.Errorf("audited %q", got)
	}
}

// usersFunc is a Users of a function.
type usersFunc func(ctx context.Context, fp string) (auth.User, auth.SSHKey, error)

func (f usersFunc) UserByKey(ctx context.Context, fp string) (auth.User, auth.SSHKey, error) {
	return f(ctx, fp)
}

func TestReconnectAfterLeavingMidHop(t *testing.T) {
	t.Parallel()
	h := newHangingDial()
	var dials atomic.Int32
	e := newEnv(t, func(c *envConfig) {
		c.limits.MaxPerUser = 1
		tunnel := c.dial
		c.dial = func(ctx context.Context, t Target) (net.Conn, error) {
			if dials.Add(1) == 1 {
				return h.dial(ctx, t)
			}
			return tunnel(ctx, t)
		}
	})
	vera := e.user("vera", auth.RoleDeveloper)
	key := e.key(vera)
	e.server(vera, "brave-otter", vms.StateRunning)
	first := e.mustDial("brave-otter", key)
	recv(t, "the hop to dial", h.dialing)
	_ = first.Close()
	wantCanceled(t, "the dial to be canceled", h.canceled)
	// The user is at the limit only while the first connection is open:
	// the second is taken at once, with the clock where it was.
	second := e.mustDial("brave-otter", key)
	if out, _, status := run(t, second, "whoami"); out != "vera\n" || status != 0 {
		t.Errorf("second connection = %q, %d", out, status)
	}
	e.waitAudited("gateway.refuse failure connection_closed vera "+vmID, "gateway.connect success  vera "+vmID)
}

// TestLeavingMidHopLeavesNoGoroutines counts the process's goroutines,
// so it doesn't run in parallel with other tests.
func TestLeavingMidHopLeavesNoGoroutines(t *testing.T) { //nolint:paralleltest // counts the process's goroutines
	h := newHangingDial()
	d := newSilentSSHD()
	var dials atomic.Int32
	e := newEnv(t, func(c *envConfig) {
		c.dial = func(ctx context.Context, t Target) (net.Conn, error) {
			if dials.Add(1)%2 == 0 {
				return d.dial(ctx, t)
			}
			return h.dial(ctx, t)
		}
	})
	vera := e.user("vera", auth.RoleDeveloper)
	key := e.key(vera)
	e.server(vera, "brave-otter", vms.StateRunning)
	// Each connection leaves while its hop dials, or while it waits for
	// sshd, in turn.
	leave := func(i int) {
		t.Helper()
		c, err := e.dial("brave-otter", key)
		if err != nil {
			t.Fatal(err)
		}
		if i%2 == 0 {
			recv(t, "the hop to dial", h.dialing)
			_ = c.Close()
			wantCanceled(t, "the dial to be canceled", h.canceled)
		} else {
			recv(t, "the hop's handshake", d.handshaking)
			_ = c.Close()
			wantCanceled(t, "the hop to close its connection", d.ended)
		}
	}
	leave(0)
	leave(1)
	eventually(t, "the audit entries", func() bool { return len(e.audited()) > 0 })
	before := runtime.NumGoroutine()
	const hops = 20
	for i := range hops {
		leave(i)
	}
	eventually(t, "the hops' goroutines to end", func() bool { return runtime.NumGoroutine() <= before+2 })
	if n := e.gw.Conns(); n != 0 {
		t.Errorf("%d connections open", n)
	}
}

func TestAClosedConnectionDoesntCountAgain(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	// A client that left between authenticating and the gateway counting
	// the connection as its user's.
	c := &conn{}
	e.gw.forget(c)
	if !e.gw.authenticated(c, "user", "key") || e.countedAgainst("user") {
		t.Errorf("a closed connection was counted against its user")
	}
}

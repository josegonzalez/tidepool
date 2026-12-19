package gateway

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/vms"
)

func TestConnectionsPerUser(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(c *envConfig) { c.limits.MaxPerUser = 1 })
	vera := e.user("vera", auth.RoleDeveloper)
	key, other := e.key(vera), e.key(vera)
	e.server(vera, "brave-otter", vms.StateRunning)
	first := e.mustDial("brave-otter", key)
	run(t, first, "whoami")
	// The connection over the limit is told why in a banner and ends at
	// once, though the client has another key to try.
	var banner strings.Builder
	_, err := ssh.Dial("tcp", e.addr, &ssh.ClientConfig{User: "brave-otter", Auth: []ssh.AuthMethod{ssh.PublicKeys(key, other)},
		HostKeyCallback: ssh.FixedHostKey(e.keyring.GatewayHostKey().PublicKey()), Timeout: 5 * time.Second,
		BannerCallback: func(m string) error { banner.WriteString(m); return nil }})
	if err == nil || banner.String() != "tidepool: you have 1 connections open through the gateway, the most allowed\r\n" {
		t.Errorf("second connection = %v, banner %q", err, banner.String())
	}
	eventually(t, "the refused connection to end", func() bool { return e.gw.Conns() == 1 })
	// Refusals aren't held against the address, and only refusalAudits
	// a minute are audited.
	for range 2 * refusalAudits {
		if _, err := e.dial("brave-otter", key); err == nil {
			t.Fatal("a connection over the limit was taken")
		}
	}
	_ = first.Close()
	eventually(t, "the first connection to end", func() bool { return e.gw.Conns() == 0 })
	third := e.mustDial("brave-otter", key)
	if out, _, _ := run(t, third, "whoami"); out != "vera\n" {
		t.Errorf("third connection = %q", out)
	}
	e.waitAudited("gateway.connect success  vera "+vmID, "gateway.refuse failure too_many_connections vera ")
	if got := strings.Count(e.logs.String(), "not auditing a refusal"); got != refusalAudits+1 {
		t.Errorf("%d refusals weren't audited, want %d", got, refusalAudits+1)
	}
	e.clock.Advance(refusalAuditWindow)
	if !e.gw.auditRefusal(vera.ID) {
		t.Error("refusals weren't audited again after a minute")
	}
}

func TestChannelsPerConnection(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(c *envConfig) { c.limits.MaxChannels = 1 })
	vera := e.user("vera", auth.RoleDeveloper)
	e.server(vera, "brave-otter", vms.StateRunning)
	c := e.mustDial("brave-otter", e.key(vera))
	s, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	// An open stdin keeps the command running.
	if _, err := s.StdinPipe(); err != nil {
		t.Fatal(err)
	}
	if err := s.Start("hang"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.NewSession(); err == nil || !strings.Contains(err.Error(), "at most 1 sessions") {
		t.Errorf("a second session = %v", err)
	}
	_ = s.Close()
	eventually(t, "the session's slot", func() bool {
		s2, err := c.NewSession()
		if err != nil {
			return false
		}
		_ = s2.Close()
		return true
	})
}

func TestServerRefusesSessions(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	vera := e.user("vera", auth.RoleDeveloper)
	e.server(vera, "brave-otter", vms.StateRunning)
	c := e.mustDial("brave-otter", e.key(vera))
	e.sshd.mu.Lock()
	e.sshd.rejectSessions = true
	e.sshd.mu.Unlock()
	if _, err := c.NewSession(); err == nil || !strings.Contains(err.Error(), "no sessions here") {
		t.Errorf("a session the server refuses = %v", err)
	}
}

// rawConn opens a TCP connection to the gateway that says nothing.
func rawConn(t *testing.T, addr string) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// closedSoon reports whether the gateway closed c, reading past its
// version line.
func closedSoon(c net.Conn) bool {
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err := io.Copy(io.Discard, c)
	return err == nil
}

func TestPreAuthLimits(t *testing.T) {
	t.Parallel()
	for _, lim := range []Limits{{MaxPreAuthPerAddr: 1}, {MaxPreAuth: 1}, {MaxConns: 1}} {
		e := newEnv(t, func(c *envConfig) { c.limits = lim })
		vera := e.user("vera", auth.RoleDeveloper)
		key := e.key(vera)
		e.server(vera, "brave-otter", vms.StateRunning)
		idle := rawConn(t, e.addr)
		// The gateway reads the connection's version line only once it
		// counts it.
		_, _ = bufio.NewReader(idle).ReadString('\n')
		if _, err := e.dial("brave-otter", key); err == nil {
			t.Errorf("%+v: a connection over the limit was taken", lim)
		}
		// The idle connection runs out of time to authenticate.
		e.clock.Advance(DefaultKexTimeout)
		if !closedSoon(idle) {
			t.Errorf("%+v: the idle connection stayed open", lim)
		}
		eventually(t, "the idle connection to be let go", func() bool { return e.gw.Conns() == 0 })
		c := e.mustDial("brave-otter", key)
		if out, _, _ := run(t, c, "whoami"); out != "vera\n" {
			t.Errorf("%+v: after the timeout = %q", lim, out)
		}
	}
}

func TestFailedAuthenticationsBlockTheAddress(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	vera := e.user("vera", auth.RoleDeveloper)
	key := e.key(vera)
	e.server(vera, "brave-otter", vms.StateRunning)
	_, stranger := newSigner(t)
	strangerFP := ssh.FingerprintSHA256(stranger.PublicKey())
	for range 5 {
		if _, err := e.dial("brave-otter", stranger); err == nil {
			t.Fatal("an unknown key authenticated")
		}
	}
	// The key is held back from the address; the address isn't.
	eventually(t, "the key to be held back", func() bool {
		return e.gw.limiter.KeyWait(auth.ClientKey("127.0.0.1"), strangerFP, e.clock.Now()) > 0
	})
	signed := false
	if _, err := e.dial("brave-otter", watchSigner{Signer: stranger, signed: &signed}); err == nil || signed {
		t.Errorf("a held back key was asked to sign: %v", err)
	}
	c := e.mustDial("brave-otter", key)
	run(t, c, "whoami")
	// 30 connections that end after a failed key hold the address back
	// (the held back key's connection above failed no key).
	for range 25 {
		_, other := newSigner(t)
		if _, err := e.dial("brave-otter", other); err == nil {
			t.Fatal("an unknown key authenticated")
		}
	}
	eventually(t, "the address to be blocked", func() bool {
		c, err := e.dial("brave-otter", key)
		if err == nil {
			// Left open, it would count against MaxPerUser.
			_ = c.Close()
		}
		return err != nil && !strings.Contains(err.Error(), "unable to authenticate")
	})
	// The gateway counts a closed connection against MaxPerUser until
	// its hop ends; only c's is left.
	eventually(t, "the polls' connections to end", func() bool { return e.gw.Conns() == 1 })
	// The block ends with time.
	e.clock.Advance(time.Hour)
	if _, err := e.dial("brave-otter", key); err != nil {
		t.Errorf("after the block = %v", err)
	}
}

// errSigner fails to sign.
type errSigner struct{}

// failingKeys is host key checks whose algorithms or check fail.
type failingKeys struct {
	HostKeys
	algorithms, check error
}

func (f failingKeys) Algorithms(ctx context.Context, id pki.Identity) ([]string, error) {
	if f.algorithms != nil {
		return nil, f.algorithms
	}
	return f.HostKeys.Algorithms(ctx, id)
}

func (f failingKeys) Check(ctx context.Context, id pki.Identity, key ssh.PublicKey) error {
	if f.check != nil {
		return f.check
	}
	return f.HostKeys.Check(ctx, id, key)
}

func (errSigner) SignUserCert(pki.UserCertRequest) (*ssh.Certificate, error) {
	return nil, errors.New("the CA is unavailable")
}

func TestHopFailures(t *testing.T) {
	t.Parallel()
	hang := func(ctx context.Context, _ Target) (net.Conn, error) {
		a, b := net.Pipe()
		go func() {
			<-ctx.Done()
			_ = b.Close()
		}()
		return a, nil
	}
	cases := []struct {
		name string
		mod  func(*envConfig)
		// advance moves the clock past the hop's timeout.
		advance bool
	}{
		{"dial fails", func(c *envConfig) {
			c.dial = func(context.Context, Target) (net.Conn, error) { return nil, errors.New("no route") }
		}, false},
		{"signing fails", func(c *envConfig) { c.sign = errSigner{} }, false},
		{"host key check fails", func(c *envConfig) {
			c.hostKeys = func(k HostKeys) HostKeys { return failingKeys{HostKeys: k, check: errors.New("the database is gone")} }
		}, false},
		{"host key algorithms fail", func(c *envConfig) {
			c.hostKeys = func(k HostKeys) HostKeys {
				return failingKeys{HostKeys: k, algorithms: errors.New("the database is gone")}
			}
		}, false},
		{"sshd silent", func(c *envConfig) { c.dial = hang }, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t, c.mod)
			vera := e.user("vera", auth.RoleDeveloper)
			e.server(vera, "brave-otter", vms.StateRunning)
			cl := e.mustDial("brave-otter", e.key(vera))
			if c.advance {
				e.waitTimerAfterAuth(vera.ID)
				e.clock.Advance(DefaultHopTimeout)
			}
			s, err := cl.NewSession()
			if err != nil {
				t.Fatal(err)
			}
			var errOut strings.Builder
			s.Stderr = &errOut
			if err := s.Run("whoami"); err == nil ||
				errOut.String() != "tidepool: the gateway couldn't connect to server \"brave-otter\"; try again in a moment\r\n" {
				t.Errorf("hop = %v, %q", err, errOut.String())
			}
			e.waitAudited("gateway.refuse failure hop_failed vera " + vmID)
			if c.advance && !strings.Contains(e.logs.String(), "didn't answer in time") {
				t.Error("the timeout wasn't logged")
			}
		})
	}
}

func TestResolveFails(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	vera := e.user("vera", auth.RoleDeveloper)
	e.servers.set(func(f *fakeFleet) { f.err = errors.New("database is locked") })
	c := e.mustDial("brave-otter", e.key(vera))
	if _, errOut, status := run(t, c, "whoami"); status != 1 ||
		errOut != "tidepool: the gateway couldn't look up the server; try again in a moment\r\n" {
		t.Errorf("resolve = %q, %d", errOut, status)
	}
}

// changingUsers answers UserByKey from auth until switched, then with
// what next says, for the checks after authentication.
type changingUsers struct {
	Users
	calls atomic.Int32
	after int32
	next  func(u auth.User, k auth.SSHKey) (auth.User, auth.SSHKey, error)
}

func (c *changingUsers) UserByKey(ctx context.Context, fp string) (auth.User, auth.SSHKey, error) {
	u, k, err := c.Users.UserByKey(ctx, fp)
	if c.calls.Add(1) > c.after && err == nil {
		return c.next(u, k)
	}
	return u, k, err
}

func TestUserChangesDuringAuthentication(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name string
		next func(u auth.User, k auth.SSHKey) (auth.User, auth.SSHKey, error)
		want string
	}{
		{"key removed", func(auth.User, auth.SSHKey) (auth.User, auth.SSHKey, error) {
			return auth.User{}, auth.SSHKey{}, auth.ErrNotFound
		}, "gateway.auth_failure failure auth_failed anonymous "},
		{"user disabled", func(u auth.User, k auth.SSHKey) (auth.User, auth.SSHKey, error) {
			u.DisabledAt = start
			return u, k, nil
		}, "gateway.refuse failure user_disabled vera "},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			// The verification of the key sees it; the
			// check after authentication doesn't.
			e := newEnv(t, func(ec *envConfig) {
				ec.users = func(u Users) Users { return &changingUsers{Users: u, after: 1, next: c.next} }
			})
			vera := e.user("vera", auth.RoleDeveloper)
			e.server(vera, "brave-otter", vms.StateRunning)
			cl := e.mustDial("brave-otter", e.key(vera))
			waitClosed(t, cl)
			e.waitAudited(c.want)
		})
	}
}

// flakyListener fails its first Accept with a transient error, then
// with failWith.
type flakyListener struct {
	net.Listener
	mu       sync.Mutex
	calls    int
	failWith error
}

func (l *flakyListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	l.calls++
	n := l.calls
	l.mu.Unlock()
	switch n {
	case 1:
		return nil, errors.New("too many open files")
	case 2:
		return nil, l.failWith
	}
	return l.Listener.Accept()
}

func TestServeErrors(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gw, err := New(e.gw.o)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- gw.Serve(e.ctx, &flakyListener{Listener: ln, failWith: net.ErrClosed}) }()
	// The transient error waits before the next Accept.
	if err := e.clock.BlockUntil(e.ctx, 1); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(time.Second)
	if err := <-done; err == nil || !errors.Is(err, net.ErrClosed) {
		t.Errorf("Serve = %v", err)
	}
	// A closed server serves nothing more.
	ln2, _ := net.Listen("tcp", "127.0.0.1:0")
	if err := gw.Serve(e.ctx, ln2); err == nil {
		t.Error("Serve after closing succeeded")
	}
	if _, err := ln2.Accept(); err == nil {
		t.Error("Serve left the listener open")
	}
}

func TestNewNeedsOptions(t *testing.T) {
	t.Parallel()
	if _, err := New(Options{}); err == nil {
		t.Error("New without options succeeded")
	}
	e := newEnv(t)
	o := e.gw.o
	o.Clock, o.Logger, o.Limiter, o.Version = nil, nil, nil, ""
	s, err := New(o)
	if err != nil || s.clock == nil || s.log == nil || s.limiter == nil || s.o.Version != "SSH-2.0-Tidepool" ||
		s.lim.MaxConns != DefaultMaxConns || s.lim.KexTimeout != DefaultKexTimeout {
		t.Errorf("New = %+v, %v", s, err)
	}
}

func TestAuditFailureIsLogged(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	vera := e.user("vera", auth.RoleDeveloper)
	e.server(vera, "brave-otter", vms.StateRunning)
	key := e.key(vera)
	if _, err := e.st.DB().Exec(`CREATE TRIGGER broken BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT, 'broken'); END`); err != nil {
		t.Fatal(err)
	}
	c := e.mustDial("brave-otter", key)
	run(t, c, "whoami")
	if !strings.Contains(e.logs.String(), "gateway: recording an audit entry") {
		t.Error("the audit failure wasn't logged")
	}
}

func TestHelpers(t *testing.T) {
	t.Parallel()
	if got := (&Refusal{Message: "no"}).Error(); got != "gateway: no" {
		t.Errorf("Refusal.Error = %q", got)
	}
	if remoteIP(nil) != "" || remoteIP(&net.UnixAddr{Name: "sock"}) != "sock" {
		t.Error("remoteIP")
	}
	// A function added after the connection closed runs at once.
	a, b := net.Pipe()
	defer func() { _ = b.Close() }()
	c := &conn{raw: a, closers: []func(){}}
	c.close()
	ran := false
	c.onClose(func() { ran = true })
	if !ran {
		t.Error("onClose after close didn't run")
	}
}

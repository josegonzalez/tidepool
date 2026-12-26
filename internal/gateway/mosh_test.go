package gateway

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/vms"
	"golang.org/x/crypto/ssh"
)

// fakeMosh is a Mosh that opens the session its test asks for, in the
// process, instead of running mosh-server.
type fakeMosh struct {
	mu     sync.Mutex
	starts []MoshStart
	// open, when set, is opened during Start; err refuses Start.
	open     *MoshOpen
	err      error
	sessions chan *WebSession
	openErrs chan error
}

func newFakeMosh(open *MoshOpen) *fakeMosh {
	return &fakeMosh{open: open, sessions: make(chan *WebSession, 4), openErrs: make(chan error, 4)}
}

func (f *fakeMosh) Match(command string) bool { return strings.HasPrefix(command, "mosh-server") }

func (f *fakeMosh) Start(_ context.Context, r MoshStart) ([]byte, error) {
	f.mu.Lock()
	f.starts = append(f.starts, r)
	open, err := f.open, f.err
	f.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if open != nil {
		// As mosh-server does, the session opens once the client
		// reached it, after the bootstrap printed its port and key.
		go func() {
			s, err := r.Open(context.Background(), *open)
			if err != nil {
				f.openErrs <- err
				return
			}
			f.sessions <- s.(*WebSession)
		}()
	}
	return []byte("\r\nMOSH CONNECT 60001 AAAAAAAAAAAAAAAAAAAAAA\r\n"), nil
}

func (f *fakeMosh) started() []MoshStart {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.starts)
}

// moshEnv is an env with mosh, and a developer with a key who owns a
// server in state.
func moshEnv(t *testing.T, m *fakeMosh, state vms.State, mods ...func(*envConfig)) (*env, auth.User, *fakeTap, func() string) {
	t.Helper()
	tap := newFakeTap()
	e := newEnv(t, append([]func(*envConfig){func(c *envConfig) { c.tap, c.mosh = tap, m }}, mods...)...)
	vera := e.user("vera", auth.RoleDeveloper)
	key := e.key(vera)
	e.server(vera, "brave-otter", state)
	bootstrap := func() string {
		c := e.mustDial("brave-otter", key)
		defer func() { _ = c.Close() }()
		out, errOut, status := run(t, c, "mosh-server 'new' '-c' '256'")
		if status != 0 {
			t.Fatalf("bootstrap status %d, stderr %q", status, errOut)
		}
		return out
	}
	return e, vera, tap, bootstrap
}

func TestMoshBootstrapStartsASessionOfItsOwn(t *testing.T) {
	t.Parallel()
	m := newFakeMosh(&MoshOpen{Term: "xterm-256color", Cols: 90, Rows: 20, Env: [][2]string{{"LANG", "en_US.UTF-8"}}})
	e, vera, tap, bootstrap := moshEnv(t, m, vms.StateRunning)
	if out := bootstrap(); out != "\r\nMOSH CONNECT 60001 AAAAAAAAAAAAAAAAAAAAAA\r\n" {
		t.Fatalf("bootstrap stdout %q", out)
	}
	starts := m.started()
	if len(starts) != 1 || starts[0].Command != "mosh-server 'new' '-c' '256'" || starts[0].User.ID != vera.ID ||
		starts[0].Target.Agent.ID != vmID || starts[0].ClientIP != "127.0.0.1" {
		t.Fatalf("starts %+v", starts)
	}
	w := <-m.sessions
	out := readWeb(w)
	_, _ = w.Write([]byte("typed in mosh"))
	out.waitFor(t, "typed in mosh")
	// The bootstrap's command never reached the server; the mosh
	// session's terminal did, with the client's locale.
	_, reqs, _ := e.sshd.recorded()
	if slices.Contains(reqs, "exec") || !slices.Contains(reqs, "env") || !slices.Contains(reqs, "shell") {
		t.Fatalf("server requests %q", reqs)
	}
	// The bootstrap's connection is gone, and the mosh session holds the
	// one slot it handed over.
	eventually(t, "the bootstrap to close", func() bool { return e.gw.Conns() == 1 })
	if n := e.gw.Sessions(vera.ID); n != 1 {
		t.Fatalf("sessions %d, want 1", n)
	}
	tap.mu.Lock()
	var mosh int
	for _, i := range tap.info {
		if i.Mosh {
			mosh++
		}
	}
	tap.mu.Unlock()
	if mosh != 1 {
		t.Fatalf("taps %+v, want one mosh session", tap.info)
	}
	if d := e.connectDetails(); len(d) != 2 || !strings.Contains(d[1], `"via":"mosh"`) || !strings.Contains(d[1], `"key_fingerprint":"SHA256:`) {
		t.Fatalf("gateway.connect details %q", d)
	}
	_ = w.Close()
	out.waitEnd(t)
	eventually(t, "the slot to close", func() bool { return e.gw.Sessions(vera.ID) == 0 })
}

func TestMoshSessionTakesOverTheBootstrapsSlot(t *testing.T) {
	t.Parallel()
	one := func(context.Context, Target) (SessionPolicy, error) { return SessionPolicy{MaxPerUser: 1}, nil }
	m := newFakeMosh(&MoshOpen{Command: "whoami"})
	e, vera, _, bootstrap := moshEnv(t, m, vms.StateRunning, func(c *envConfig) { c.policy = one })
	bootstrap()
	w := <-m.sessions
	out := readWeb(w)
	login := vms.Login(vera.Username, vera.UID)
	out.waitFor(t, login)
	out.waitEnd(t)
	if status, ok := w.Exit(); status != 0 || !ok {
		t.Fatalf("exit %d %v", status, ok)
	}
	_ = w.Close()
	if strings.Contains(strings.Join(e.audited(), "\n"), "too_many_sessions") {
		t.Fatalf("a mosh session was refused at the limit:\n%s", strings.Join(e.audited(), "\n"))
	}
	eventually(t, "the slot to close", func() bool { return e.gw.Sessions(vera.ID) == 0 })
}

func TestMoshCountsAgainstTheLimit(t *testing.T) {
	t.Parallel()
	one := func(context.Context, Target) (SessionPolicy, error) { return SessionPolicy{MaxPerUser: 1}, nil }
	m := newFakeMosh(&MoshOpen{})
	e, vera, _, bootstrap := moshEnv(t, m, vms.StateRunning, func(c *envConfig) { c.policy = one })
	bootstrap()
	w := <-m.sessions
	defer func() { _ = w.Close() }()
	out := readWeb(w)
	_, _ = w.Write([]byte("up"))
	out.waitFor(t, "up")
	c := e.mustDial("brave-otter", e.key(vera))
	if _, err := c.NewSession(); err == nil || !strings.Contains(err.Error(), "you have 1 sessions open") {
		t.Fatalf("a session past the limit = %v", err)
	}
}

func TestMoshRefusals(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, code, msg string
		err             error
	}{
		{"refusal", "mosh_no_ports", "every mosh port is in use", &Refusal{Code: "mosh_no_ports", Message: "every mosh port is in use"}},
		{"error", CodeMoshFailed, "the gateway couldn't start mosh; try again in a moment", errors.New("boom")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			m := newFakeMosh(nil)
			m.err = tc.err
			e, vera, _, _ := moshEnv(t, m, vms.StateRunning)
			key := e.key(vera)
			// The audit entry keeps the start, and says how long it was.
			long := "mosh-server new -- " + strings.Repeat("a", 300)
			_, errOut, status := run(t, e.mustDial("brave-otter", key), long)
			if status != 1 || errOut != "tidepool: "+tc.msg+"\r\n" {
				t.Fatalf("status %d, stderr %q", status, errOut)
			}
			e.waitAudited("gateway.connect success  vera "+vmID, "gateway.refuse failure "+tc.code+" vera "+vmID)
			var details string
			if err := e.st.ReadDB().QueryRow(`SELECT details FROM audit_events WHERE action = 'gateway.refuse'`).Scan(&details); err != nil ||
				!strings.Contains(details, `"command_bytes":319`) || strings.Contains(details, long) {
				t.Errorf("details %s, %v", details, err)
			}
			eventually(t, "the slot to close", func() bool { return e.gw.Sessions(vera.ID) == 0 })
		})
	}
}

func TestMoshReleaseFreesTheSlot(t *testing.T) {
	t.Parallel()
	m := newFakeMosh(nil)
	e, vera, _, bootstrap := moshEnv(t, m, vms.StateRunning)
	bootstrap()
	// The bootstrap left; its session still counts while the mosh
	// client may reach mosh-server.
	eventually(t, "the bootstrap to close", func() bool { return e.gw.Conns() == 0 })
	if n := e.gw.Sessions(vera.ID); n != 1 {
		t.Fatalf("sessions %d, want 1 while the session may open", n)
	}
	r := m.started()[0]
	r.Release()
	r.Release()
	eventually(t, "the slot to close", func() bool { return e.gw.Sessions(vera.ID) == 0 })
	if _, err := r.Open(e.ctx, MoshOpen{}); err == nil {
		t.Fatal("Open after Release succeeded")
	}
}

func TestMoshOpenChecksTheKeyAgain(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, code string
		change     func(e *env, vera auth.User)
	}{
		{"key deleted", CodeAuthFailed, func(e *env, vera auth.User) {
			keys, err := e.auth.ListKeys(e.ctx, vera.ID)
			if err != nil || len(keys) != 1 {
				t.Fatalf("keys %v, %v", keys, err)
			}
			if err := e.auth.DeleteKey(e.ctx, vera.ID, keys[0].ID); err != nil {
				t.Fatal(err)
			}
		}},
		{"user disabled", CodeUserDisabled, func(e *env, vera auth.User) {
			if _, err := e.auth.SetDisabled(e.ctx, &auth.Principal{User: e.admin, Role: auth.RoleAdmin}, vera.ID, true); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			m := newFakeMosh(nil)
			e, vera, _, bootstrap := moshEnv(t, m, vms.StateRunning)
			bootstrap()
			tc.change(e, vera)
			_, err := m.started()[0].Open(e.ctx, MoshOpen{})
			if r := (&Refusal{}); !errors.As(err, &r) || r.Code != tc.code {
				t.Fatalf("Open() = %v, want a %s refusal", err, tc.code)
			}
			eventually(t, "the slot to close", func() bool { return e.gw.Sessions(vera.ID) == 0 })
			if !strings.Contains(strings.Join(e.audited(), "\n"), "gateway.refuse failure "+tc.code) {
				t.Fatalf("audited:\n%s", strings.Join(e.audited(), "\n"))
			}
		})
	}
}

func TestMoshBootstrapAfterTheConnectFlow(t *testing.T) {
	t.Parallel()
	m := newFakeMosh(&MoshOpen{})
	e, vera, _, bootstrap := moshEnv(t, m, vms.StateStopped)
	e.servers.set(func(f *fakeFleet) { f.onStart = func(v vms.VM) { e.servers.boot(v.ID) } })
	if out := bootstrap(); !strings.Contains(out, "MOSH CONNECT 60001") {
		t.Fatalf("bootstrap stdout %q", out)
	}
	w := <-m.sessions
	out := readWeb(w)
	_, _ = w.Write([]byte("after start"))
	out.waitFor(t, "after start")
	_, reqs, _ := e.sshd.recorded()
	if slices.Contains(reqs, "exec") {
		t.Fatalf("server requests %q", reqs)
	}
	_ = w.Close()
	out.waitEnd(t)
	eventually(t, "the slot to close", func() bool { return e.gw.Sessions(vera.ID) == 0 })
}

func TestMoshCommandIsntStartedAgainInsideMosh(t *testing.T) {
	t.Parallel()
	m := newFakeMosh(&MoshOpen{Command: "mosh-server new"})
	_, _, _, bootstrap := moshEnv(t, m, vms.StateRunning)
	bootstrap()
	w := <-m.sessions
	readWeb(w).waitEnd(t)
	// The server ran it (and has no such command): a mosh session's own
	// commands go to the server.
	if status, ok := w.Exit(); status != 127 || !ok {
		t.Fatalf("exit %d %v", status, ok)
	}
	_ = w.Close()
	if n := len(m.started()); n != 1 {
		t.Fatalf("Start ran %d times", n)
	}
}

func TestMoshSessionClosesWhenItsKeyIsDeleted(t *testing.T) {
	t.Parallel()
	m := newFakeMosh(&MoshOpen{})
	tap := newFakeTap()
	e := newEnv(t, func(c *envConfig) { c.tap, c.mosh = tap, m })
	vera := e.user("vera", auth.RoleDeveloper)
	key := e.key(vera)
	e.server(vera, "brave-otter", vms.StateRunning)
	if _, _, status := run(t, e.mustDial("brave-otter", key), "mosh-server new"); status != 0 {
		t.Fatalf("bootstrap status %d", status)
	}
	w := <-m.sessions
	out := readWeb(w)
	_, _ = w.Write([]byte("hi"))
	out.waitFor(t, "hi")
	keys, err := e.auth.ListKeys(e.ctx, vera.ID)
	if err != nil || len(keys) != 1 {
		t.Fatalf("keys %v, %v", keys, err)
	}
	if err := e.auth.DeleteKey(e.ctx, vera.ID, keys[0].ID); err != nil {
		t.Fatal(err)
	}
	out.waitEnd(t)
	_ = w.Close()
}

func TestMoshWithoutMoshGoesToTheServer(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	vera := e.user("vera", auth.RoleDeveloper)
	key := e.key(vera)
	e.server(vera, "brave-otter", vms.StateRunning)
	if _, _, status := run(t, e.mustDial("brave-otter", key), "mosh-server new"); status != 127 {
		t.Fatalf("status %d, want the server's 127", status)
	}
}

func TestHandOff(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	vera := e.user("vera", auth.RoleDeveloper)
	slot, err := e.gw.OpenSession(e.ctx, vera, Target{}, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	slot.Start(func(string) {}, func(*Refusal) {})
	next := slot.handOff()
	if next == nil || next.opened != slot.opened || e.gw.Sessions(vera.ID) != 1 {
		t.Fatalf("handOff() = %+v, sessions %d", next, e.gw.Sessions(vera.ID))
	}
	slot.Close()
	if e.gw.Sessions(vera.ID) != 1 {
		t.Fatal("closing a slot that handed off stopped counting")
	}
	if slot.handOff() != nil {
		t.Fatal("a slot handed off twice")
	}
	next.Close()
	if e.gw.Sessions(vera.ID) != 0 {
		t.Fatalf("sessions %d after the new slot closed", e.gw.Sessions(vera.ID))
	}
}

// moshExec is an exec request's payload for mosh-server.
var moshExec = ssh.Marshal(struct{ Command string }{"mosh-server 'new'"})

func TestMoshOnlyOncePerChannel(t *testing.T) {
	t.Parallel()
	m := newFakeMosh(nil)
	e, vera, _, _ := moshEnv(t, m, vms.StateRunning)
	c := e.mustDial("brave-otter", e.key(vera))
	ch, reqs, err := c.OpenChannel("session", nil)
	if err != nil {
		t.Fatal(err)
	}
	go ssh.DiscardRequests(reqs)
	ok, err := ch.SendRequest("exec", true, moshExec)
	if err != nil || !ok {
		t.Fatalf("first bootstrap = %v, %v", ok, err)
	}
	// A second bootstrap, and a burst of them that want no answer, on
	// the same channel start nothing more: the channel was the first
	// bootstrap's.
	if ok, _ := ch.SendRequest("exec", true, moshExec); ok {
		t.Fatal("a second bootstrap on the channel was accepted")
	}
	for range 50 {
		_, _ = ch.SendRequest("exec", false, moshExec)
	}
	_, _ = ch.SendRequest("shell", true, nil)
	if n := len(m.started()); n != 1 {
		t.Fatalf("Start ran %d times, want 1", n)
	}
	// The one session holds the one slot it was handed.
	if n := e.gw.Sessions(vera.ID); n != 1 {
		t.Fatalf("sessions %d, want 1", n)
	}
	m.started()[0].Release()
	eventually(t, "the slot to close", func() bool { return e.gw.Sessions(vera.ID) == 0 })
}

func TestMoshAfterAShellGoesToTheServer(t *testing.T) {
	t.Parallel()
	m := newFakeMosh(nil)
	e, vera, _, _ := moshEnv(t, m, vms.StateRunning)
	c := e.mustDial("brave-otter", e.key(vera))
	ch, reqs, err := c.OpenChannel("session", nil)
	if err != nil {
		t.Fatal(err)
	}
	go ssh.DiscardRequests(reqs)
	defer func() { _ = ch.Close() }()
	if ok, err := ch.SendRequest("shell", true, nil); err != nil || !ok {
		t.Fatalf("shell = %v, %v", ok, err)
	}
	// Only a channel's first start request may be a bootstrap.
	_, _ = ch.SendRequest("exec", true, moshExec)
	if n := len(m.started()); n != 0 {
		t.Fatalf("Start ran %d times after a shell", n)
	}
}

func TestMoshBurstIsBoundedBySessions(t *testing.T) {
	t.Parallel()
	three := func(context.Context, Target) (SessionPolicy, error) { return SessionPolicy{MaxPerUser: 3}, nil }
	m := newFakeMosh(nil)
	e, vera, _, _ := moshEnv(t, m, vms.StateRunning, func(c *envConfig) { c.policy = three })
	c := e.mustDial("brave-otter", e.key(vera))
	var accepted int
	for range 10 {
		ch, reqs, err := c.OpenChannel("session", nil)
		if err != nil {
			continue
		}
		go ssh.DiscardRequests(reqs)
		if ok, _ := ch.SendRequest("exec", true, moshExec); ok {
			accepted++
		}
	}
	// Each started session holds a counted slot, so a burst starts at
	// most the user's session limit.
	if n := len(m.started()); n != 3 || accepted != 3 {
		t.Fatalf("Start ran %d times, %d accepted; want 3", n, accepted)
	}
	if n := e.gw.Sessions(vera.ID); n != 3 {
		t.Fatalf("sessions %d, want 3", n)
	}
}

func TestStartMoshWithoutASlot(t *testing.T) {
	t.Parallel()
	m := newFakeMosh(nil)
	e, vera, _, _ := moshEnv(t, m, vms.StateRunning)
	// A session whose slot was already handed over, or that has none,
	// starts no mosh-server.
	ss := &session{srv: e.gw, c: &conn{srv: e.gw, ip: "127.0.0.1"}, user: vera}
	ch := &nopChannel{}
	ss.startMosh(e.ctx, Target{Login: "vera"}, nil, "mosh-server new", ch)
	ch.mu.Lock()
	got := ch.stderr.String()
	ch.mu.Unlock()
	if !strings.Contains(got, "mosh starts only as a session's first command") {
		t.Fatalf("stderr %q", got)
	}
	if n := len(m.started()); n != 0 {
		t.Fatalf("Start ran %d times without a slot", n)
	}
}

// failingUsers fails UserByKey once fail is set.
type failingUsers struct {
	Users
	fail atomic.Bool
}

func (f *failingUsers) UserByKey(ctx context.Context, fp string) (auth.User, auth.SSHKey, error) {
	if f.fail.Load() {
		return auth.User{}, auth.SSHKey{}, errors.New("database is locked")
	}
	return f.Users.UserByKey(ctx, fp)
}

func TestMoshOpenWhenTheKeyCantBeRead(t *testing.T) {
	t.Parallel()
	m := newFakeMosh(nil)
	users := &failingUsers{}
	e, vera, _, bootstrap := moshEnv(t, m, vms.StateRunning, func(c *envConfig) {
		c.users = func(u Users) Users { users.Users = u; return users }
	})
	bootstrap()
	users.fail.Store(true)
	r := m.started()[0]
	// A key that can't be read isn't taken for a removed one.
	_, err := r.Open(e.ctx, MoshOpen{})
	if ref := (&Refusal{}); !errors.As(err, &ref) || ref.Code != CodeMoshFailed || !strings.Contains(ref.Message, "couldn't check your key") {
		t.Fatalf("Open() = %v, want a temporary failure", err)
	}
	eventually(t, "the slot to close", func() bool { return e.gw.Sessions(vera.ID) == 0 })
	if !strings.Contains(strings.Join(e.audited(), "\n"), "gateway.refuse failure "+CodeMoshFailed) {
		t.Fatalf("audited:\n%s", strings.Join(e.audited(), "\n"))
	}
}

func TestMoshOpenWhenItsContextEnds(t *testing.T) {
	t.Parallel()
	m := newFakeMosh(nil)
	users := &failingUsers{}
	e, _, _, bootstrap := moshEnv(t, m, vms.StateRunning, func(c *envConfig) {
		c.users = func(u Users) Users { users.Users = u; return users }
	})
	bootstrap()
	users.fail.Store(true)
	ctx, cancel := context.WithCancel(e.ctx)
	cancel()
	if _, err := m.started()[0].Open(ctx, MoshOpen{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("Open() = %v, want context.Canceled", err)
	}
}

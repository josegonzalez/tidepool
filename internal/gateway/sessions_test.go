package gateway

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/templates"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// policyEnv is a gateway whose servers have policy p, with vera's
// connection to brave-otter.
func policyEnv(t *testing.T, p SessionPolicy, mods ...func(*envConfig)) (*env, auth.User, *ssh.Client) {
	t.Helper()
	mods = append(mods, func(c *envConfig) {
		c.policy = func(context.Context, Target) (SessionPolicy, error) { return p, nil }
	})
	e := newEnv(t, mods...)
	vera := e.user("vera", auth.RoleDeveloper)
	e.server(vera, "brave-otter", vms.StateRunning)
	return e, vera, e.mustDial("brave-otter", e.key(vera))
}

// settle has c's hop open and its timer stopped, which a first command makes
// sure of. The command's own session slot may still hold its timers after
// the client saw it exit, so this waits for the slot to close too: Close
// stops a slot's timers before it stops counting the session.
func (e *env) settle(c *ssh.Client) {
	e.t.Helper()
	if _, _, status := run(e.t, c, "whoami"); status != 0 {
		e.t.Fatalf("whoami status %d", status)
	}
	eventually(e.t, "the first command's session slot to close", func() bool {
		e.gw.mu.Lock()
		defer e.gw.mu.Unlock()
		return len(e.gw.userSessions) == 0
	})
}

// waitTimers waits until a timer is due each of ds from now. How many wait
// on the clock says nothing of a session's own: another session's end can
// start one for a moment after its slot closed (inputWait).
func (e *env) waitTimers(ds ...time.Duration) {
	e.t.Helper()
	ctx, cancel := context.WithTimeout(e.ctx, 10*time.Second)
	defer cancel()
	if err := e.clock.BlockUntilDue(ctx, ds...); err != nil {
		e.t.Fatalf("waiting for timers due in %v: %v", ds, err)
	}
}

func TestSessionLimitPerUser(t *testing.T) {
	t.Parallel()
	e, vera, c := policyEnv(t, SessionPolicy{MaxPerUser: 2})
	// Sessions on another connection, to another server, count too.
	e.serverID(vera, "bbbbbbbbbbbbbbbbbbbbbbbbbb", "calm-heron", vms.StateRunning)
	first := command(t, c, "hang")
	second := command(t, e.mustDial("brave-otter", e.key(vera)), "hang")
	eventually(t, "two sessions", func() bool { return e.gw.Sessions(vera.ID) == 2 })

	_, err := c.NewSession()
	want := "you have 2 sessions open through Tidepool, and at most 2 are allowed; close one and try again"
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("a third session = %v", err)
	}
	e.waitAudited("gateway.connect success  vera "+vmID, "gateway.refuse failure too_many_sessions vera "+vmID)

	// Closing one makes room.
	_ = first.in.Close()
	_ = first.s.Close()
	eventually(t, "one session", func() bool { return e.gw.Sessions(vera.ID) == 1 })
	if out, _, status := run(t, c, "whoami"); out != "vera\n" || status != 0 {
		t.Errorf("whoami = %q, %d", out, status)
	}
	_ = second.s.Close()
	eventually(t, "no sessions", func() bool { return e.gw.Sessions(vera.ID) == 0 })

	// A user's sessions don't count against another's.
	bo := e.user("bo", auth.RoleDeveloper)
	if s, err := e.gw.OpenSession(e.ctx, bo, Target{Name: "x"}, "127.0.0.1"); err != nil {
		t.Errorf("bo's session = %v", err)
	} else {
		s.Close()
		s.Close()
	}
}

// A connection whose first session ran the connect flow is refused on
// that session when the user is at their limit.
func TestSessionLimitOnTheFirstSession(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(c *envConfig) {
		c.policy = func(context.Context, Target) (SessionPolicy, error) { return SessionPolicy{MaxPerUser: 1}, nil }
	})
	vera := e.user("vera", auth.RoleDeveloper)
	// Another path's session, such as the web terminal's, holds the
	// user's only one.
	held, err := e.gw.OpenSession(e.ctx, vera, Target{Name: "elsewhere"}, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	e.server(vera, "brave-otter", vms.StateStopped)
	e.setConnect("refuse", "create")
	e.servers.set(func(f *fakeFleet) { f.onStart = func(v vms.VM) { e.servers.boot(v.ID) } })
	tm := command(t, e.mustDial("brave-otter", e.key(vera)), "whoami")
	if status := tm.status(); status != 1 || !strings.Contains(tm.err.String(), "tidepool: you have 1 sessions open") {
		t.Errorf("status %d, stderr %q", status, tm.err.String())
	}
}

func TestSessionPolicyLookupFails(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(c *envConfig) {
		c.policy = func(context.Context, Target) (SessionPolicy, error) { return SessionPolicy{}, errors.New("db down") }
	})
	vera := e.user("vera", auth.RoleDeveloper)
	e.server(vera, "brave-otter", vms.StateRunning)
	c := e.mustDial("brave-otter", e.key(vera))
	if _, err := c.NewSession(); err == nil || !strings.Contains(err.Error(), "couldn't read the session limits of server") {
		t.Errorf("session = %v", err)
	}
	// A policy that leaves the per-user limit unset gets the default.
	p, err := (&Server{o: Options{Policy: func(context.Context, Target) (SessionPolicy, error) { return SessionPolicy{}, nil }}}).
		sessionPolicy(e.ctx, Target{})
	if err != nil || p.MaxPerUser != DefaultMaxSessionsPerUser {
		t.Errorf("policy = %+v, %v", p, err)
	}
	// A closed connection isn't refused with a message.
	ctx, cancel := context.WithCancel(e.ctx)
	cancel()
	if _, err := e.gw.OpenSession(ctx, vera, Target{}, ""); !errors.Is(err, context.Canceled) {
		t.Errorf("OpenSession on a closed connection = %v", err)
	}
	if slotMessage(context.Canceled) != "the connection closed" {
		t.Error("slotMessage")
	}
}

func TestMaxSessionDuration(t *testing.T) {
	t.Parallel()
	tap := newFakeTap()
	e, vera, c := policyEnv(t, SessionPolicy{MaxPerUser: 5, MaxDuration: time.Hour,
		Warnings: []time.Duration{15 * time.Minute, time.Minute, time.Minute, 2 * time.Hour, 0}},
		func(c *envConfig) { c.tap = tap })
	e.settle(c)
	_ = tap.waitClosed(t)
	tm := command(t, c, "hang")
	// The longest session and two warnings; a warning past it, a
	// repeated one and a zero one are dropped.
	e.waitTimers(45*time.Minute, 59*time.Minute, time.Hour)
	e.clock.Advance(45 * time.Minute)
	tm.expect("tidepool: this session ends in 15m; sessions to this server last at most 1h\r\n")
	e.clock.Advance(14 * time.Minute)
	tm.expect("tidepool: this session ends in 1m;")
	e.clock.Advance(time.Minute)
	if status := tm.status(); status != 1 {
		t.Errorf("status %d", status)
	}
	if !strings.Contains(tm.err.String(), "tidepool: this session reached 1h, the longest sessions to this server may last, so it ended") {
		t.Errorf("stderr %q", tm.err.String())
	}
	if r := tap.waitClosed(t); r != EndMaxDuration {
		t.Errorf("closed %q", r)
	}
	eventually(t, "no sessions", func() bool { return e.gw.Sessions(vera.ID) == 0 })
	// The warnings aren't recorded.
	for _, s := range tap.seen() {
		if strings.Contains(s, "ends in") {
			t.Errorf("the tap saw %q", s)
		}
	}
}

func TestIdleDisconnect(t *testing.T) {
	t.Parallel()
	tap := newFakeTap()
	e, _, c := policyEnv(t, SessionPolicy{MaxPerUser: 5, IdleDisconnect: 10 * time.Minute}, func(c *envConfig) { c.tap = tap })

	// A command without a terminal is never idle.
	e.settle(c)
	_ = tap.waitClosed(t)
	cmd := command(t, c, "hang")
	sh := shell(t, c)
	e.waitTimers(10 * time.Minute)
	e.clock.Advance(5 * time.Minute)
	sh.send("x")
	sh.expect("x")
	e.clock.Advance(6 * time.Minute)
	// The timer fired at 10 minutes and waits for the rest from the
	// input at 5.
	e.waitTimers(4 * time.Minute)
	e.clock.Advance(4 * time.Minute)
	if status := sh.status(); status != 1 || !strings.Contains(sh.err.String()+sh.out.String(),
		"tidepool: this session had no input for 10m, so it ended") {
		t.Errorf("status %d, output %q %q", status, sh.out.String(), sh.err.String())
	}
	if r := tap.waitClosed(t); r != EndIdle {
		t.Errorf("closed %q", r)
	}
	select {
	case err := <-cmd.done:
		t.Errorf("the command ended: %v", err)
	default:
	}
	_ = cmd.s.Close()
}

// A slot's timers do nothing once it is closed, and Start runs once.
func TestSessionSlotAfterClose(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	vera := e.user("vera", auth.RoleDeveloper)
	e.gw.o.Policy = func(context.Context, Target) (SessionPolicy, error) {
		return SessionPolicy{MaxPerUser: 1, MaxDuration: time.Hour, IdleDisconnect: time.Minute, Warnings: []time.Duration{time.Minute}}, nil
	}
	l, err := e.gw.OpenSession(e.ctx, vera, Target{}, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if l.Policy().MaxDuration != time.Hour {
		t.Errorf("policy %+v", l.Policy())
	}
	called := false
	l.Start(func(string) { called = true }, func(*Refusal) { called = true })
	l.Start(nil, nil)
	l.SetPTY()
	l.Input()
	l.Close()
	l.warnLeft(time.Minute)
	l.expire()
	l.idleCheck()
	l.Start(nil, nil)
	if called || l.Reason() != "" || e.gw.Sessions(vera.ID) != 0 {
		t.Errorf("called %v, reason %q", called, l.Reason())
	}
	// A slot that ended its session doesn't end it again.
	l2, _ := e.gw.OpenSession(e.ctx, vera, Target{}, "127.0.0.1")
	ends := 0
	l2.Start(func(string) {}, func(*Refusal) { ends++ })
	l2.expire()
	l2.expire()
	l2.idleCheck()
	l2.warnLeft(time.Minute)
	if ends != 1 || l2.Reason() != EndMaxDuration {
		t.Errorf("ends %d, reason %q", ends, l2.Reason())
	}
	l2.Close()
}

type fakeServers map[string]vms.VM

func (f fakeServers) Get(_ context.Context, id string) (vms.VM, error) {
	v, ok := f[id]
	if !ok {
		return vms.VM{}, errors.New("no server")
	}
	return v, nil
}

type fakeVersions map[string]templates.Version

func (f fakeVersions) Version(_ context.Context, id string, _ int) (templates.Version, error) {
	v, ok := f[id]
	if !ok {
		return templates.Version{}, errors.New("no version")
	}
	return v, nil
}

func TestServerPolicy(t *testing.T) {
	t.Parallel()
	settings := config.TemplateSettings{}
	settings.Sessions = config.Sessions{MaxPerUser: 3, MaxDuration: config.Duration(2 * time.Hour),
		IdleDisconnect: config.Duration(time.Minute)}
	settings.Warnings = []config.Duration{config.Duration(time.Minute)}
	lookup := ServerPolicy(fakeServers{"a": {ID: "a", TemplateID: "t"}, "b": {ID: "b", TemplateID: "gone"}},
		fakeVersions{"t": {Settings: settings}})
	ctx := context.Background()
	p, err := lookup(ctx, Target{Agent: pki.Identity{Kind: pki.KindVM, ID: "a"}})
	if err != nil || p.MaxPerUser != 3 || p.MaxDuration != 2*time.Hour || p.IdleDisconnect != time.Minute ||
		!slices.Equal(p.Warnings, []time.Duration{time.Minute}) {
		t.Errorf("policy = %+v, %v", p, err)
	}
	for _, id := range []pki.Identity{{Kind: pki.KindVM, ID: "b"}, {Kind: pki.KindVM, ID: "c"}, {Kind: "host", ID: "a"}} {
		if _, err := lookup(ctx, Target{Agent: id}); err == nil {
			t.Errorf("%v: no error", id)
		}
	}
	if d := DefaultSessionPolicy(); d.MaxPerUser != 20 || d.MaxDuration != 24*time.Hour || d.IdleDisconnect != 0 {
		t.Errorf("defaults %+v", d)
	}
	// The defaults match the configuration's.
	def := config.Default().Defaults
	if got := PolicyFromSettings(config.TemplateSettings{TemplateDefaults: def}); got.MaxPerUser != DefaultMaxSessionsPerUser ||
		got.MaxDuration != DefaultMaxSessionDuration || !slices.Equal(got.Warnings, DefaultSessionPolicy().Warnings) {
		t.Errorf("config defaults %+v", got)
	}
}

package hosts

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/activity"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/events"
)

// healthEnv is an env with an agentless host, nas, whose sshd answers
// checks with key, or fails them with err.
type healthEnv struct {
	*env
	nas Host
	key ssh.PublicKey
	err error
	// reads counts the checks.
	reads int
}

func newHealthEnv(t *testing.T) *healthEnv {
	t.Helper()
	e := &healthEnv{env: newEnv(t)}
	e.profile("web", `{}`)
	line := hostKeyLine(t)
	r, err := e.svc.Register(t.Context(), admin, NewHost{Name: "nas", Address: "10.0.0.5", Port: 22, Profile: "web", HostKey: line})
	if err != nil {
		t.Fatal(err)
	}
	e.nas = r.Host
	e.key = parsedKey(t, line)
	return e
}

func parsedKey(t *testing.T, line string) ssh.PublicKey {
	t.Helper()
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

func (e *healthEnv) read(context.Context, Host, []string) (ssh.PublicKey, error) {
	e.reads++
	return e.key, e.err
}

// due looks at the hosts, and returns those to check now.
func (e *healthEnv) due() []Host {
	e.t.Helper()
	due, err := e.svc.lookAtHealth(e.t.Context(), start)
	if err != nil {
		e.t.Fatal(err)
	}
	return due
}

// after moves the clock on by d, runs the checks due then, and returns how
// many ran.
func (e *healthEnv) after(d time.Duration) int {
	e.t.Helper()
	e.clock.Advance(d)
	due := e.due()
	for _, h := range due {
		if err := e.svc.checkHost(e.t.Context(), h, e.read); err != nil {
			e.t.Fatal(err)
		}
	}
	return len(due)
}

// want checks the health of the host with the id.
func (e *healthEnv) want(id, state string, since time.Time, problem string) Host {
	e.t.Helper()
	h, err := e.svc.Host(e.t.Context(), admin, id)
	if err != nil {
		e.t.Fatal(err)
	}
	if h.Health != state || !h.HealthChangedAt.Equal(since) || h.HealthError != problem {
		e.t.Errorf("health = %q since %s: %q; want %q since %s: %q", h.Health, h.HealthChangedAt, h.HealthError, state, since, problem)
	}
	return h
}

// healthActions are the audit actions for changed health.
func (e *healthEnv) healthActions() string {
	var out []string
	for _, a := range e.actions() {
		if strings.HasSuffix(a, "reachable") {
			out = append(out, a)
		}
	}
	return strings.Join(out, " ")
}

func (e *healthEnv) interval(d time.Duration) {
	c := *e.cfg.Load()
	c.Hosts.CheckInterval = config.Duration(d)
	e.cfg.Store(&c)
}

// TestHealthPorts: logins at another port of the host, as before an admin
// changed it, say nothing of the host's health.
func TestHealthPorts(t *testing.T) {
	t.Parallel()
	e := newHealthEnv(t)
	e.after(0)
	was := *e.svc.probes.hosts[e.nas.ID]
	h := e.nas
	h.Port = 2222
	e.svc.HostUnreached(h)
	if err := e.svc.HostReached(t.Context(), h); err != nil {
		t.Fatal(err)
	}
	if now := e.svc.probes.hosts[h.ID]; !now.next.Equal(was.next) || now.logins != 0 {
		t.Errorf("checks = %+v, want %+v", now, was)
	}
	e.want(h.ID, HealthOK, start, "")
}

func TestAgentlessHealth(t *testing.T) {
	t.Parallel()
	e := newHealthEnv(t)
	feed := activity.New(activity.Options{Store: e.st, Hub: events.New(events.Options{Clock: e.clock}), Clock: e.clock})
	e.svc.SetFeed(feed)
	e.want(e.nas.ID, HealthUnknown, time.Time{}, "")
	if n := e.after(0); n != 1 {
		t.Fatalf("%d checks of a new host", n)
	}
	e.want(e.nas.ID, HealthOK, start, "")
	if n := e.after(5*time.Minute - time.Second); n != 0 {
		t.Errorf("%d checks before the interval ended", n)
	}

	// The second failure in a row counts, and is recorded once.
	e.err = &net.OpError{Op: "read", Source: &net.TCPAddr{Port: 51234}, Err: errors.New("connection reset by peer")}
	if n := e.after(time.Second); n != 1 {
		t.Fatalf("%d checks after the interval", n)
	}
	e.want(e.nas.ID, HealthOK, start, "")
	if n := e.after(checkRetry); n != 1 {
		t.Fatalf("%d checks a minute after a failure", n)
	}
	down := e.clock.Now()
	e.want(e.nas.ID, HealthUnreachable, down, "read: connection reset by peer")
	e.err = errors.New("no route\nto host")
	e.after(5 * time.Minute)
	e.want(e.nas.ID, HealthUnreachable, down, "no route to host")
	if got := e.healthActions(); got != "host.unreachable" {
		t.Errorf("audited %q", got)
	}

	e.err = nil
	e.after(5 * time.Minute)
	e.want(e.nas.ID, HealthOK, e.clock.Now(), "")
	if got := e.healthActions(); got != "host.unreachable host.reachable" {
		t.Errorf("audited %q", got)
	}
	var shown string
	if err := e.st.DB().QueryRow(`SELECT group_concat(summary, '; ') FROM (SELECT summary FROM activity_events
		WHERE action LIKE 'host.%reachable' ORDER BY id)`).Scan(&shown); err != nil ||
		shown != "can't be reached: read: connection reset by peer; can be reached again" {
		t.Errorf("feed = %q, %v", shown, err)
	}
}

// TestHealthKeys: a host that shows another key than those pinned says so
// until an admin decides, from which moment it doesn't.
func TestHealthKeys(t *testing.T) {
	t.Parallel()
	e := newHealthEnv(t)
	ctx := t.Context()
	other := hostKeyLine(t)
	e.key = parsedKey(t, other)
	e.after(0)
	e.want(e.nas.ID, HealthKeyChanged, start, "")
	if _, err := e.svc.PinKey(ctx, admin, e.nas.ID, other, true, ""); err != nil {
		t.Fatal(err)
	}
	e.want(e.nas.ID, HealthOK, time.Time{}, "")
	e.after(healthEvery)
	e.want(e.nas.ID, HealthOK, e.clock.Now(), "")

	bare, err := e.svc.Register(ctx, admin, NewHost{Name: "bare", Address: "10.0.0.6", Port: 22, Profile: "web"})
	if err != nil {
		t.Fatal(err)
	}
	e.key = parsedKey(t, hostKeyLine(t))
	e.after(0)
	e.want(bare.ID, HealthKeyPending, e.clock.Now(), "")
	if got := e.healthActions(); got != "" {
		t.Errorf("audited %q", got)
	}
}

func TestAgentHealth(t *testing.T) {
	t.Parallel()
	e := newHealthEnv(t)
	ctx := t.Context()
	e.interval(0)
	e.agentHost("h1", "web1", e.nas.ProfileID, nil)
	const problem = "its agent isn't connected"
	e.after(staleAfter)
	e.want("h1", HealthUnknown, time.Time{}, "")
	e.after(time.Second)
	e.want("h1", HealthUnreachable, e.clock.Now(), problem)
	if err := e.svc.AgentConnected(ctx, "h1", "1.0"); err != nil {
		t.Fatal(err)
	}
	e.after(healthEvery)
	up := e.clock.Now()
	e.want("h1", HealthOK, up, "")
	e.after(staleAfter - healthEvery)
	e.want("h1", HealthOK, up, "")
	e.clock.Advance(time.Second)

	// A server that just started waits for the agents to come back.
	if _, err := e.svc.lookAtHealth(ctx, e.clock.Now()); err != nil {
		t.Fatal(err)
	}
	h := e.want("h1", HealthOK, up, "")
	// One whose agent was seen since it was read isn't unreachable.
	if err := e.svc.Heartbeat(ctx, "h1"); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.setHealth(ctx, h, false, problem); err != nil {
		t.Fatal(err)
	}
	e.want("h1", HealthOK, up, "")
	e.after(staleAfter + time.Second)
	e.want("h1", HealthUnreachable, e.clock.Now(), problem)
	if got := e.healthActions(); got != "host.unreachable host.reachable host.unreachable" {
		t.Errorf("audited %q", got)
	}
}

// TestHealthInterval: the interval in effect counts at once, and 0 forgets
// what the checks found.
func TestHealthInterval(t *testing.T) {
	t.Parallel()
	e := newHealthEnv(t)
	e.after(0)
	e.interval(time.Hour)
	e.after(5 * time.Minute)
	e.interval(10 * time.Minute)
	if n := e.after(9 * time.Minute); n != 0 {
		t.Errorf("%d checks early", n)
	}
	if n := e.after(time.Minute); n != 1 {
		t.Errorf("%d checks after the shorter interval", n)
	}
	e.interval(0)
	if n := e.after(time.Hour); n != 0 {
		t.Errorf("%d checks while they are off", n)
	}
	h := e.want(e.nas.ID, HealthUnknown, time.Time{}, "")
	if err := e.svc.HostReached(t.Context(), h); err != nil {
		t.Fatal(err)
	}
	e.svc.HostUnreached(h)
	e.want(e.nas.ID, HealthUnknown, time.Time{}, "")

	// After a restart the checks are spread over the interval.
	e.interval(5 * time.Minute)
	e.after(0)
	e.svc.probes.hosts = nil
	e.due()
	if next := e.svc.probes.hosts[e.nas.ID].next; next.After(e.clock.Now().Add(5 * time.Minute)) {
		t.Errorf("next check at %s", next)
	}
}

// TestHealthLogins: a login counts as a check, and one that couldn't
// connect asks for one, within what a host gets.
func TestHealthLogins(t *testing.T) {
	t.Parallel()
	e := newHealthEnv(t)
	ctx := t.Context()
	h := e.want(e.nas.ID, HealthUnknown, time.Time{}, "")
	e.svc.HostUnreached(h)
	e.after(0)
	e.svc.HostUnreached(h)
	if n := e.after(checkRetry - time.Second); n != 0 {
		t.Errorf("%d checks within a minute", n)
	}
	if n := e.after(time.Second); n != 1 {
		t.Errorf("%d checks a minute after the last", n)
	}
	checks := 2
	for range 7 {
		e.svc.HostUnreached(h)
		checks += e.after(checkRetry)
	}
	if checks != checkBurst {
		t.Errorf("%d checks in %s, want %d", checks, checkWindow, checkBurst)
	}

	e.err = errors.New("no answer")
	e.after(5 * time.Minute)
	e.after(checkRetry)
	h = e.want(e.nas.ID, HealthUnreachable, e.clock.Now(), "no answer")
	if err := e.svc.HostReached(ctx, h); err != nil {
		t.Fatal(err)
	}
	h = e.want(e.nas.ID, HealthOK, e.clock.Now(), "")
	if n := e.after(5*time.Minute - time.Second); n != 0 {
		t.Errorf("%d checks after a login", n)
	}
	if err := e.svc.HostReached(ctx, h); err != nil {
		t.Fatal(err)
	}

	// A login that works while a check runs wins over its failure.
	e.after(5 * time.Minute)
	e.clock.Advance(checkRetry)
	due := e.due()
	if len(due) != 1 {
		t.Fatalf("%d checks due", len(due))
	}
	err := e.svc.checkHost(ctx, due[0], func(context.Context, Host, []string) (ssh.PublicKey, error) {
		return nil, errors.Join(errors.New("late"), e.svc.HostReached(ctx, h))
	})
	if err != nil {
		t.Fatal(err)
	}
	if h := e.want(e.nas.ID, HealthOK, h.HealthChangedAt, ""); h.ID == "" {
		t.Error("no host")
	}
	if got := e.healthActions(); got != "host.unreachable host.reachable" {
		t.Errorf("audited %q", got)
	}
}

// TestHealthAddress: a host whose address changed is checked at the new one
// at once, and what the old one showed says nothing of it.
func TestHealthAddress(t *testing.T) {
	t.Parallel()
	e := newHealthEnv(t)
	ctx := t.Context()
	e.after(0)
	e.clock.Advance(5 * time.Minute)
	old := e.due()
	if len(old) != 1 || len(e.due()) != 0 {
		t.Fatal("want one check, once")
	}
	move := func(addr string) {
		t.Helper()
		if _, err := e.svc.Update(ctx, admin, e.nas.ID, HostChange{Address: &addr}); err != nil {
			t.Fatal(err)
		}
	}
	e.key = parsedKey(t, hostKeyLine(t))
	err := e.svc.checkHost(ctx, old[0], func(ctx context.Context, h Host, algorithms []string) (ssh.PublicKey, error) {
		if len(algorithms) == 0 {
			t.Error("no algorithms")
		}
		move("10.0.0.9")
		return e.read(ctx, h, algorithms)
	})
	if err != nil {
		t.Fatal(err)
	}
	e.want(e.nas.ID, HealthOK, start, "")
	due := e.due()
	if len(due) != 1 || due[0].Address != "10.0.0.9" {
		t.Fatalf("due = %+v", due)
	}
	// Those of the old address do nothing now.
	e.svc.HostUnreached(old[0])
	e.reads = 0
	if err := e.svc.checkHost(ctx, old[0], e.read); err != nil || e.reads != 0 {
		t.Errorf("%d checks of the old address, %v", e.reads, err)
	}
	if err := e.svc.setHealth(ctx, old[0], false, "gone"); err != nil {
		t.Fatal(err)
	}
	e.want(e.nas.ID, HealthOK, start, "")
}

func TestRunHealth(t *testing.T) {
	t.Parallel()
	e := newHealthEnv(t)
	logs := make(logged)
	e.svc.log = slog.New(slog.NewTextHandler(logs, nil))
	e.agentHost("h1", "web1", e.nas.ProfileID, nil)
	clk := &sleepyClock{Fake: e.clock}
	e.svc.clock = clk
	ctx, stop := context.WithCancel(context.Background())
	done, began := make(chan struct{}), make(chan struct{})
	e.failOn("UPDATE", "hosts")
	go func() {
		first := true
		e.svc.RunHealth(ctx, func(ctx context.Context, _ Host, _ []string) (ssh.PublicKey, error) {
			if first {
				first = false
				return e.key, nil
			}
			close(began)
			<-ctx.Done()
			return nil, ctx.Err()
		})
		close(done)
	}()
	if l := <-logs; !strings.Contains(l, "checking a host") || !strings.Contains(l, "boom") {
		t.Errorf("logged %q", l)
	}
	// An agent that is there by then.
	if _, err := e.st.DB().Exec(`INSERT INTO hosts (id, name, profile_id, mode, state, enrolled_by, enrolled_at, updated_at, agent_last_seen_at)
		VALUES ('h3', 'web3', ?, 'agent', 'active', 'u1', ?, ?, ?)`, e.nas.ProfileID, start, start, start.Add(5*time.Minute)); err != nil {
		t.Fatal(err)
	}
	clk.slept.Store(int64(5 * time.Minute))
	e.clock.Advance(healthEvery)
	if l := <-logs; !strings.Contains(l, "looking at the health") || !strings.Contains(l, "boom") {
		t.Errorf("logged %q", l)
	}
	<-began
	stop()
	<-done
}

func TestCheckTimeout(t *testing.T) {
	t.Parallel()
	e := newHealthEnv(t)
	got := make(chan error)
	go func() {
		_, err := e.svc.readKey(t.Context(), e.nas, nil, func(ctx context.Context, _ Host, _ []string) (ssh.PublicKey, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		})
		got <- err
	}()
	if err := e.clock.BlockUntil(t.Context(), 1); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(checkTimeout)
	if err := <-got; err == nil || err.Error() != "no answer within 15s" {
		t.Errorf("a check that got no answer = %v", err)
	}
}

func TestHealthFailures(t *testing.T) {
	t.Parallel()
	e := newHealthEnv(t)
	ctx := t.Context()
	due := e.due()
	e.failOn("INSERT", "host_keys")
	e.key = parsedKey(t, hostKeyLine(t))
	if err := e.svc.checkHost(ctx, due[0], e.read); err == nil {
		t.Error("a key that couldn't be kept is no error")
	}
	e.want(e.nas.ID, HealthUnknown, time.Time{}, "")
	h := e.nas
	for _, f := range [][2]string{{"UPDATE", "hosts"}, {"INSERT", "audit_events"}, {"INSERT", "activity_events"}} {
		e.svc.SetFeed(activity.New(activity.Options{Store: e.st, Hub: events.New(events.Options{Clock: e.clock}), Clock: e.clock}))
		e.failOn(f[0], f[1])
		if err := e.svc.setHealth(ctx, h, false, "gone"); err == nil {
			t.Errorf("%s failed on %s without an error", f[0], f[1])
		}
		e.allow(f[0], f[1])
	}
	h.ID = "nope"
	if err := e.svc.setHealth(ctx, h, true, ""); !errors.Is(err, ErrNotFound) {
		t.Errorf("no host's = %v", err)
	}
	_ = e.st.Close()
	if _, err := e.svc.lookAtHealth(ctx, start); err == nil {
		t.Error("a closed store is no error")
	}
}

// sleepyClock is a clock whose machine slept, which its timers don't count.
type sleepyClock struct {
	*clock.Fake
	slept atomic.Int64
}

func (c *sleepyClock) Now() time.Time { return c.Fake.Now().Add(time.Duration(c.slept.Load())) }

// TestHealthClockJump: after the machine slept, the agents get their time to
// connect again.
func TestHealthClockJump(t *testing.T) {
	t.Parallel()
	var l lookTimes
	for _, tc := range []struct{ after, started time.Duration }{
		{0, 0}, {healthEvery, 0}, {3 * healthEvery, 0}, {time.Hour, time.Hour}, {time.Hour + healthEvery, time.Hour}, {time.Minute, time.Minute},
	} {
		if got := l.at(start.Add(tc.after)); !got.Equal(start.Add(tc.started)) {
			t.Errorf("a look after %s: since %s, want %s", tc.after, got.Sub(start), tc.started)
		}
	}

	e := newHealthEnv(t)
	e.agentHost("h1", "web1", e.nas.ProfileID, nil)
	if _, err := e.st.DB().Exec(`UPDATE hosts SET agent_last_seen_at = ?, health = 'ok', health_changed_at = ? WHERE id = 'h1'`, start, start); err != nil {
		t.Fatal(err)
	}
	clk := &sleepyClock{Fake: e.clock}
	e.svc.clock = clk
	ctx, stop := context.WithCancel(t.Context())
	checks, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		e.svc.RunHealth(ctx, func(context.Context, Host, []string) (ssh.PublicKey, error) { checks <- struct{}{}; return e.key, nil })
	}()
	<-checks
	// A host whose check hasn't ended isn't checked again.
	for busy := true; busy; time.Sleep(time.Millisecond) {
		e.svc.probes.mu.Lock()
		busy = e.svc.probes.hosts[e.nas.ID].running
		e.svc.probes.mu.Unlock()
	}
	// The machine sleeps for an hour, in which nothing ticks.
	clk.slept.Store(int64(time.Hour))
	e.clock.Advance(healthEvery)
	// The hosts with an agent were looked at before.
	<-checks
	e.want("h1", HealthOK, start, "")
	stop()
	<-done
}

// TestHealthSharedAddress: hosts at one address share its checks, and take
// turns.
func TestHealthSharedAddress(t *testing.T) {
	t.Parallel()
	e := newHealthEnv(t)
	for _, name := range []string{"a", "b", "c", "d", "e"} {
		if _, err := e.svc.Register(t.Context(), admin, NewHost{Name: name, Address: e.nas.Address, Port: 22, Profile: "web"}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.svc.Register(t.Context(), admin, NewHost{Name: "f", Address: e.nas.Address, Port: 2222, Profile: "web"}); err != nil {
		t.Fatal(err)
	}
	checked := map[string]int{}
	var at []time.Time
	for range 80 {
		for _, h := range e.due() {
			if err := e.svc.checkHost(t.Context(), h, e.read); err != nil {
				t.Fatal(err)
			}
			checked[h.Name]++
			if h.Port == 22 {
				at = append(at, e.clock.Now())
			}
		}
		e.clock.Advance(healthEvery)
	}
	for i := checkBurst; i < len(at); i++ {
		if at[i].Sub(at[i-checkBurst]) < checkWindow {
			t.Errorf("%d checks within %s", checkBurst+1, at[i].Sub(at[i-checkBurst]))
		}
	}
	for _, name := range []string{"nas", "a", "b", "c", "d", "e", "f"} {
		if checked[name] == 0 {
			t.Errorf("%s was never checked: %v", name, checked)
		}
	}
}

// TestHealthLoginAfterFailures: a login that works also counts against a
// failure that was recorded after it began.
func TestHealthLoginAfterFailures(t *testing.T) {
	t.Parallel()
	e := newHealthEnv(t)
	e.after(0)
	began := e.want(e.nas.ID, HealthOK, start, "")
	e.err = errors.New("no route")
	e.after(5 * time.Minute)
	e.after(checkRetry)
	e.want(e.nas.ID, HealthUnreachable, start.Add(6*time.Minute), "no route")
	if err := e.svc.HostReached(t.Context(), began); err != nil {
		t.Fatal(err)
	}
	e.want(e.nas.ID, HealthOK, start.Add(6*time.Minute), "")
}

// TestCheckTriesAddresses: an address that doesn't answer leaves a check time
// for the next.
func TestCheckTriesAddresses(t *testing.T) {
	t.Parallel()
	if 3*CheckDialTimeout >= checkTimeout {
		t.Error("a check has no time for a third address")
	}
	ours, theirs := net.Pipe()
	defer func() { _, _ = ours.Close(), theirs.Close() }()
	d := Dialer{Timeout: time.Millisecond, Lookup: func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("10.0.0.5"), netip.MustParseAddr("10.0.0.6")}, nil
	}, Dial: func(ctx context.Context, _, addr string) (net.Conn, error) {
		if addr == "10.0.0.5:22" {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return ours, nil
	}}
	if c, err := d.DialHost(t.Context(), Host{Mode: ModeAgentless, Address: "nas.internal", Port: 22}); err != nil || c != ours {
		t.Errorf("DialHost = %v, %v", c, err)
	}
}

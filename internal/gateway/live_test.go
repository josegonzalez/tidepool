package gateway

import (
	"bytes"
	"context"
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
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// liveEnv is an env with a developer, vera, who has a shell open on her
// running server, and an admin, ada.
type liveEnv struct {
	*env
	tap        *fakeTap
	vera, ada  auth.User
	veraKey    ssh.Signer
	adaKey     ssh.Signer
	owner      *term
	id         string
	ownerConns *ssh.Client
}

func newLiveEnv(t *testing.T, mods ...func(*envConfig)) *liveEnv {
	t.Helper()
	return newLiveEnvWith(t, nil, mods...)
}

// newLiveEnvWith is newLiveEnv with before run before vera's shell
// opens.
func newLiveEnvWith(t *testing.T, before func(*liveEnv), mods ...func(*envConfig)) *liveEnv {
	t.Helper()
	tap := newFakeTap()
	e := newEnv(t, append([]func(*envConfig){func(c *envConfig) { c.tap = tap }}, mods...)...)
	l := &liveEnv{env: e, tap: tap}
	l.vera = e.user("vera", auth.RoleDeveloper)
	l.ada = e.admin
	l.veraKey, l.adaKey = e.key(l.vera), e.key(l.ada)
	e.server(l.vera, "brave-otter", vms.StateRunning)
	if before != nil {
		before(l)
	}
	l.ownerConns = e.mustDial("brave-otter", l.veraKey)
	l.owner = shell(t, l.ownerConns)
	l.id = tap.sessionID(t, 1)
	eventually(t, "the session going live", func() bool { _, ok := e.gw.Live(l.id); return ok })
	return l
}

// joinSSH connects as join+<id> (+rw with write) with key, opens a
// session with a terminal and a shell, and returns it.
func (l *liveEnv) joinSSH(key ssh.Signer, id string, write bool) *term {
	l.t.Helper()
	login := joinPrefix + id
	if write {
		login += joinWrite
	}
	c := l.mustDial(login, key)
	return shell(l.t, c)
}

// liveAudits returns the session.* audit entries as "action outcome
// code actor".
func (e *env) liveAudits() []string {
	e.t.Helper()
	e.rec.Flush()
	rows, err := e.st.ReadDB().Query(`SELECT action, outcome, coalesce(error_code, ''), actor_name, coalesce(details, '')
		FROM audit_events WHERE action LIKE 'session.%' ORDER BY id`)
	if err != nil {
		e.t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var a, o, c, n, d string
		if err := rows.Scan(&a, &o, &c, &n, &d); err != nil {
			e.t.Fatal(err)
		}
		out = append(out, strings.Join([]string{a, o, c, n}, " "))
	}
	return out
}

// waitAudits waits for the session.* audit entries to be want, in any
// order, since joins on several goroutines are audited as they go.
func (l *liveEnv) waitAudits(want ...string) {
	l.t.Helper()
	want = slices.Sorted(slices.Values(want))
	deadline := time.Now().Add(10 * time.Second)
	for {
		got := l.liveAudits()
		slices.Sort(got)
		if slices.Equal(got, want) {
			return
		}
		if time.Now().After(deadline) {
			l.t.Fatalf("audit entries %q, want %q", got, want)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func (l *liveEnv) waitAsks(n int) []JoinAsk {
	l.t.Helper()
	var asks []JoinAsk
	eventually(l.t, "join requests", func() bool {
		asks = l.gw.JoinAsks(l.vera.ID, vmID)
		return len(asks) == n
	})
	return asks
}

func TestParseJoin(t *testing.T) {
	t.Parallel()
	id := strings.Repeat("a2", 13)
	for _, c := range []struct {
		in        string
		id        string
		write, ok bool
	}{
		{"join+" + id, id, false, true},
		{"join+" + id + "+rw", id, true, true},
		{"join+brave-otter", "", false, false},
		{"join+" + id + "x", "", false, false},
		{"join+" + strings.ToUpper(id), "", false, false},
		{"jose+" + id, "", false, false},
		{"join+" + id[:25] + "1", "", false, false},
	} {
		gotID, write, ok := parseJoin(c.in)
		if gotID != c.id || write != c.write || ok != c.ok {
			t.Errorf("parseJoin(%q) = %q %v %v", c.in, gotID, write, ok)
		}
	}
}

func TestJoinOwnSessionNeedsNoAnswer(t *testing.T) {
	t.Parallel()
	l := newLiveEnv(t)
	l.owner.send("before\r")
	l.owner.expect("before")
	j := l.joinSSH(l.veraKey, l.id, false)
	j.expect("tidepool: watching vera's session on brave-otter (view-only); press Ctrl-] then q to leave")
	// The output so far is replayed.
	j.expect("before")
	l.owner.expect("tidepool: vera joined this session (view-only)\r\n")
	l.owner.send("hello\r")
	j.expect("hello")
	// A view-only joiner's keys go nowhere.
	j.send("ignored")
	l.owner.send("after\r")
	j.expect("after")
	if strings.Contains(l.owner.out.String(), "ignored") {
		t.Error("a view-only joiner's input reached the session")
	}
	info, _ := l.gw.Live(l.id)
	if info.Watchers != 1 || info.Username != "vera" || info.Target.Name != "brave-otter" || info.Cols != 80 || info.Rows != 24 {
		t.Errorf("live info = %+v", info)
	}
	j.send("\x1dq")
	if st := j.status(); st != 0 {
		t.Errorf("exit status %d", st)
	}
	l.owner.expect("tidepool: vera left this session\r\n")
	// The session's user is told before the recording is.
	eventually(t, "the markers", func() bool {
		seen := l.tap.seen()
		return slices.Contains(seen, "marker vera joined (view-only)") && slices.Contains(seen, "marker vera left")
	})
	l.waitAudits("session.join success  vera", "session.leave success  vera")
}

func TestAdminWatchIsSilent(t *testing.T) {
	t.Parallel()
	l := newLiveEnv(t)
	j := l.joinSSH(l.adaKey, l.id, false)
	j.expect("tidepool: watching vera's session on brave-otter (silently; the session's user isn't told)")
	l.owner.send("secret\r")
	j.expect("secret")
	j.send("\x1dq")
	j.status()
	l.waitAudits("session.watch success  ada", "session.watch_end success  ada")
	if strings.Contains(l.owner.out.String()+l.owner.err.String(), "ada") {
		t.Errorf("the session's user was told of a silent watch: %q", l.owner.out.String())
	}
	for _, s := range l.tap.seen() {
		if strings.HasPrefix(s, "marker ") {
			t.Errorf("a silent watch was recorded: %q", s)
		}
	}
}

func TestJoinReadWriteAsksTheOwner(t *testing.T) {
	t.Parallel()
	l := newLiveEnv(t)
	j := l.joinSSH(l.adaKey, l.id, true)
	j.expect("tidepool: waiting for vera to accept your request to join read-write (1m0s)")
	l.owner.expect("tidepool: ada wants to join this session read-write; press Ctrl-] then y to accept or n to decline (1m0s)")
	asks := l.waitAsks(1)
	if asks[0].Username != "ada" || !asks[0].Write || asks[0].SessionID != l.id {
		t.Errorf("asks = %+v", asks)
	}
	// Other keys go on while the request waits; the answer doesn't.
	l.owner.send("\x1dxy")
	l.owner.expect("\x1dxy")
	l.owner.send("\x1dy")
	j.expect("tidepool: watching vera's session on brave-otter (read-write)")
	l.owner.expect("tidepool: ada joined this session (read-write)")
	j.send("from-ada\r")
	l.owner.expect("from-ada")
	j.expect("from-ada")
	if !slices.Contains(l.tap.seen(), "in from-ada\r") {
		t.Errorf("the joiner's input wasn't seen: %q", l.tap.seen())
	}
	for _, s := range l.tap.seen() {
		if strings.Contains(s, "\x1dy") {
			t.Errorf("the answer reached the session: %q", s)
		}
	}
	_ = j.s.Close()
	l.owner.expect("tidepool: ada left this session")
	l.waitAudits("session.join_request success  ada", "session.join success  ada", "session.leave success  ada")
}

func TestJoinDeclined(t *testing.T) {
	t.Parallel()
	l := newLiveEnv(t)
	j := l.joinSSH(l.adaKey, l.id, true)
	l.waitAsks(1)
	l.owner.send("\x1dn")
	j.expect("tidepool: vera declined your request to join\r\n")
	if st := j.status(); st != 1 {
		t.Errorf("exit status %d", st)
	}
	l.owner.expect("tidepool: you declined ada's request to join")
	// Asking again at once is refused.
	again := l.joinSSH(l.adaKey, l.id, true)
	again.expect("tidepool: vera declined your last request; try again in 30s")
	l.clock.Advance(JoinCooldown)
	third := l.joinSSH(l.adaKey, l.id, true)
	l.waitAsks(1)
	if err := l.gw.Answer(l.vera.ID, l.id, l.gw.JoinAsks(l.vera.ID, "")[0].ID, false); err != nil {
		t.Fatal(err)
	}
	third.expect("declined your request")
	l.waitAudits("session.join_request success  ada", "session.join_decline failure declined ada",
		"session.join_request success  ada", "session.join_decline failure declined ada")
	if !slices.ContainsFunc(l.audited(), func(s string) bool { return strings.HasPrefix(s, "gateway.refuse failure join_cooldown ada") }) {
		t.Errorf("the cooldown wasn't audited: %q", l.audited())
	}
}

func TestJoinTimesOut(t *testing.T) {
	t.Parallel()
	l := newLiveEnv(t)
	j := l.joinSSH(l.adaKey, l.id, true)
	l.waitAsks(1)
	l.clock.Advance(JoinTimeout)
	j.expect("tidepool: vera didn't answer your request to join")
	l.owner.expect("tidepool: ada's request to join this session timed out")
	l.waitAudits("session.join_request success  ada", "session.join_decline failure timeout ada")
	// The escape goes on as typed once no request waits.
	l.owner.send("\x1dy")
	l.owner.expect("\x1dy")
}

func TestJoinAnsweredOnThePage(t *testing.T) {
	t.Parallel()
	l := newLiveEnv(t)
	type result struct {
		w   *Watcher
		err error
	}
	got := make(chan result, 1)
	go func() {
		w, err := l.gw.Join(l.ctx, JoinRequest{User: l.ada, SessionID: l.id, Write: true, Via: "web", ClientIP: "127.0.0.1"})
		got <- result{w, err}
	}()
	asks := l.waitAsks(1)
	if err := l.gw.Answer(l.ada.ID, l.id, asks[0].ID, true); !errors.Is(err, ErrNoJoinAsk) {
		t.Errorf("another user's answer: %v", err)
	}
	if err := l.gw.Answer(l.vera.ID, l.id, "nope", true); !errors.Is(err, ErrNoJoinAsk) {
		t.Errorf("an unknown request's answer: %v", err)
	}
	if err := l.gw.Answer(l.vera.ID, "nope", asks[0].ID, true); !errors.Is(err, ErrNoJoinAsk) {
		t.Errorf("an unknown session's answer: %v", err)
	}
	if err := l.gw.Answer(l.vera.ID, l.id, asks[0].ID, true); err != nil {
		t.Fatal(err)
	}
	r := <-got
	if r.err != nil {
		t.Fatal(r.err)
	}
	w := r.w
	if !w.Writable() || w.Silent() || w.Info().ID != l.id {
		t.Errorf("watcher %+v", w.Info())
	}
	ev, err := w.Next(l.ctx)
	if err != nil || ev.Cols != 80 || ev.Rows != 24 || ev.Data != nil {
		t.Fatalf("first event %+v %v", ev, err)
	}
	if _, err := w.Write([]byte("typed\r")); err != nil {
		t.Fatal(err)
	}
	l.owner.expect("typed")
	if err := l.owner.s.WindowChange(30, 100); err != nil {
		t.Fatal(err)
	}
	var data bytes.Buffer
	for {
		ev, err := w.Next(l.ctx)
		if err != nil {
			t.Fatal(err)
		}
		data.Write(ev.Data)
		if ev.Data == nil && ev.Cols == 100 && ev.Rows == 30 {
			break
		}
	}
	if !strings.Contains(data.String(), "typed") {
		t.Errorf("the watcher saw %q", data.String())
	}
	w.Close()
	if _, err := w.Write([]byte("late")); !errors.Is(err, io.ErrClosedPipe) {
		t.Errorf("writing after leaving: %v", err)
	}
	if _, err := w.Next(l.ctx); !errors.Is(err, io.EOF) || w.Reason() != "" {
		t.Errorf("after leaving: %v %q", err, w.Reason())
	}
}

func TestJoinRefusals(t *testing.T) {
	t.Parallel()
	l := newLiveEnv(t)
	otto := l.user("otto", auth.RoleDeveloper)
	ottoKey := l.key(otto)
	unknown := strings.Repeat("b", idLen)
	j := l.joinSSH(l.veraKey, unknown, false)
	j.expect("tidepool: no live session has that id")
	if st := j.status(); st != 1 {
		t.Errorf("exit status %d", st)
	}
	// Another developer can't see the session.
	l.joinSSH(ottoKey, l.id, false).expect("tidepool: no live session has that id")
	// A join needs a terminal.
	c := l.mustDial(joinPrefix+l.id, l.veraKey)
	cmd := command(t, c, "anything")
	cmd.expect("tidepool: joining a session needs a terminal; connect with ssh -t")
	// A view-only watcher can't write.
	w, err := l.gw.Join(l.ctx, JoinRequest{User: l.vera, SessionID: l.id})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("x")); !errors.Is(err, ErrReadOnly) {
		t.Errorf("view-only write: %v", err)
	}
	w.Close()
	var codes []string
	for _, a := range l.audited() {
		if strings.HasPrefix(a, "gateway.refuse") {
			codes = append(codes, strings.Fields(a)[2])
		}
	}
	if !slices.Equal(codes, []string{CodeNoLiveSession, CodeNoLiveSession, CodeJoinNeedsTerm}) {
		t.Errorf("refusals audited: %q", codes)
	}
}

func TestJoinNeedsThePermission(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	var perms permissions.Permissions
	var otto auth.User
	// otto owns the server vera's session is on, as sharing will allow.
	l := newLiveEnvWith(t, func(l *liveEnv) {
		otto = l.user("otto", auth.RoleDeveloper)
		l.tap.owner = otto.ID
	}, func(c *envConfig) {
		c.perms = func(context.Context, string) (permissions.Permissions, error) {
			mu.Lock()
			defer mu.Unlock()
			return perms, nil
		}
	})
	join := func(ctx context.Context, write bool) error {
		// Only a test that fails takes this long.
		ctx, cancel := context.WithTimeout(ctx, waitLimit)
		defer cancel()
		_, err := l.gw.Join(ctx, JoinRequest{User: otto, SessionID: l.id, Write: write})
		return err
	}
	r := &Refusal{}
	if err := join(l.ctx, false); !errors.As(err, &r) || r.Code != CodeJoinNotAllowed || !strings.Contains(r.Message, "join_read") {
		t.Errorf("without the permission: %v", err)
	}
	mu.Lock()
	perms = permissions.Permissions{Server: []string{permissions.ServerJoinRead}}
	mu.Unlock()
	if err := join(l.ctx, true); !errors.As(err, &r) || !strings.Contains(r.Message, "join_write") {
		t.Errorf("read-write with join_read: %v", err)
	}
	// With it, otto asks vera, who doesn't answer before otto gives up or
	// his time is up.
	for i, want := range []error{context.Canceled, context.DeadlineExceeded} {
		ctx := endedContext{l.ctx, make(chan struct{}), want}
		asked := make(chan error, 1)
		go func() { asked <- join(ctx, false) }()
		l.waitAsks(1)
		close(ctx.done)
		if err := recv(t, "otto giving up", asked); !errors.Is(err, want) {
			t.Errorf("with join_read: %v, want %v", err, want)
		}
		eventually(t, "vera being told", func() bool {
			return strings.Count(l.owner.out.String()+l.owner.err.String(), "otto's request to join this session was withdrawn") == i+1
		})
		l.clock.Advance(JoinCooldown)
	}
}

// endedContext is a context that ends with err when done is closed.
type endedContext struct {
	context.Context
	done chan struct{}
	err  error
}

func (c endedContext) Done() <-chan struct{} { return c.done }

func (c endedContext) Err() error {
	select {
	case <-c.done:
		return c.err
	default:
		return nil
	}
}

func TestJoinPermissionsError(t *testing.T) {
	t.Parallel()
	boom := errors.New("boom")
	var otto auth.User
	l := newLiveEnvWith(t, func(l *liveEnv) {
		otto = l.user("otto", auth.RoleDeveloper)
		l.tap.owner = otto.ID
	}, func(c *envConfig) {
		c.perms = func(context.Context, string) (permissions.Permissions, error) { return permissions.Permissions{}, boom }
	})
	if _, err := l.gw.Join(l.ctx, JoinRequest{User: otto, SessionID: l.id}); !errors.Is(err, boom) {
		t.Errorf("Join = %v", err)
	}
	// Through the gateway it closes the connection unannounced.
	l.joinSSH(l.key(otto), l.id, false)
}

func TestJoinLimits(t *testing.T) {
	t.Parallel()
	l := newLiveEnv(t)
	// Silent watches have their own limit, and the session's user can't
	// tell they are there: they neither count toward the watchers nor
	// can be crowded out by them.
	var silent []*Watcher
	for range MaxSilentWatchers {
		w, err := l.gw.Join(l.ctx, JoinRequest{User: l.ada, SessionID: l.id})
		if err != nil || !w.Silent() {
			t.Fatalf("silent watch: %v", err)
		}
		silent = append(silent, w)
	}
	r := &Refusal{}
	if _, err := l.gw.Join(l.ctx, JoinRequest{User: l.ada, SessionID: l.id}); !errors.As(err, &r) ||
		r.Code != CodeTooManyWatchers || !strings.Contains(r.Message, "silent watches") {
		t.Errorf("past the silent watches: %v", err)
	}
	var ws []*Watcher
	for range MaxWatchers {
		w, err := l.gw.Join(l.ctx, JoinRequest{User: l.vera, SessionID: l.id})
		if err != nil {
			t.Fatal(err)
		}
		ws = append(ws, w)
	}
	if info, _ := l.gw.Live(l.id); info.Watchers != MaxWatchers {
		t.Errorf("watchers %d, silent ones counted", info.Watchers)
	}
	if _, err := l.gw.Join(l.ctx, JoinRequest{User: l.vera, SessionID: l.id}); !errors.As(err, &r) || r.Code != CodeTooManyWatchers ||
		r.Message != "the session already has 8 watchers, the most allowed" {
		t.Errorf("past the watchers: %v", err)
	}
	if _, err := l.gw.Join(l.ctx, JoinRequest{User: l.ada, SessionID: l.id, Write: true}); !errors.As(err, &r) ||
		r.Code != CodeTooManyWatchers {
		t.Errorf("asking past the watchers: %v", err)
	}
	silent[0].Close()
	if w, err := l.gw.Join(l.ctx, JoinRequest{User: l.ada, SessionID: l.id}); err != nil {
		t.Errorf("a silent watch beside a full session: %v", err)
	} else {
		w.Close()
	}
	for _, w := range append(ws, silent[1:]...) {
		w.Close()
	}
	// One request a requester, and MaxJoinAsks in all.
	ctx, cancel := context.WithCancel(l.ctx)
	first, cancelFirst := context.WithCancel(ctx)
	errs := make(chan error, MaxJoinAsks)
	var askers []auth.User
	for i := range MaxJoinAsks {
		u := l.user(fmt.Sprintf("asker%d", i), auth.RoleAdmin)
		askers = append(askers, u)
		actx := ctx
		if i == 0 {
			actx = first
		}
		go func() {
			_, err := l.gw.Join(actx, JoinRequest{User: u, SessionID: l.id, Write: true})
			errs <- err
		}()
		l.waitAsks(i + 1)
	}
	if _, err := l.gw.Join(l.ctx, JoinRequest{User: askers[0], SessionID: l.id, Write: true}); !errors.As(err, &r) ||
		r.Code != CodeTooManyJoinAsks || r.Message != "you already have a request waiting to join this session" {
		t.Errorf("a second request: %v", err)
	}
	if _, err := l.gw.Join(l.ctx, JoinRequest{User: l.ada, SessionID: l.id, Write: true}); !errors.As(err, &r) ||
		r.Code != CodeTooManyJoinAsks || !strings.Contains(r.Message, "4 join requests waiting") {
		t.Errorf("past the requests: %v", err)
	}
	// The next request is asked about once the first is withdrawn.
	l.owner.expect("asker0 wants to join")
	cancelFirst()
	l.owner.expect("asker1 wants to join")
	cancel()
	for range MaxJoinAsks {
		if err := <-errs; !errors.Is(err, context.Canceled) {
			t.Errorf("withdrawn: %v", err)
		}
	}
}

func TestSessionEndEndsWatchers(t *testing.T) {
	t.Parallel()
	l := newLiveEnv(t)
	w, err := l.gw.Join(l.ctx, JoinRequest{User: l.vera, SessionID: l.id})
	if err != nil {
		t.Fatal(err)
	}
	asked := make(chan error, 1)
	go func() {
		_, err := l.gw.Join(l.ctx, JoinRequest{User: l.ada, SessionID: l.id, Write: true})
		asked <- err
	}()
	l.waitAsks(1)
	_ = l.owner.in.Close()
	l.owner.status()
	for {
		if _, err := w.Next(l.ctx); err != nil {
			if !errors.Is(err, io.EOF) || w.Reason() != leaveReasonEnded {
				t.Errorf("watcher ended with %v %q", err, w.Reason())
			}
			break
		}
	}
	r := &Refusal{}
	if err := <-asked; !errors.As(err, &r) || r.Code != CodeNoLiveSession || r.Message != "the session ended" {
		t.Errorf("waiting request: %v", err)
	}
	if _, ok := l.gw.Live(l.id); ok {
		t.Error("the session is still live")
	}
	if _, err := l.gw.Join(l.ctx, JoinRequest{User: l.vera, SessionID: l.id}); !errors.As(err, &r) || r.Code != CodeNoLiveSession {
		t.Errorf("joining an ended session: %v", err)
	}
	// Watchers left before the session's end.
	l.waitAudits("session.join success  vera", "session.join_request success  ada",
		"session.join_decline failure session_ended ada", "session.leave success  vera")
}

func TestSlowWatcherIsCutOff(t *testing.T) {
	t.Parallel()
	l := newLiveEnv(t)
	w, err := l.gw.Join(l.ctx, JoinRequest{User: l.ada, SessionID: l.id})
	if err != nil {
		t.Fatal(err)
	}
	// The owner's shell echoes this; the watcher reads none of it.
	chunk := strings.Repeat("x", 32<<10)
	for range (watcherQueue / len(chunk)) + 4 {
		l.owner.send(chunk)
	}
	eventually(t, "the watcher being cut off", func() bool { return w.Reason() == leaveReasonBehind })
	if _, err := w.Next(l.ctx); !errors.Is(err, io.EOF) {
		t.Errorf("Next = %v", err)
	}
	info, _ := l.gw.Live(l.id)
	if info.Watchers != 0 {
		t.Errorf("watchers = %d", info.Watchers)
	}
}

func TestWebAndMoshSessionsGoLive(t *testing.T) {
	t.Parallel()
	e, vera, tap := webEnv(t)
	ws, err := e.openWeb(e.ctx, vera, vmID)
	if err != nil {
		t.Fatal(err)
	}
	out := readWeb(ws)
	id := tap.sessionID(t, 1)
	var infos []LiveInfo
	eventually(t, "the web session going live", func() bool { infos = e.gw.LiveOn(vmID); return len(infos) == 1 })
	if infos[0].ID != id || infos[0].Via != viaWeb || infos[0].Cols != 100 || infos[0].Rows != 30 {
		t.Errorf("live = %+v", infos[0])
	}
	if got := e.gw.LiveOn("other"); len(got) != 0 {
		t.Errorf("another server's live sessions: %+v", got)
	}
	w, err := e.gw.Join(e.ctx, JoinRequest{User: vera, SessionID: id})
	if err != nil {
		t.Fatal(err)
	}
	out.waitFor(t, "tidepool: vera joined this session (view-only)")
	if _, err := ws.Write([]byte("web-input")); err != nil {
		t.Fatal(err)
	}
	var data bytes.Buffer
	for !strings.Contains(data.String(), "web-input") {
		ev, err := w.Next(e.ctx)
		if err != nil {
			t.Fatal(err)
		}
		data.Write(ev.Data)
	}
	w.Close()
	_ = ws.Close()
	out.waitEnd(t)
}

func TestMoshSessionGoesLive(t *testing.T) {
	t.Parallel()
	m := newFakeMosh(&MoshOpen{Term: "xterm-256color", Cols: 90, Rows: 20})
	e, _, _, bootstrap := moshEnv(t, m, vms.StateRunning)
	bootstrap()
	ws := <-m.sessions
	out := readWeb(ws)
	var infos []LiveInfo
	eventually(t, "the mosh session going live", func() bool { infos = e.gw.LiveOn(vmID); return len(infos) == 1 })
	if infos[0].Via != viaMosh || infos[0].Cols != 90 || infos[0].Rows != 20 {
		t.Errorf("live = %+v", infos[0])
	}
	_ = ws.Close()
	out.waitEnd(t)
}

func TestFirstSessionGoesLive(t *testing.T) {
	t.Parallel()
	// A session whose server was started on connect goes live once its
	// connect flow handed it to the server.
	tap := newFakeTap()
	e := newEnv(t, func(c *envConfig) { c.tap = tap })
	vera := e.user("vera", auth.RoleDeveloper)
	e.server(vera, "brave-otter", vms.StateStopped)
	e.servers.set(func(f *fakeFleet) { f.onStart = func(v vms.VM) { f.boot(v.ID) } })
	c := e.mustDial("brave-otter", e.key(vera))
	tm := open(t, c, true)
	if err := tm.s.WindowChange(40, 120); err != nil {
		t.Fatal(err)
	}
	if err := tm.s.Shell(); err != nil {
		t.Fatal(err)
	}
	go func() { tm.done <- tm.s.Wait() }()
	id := tap.sessionID(t, 1)
	var info LiveInfo
	eventually(t, "the session going live", func() bool {
		var ok bool
		info, ok = e.gw.Live(id)
		return ok
	})
	if info.Cols != 120 || info.Rows != 40 {
		t.Errorf("size = %dx%d", info.Cols, info.Rows)
	}
}

func TestNonTerminalSessionsDontGoLive(t *testing.T) {
	t.Parallel()
	tap := newFakeTap()
	e := newEnv(t, func(c *envConfig) { c.tap = tap })
	vera := e.user("vera", auth.RoleDeveloper)
	e.server(vera, "brave-otter", vms.StateRunning)
	c := e.mustDial("brave-otter", e.key(vera))
	command(t, c, "hang")
	tap.sessionID(t, 1)
	if got := e.gw.LiveOn(vmID); len(got) != 0 {
		t.Errorf("a command without a terminal went live: %+v", got)
	}
}

func TestFilterPassesKeysOn(t *testing.T) {
	t.Parallel()
	ls := &liveSession{srv: &Server{}}
	if got := ls.filter([]byte("abc")); string(got) != "abc" {
		t.Errorf("no request: %q", got)
	}
	// An escape typed while a request waited, which left the queue since
	// (answered on the page, timed out or withdrawn), goes on with the
	// next key.
	a := &joinAsk{}
	ls.asks = []*joinAsk{a}
	if got := ls.filter([]byte{escKey}); len(got) != 0 {
		t.Errorf("the escape went on: %q", got)
	}
	ls.drop(a)
	if got := ls.filter([]byte("y")); string(got) != "\x1dy" {
		t.Errorf("held escape: %q", got)
	}
	// So does one held for a request that another has replaced.
	b, c := &joinAsk{}, &joinAsk{}
	ls.asks = []*joinAsk{b}
	ls.filter([]byte{escKey})
	ls.asks = []*joinAsk{c}
	if got := ls.filter([]byte("n")); string(got) != "\x1dn" || len(ls.asks) != 1 {
		t.Errorf("an escape for another request: %q, %d waiting", got, len(ls.asks))
	}
	// What is typed after it follows it, and an escape alone sends nothing.
	ls.asks = []*joinAsk{a}
	up := &keptChannel{}
	tp := &tapped{tap: noTap{}, up: up}
	tp.live.Store(ls)
	if n, err := io.Copy(userInput{tp}, strings.NewReader("\x1d")); n != 1 || err != nil || up.String() != "" {
		t.Errorf("an escape: %d %v, sent %q", n, err, up.String())
	}
	ls.drop(a)
	if n, err := io.Copy(userInput{tp}, strings.NewReader("ab")); n != 2 || err != nil || up.String() != "\x1dab" {
		t.Errorf("after an escape: %d %v, sent %q", n, err, up.String())
	}
}

func TestWatcherQueueIsBounded(t *testing.T) {
	t.Parallel()
	w := &Watcher{wake: make(chan struct{}, 1), gone: make(chan struct{})}
	if !w.push(LiveEvent{Data: make([]byte, watcherQueue)}) {
		t.Fatal("a full queue's worth was refused")
	}
	if w.push(LiveEvent{Data: []byte("x")}) {
		t.Error("past the queue was taken")
	}
	w.stop("done")
	w.stop("again")
	if !w.push(LiveEvent{Data: []byte("x")}) {
		t.Error("a stopped watcher refused output")
	}
	if w.Reason() != "done" {
		t.Errorf("reason %q", w.Reason())
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	w2 := &Watcher{wake: make(chan struct{}, 1), gone: make(chan struct{})}
	if _, err := w2.Next(ctx); !errors.Is(err, context.Canceled) {
		t.Errorf("Next = %v", err)
	}
}

func TestReplayKeepsTheLatestOutput(t *testing.T) {
	t.Parallel()
	ls := &liveSession{watchers: map[*Watcher]struct{}{}}
	ls.output(nil)
	ls.output(bytes.Repeat([]byte("a"), replayBytes-1))
	ls.output([]byte("bc"))
	if len(ls.replay) != replayBytes || !bytes.HasSuffix(ls.replay, []byte("abc")) {
		t.Errorf("replay %d bytes, ends %q", len(ls.replay), ls.replay[len(ls.replay)-3:])
	}
	ls.output(bytes.Repeat([]byte("z"), replayBytes+5))
	if len(ls.replay) != replayBytes || ls.replay[0] != 'z' {
		t.Errorf("replay %d bytes", len(ls.replay))
	}
}

func TestCanJoin(t *testing.T) {
	t.Parallel()
	l := newLiveEnv(t)
	otto := l.user("otto", auth.RoleDeveloper)
	for _, c := range []struct {
		u     auth.User
		id    string
		write bool
		want  bool
	}{
		{l.vera, l.id, true, true},
		{l.ada, l.id, true, true},
		{otto, l.id, false, false},
		{l.vera, "nope", false, false},
	} {
		if got := l.gw.CanJoin(l.ctx, c.u, c.id, c.write); got != c.want {
			t.Errorf("CanJoin(%s, %s, %v) = %v", c.u.Username, c.id, c.write, got)
		}
	}
}

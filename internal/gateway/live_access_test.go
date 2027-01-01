package gateway

import (
	"context"
	"errors"
	"io"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/permissions"
)

// webWatch watches the session as the page does.
func (l *liveEnv) webWatch(u auth.User, write bool) *Watcher {
	l.t.Helper()
	// Join's last check doesn't end with a context of this test's: when it
	// hangs, recv fails the test, and the cleanup stops the gateway.
	type joined struct {
		w   *Watcher
		err error
	}
	done := make(chan joined, 1)
	go func() {
		w, err := l.gw.Join(l.ctx, JoinRequest{User: u, SessionID: l.id, Write: write, Via: "web"})
		done <- joined{w, err}
	}()
	j := recv(l.t, "the watch", done)
	if j.err != nil {
		l.t.Fatal(j.err)
	}
	return j.w
}

// waitEnd waits for the session to end, however it ends.
func waitEnd(tm *term) {
	if err := <-tm.done; err != nil {
		tm.t.Logf("the session ended: %v", err)
	}
}

// ended waits for w to end, and returns why.
func ended(t *testing.T, w *Watcher) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	for {
		if _, err := w.Next(ctx); err != nil {
			if !errors.Is(err, io.EOF) {
				t.Fatalf("the watch didn't end: %v", err)
			}
			return w.Reason()
		}
	}
}

// Disabling a user or unlinking their proxy identity ends all their
// watches, the page's and the gateway's; deleting a key ends only those
// through the gateway it opened.
func TestWatchesEndWithTheUsersAccess(t *testing.T) {
	t.Parallel()
	l := newLiveEnv(t)
	boss := l.user("boss", auth.RoleAdmin)
	bossKey := l.key(boss)

	web := l.webWatch(l.ada, false)
	j := l.joinSSH(l.adaKey, l.id, false)
	j.expect("silently")
	keys, err := l.auth.ListKeys(l.ctx, l.ada.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range keys {
		if err := l.auth.DeleteKey(l.ctx, l.ada.ID, k.ID); err != nil {
			t.Fatal(err)
		}
	}
	// The join connection the key opened closes with it.
	waitEnd(j)
	l.owner.send("after-key\r")
	got := ""
	for !strings.Contains(got, "after-key") {
		ev, err := web.Next(l.ctx)
		if err != nil {
			t.Fatalf("the page's watch ended with the key: %v %q", err, web.Reason())
		}
		got += string(ev.Data)
	}
	l.gw.UserDisabled(l.ada.ID)
	if why := ended(t, web); why != "your account was disabled" {
		t.Errorf("disabled: %q", why)
	}

	bossWeb := l.webWatch(boss, false)
	bossSSH := l.joinSSH(bossKey, l.id, false)
	bossSSH.expect("silently")
	l.gw.ProxyUnlinked(boss.ID)
	if why := ended(t, bossWeb); why != "your account was unlinked from its proxy identity" {
		t.Errorf("unlinked: %q", why)
	}
	waitEnd(bossSSH)
	if n := len(l.gw.lives.watchersOf(boss.ID)) + len(l.gw.lives.watchersOf(l.ada.ID)); n != 0 {
		t.Errorf("%d watchers left", n)
	}
}

// A change of role, groups or permission sets ends the watches the user
// may no longer have: a demoted admin's silent watch, audited as ended,
// and an owner's watch once join_read is gone; the rest go on.
func TestWatchesEndWhenAccessChanges(t *testing.T) {
	t.Parallel()
	var perms struct {
		sync.Mutex
		p permissions.Permissions
	}
	perms.p = permissions.Permissions{Server: []string{permissions.ServerJoinRead}}
	l := newLiveEnv(t, func(c *envConfig) {
		c.perms = func(context.Context, string) (permissions.Permissions, error) {
			perms.Lock()
			defer perms.Unlock()
			return perms.p, nil
		}
	})
	l.auth.OnAccessChanged(l.gw.AccessChanged)
	boss := l.user("boss", auth.RoleAdmin)
	otto := l.user("otto", auth.RoleAdmin)
	silent := l.webWatch(boss, false)
	stays := l.webWatch(otto, false)
	own := l.webWatch(l.vera, false)

	dev := auth.RoleDeveloper
	if _, err := l.auth.UpdateUser(l.ctx, &auth.Principal{User: l.ada, Role: auth.RoleAdmin, Method: auth.MethodSession},
		boss.ID, auth.UserChange{Role: &dev}); err != nil {
		t.Fatal(err)
	}
	if why := ended(t, silent); why != "your access changed" {
		t.Errorf("demoted: %q", why)
	}
	l.waitAuditsHave("session.watch_end success  boss")
	l.gw.AccessChanged([]string{otto.ID, otto.ID, l.vera.ID})
	if _, ok := l.gw.Live(l.id); !ok {
		t.Fatal("the session ended")
	}
	for _, w := range []*Watcher{stays, own} {
		if w.Reason() != "" {
			t.Errorf("a watch that may go on ended: %q", w.Reason())
		}
	}
	// A user with no watches has nothing to end.
	l.gw.AccessChanged([]string{"nobody"})
	stays.Close()
	own.Close()
}

// The session's owner who isn't its user (until sharing, only a test
// can make one) loses a watch once join_read is gone.
func TestOwnersWatchEndsWithThePermission(t *testing.T) {
	t.Parallel()
	var perms struct {
		sync.Mutex
		p permissions.Permissions
	}
	perms.p = permissions.Permissions{Server: []string{permissions.ServerJoinRead}}
	var owner auth.User
	l := newLiveEnvWith(t, func(l *liveEnv) {
		owner = l.user("olga", auth.RoleDeveloper)
		l.tap.owner = owner.ID
	}, func(c *envConfig) {
		c.perms = func(context.Context, string) (permissions.Permissions, error) {
			perms.Lock()
			defer perms.Unlock()
			return perms.p, nil
		}
	})
	ask := make(chan *Watcher, 1)
	go func() {
		w, err := l.gw.Join(l.ctx, JoinRequest{User: owner, SessionID: l.id})
		if err != nil {
			t.Error(err)
		}
		ask <- w
	}()
	asks := l.waitAsks(1)
	if err := l.gw.Answer(l.vera.ID, l.id, asks[0].ID, true); err != nil {
		t.Fatal(err)
	}
	w := <-ask
	l.gw.AccessChanged([]string{owner.ID})
	if w.Reason() != "" {
		t.Fatalf("a watch with join_read ended: %q", w.Reason())
	}
	perms.Lock()
	perms.p = permissions.Permissions{}
	perms.Unlock()
	l.gw.AccessChanged([]string{owner.ID})
	if why := ended(t, w); why != "your access changed" {
		t.Errorf("without join_read: %q", why)
	}
}

// rereadUsers are users read again (GetUser) with read, when it is set.
type rereadUsers struct {
	Users
	read *atomic.Pointer[func(id string) (auth.User, error)]
}

func (u rereadUsers) GetUser(ctx context.Context, id string) (auth.User, error) {
	if f := u.read.Load(); f != nil {
		return (*f)(id)
	}
	return u.Users.(userGetter).GetUser(ctx, id)
}

// A user the gateway can't read again after their access changed loses
// their watches.
func TestWatchesEndWhenTheUserCantBeRead(t *testing.T) {
	t.Parallel()
	var read atomic.Pointer[func(string) (auth.User, error)]
	unreadable := func(string) (auth.User, error) { return auth.User{}, errors.New("unreadable") }
	l := newLiveEnv(t, func(c *envConfig) { c.users = func(u Users) Users { return rereadUsers{u, &read} } })
	boss := l.user("boss", auth.RoleAdmin)
	w := l.webWatch(boss, false)
	read.Store(&unreadable)
	l.gw.AccessChanged([]string{boss.ID})
	if why := ended(t, w); why != "your access changed" {
		t.Errorf("unreadable: %q", why)
	}
	// They don't join again either.
	r := &Refusal{}
	if _, err := l.gw.Join(l.ctx, JoinRequest{User: boss, SessionID: l.id}); !errors.As(err, &r) || r.Code != CodeJoinNotAllowed {
		t.Errorf("joining unreadable: %v", err)
	}
	// So does a waiting request of theirs.
	read.Store(nil)
	asked := make(chan error, 1)
	go func() {
		_, err := l.gw.Join(l.ctx, JoinRequest{User: boss, SessionID: l.id, Write: true})
		asked <- err
	}()
	l.waitAsks(1)
	read.Store(&unreadable)
	l.gw.AccessChanged([]string{boss.ID})
	if err := <-asked; !errors.As(err, &r) || r.Message != "your access changed" {
		t.Errorf("a waiting request: %v", err)
	}
}

// hookedUsers are users whose reads again (GetUser) call hook first, when
// it is set.
type hookedUsers struct {
	Users
	hook *atomic.Pointer[func(context.Context)]
}

func (u hookedUsers) GetUser(ctx context.Context, id string) (auth.User, error) {
	if f := u.hook.Load(); f != nil {
		(*f)(ctx)
	}
	return u.Users.(userGetter).GetUser(ctx, id)
}

// onRead has hook called with the context of the nth read from now.
func (u hookedUsers) onRead(nth int32, hook func(context.Context)) {
	f := func(ctx context.Context) {
		if atomic.AddInt32(&nth, -1) == 0 {
			hook(ctx)
		}
	}
	u.hook.Store(&f)
}

// newHookedEnv is newLiveEnv with its hookedUsers.
func newHookedEnv(t *testing.T) (*liveEnv, hookedUsers) {
	t.Helper()
	users := hookedUsers{hook: &atomic.Pointer[func(context.Context)]{}}
	return newLiveEnv(t, func(c *envConfig) { c.users = func(u Users) Users { users.Users = u; return users } }), users
}

// An asker who leaves while the gateway reads them again isn't told that
// their access changed, and keeps their other watches.
func TestLeavingWhileAccessIsChecked(t *testing.T) {
	t.Parallel()
	l, users := newHookedEnv(t)
	other := l.webWatch(l.ada, false)
	defer other.Close()
	join := func(read int32, write bool) error {
		ctx, leave := context.WithCancel(l.ctx)
		defer leave()
		users.onRead(read, func(context.Context) { leave() })
		left := make(chan error, 1)
		go func() {
			w, err := l.gw.Join(ctx, JoinRequest{User: l.ada, SessionID: l.id, Write: write})
			if w != nil {
				w.Close()
			}
			left <- err
		}()
		if write {
			l.waitAsks(1)
			l.owner.send("\x1dy")
		}
		err := recv(t, "the join", left)
		if other.left() {
			t.Errorf("leaving at read %d, write %v, ended their other watch: %q", read, write, other.Reason())
		}
		return err
	}
	if err := join(1, false); !errors.Is(err, context.Canceled) {
		t.Errorf("leaving at the first check: %v", err)
	}
	// Once they watch.
	if err := join(2, false); err != nil {
		t.Errorf("leaving at the last check: %v", err)
	}
	// Once they were accepted.
	if err := join(2, true); !errors.Is(err, context.Canceled) {
		t.Errorf("leaving as they are accepted: %v", err)
	}
	l.waitAuditsHave("session.join_decline failure canceled ada")
}

// The last check of an asker's access goes on when they leave, but not
// for longer than its limit or the gateway runs: then their access isn't
// confirmed, and they watch nothing.
func TestLastAccessCheckEnds(t *testing.T) {
	t.Parallel()
	for name, end := range map[string]func(l *liveEnv, check context.Context){
		"at its limit": func(l *liveEnv, check context.Context) {
			l.clock.Advance(accessCheckTimeout - 1)
			if check.Err() != nil {
				l.t.Error("the check ended before its limit")
			}
			l.clock.Advance(1)
		},
		"as the gateway stops": func(l *liveEnv, _ context.Context) { l.stopGateway() },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l, users := newHookedEnv(t)
			other := l.webWatch(l.ada, false)
			defer other.Close()
			checks := make(chan context.Context, 1)
			users.onRead(2, func(ctx context.Context) {
				checks <- ctx
				select {
				case <-ctx.Done():
				case <-l.ctx.Done():
				}
			})
			ctx, leave := context.WithCancel(l.ctx)
			defer leave()
			joined := make(chan *Watcher, 1)
			go func() {
				w, err := l.gw.Join(ctx, JoinRequest{User: l.ada, SessionID: l.id})
				if err != nil {
					t.Errorf("Join = %v", err)
				}
				joined <- w
			}()
			check := recv(t, "the last check", checks)
			leave()
			if check.Err() != nil {
				t.Error("the check ended as the asker left")
			}
			end(l, check)
			if w := recv(t, "the join", joined); w == nil || !w.left() || !other.left() {
				t.Error("a watch goes on without its access confirmed")
			}
		})
	}
}

// demote makes u a developer, as another admin.
func (l *liveEnv) demote(u auth.User) {
	l.t.Helper()
	boss := l.user("boss-"+u.Username, auth.RoleAdmin)
	dev := auth.RoleDeveloper
	if _, err := l.auth.UpdateUser(l.ctx, &auth.Principal{User: boss, Role: auth.RoleAdmin, Method: auth.MethodSession},
		u.ID, auth.UserChange{Role: &dev}); err != nil {
		l.t.Fatal(err)
	}
}

// An admin demoted between connecting and opening the session that joins
// doesn't watch silently, nor does one demoted just as they join.
func TestDemotedBeforeJoining(t *testing.T) {
	t.Parallel()
	var read atomic.Pointer[func(string) (auth.User, error)]
	l := newLiveEnv(t, func(c *envConfig) { c.users = func(u Users) Users { return rereadUsers{u, &read} } })
	c := l.mustDial(joinPrefix+l.id, l.adaKey)
	l.demote(l.ada)
	j := shell(t, c)
	j.expect("tidepool: " + noLiveSessionMessage)
	j.status()

	// Each read finds what the one before it didn't: the second, once
	// they watch, that they are an admin no more.
	boss := l.user("boss", auth.RoleAdmin)
	var reads atomic.Int32
	f := func(string) (auth.User, error) {
		u := boss
		if reads.Add(1) > 1 {
			u.Role = auth.RoleDeveloper
		}
		return u, nil
	}
	read.Store(&f)
	w, err := l.gw.Join(l.ctx, JoinRequest{User: boss, SessionID: l.id})
	if err != nil {
		t.Fatal(err)
	}
	if why := ended(t, w); why != "your access changed" {
		t.Errorf("demoted as they joined: %q", why)
	}
}

// A request whose asker loses their access while it waits is dropped,
// and the session's user is told it was withdrawn.
func TestJoinRequestDroppedWhenAccessChanges(t *testing.T) {
	t.Parallel()
	l := newLiveEnv(t)
	l.auth.OnAccessChanged(l.gw.AccessChanged)
	j := l.joinSSH(l.adaKey, l.id, true)
	l.waitAsks(1)
	l.demote(l.ada)
	j.expect("tidepool: your access changed")
	l.owner.expect("tidepool: ada's request to join this session was withdrawn")
	if asks := l.gw.JoinAsks(l.vera.ID, ""); len(asks) != 0 {
		t.Errorf("asks %+v", asks)
	}
	l.waitAuditsHave("session.join_decline failure access_changed ada")
	// The escape goes on once nothing waits.
	l.owner.send("\x1dy")
	l.owner.expect("\x1dy")
}

// A request accepted after its asker lost their access, which nothing
// told the gateway of, is checked again before they join.
func TestJoinCheckedAgainOnceAccepted(t *testing.T) {
	t.Parallel()
	l := newLiveEnv(t)
	j := l.joinSSH(l.adaKey, l.id, true)
	l.waitAsks(1)
	l.demote(l.ada)
	l.owner.send("\x1dy")
	j.expect("tidepool: your access changed")
	l.owner.expect("tidepool: ada's request to join this session was withdrawn")
	l.waitAuditsHave("session.join_decline failure access_changed ada")
	if slices.Contains(l.liveAudits(), "session.join success  ada") {
		t.Error("the demoted admin joined")
	}
	if info, _ := l.gw.Live(l.id); info.Watchers != 0 {
		t.Errorf("watchers %d", info.Watchers)
	}
}

// waitAuditsHave waits for the session.* audit entries to hold want.
func (l *liveEnv) waitAuditsHave(want string) {
	l.t.Helper()
	eventually(l.t, "audit entry "+want, func() bool { return slices.Contains(l.liveAudits(), want) })
}

// A read-write joiner typing as the session's input ends neither races
// the end nor is dropped without a word.
func TestJoinerInputAfterTheInputEnds(t *testing.T) {
	t.Parallel()
	l := newLiveEnv(t)
	w := l.webWatch(l.vera, true)
	ls := l.gw.lives.get(l.id)
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
			}
			if _, err := w.Write([]byte("x")); err != nil {
				return
			}
		}
	}()
	_ = l.owner.in.Close()
	eventually(t, "the input's end", func() bool {
		return ls.t.upEOF.Load()
	})
	close(stop)
	<-done
	if _, err := w.Write([]byte("late")); !errors.Is(err, io.ErrClosedPipe) {
		t.Errorf("after the input ended: %v", err)
	}
	if why := ended(t, w); why != "the session's input closed" && why != leaveReasonEnded {
		t.Errorf("reason %q", why)
	}
}

// A joiner's keys are refused once the session's input is over, also while
// its end waits for a request that came before it.
func TestJoinerInputWhileTheEndWaits(t *testing.T) {
	t.Parallel()
	var release func()
	l := newLiveEnvWith(t, func(l *liveEnv) { release = l.tap.holdSignals(t) })
	w := l.webWatch(l.vera, true)
	if _, err := l.owner.s.SendRequest("signal", false, ssh.Marshal(struct{ Name string }{"TERM"})); err != nil {
		t.Fatal(err)
	}
	_ = l.owner.in.Close()
	l.waitTimers(inputWait)
	if _, err := w.Write([]byte("late")); !errors.Is(err, io.ErrClosedPipe) {
		t.Errorf("while the end waits: %v", err)
	}
	release()
	if why := ended(t, w); why != "the session's input closed" {
		t.Errorf("reason %q", why)
	}
	if slices.Contains(l.tap.seen(), "in late") {
		t.Error("the late input was passed on")
	}
}

// A joiner told the input closed hears why, as soon as their keys are
// refused.
func TestJoinerToldTheInputClosed(t *testing.T) {
	t.Parallel()
	l := newLiveEnv(t)
	w := l.webWatch(l.vera, true)
	ls := l.gw.lives.get(l.id)
	ls.t.upEOF.Store(true)
	if _, err := w.Write([]byte("x")); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("write: %v", err)
	}
	if why := ended(t, w); why != "the session's input closed" {
		t.Errorf("reason %q", why)
	}
}

// The owner's terminal size reaches watchers bounded as the web
// terminal's is.
func TestWatchersGetABoundedSize(t *testing.T) {
	t.Parallel()
	l := newLiveEnv(t)
	w := l.webWatch(l.vera, false)
	if err := l.owner.s.WindowChange(1000000, 1000000); err != nil {
		t.Fatal(err)
	}
	for {
		ev, err := w.Next(l.ctx)
		if err != nil {
			t.Fatal(err)
		}
		if ev.Data == nil && ev.Cols != 80 {
			if ev.Cols != maxTermSize || ev.Rows != maxTermSize {
				t.Errorf("size %dx%d", ev.Cols, ev.Rows)
			}
			break
		}
	}
	if info, _ := l.gw.Live(l.id); info.Cols != maxTermSize || info.Rows != maxTermSize {
		t.Errorf("live info %dx%d", info.Cols, info.Rows)
	}
	w.Close()
}

// An escape the owner typed for a request answered on the page before
// the next key reaches the server with that key.
func TestEscapeGoesOnOnceTheRequestIsAnswered(t *testing.T) {
	t.Parallel()
	l := newLiveEnv(t)
	j := l.joinSSH(l.adaKey, l.id, true)
	asks := l.waitAsks(1)
	l.owner.send("\x1d")
	ls := l.gw.lives.get(l.id)
	eventually(t, "the escape held", func() bool {
		ls.mu.Lock()
		defer ls.mu.Unlock()
		return ls.esc
	})
	if err := l.gw.Answer(l.vera.ID, l.id, asks[0].ID, false); err != nil {
		t.Fatal(err)
	}
	j.expect("declined")
	l.owner.send("aMARK\r")
	l.owner.expect("MARK")
	if !strings.Contains(l.owner.out.String(), "\x1da") {
		t.Errorf("the escape never reached the server: %q", l.owner.out.String())
	}
}

// A withdrawn or timed-out request is followed by the cooldown, as a
// declined one is; and a requester asks a session at most
// MaxAsksPerUser times in AskWindow.
func TestJoinCooldownsAndRate(t *testing.T) {
	t.Parallel()
	l := newLiveEnv(t)
	r := &Refusal{}
	withdraw := func() {
		t.Helper()
		ctx, cancel := context.WithCancel(l.ctx)
		done := make(chan error, 1)
		go func() {
			_, err := l.gw.Join(ctx, JoinRequest{User: l.ada, SessionID: l.id, Write: true})
			done <- err
		}()
		l.waitAsks(1)
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("withdrawn: %v", err)
		}
	}
	withdraw()
	if _, err := l.gw.Join(l.ctx, JoinRequest{User: l.ada, SessionID: l.id, Write: true}); !errors.As(err, &r) ||
		r.Code != CodeJoinCooldown || r.Message != "you withdrew your last request; try again in 30s" {
		t.Errorf("after withdrawing: %v", err)
	}
	l.clock.Advance(JoinCooldown)
	timedOut := make(chan error, 1)
	go func() {
		_, err := l.gw.Join(l.ctx, JoinRequest{User: l.ada, SessionID: l.id, Write: true})
		timedOut <- err
	}()
	l.waitAsks(1)
	l.clock.Advance(JoinTimeout)
	if err := <-timedOut; !errors.As(err, &r) || r.Code != CodeJoinDeclined {
		t.Fatalf("timed out: %v", err)
	}
	if _, err := l.gw.Join(l.ctx, JoinRequest{User: l.ada, SessionID: l.id, Write: true}); !errors.As(err, &r) ||
		r.Message != "your last request timed out; try again in 30s" {
		t.Errorf("after timing out: %v", err)
	}
	// Two asked so far; two more, then the rate.
	for range MaxAsksPerUser - 2 {
		l.clock.Advance(JoinCooldown)
		withdraw()
	}
	l.clock.Advance(JoinCooldown)
	if _, err := l.gw.Join(l.ctx, JoinRequest{User: l.ada, SessionID: l.id, Write: true}); !errors.As(err, &r) ||
		r.Code != CodeJoinCooldown || !strings.HasPrefix(r.Message, "you asked to join this session 4 times in 10m0s; try again in ") {
		t.Errorf("past the rate: %v", err)
	}
	l.clock.Advance(AskWindow)
	withdraw()
}

// An SSH joiner's keys reach the session once they are told they
// joined, and Ctrl-] then q withdraws a waiting request. What the
// gateway does with keys typed while waiting is
// TestWaitingJoinerKeysDropped's: from here nothing says when the
// gateway read them.
func TestWaitingJoinerKeys(t *testing.T) {
	t.Parallel()
	l := newLiveEnv(t)
	j := l.joinSSH(l.adaKey, l.id, true)
	l.waitAsks(1)
	l.owner.send("\x1dy")
	j.expect("tidepool: watching vera's session on brave-otter (read-write)")
	j.send("after\r")
	l.owner.expect("after")
	j.send("\x1dq")
	j.status()

	boss := l.user("boss", auth.RoleAdmin)
	w := l.joinSSH(l.key(boss), l.id, true)
	l.waitAsks(1)
	w.send("\x1dq")
	w.expect("tidepool: you withdrew your request to join")
	if st := w.status(); st != 0 {
		t.Errorf("exit status %d", st)
	}
	l.owner.expect("tidepool: boss's request to join this session was withdrawn")
	l.waitAuditsHave("session.join_decline failure canceled boss")
}

// Keys the gateway read from a joiner before the join never reach the
// session, however late the relay gets to them: neither those it had
// taken and not looked at, nor those still on their way to it.
func TestWaitingJoinerKeysDropped(t *testing.T) {
	t.Parallel()
	l := newLiveEnv(t)
	pr, pw := io.Pipe()
	defer func() { _ = pw.Close() }()
	in := &joinInput{in: startInput(pr), withdraw: func() {}}
	defer in.in.close()
	write := func(s string) {
		t.Helper()
		if _, err := io.WriteString(pw, s); err != nil {
			t.Fatal(err)
		}
	}
	// Each chunk is taken from the input by hand, so it was read, and
	// has its place, before the join: the first is left as the relay's
	// unread rest, and the second goes to the relay after the join, as
	// one that waited to be handed over does.
	write("typed-while-waiting\r")
	first := <-in.in.data
	in.in.rest, in.in.restSeq = first.b, first.seq
	write("typed-just-before\r")
	second := <-in.in.data
	w := l.webWatch(l.vera, true)
	in.joined(w)
	done := make(chan struct{})
	go func() {
		defer close(done)
		in.relay(t.Context())
	}()
	in.in.data <- second
	write("after\r")
	l.owner.expect("after")
	if out := l.owner.out.String(); strings.Contains(out, "typed-") {
		t.Errorf("keys typed while waiting reached the session: %q", out)
	}
	// The joiner's input ending leaves.
	_ = pw.Close()
	<-done
	if why := ended(t, w); why != "" {
		t.Errorf("reason %q", why)
	}
}

// A joiner who leaves as their request is accepted leaves at once.
func TestJoinInputLeftBeforeJoined(t *testing.T) {
	t.Parallel()
	l := newLiveEnv(t)
	w := l.webWatch(l.vera, false)
	in := &joinInput{in: startInput(strings.NewReader("")), withdraw: func() {}}
	in.leave()
	in.joined(w)
	if why := ended(t, w); why != "" {
		t.Errorf("reason %q", why)
	}
}

// The session user's notices reach them in the order they were made.
func TestOwnerNoticesKeepTheirOrder(t *testing.T) {
	t.Parallel()
	l := newLiveEnv(t)
	ls := l.gw.lives.get(l.id)
	for _, m := range []string{"one", "two", "three", "four"} {
		ls.tell("notice " + m)
	}
	l.owner.expect("notice four")
	out := l.owner.out.String() + l.owner.err.String()
	one, two := strings.Index(out, "notice one"), strings.Index(out, "notice two")
	three, four := strings.Index(out, "notice three"), strings.Index(out, "notice four")
	if one > two || two > three || three > four {
		t.Errorf("out of order: %q", out)
	}
}

// An SSH joiner whose terminal isn't the session's size is told the
// session's size.
func TestJoinerToldTheSessionSize(t *testing.T) {
	t.Parallel()
	l := newLiveEnv(t)
	j := l.joinSSH(l.veraKey, l.id, false)
	j.expect("press Ctrl-] then q to leave")
	if err := l.owner.s.WindowChange(40, 120); err != nil {
		t.Fatal(err)
	}
	j.expect("tidepool: the session is 120x40")
	// Asked with a reply, so the gateway has it before the session's
	// size changes.
	if ok, err := j.s.SendRequest("window-change", true, ssh.Marshal(winchReq{Columns: 100, Rows: 30})); err != nil || !ok {
		t.Fatalf("window-change: %v %v", ok, err)
	}
	if err := l.owner.s.WindowChange(30, 100); err != nil {
		t.Fatal(err)
	}
	l.owner.send("same-size\r")
	j.expect("same-size")
	if strings.Contains(j.out.String()+j.err.String(), "the session is 100x30") {
		t.Errorf("told a size that is the joiner's: %q", j.out.String())
	}
	if strings.Contains(j.out.String(), "the session is 80x24") {
		t.Errorf("told a size at the start that is the joiner's")
	}
	j.send("\x1dq")
	j.status()
}

// The server's page is told when the session's live view changes: going
// live, joins and leaves, requests asked and answered, and the end; a
// silent watch tells it nothing.
func TestLiveChangesAreTold(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	var told []string
	l := newLiveEnv(t, func(c *envConfig) {
		c.liveChanged = func(id string) {
			mu.Lock()
			defer mu.Unlock()
			told = append(told, id)
		}
	})
	count := func() int {
		mu.Lock()
		defer mu.Unlock()
		return len(told)
	}
	mu.Lock()
	first := slices.Clone(told)
	mu.Unlock()
	if len(first) < 1 || first[0] != vmID {
		t.Fatalf("going live: %q", first)
	}
	before := count()
	l.webWatch(l.ada, false).Close()
	if count() != before {
		t.Errorf("a silent watch was told: %d", count()-before)
	}
	l.webWatch(l.vera, false).Close()
	if count() != before+2 {
		t.Errorf("a join and a leave: %d told", count()-before)
	}
	j := l.joinSSH(l.adaKey, l.id, true)
	l.waitAsks(1)
	l.owner.send("\x1dn")
	j.expect("declined")
	if count() != before+4 {
		t.Errorf("a request asked and answered: %d told", count()-before)
	}
	_ = l.owner.in.Close()
	waitEnd(l.owner)
	eventually(t, "the end told", func() bool { return count() == before+5 })
}

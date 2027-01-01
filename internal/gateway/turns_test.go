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
)

// input is what the sessions were seen to be sent.
func (f *fakeTap) input() string {
	var b strings.Builder
	for _, s := range f.seen() {
		if in, ok := strings.CutPrefix(s, "in "); ok {
			b.WriteString(in)
		}
	}
	return b.String()
}

// keptChannel is a server's side that keeps what it is sent.
type keptChannel struct {
	nopChannel
	bytes.Buffer
}

func (c *keptChannel) Read([]byte) (int, error)    { return 0, io.EOF }
func (c *keptChannel) Write(p []byte) (int, error) { return c.Buffer.Write(p) }

// The session's user and a joiner who type at once each reach the server
// whole and once, in the order in which they are recorded.
func TestBothTypeAtOnce(t *testing.T) {
	t.Parallel()
	const lines = 300
	l := newLiveEnv(t)
	w := l.webWatch(l.vera, true)
	line := func(who string, i int) string { return fmt.Sprintf("%s%04d%s\r", who, i, strings.Repeat(who, i%40)) }
	var want []string
	for i := range lines {
		want = append(want, line("o", i), line("j", i))
	}
	typed := make(chan error, 2)
	for who, to := range map[string]io.Writer{"o": l.owner.in, "j": w} {
		go func() {
			var err error
			for i := 0; i < lines && err == nil; i++ {
				_, err = io.WriteString(to, line(who, i))
			}
			typed <- err
		}()
	}
	for range 2 {
		if err := recv(t, "what is typed", typed); err != nil {
			t.Fatal(err)
		}
	}
	// The server echoes what it gets.
	size := len(strings.Join(want, ""))
	eventually(t, "the echo", func() bool { return len(l.owner.out.String()) >= size })
	got := l.owner.out.String()
	if in := l.tap.input(); in != got {
		t.Errorf("recorded %d bytes that aren't the %d the server got", len(in), len(got))
	}
	slices.Sort(want)
	if lines := slices.Sorted(strings.SplitAfterSeq(strings.TrimSuffix(got, "\r"), "\r")); len(lines) != len(want) {
		t.Errorf("the server got %d lines, want %d", len(lines), len(want))
	}
	for _, s := range want {
		if n := strings.Count(got, s); n != 1 {
			t.Errorf("the server got %q %d times", s, n)
		}
	}
}

// blockedLive is a live session whose server reads nothing until read is
// called, and whose window a writer has filled, so that it is blocked.
type blockedLive struct {
	*liveEnv
	tm *term
	tp *tapped
	// w is a joiner, who fills the window unless the user does, and other
	// one who has typed nothing.
	w, other *Watcher
	read     func()
	// got is what the server got, once its input ended.
	got chan string
	// filled is closed once what filled the window was written, or refused.
	filled chan struct{}
}

// full is what fills the window, and doesn't fit it.
var full = strings.Repeat("x", clientWindow+1)

func newBlockedLive(t *testing.T, byUser bool, mods ...func(*envConfig)) *blockedLive {
	t.Helper()
	b := &blockedLive{liveEnv: newLiveEnv(t, mods...), got: make(chan string, 1), filled: make(chan struct{})}
	reading := make(chan struct{})
	b.read = sync.OnceFunc(func() { close(reading) })
	t.Cleanup(b.read)
	b.sshd.mu.Lock()
	b.sshd.exec = func(_ string, ch ssh.Channel) uint32 {
		<-reading
		in, _ := io.ReadAll(ch)
		b.got <- string(in)
		return 7
	}
	b.sshd.mu.Unlock()
	b.tm = open(t, b.ownerConns, true)
	if err := b.tm.s.Start("later"); err != nil {
		t.Fatal(err)
	}
	go func() { b.tm.done <- b.tm.s.Wait() }()
	b.id = b.tap.sessionID(t, 2)
	eventually(t, "the session going live", func() bool { _, ok := b.gw.Live(b.id); return ok })
	b.tp = b.gw.lives.get(b.id).t
	b.w, b.other = b.webWatch(b.vera, true), b.webWatch(b.vera, true)
	var to io.Writer = b.w
	if byUser {
		to = b.tm.in
	}
	go func() {
		defer close(b.filled)
		_, _ = io.WriteString(to, full)
	}()
	// What doesn't fit the window is seen before it blocks.
	eventually(t, "the window to fill", func() bool { return len(b.tap.input()) == len(full) })
	return b
}

// lastInput is when the session's idle timer last saw input.
func (b *blockedLive) lastInput() time.Time {
	slot := b.tp.tap.(connTap).slot
	slot.mu.Lock()
	defer slot.mu.Unlock()
	return slot.last
}

// queue types s to to, and returns once it was let through to wait for its
// turn, which counts as input. The channel gets what the write returned.
func (b *blockedLive) queue(to io.Writer, s string) <-chan error {
	b.t.Helper()
	b.clock.Advance(time.Millisecond)
	now := b.clock.Now()
	wrote := make(chan error, 1)
	go func() {
		_, err := io.WriteString(to, s)
		wrote <- err
	}()
	eventually(b.t, "what is typed to wait", func() bool { return b.lastInput().Equal(now) })
	return wrote
}

// However long input blocks, what ends a joiner or the session goes on, and
// what waited for its turn then is neither sent nor recorded.
func TestBlockedInputHoldsUpNoEnd(t *testing.T) {
	t.Parallel()
	limit := &Refusal{Message: "time is up"}
	for name, c := range map[string]struct {
		end func(b *blockedLive)
		// status is the session's exit status, 0 when it goes on and -1 when
		// it ends with none.
		status int
		// reason is why the joiners left. One whose keys were refused as the
		// session ended may have left for that.
		reason string
	}{
		"the joiners leave":   {func(b *blockedLive) { b.w.Close(); b.other.Close() }, 0, ""},
		"the joiners cut off": {func(b *blockedLive) { b.gw.stopWatchers(b.vera.ID, "", leaveReasonAccess) }, 0, leaveReasonAccess},
		"a limit":             {func(b *blockedLive) { b.tp.end(limit) }, 1, leaveReasonEnded},
		"the gateway": {func(b *blockedLive) { b.gw.userConns(b.vera.ID, "")[0].closeBy(byGateway) }, -1,
			leaveReasonEnded},
		"the server":       {func(b *blockedLive) { b.sshd.closeAll() }, -1, leaveReasonEnded},
		"the user's close": {func(b *blockedLive) { _ = b.ownerConns.Close() }, -1, leaveReasonEnded},
	} {
		for _, byUser := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, the user blocked %v", name, byUser), func(t *testing.T) {
				t.Parallel()
				b := newBlockedLive(t, byUser)
				want := full
				if !byUser {
					_ = b.queue(b.tm.in, "user")
					want += "user"
				}
				late := b.queue(b.other, "late")
				c.end(b)
				for _, w := range []*Watcher{b.w, b.other} {
					if why := ended(t, w); why != c.reason && (c.status == 0 || why != leaveReasonInput) {
						t.Errorf("the joiner left for %q, want %q", why, c.reason)
					}
				}
				if c.status != 0 {
					err := recv(t, "the session's end", b.tm.done)
					if c.status < 0 {
						if missing := (*ssh.ExitMissingError)(nil); !errors.As(err, &missing) {
							t.Errorf("the session ended with %v, want no status", err)
						}
					} else if ee := (*ssh.ExitError)(nil); !errors.As(err, &ee) || ee.ExitStatus() != c.status {
						t.Errorf("the session ended with %v, want status %d", err, c.status)
					}
					// The first shell's recording may close too.
					eventually(t, "the blocked session's recording to close", func() bool { return b.tap.hasClosed(b.id) })
					want = full
				} else {
					b.read()
					recv(t, "the blocked input", b.filled)
					_ = b.tm.in.Close()
					if got := recv(t, "what the server got", b.got); got != want {
						t.Errorf("the server got %d bytes, want %d", len(got), len(want))
					}
				}
				if err := recv(t, "what was typed late", late); err == nil {
					t.Error("what was typed late was sent")
				}
				if in := b.tap.input(); in != want {
					t.Errorf("recorded %d bytes ending in %q, want %d", len(in), in[len(in)-8:], len(want))
				}
			})
		}
	}
}

// A joiner's keys that already wait for their turn when the user's input ends
// are neither sent nor recorded.
func TestWaitingKeysAtTheInputsEnd(t *testing.T) {
	t.Parallel()
	b := newBlockedLive(t, false)
	late := b.queue(b.other, "late")
	_ = b.tm.in.Close()
	eventually(t, "the input's end", b.tp.upEOF.Load)
	b.read()
	if err := recv(t, "what waited", late); !errors.Is(err, io.ErrClosedPipe) {
		t.Errorf("what waited: %v", err)
	}
	if got := recv(t, "what the server got", b.got); got != full {
		t.Errorf("the server got %d bytes, want %d", len(got), len(full))
	}
	if in := b.tap.input(); in != full {
		t.Errorf("recorded %d bytes, want %d", len(in), len(full))
	}
}

// wantOnlyFull has the server read, and fails unless full is all it got and
// all that was recorded.
func (b *blockedLive) wantOnlyFull() {
	b.t.Helper()
	b.read()
	_ = b.tm.in.Close()
	if got := recv(b.t, "what the server got", b.got); got != full {
		b.t.Errorf("the server got %d bytes, want %d", len(got), len(full))
	}
	if in := b.tap.input(); in != full {
		b.t.Errorf("recorded %d bytes, want %d", len(in), len(full))
	}
}

// What a joiner typed and waits for its turn is given up at once when they
// leave, lose their access or their page or connection ends, though the server
// still reads nothing: it is neither sent nor recorded.
func TestAWaitingJoinerWhoIsGone(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		end func(b *blockedLive, hangUp func())
		// reason is why the joiner left. One whose page or connection ended
		// is still there: that ends the watch, apart from this.
		reason string
		left   bool
	}{
		"left":      {func(b *blockedLive, _ func()) { b.other.Close() }, "", true},
		"no access": {func(b *blockedLive, _ func()) { b.gw.stopWatchers(b.vera.ID, "", leaveReasonAccess) }, leaveReasonAccess, true},
		"hung up":   {func(_ *blockedLive, hangUp func()) { hangUp() }, "", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := newBlockedLive(t, false)
			ctx, hangUp := context.WithCancel(t.Context())
			defer hangUp()
			late := b.queue(writerFunc(func(p []byte) error { return b.other.Send(ctx, p) }), "late")
			c.end(b, hangUp)
			if err := recv(t, "what waited to be given up", late); !errors.Is(err, io.ErrClosedPipe) {
				t.Errorf("what waited: %v", err)
			}
			if b.other.left() != c.left || b.other.Reason() != c.reason {
				t.Errorf("left %v for %q, want %v for %q", b.other.left(), b.other.Reason(), c.left, c.reason)
			}
			b.wantOnlyFull()
		})
	}
}

// writerFunc is an io.Writer of what sends.
type writerFunc func(p []byte) error

func (f writerFunc) Write(p []byte) (int, error) { return len(p), f(p) }

// atTurn is a joiner's context during whose look, once they have the turn,
// during runs: they weren't gone yet when they began to wait for it.
type atTurn struct {
	context.Context
	tp     *tapped
	during func()
}

func (c atTurn) Err() error {
	if len(c.tp.input.lock()) != 0 {
		c.during()
	}
	return c.Context.Err()
}

// A joiner who is gone while they get the turn has nothing recorded or sent,
// and gives the turn back. One who is gone only once what they typed is being
// recorded has it sent, as it is in the recording.
func TestAJoinerIsGoneAsTheirTurnComes(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		gone func(tp *tapped, w *Watcher) context.Context
		sent string
	}{
		"hung up": {func(tp *tapped, _ *Watcher) context.Context {
			ctx, hangUp := context.WithCancel(t.Context())
			return atTurn{ctx, tp, hangUp}
		}, ""},
		"left": {func(tp *tapped, w *Watcher) context.Context {
			return atTurn{t.Context(), tp, func() { w.stop("") }}
		}, ""},
		"no access": {func(tp *tapped, w *Watcher) context.Context {
			return atTurn{t.Context(), tp, func() { w.stop(leaveReasonAccess) }}
		}, ""},
		"the user's input ended": {func(tp *tapped, _ *Watcher) context.Context {
			return atTurn{t.Context(), tp, func() { tp.upEOF.Store(true) }}
		}, ""},
		"hung up while it is recorded": {func(tp *tapped, _ *Watcher) context.Context {
			ctx, hangUp := context.WithCancel(t.Context())
			tp.tap = heldTap{during: hangUp}
			return ctx
		}, "keys"},
		"left while it is recorded": {func(tp *tapped, w *Watcher) context.Context {
			tp.tap = heldTap{during: func() { w.stop("") }}
			return t.Context()
		}, "keys"},
	} {
		t.Run(name, func(t *testing.T) {
			up := &keptChannel{}
			tp := &tapped{up: up, tap: heldTap{during: func() { t.Error("it is recorded") }}}
			w := &Watcher{ls: &liveSession{t: tp}, req: JoinRequest{Write: true}, gone: make(chan struct{}), wake: make(chan struct{}, 1)}
			if err := w.Send(c.gone(tp, w), []byte("keys")); (err == nil) != (c.sent != "") {
				t.Errorf("Send: %v", err)
			}
			if got := up.String(); got != c.sent {
				t.Errorf("sent %q, want %q", got, c.sent)
			}
			if len(tp.input.lock()) != 0 {
				t.Error("the turn isn't given back")
			}
		})
	}
}

// What a joiner through the gateway typed is given up as their connection
// ends, also while the server reads nothing.
func TestAWaitingSSHJoinerHangsUp(t *testing.T) {
	t.Parallel()
	b := newBlockedLive(t, false)
	pr, pw := io.Pipe()
	defer func() { _ = pw.Close() }()
	in := &joinInput{in: startInput(pr), withdraw: func() {}}
	defer in.in.close()
	in.joined(b.other)
	ctx, hangUp := context.WithCancel(t.Context())
	defer hangUp()
	done := make(chan struct{})
	typed := b.lastInput()
	b.clock.Advance(time.Millisecond)
	go func() { defer close(done); in.relay(ctx) }()
	if _, err := io.WriteString(pw, "late"); err != nil {
		t.Fatal(err)
	}
	eventually(t, "what is typed to wait", func() bool { return b.lastInput().After(typed) })
	hangUp()
	recv(t, "the joiner's input to end", done)
	if why := ended(t, b.other); why != "" {
		t.Errorf("the joiner left for %q", why)
	}
	b.wantOnlyFull()
}

// While a joiner's input is blocked, the user can still answer a request to
// join, which isn't input. Their input is over at once when it ends, so
// another joiner is refused, and the server is told after what was blocked.
func TestTheUserWhileAJoinerIsBlocked(t *testing.T) {
	t.Parallel()
	b := newBlockedLive(t, false)
	joined := make(chan error, 1)
	go func() {
		_, err := b.gw.Join(b.ctx, JoinRequest{User: b.ada, SessionID: b.id, Write: true})
		joined <- err
	}()
	b.waitAsks(1)
	last := b.lastInput()
	b.clock.Advance(time.Millisecond)
	b.tm.send("\x1dy")
	if err := recv(t, "the join", joined); err != nil {
		t.Errorf("the join: %v", err)
	}
	if got := b.lastInput(); !got.Equal(last) {
		t.Errorf("the answer counted as input at %v, after %v", got, last)
	}
	_ = b.tm.in.Close()
	eventually(t, "the input's end", b.tp.upEOF.Load)
	late := make(chan error, 1)
	go func() {
		_, err := b.other.Write([]byte("late"))
		late <- err
	}()
	if err := recv(t, "what was typed after the end", late); !errors.Is(err, io.ErrClosedPipe) {
		t.Errorf("after the end: %v", err)
	}
	if why := ended(t, b.other); why != leaveReasonInput {
		t.Errorf("the joiner left for %q", why)
	}
	b.read()
	recv(t, "the blocked input", b.filled)
	if got := recv(t, "what the server got", b.got); got != full {
		t.Errorf("the server got %d bytes, want %d", len(got), len(full))
	}
	if status := b.tm.status(); status != 7 {
		t.Errorf("status %d, want 7", status)
	}
}

// What the user types counts for the idle timer when they type it, also
// while it waits for a joiner's blocked input.
func TestWaitingInputIsNotIdle(t *testing.T) {
	t.Parallel()
	b := newBlockedLive(t, false, func(c *envConfig) {
		c.policy = func(context.Context, Target) (SessionPolicy, error) {
			return SessionPolicy{MaxPerUser: 5, IdleDisconnect: 10 * time.Minute}, nil
		}
	})
	b.clock.Advance(6 * time.Minute)
	_ = b.queue(b.tm.in, "still here")
	typed := b.lastInput()
	b.clock.Advance(4 * time.Minute)
	// The timer that fired waits for the rest of the time.
	b.waitTimers(typed.Add(10 * time.Minute).Sub(b.clock.Now()))
	b.clock.Advance(typed.Add(10 * time.Minute).Sub(b.clock.Now()))
	if status := b.tm.status(); status != 1 || !strings.Contains(b.tm.err.String(), "had no input for 10m") {
		t.Errorf("status %d, stderr %q", status, b.tm.err.String())
	}
	if in := b.tap.input(); in != full {
		t.Errorf("recorded %d bytes, want %d", len(in), len(full))
	}
}

// Nothing is sent once the session is ending, before the server's side is
// closed.
func TestNoInputOnceTheSessionEnds(t *testing.T) {
	t.Parallel()
	up := &keptChannel{}
	tp := &tapped{tap: noTap{}, up: up}
	if n, err := (userInput{tp}).Write([]byte("before")); n != 6 || err != nil {
		t.Errorf("before: %d %v", n, err)
	}
	tp.byTap.Store(true)
	if n, err := (userInput{tp}).Write([]byte("after")); n != 0 || !errors.Is(err, io.ErrClosedPipe) {
		t.Errorf("after: %d %v", n, err)
	}
	if got := up.String(); got != "before" {
		t.Errorf("sent %q", got)
	}
}

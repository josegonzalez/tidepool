package gateway

import (
	"context"
	"io"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/clock"
)

// The longest session counts from when its slot opened, so time spent
// before the session started, in the menu or waiting for the server,
// counts too.
func TestMaxDurationCountsFromOpen(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	vera := e.user("vera", auth.RoleDeveloper)
	e.gw.o.Policy = func(context.Context, Target) (SessionPolicy, error) {
		return SessionPolicy{MaxPerUser: 5, MaxDuration: time.Hour, Warnings: []time.Duration{30 * time.Minute, 15 * time.Minute}}, nil
	}
	var mu sync.Mutex
	var warned []string
	ended := make(chan *Refusal, 2)
	warn := func(msg string) {
		mu.Lock()
		defer mu.Unlock()
		warned = append(warned, msg)
	}
	l, err := e.gw.OpenSession(e.ctx, vera, Target{}, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	e.clock.Advance(40 * time.Minute)
	before := e.clock.Waiters()
	l.Start(warn, func(r *Refusal) { ended <- r })
	// The 30m warning is past: the 15m one and the end are left.
	if n := e.clock.Waiters() - before; n != 2 {
		t.Errorf("%d timers", n)
	}
	e.clock.Advance(5 * time.Minute)
	e.clock.Advance(15 * time.Minute)
	if r := <-ended; r.Code != EndMaxDuration {
		t.Errorf("ended %+v", r)
	}
	mu.Lock()
	if len(warned) != 1 || !strings.Contains(warned[0], "ends in 15m") {
		t.Errorf("warned %q", warned)
	}
	mu.Unlock()

	// A slot past its longest time when it starts ends at once.
	l2, err := e.gw.OpenSession(e.ctx, vera, Target{}, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	defer l2.Close()
	e.clock.Advance(2 * time.Hour)
	l2.Start(warn, func(r *Refusal) { ended <- r })
	e.clock.Advance(0)
	if r := <-ended; r.Code != EndMaxDuration {
		t.Errorf("ended %+v", r)
	}
}

// A session whose terminal the server refused is never idle.
func TestIdleNeedsAGrantedTerminal(t *testing.T) {
	t.Parallel()
	e, _, c := policyEnv(t, SessionPolicy{MaxPerUser: 5, IdleDisconnect: 10 * time.Minute})
	e.settle(c)
	e.sshd.mu.Lock()
	e.sshd.rejectPTY = true
	e.sshd.mu.Unlock()
	tm := open(t, c, false)
	if err := tm.s.RequestPty("xterm", 24, 80, ssh.TerminalModes{}); err == nil {
		t.Fatal("the terminal was granted")
	}
	if err := tm.s.Shell(); err != nil {
		t.Fatal(err)
	}
	go func() { tm.done <- tm.s.Wait() }()
	tm.send("x")
	tm.expect("x")
	e.clock.Advance(11 * time.Minute)
	tm.send("y")
	tm.expect("xy")
	_ = tm.in.Close()
	if status := tm.status(); status != 0 {
		t.Errorf("status %d, stderr %q", status, tm.err.String())
	}
}

// A session's limit ends it even while the server never answers a
// request the user is waiting on.
func TestLimitEndsASessionTheServerHangs(t *testing.T) {
	t.Parallel()
	tap := newFakeTap()
	e, _, c := policyEnv(t, SessionPolicy{MaxPerUser: 5, MaxDuration: time.Hour}, func(c *envConfig) { c.tap = tap })
	e.settle(c)
	_ = tap.waitClosed(t)
	sh := shell(t, c)
	e.waitTimers(time.Hour)
	answered := make(chan struct{})
	go func() {
		_, _ = sh.s.SendRequest("break", true, ssh.Marshal(struct{ Length uint32 }{0}))
		close(answered)
	}()
	eventually(t, "the break to reach the server", func() bool {
		_, requests, _ := e.sshd.recorded()
		return slices.Contains(requests, "break")
	})
	e.clock.Advance(time.Hour)
	if status := sh.status(); status != 1 || !strings.Contains(sh.err.String()+sh.out.String(), "this session reached 1h") {
		t.Errorf("status %d, output %q %q", status, sh.out.String(), sh.err.String())
	}
	if r := tap.waitClosed(t); r != EndMaxDuration {
		t.Errorf("closed %q", r)
	}
	// The request waiting on the server is answered rather than left
	// hanging.
	<-answered
}

// nopChannel is a channel that takes everything and answers nothing.
type nopChannel struct {
	mu     sync.Mutex
	stderr strings.Builder
	closed atomic.Int32
}

func (c *nopChannel) Read([]byte) (int, error)                       { return 0, io.EOF }
func (c *nopChannel) Write(p []byte) (int, error)                    { return len(p), nil }
func (c *nopChannel) Close() error                                   { c.closed.Add(1); return nil }
func (c *nopChannel) CloseWrite() error                              { return nil }
func (c *nopChannel) Stderr() io.ReadWriter                          { return nopStderr{c} }
func (c *nopChannel) SendRequest(string, bool, []byte) (bool, error) { return false, nil }

type nopStderr struct{ c *nopChannel }

func (s nopStderr) Read([]byte) (int, error) { return 0, io.EOF }
func (s nopStderr) Write(p []byte) (int, error) {
	s.c.mu.Lock()
	defer s.c.mu.Unlock()
	return s.c.stderr.Write(p)
}

// A limit that can't have the turn ends the session after limitEndWait
// anyway, and the turn is let go of when it comes.
func TestEndLimitWaitsABoundedTime(t *testing.T) {
	t.Parallel()
	clk := clock.NewFake(time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC))
	down, up := &nopChannel{}, &nopChannel{}
	tp := &tapped{tap: noTap{}, down: down, up: up, clk: clk}
	tp.turn.Lock()
	done := make(chan struct{})
	go func() {
		tp.end(&Refusal{Message: "time is up"})
		close(done)
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := clk.BlockUntil(ctx, 1); err != nil {
		t.Fatal(err)
	}
	// The message is written apart from the timer.
	eventually(t, "the message", func() bool {
		down.mu.Lock()
		defer down.mu.Unlock()
		return down.stderr.Len() > 0
	})
	clk.Advance(limitEndWait)
	<-done
	down.mu.Lock()
	if got := down.stderr.String(); got != "tidepool: time is up\r\n" {
		t.Errorf("stderr %q", got)
	}
	down.mu.Unlock()
	eventually(t, "both sides to be closed", func() bool { return down.closed.Load() > 0 && up.closed.Load() > 0 })
	if !tp.byTap.Load() {
		t.Error("the watch didn't end the session")
	}
	// The turn, given up, is taken by the end and let go of again.
	tp.turn.Unlock()
	eventually(t, "the turn to be let go of", func() bool {
		if !tp.turn.TryLock() {
			return false
		}
		defer tp.turn.Unlock()
		return true
	})
}

// chattyChannel is a server's channel that writes a lot on its stderr and
// then ends.
type chattyChannel struct {
	nopChannel
	left atomic.Int32
}

func (c *chattyChannel) Stderr() io.ReadWriter { return chattyStderr{c} }

type chattyStderr struct{ c *chattyChannel }

func (s chattyStderr) Read(p []byte) (int, error) {
	if s.c.left.Add(-1) < 0 {
		return 0, io.EOF
	}
	return copy(p, "x"), nil
}
func (s chattyStderr) Write(p []byte) (int, error) { return len(p), nil }

// oneWriter is a user's channel that notes two writes to its stderr at once.
type oneWriter struct {
	nopChannel
	writing  atomic.Bool
	together atomic.Bool
}

func (c *oneWriter) Stderr() io.ReadWriter { return oneStderr{c} }

type oneStderr struct{ c *oneWriter }

func (s oneStderr) Read([]byte) (int, error) { return 0, io.EOF }
func (s oneStderr) Write(p []byte) (int, error) {
	if !s.c.writing.CompareAndSwap(false, true) {
		s.c.together.Store(true)
	}
	time.Sleep(10 * time.Microsecond)
	s.c.writing.Store(false)
	return nopStderr{&s.c.nopChannel}.Write(p)
}

// The gateway's own lines and the server's stderr don't go to the user at the
// same moment: golang.org/x/crypto/ssh has one packet buffer for both.
func TestStderrTakesOneWriteAtATime(t *testing.T) {
	t.Parallel()
	up, down := &chattyChannel{}, &oneWriter{}
	up.left.Store(200)
	var notes []string
	for range 200 {
		notes = append(notes, "a note")
	}
	reqs := make(chan *ssh.Request)
	close(reqs)
	bridge(up, reqs, down, reqs, noTap{}, clock.Real{}, true, nil, notes...)
	if down.together.Load() {
		t.Error("two writes at once")
	}
	down.mu.Lock()
	defer down.mu.Unlock()
	if n := strings.Count(down.stderr.String(), "x"); n != 200 {
		t.Errorf("%d of the server's 200 writes arrived", n)
	}
}

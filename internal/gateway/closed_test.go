package gateway

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/pki"
)

// slowServer is a server's channel whose output the test writes, that notes
// each request, answers a break only once answer is called, and never answers
// its close.
type slowServer struct {
	nopChannel
	out    *io.PipeReader
	asked  chan string
	answer func()
	wait   chan struct{}
}

func newSlowServer(t *testing.T) (*slowServer, *io.PipeWriter) {
	out, w := io.Pipe()
	s := &slowServer{out: out, asked: make(chan string, 8), wait: make(chan struct{})}
	s.answer = sync.OnceFunc(func() { close(s.wait) })
	t.Cleanup(func() { s.answer(); _ = out.Close(); _ = w.Close() })
	return s, w
}

func (s *slowServer) Read(p []byte) (int, error) { return s.out.Read(p) }
func (s *slowServer) SendRequest(typ string, _ bool, _ []byte) (bool, error) {
	s.asked <- typ
	if typ == "break" {
		<-s.wait
	}
	return false, nil
}

// closedSession is a session on a slowServer whose user closes it.
type closedSession struct {
	t          *testing.T
	tap        *fakeTap
	clk        *clock.Fake
	up         *slowServer
	out        *io.PipeWriter
	fromServer chan *ssh.Request
	fromUser   chan *ssh.Request
	done       chan struct{}
}

func newClosedSession(t *testing.T, tap *fakeTap) *closedSession {
	t.Helper()
	s := newClosedSessionOn(t, tap.Open(t.Context(), TapInfo{}), true)
	s.tap = tap
	return s
}

func newClosedSessionOn(t *testing.T, tap SessionTap, started bool) *closedSession {
	t.Helper()
	return newClosedSessionLive(t, tap, started, nil)
}

func newClosedSessionLive(t *testing.T, tap SessionTap, started bool, live *liveStart) *closedSession {
	t.Helper()
	s := &closedSession{t: t, clk: clock.NewFake(time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)),
		fromServer: make(chan *ssh.Request), fromUser: make(chan *ssh.Request), done: make(chan struct{})}
	s.up, s.out = newSlowServer(t)
	go func() {
		defer close(s.done)
		bridge(s.up, s.fromServer, endedChannel{left: true}, s.fromUser, tap, s.clk, started, live)
	}()
	return s
}

// try runs f, which may block when the code is wrong, and fails then.
func (s *closedSession) try(what string, f func()) {
	s.t.Helper()
	did := make(chan struct{})
	go func() { defer close(did); f() }()
	select {
	case <-did:
	case <-time.After(10 * time.Second):
		s.t.Fatalf("timed out waiting for %s", what)
	}
}

// print has the server print what, and returns once the gateway took it.
func (s *closedSession) print(what string) {
	s.t.Helper()
	s.try("the output to be read", func() { _, _ = io.WriteString(s.out, what) })
}

// due waits until a timer is due in d.
func (s *closedSession) due(d time.Duration) {
	s.t.Helper()
	ctx, cancel := context.WithTimeout(s.t.Context(), 10*time.Second)
	defer cancel()
	if err := s.clk.BlockUntilDue(ctx, d); err != nil {
		s.t.Fatalf("waiting for a timer due in %v: %v", d, err)
	}
}

// A session whose user closed it ends limitEndWait later when the server
// doesn't answer the close, whether or not it still owes an answer. What it
// sends until then is seen, and nothing after, in either direction.
func TestAClosedSessionEndsWithoutTheServer(t *testing.T) {
	t.Parallel()
	for name, owes := range map[string]bool{"no answer to the close": false, "none to a request either": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newClosedSession(t, newFakeTap())
			if owes {
				s.try("the break to be read", func() { s.fromUser <- &ssh.Request{Type: "break"} })
				recv(t, "the break", s.up.asked)
				s.try("the signal to be read", func() { s.fromUser <- &ssh.Request{Type: "signal"} })
			}
			close(s.fromUser)
			s.due(limitEndWait)
			for _, p := range []string{"one", "two", "three"} {
				s.print(p)
			}
			eventually(t, "the output to be seen", func() bool { return slices.Contains(s.tap.seen(), "out three") })
			s.clk.Advance(limitEndWait - time.Nanosecond)
			select {
			case r := <-s.tap.closed:
				t.Fatalf("closed %q before its time", r)
			default:
			}
			s.clk.Advance(time.Nanosecond)
			if r := recv(t, "the session's end", s.tap.closed); r != EndClient {
				t.Errorf("closed %q, want %q", r, EndClient)
			}
			eventually(t, "the close to reach the server", func() bool { return s.up.closed.Load() > 0 })
			select {
			case <-s.done:
				t.Error("the channel is given back though the server holds it")
			default:
			}
			// What comes late: output, how the command ended, and the answer
			// that lets the signal go on.
			s.print("late")
			s.try("the exit status to be read", func() { s.fromServer <- &ssh.Request{Type: "exit-status"} })
			s.up.answer()
			_ = s.out.Close()
			close(s.fromServer)
			recv(t, "the channel's end", s.done)
			want := []string{"out one", "out two", "out three"}
			if owes {
				want = append([]string{"user break"}, want...)
			}
			if got := s.tap.seen(); !slices.Equal(got, want) {
				t.Errorf("seen %q, want %q", got, want)
			}
			select {
			case typ := <-s.up.asked:
				t.Errorf("the server got %q after the end", typ)
			default:
			}
		})
	}
}

// A request that the watch still looks at when the session ends isn't sent.
func TestARequestHeldPastTheEndIsNotSent(t *testing.T) {
	t.Parallel()
	tap := newFakeTap()
	release := tap.holdSignals(t)
	s := newClosedSession(t, tap)
	s.try("the signal to be read", func() { s.fromUser <- &ssh.Request{Type: "signal"} })
	eventually(t, "the watch to get the signal", func() bool { return slices.Contains(tap.seen(), "user signal") })
	close(s.fromUser)
	s.due(limitEndWait)
	s.clk.Advance(limitEndWait)
	recv(t, "the session's end", tap.closed)
	release()
	_ = s.out.Close()
	close(s.fromServer)
	recv(t, "the channel's end", s.done)
	// The user's requests end apart from the channel: the close follows them.
	eventually(t, "the last close", func() bool { return s.up.closed.Load() > 1 })
	select {
	case typ := <-s.up.asked:
		t.Errorf("the server got %q after the end", typ)
	default:
	}
}

// Nothing of a session that is over goes live or is sent.
func TestNothingStartsOnceTheSessionIsOver(t *testing.T) {
	t.Parallel()
	l := newLiveEnv(t)
	tap := l.gw.lives.get(l.id).t.tap.(connTap)
	up, seen := &keptChannel{}, len(l.tap.seen())
	tp := &tapped{tap: tap, up: up}
	tp.over.Store(true)
	tp.goLive(80, 24)
	if tp.live.Load() != nil || l.gw.lives.get(l.id).t == tp {
		t.Error("it went live")
	}
	if n, err := (userInput{tp}).Write([]byte("late")); n != 0 || !errors.Is(err, io.ErrClosedPipe) {
		t.Errorf("input: %d %v", n, err)
	}
	if got := up.String(); got != "" || len(l.tap.seen()) != seen {
		t.Errorf("sent %q, seen %q", got, l.tap.seen()[seen:])
	}
}

// A user who leaves a command that runs on gets their session back, though the
// server doesn't answer the close, and their connection goes on.
func TestAClosedSessionStopsCounting(t *testing.T) {
	t.Parallel()
	tap := newFakeTap()
	e, vera, c := policyEnv(t, SessionPolicy{MaxPerUser: 2}, func(c *envConfig) { c.tap = tap })
	started, until := make(chan struct{}), make(chan struct{})
	e.sshd.mu.Lock()
	e.sshd.exec = func(string, ssh.Channel) uint32 { close(started); <-until; return 0 }
	e.sshd.mu.Unlock()
	t.Cleanup(func() { close(until) })
	// within fails a step that waits for the gateway for too long, and frees it.
	within := func(what string, f func() error) {
		t.Helper()
		did := make(chan error, 1)
		go func() { did <- f() }()
		select {
		case err := <-did:
			if err != nil {
				t.Fatalf("%s: %v", what, err)
			}
		case <-time.After(waitLimit):
			_ = c.Close()
			t.Fatalf("timed out waiting for %s", what)
		}
	}
	within("the command", func() error {
		ch, reqs, err := c.OpenChannel("session", nil)
		if err != nil {
			return err
		}
		go ssh.DiscardRequests(reqs)
		if _, err := ch.SendRequest("exec", true, ssh.Marshal(struct{ Command string }{"run"})); err != nil {
			return err
		}
		// The server reads no requests while the command runs. Once more than
		// the 16 that the library keeps wait, it doesn't see the close, which
		// the library would answer at once.
		for range 32 {
			if _, err := ch.SendRequest("signal", false, nil); err != nil {
				return err
			}
		}
		return ch.Close()
	})
	recv(t, "the command to start", started)
	e.waitTimers(limitEndWait)
	if n := e.gw.Sessions(vera.ID); n != 1 {
		t.Errorf("%d sessions before the limit, want 1", n)
	}
	e.clock.Advance(limitEndWait)
	if r := recv(t, "the session's end", tap.closed); r != EndClient {
		t.Errorf("closed %q, want %q", r, EndClient)
	}
	eventually(t, "the session to be given back", func() bool { return e.gw.Sessions(vera.ID) == 0 })
	if n := e.gw.Conns(); n != 1 {
		t.Errorf("%d connections, want 1", n)
	}
}

// Requests wait in order while nobody takes them, those of a window that is
// dragged for half a minute too. At maxWaiting no more are read until one is
// taken.
func TestRequestsWait(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		in := make(chan *ssh.Request)
		r := readRequests(in)
		// A bubble ends once nothing in it waits any more.
		defer func() {
			for range r.next {
			}
		}()
		request := func(i int) *ssh.Request {
			return &ssh.Request{Type: "window-change", Payload: binary.BigEndian.AppendUint64(make([]byte, 8, winchBytes), uint64(i))}
		}
		one := cost(request(0))
		fits := (maxWaiting + one - 1) / one
		if fits < 30*60 {
			t.Errorf("%d sizes fit", fits)
		}
		var read atomic.Int32
		go func() {
			defer close(in)
			for i := range fits + 2 {
				in <- request(i)
				read.Add(1)
			}
		}()
		synctest.Wait()
		if got := int(read.Load()); got != fits {
			t.Errorf("%d are read while none is taken, want %d", got, fits)
		}
		for i := range fits + 2 {
			if req := <-r.next; req == nil || binary.BigEndian.Uint64(req.Payload[8:]) != uint64(i) {
				t.Fatalf("request %d is %v", i, req)
			}
			synctest.Wait()
			if got, want := int(read.Load()), min(fits+1+i, fits+2); got != want {
				t.Fatalf("%d are read after %d were taken, want %d", got, i+1, want)
			}
		}
		<-r.gone
		if req := <-r.next; req != nil {
			t.Errorf("there is more: %v", req)
		}
	})
}

// The end of the input doesn't have more requests read than may wait, and is
// passed on after those that came before it.
func TestRequestsWaitAtTheInputsEnd(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		const first = 16
		in := make(chan *ssh.Request, first)
		send := func(typ string) {
			for len(in) < cap(in) {
				in <- &ssh.Request{Type: typ, Payload: make([]byte, 128<<10)}
			}
		}
		send("before")
		r := readRequests(in)
		synctest.Wait()
		left := len(in)
		close(r.over)
		synctest.Wait()
		if got := left - len(in); got != 0 {
			t.Errorf("%d more are read at the end of the input", got)
		}
		send("after")
		close(in)
		n, atEnd := 0, -1
		for req := range r.next {
			switch {
			case req == nil:
				atEnd = n
			case (req.Type == "before") != (n < first):
				t.Errorf("request %d came %s the end", n, req.Type)
				n++
			default:
				n++
			}
		}
		if want := first + first - left; atEnd != first || n != want {
			t.Errorf("the end came after %d of %d requests, want after %d of %d", atEnd, n, first, want)
		}
	})
}

// How the command ended is seen though its output stays open past the
// session's end, as a child of the command's can hold it, and only once.
func TestAnExitBeforeTheEndIsSeen(t *testing.T) {
	t.Parallel()
	for _, typ := range []string{"exit-status", "exit-signal"} {
		t.Run(typ, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				s := newClosedSession(t, newFakeTap())
				close(s.fromUser)
				s.due(limitEndWait)
				s.try("how the command ended to be read", func() { s.fromServer <- &ssh.Request{Type: typ} })
				// It waits for the output, and isn't taken for the session's end.
				synctest.Wait()
				s.print("still open")
				eventually(t, "the output to be seen", func() bool { return slices.Contains(s.tap.seen(), "out still open") })
				s.clk.Advance(limitEndWait)
				recv(t, "the session's end", s.tap.closed)
				_ = s.out.Close()
				close(s.fromServer)
				recv(t, "the channel's end", s.done)
				if got, want := s.tap.seen(), []string{"out still open", "server " + typ}; !slices.Equal(got, want) {
					t.Errorf("seen %q, want %q", got, want)
				}
			})
		})
	}
}

// slowExit is a watch that is slow to record how the command ended.
type slowExit struct {
	SessionTap
	release chan struct{}
}

func (s slowExit) Request(fromUser bool, typ string, payload []byte) error {
	err := s.SessionTap.Request(fromUser, typ, payload)
	if isExit(typ) {
		<-s.release
	}
	return err
}

// A session stops counting, and its output being seen, though how its command
// ended is still being recorded, which comes once and before the session's end.
func TestTheEndDoesNotWaitForASlowExit(t *testing.T) {
	t.Parallel()
	for name, before := range map[string]bool{"recorded by the end": false, "before the end": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			srv := &Server{clock: clock.NewFake(time.Time{}), userSessions: map[string]int{"vera": 1}}
			tap := newFakeTap()
			slow := slowExit{SessionTap: tap.Open(t.Context(), TapInfo{}), release: make(chan struct{})}
			let := sync.OnceFunc(func() { close(slow.release) })
			t.Cleanup(let)
			tp := &tapped{exit: &ssh.Request{Type: "exit-status"}, tap: connTap{SessionTap: slow, ss: &session{srv: srv, c: &conn{}},
				slot: &SessionSlot{s: srv, userID: "vera", started: true}}}
			tp.userGone.Store(true)
			saw := func() bool { return slices.Contains(tap.seen(), "server exit-status") }
			if before {
				go tp.sawExit()
				eventually(t, "the exit status to be seen", saw)
			}
			go tp.close()
			eventually(t, "the session to stop counting", func() bool { return srv.Sessions("vera") == 0 })
			eventually(t, "the exit status to be seen", saw)
			if _, err := (tapWriter{tp, io.Discard, tp.tap.Output}).Write([]byte("late")); !errors.Is(err, io.EOF) {
				t.Errorf("output past the end: %v", err)
			}
			select {
			case <-tap.closed:
				t.Error("the end is recorded before the exit status")
			default:
			}
			// What closes the connection now didn't end the session.
			tp.tap.(connTap).ss.c.cutOff()
			let()
			if r := recv(t, "the session's end", tap.closed); r != EndClient {
				t.Errorf("closed %q, want %q", r, EndClient)
			}
			if tp.sawExit() {
				t.Error("the exit status is taken twice")
			}
			if got, want := tap.seen(), []string{"server exit-status"}; !slices.Equal(got, want) {
				t.Errorf("seen %q, want %q", got, want)
			}
		})
	}
}

// All about the end is decided when it comes, though the watchers are slow to
// leave: the session stops counting, and what happens until its recording is
// closed doesn't change how it ended.
func TestTheEndIsDecidedBeforeTheWatchersLeave(t *testing.T) {
	t.Parallel()
	for name, before := range map[string]bool{"exit before the end": true, "exit after it": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				srv := &Server{clock: clock.NewFake(time.Time{}), userSessions: map[string]int{"vera": 1}}
				release := make(chan struct{})
				let := sync.OnceFunc(func() { close(release) })
				t.Cleanup(let)
				srv.o.LiveChanged = func(string) {
					if srv.lives.get("live") == nil {
						<-release
					}
				}
				ss := &session{srv: srv, c: &conn{}}
				ss.target.Agent.Kind = pki.KindVM
				tap := newFakeTap()
				s := newClosedSessionLive(t, connTap{SessionTap: &fakeSessionTap{f: tap, id: "live"}, ss: ss,
					slot: &SessionSlot{s: srv, userID: "vera", started: true}}, true, &liveStart{cols: 80, rows: 24})
				synctest.Wait()
				ls := srv.lives.get("live")
				if ls == nil {
					t.Fatal("the session isn't live")
				}
				exit := func() {
					s.try("the exit status to be read", func() { s.fromServer <- &ssh.Request{Type: "exit-status"} })
					synctest.Wait()
				}
				if before {
					exit()
				}
				close(s.fromUser)
				s.due(limitEndWait)
				s.clk.Advance(limitEndWait)
				synctest.Wait()
				if n := srv.Sessions("vera"); n != 0 {
					t.Errorf("%d sessions count past the limit", n)
				}
				if !before {
					exit()
				}
				// The gateway cuts the connection off, which drops output, and
				// the watch fails.
				ss.c.cutOff()
				s.print("late")
				ls.t.byTap.Store(true)
				synctest.Wait()
				let()
				if r := recv(t, "the session's end", tap.closed); r != EndClient {
					t.Errorf("closed %q, want %q", r, EndClient)
				}
				_ = s.out.Close()
				close(s.fromServer)
				recv(t, "the channel's end", s.done)
				var want []string
				if before {
					want = []string{"server exit-status"}
				}
				if got := tap.seen(); !slices.Equal(got, want) {
					t.Errorf("seen %q, want %q", got, want)
				}
			})
		})
	}
}

// How the command ended is seen once when the session ends with it.
func TestAnExitIsSeenOnce(t *testing.T) {
	t.Parallel()
	s := newClosedSession(t, newFakeTap())
	s.print("out")
	_ = s.out.Close()
	s.try("the exit status to be read", func() { s.fromServer <- &ssh.Request{Type: "exit-status"} })
	close(s.fromServer)
	recv(t, "the session's end", s.tap.closed)
	close(s.fromUser)
	recv(t, "the channel's end", s.done)
	if got, want := s.tap.seen(), []string{"out out", "server exit-status"}; !slices.Equal(got, want) {
		t.Errorf("seen %q, want %q", got, want)
	}
}

// heldTap is a watch during whose look at the user's input or request during
// runs, as one that is slow to record it.
type heldTap struct {
	noTap
	during func()
}

func (h heldTap) Input([]byte) error                 { h.during(); return nil }
func (h heldTap) Request(bool, string, []byte) error { h.during(); return nil }
func (h heldTap) Policy() string                     { return "off" }

// Input that is still recorded when the session ends isn't sent.
func TestInputHeldPastTheEndIsNotSent(t *testing.T) {
	t.Parallel()
	up := &keptChannel{}
	tp := &tapped{up: up}
	tp.tap = heldTap{during: tp.close}
	if err := tp.send([]byte("late"), func() bool { return false }); !errors.Is(err, io.ErrClosedPipe) {
		t.Errorf("input: %v", err)
	}
	if got := up.String(); got != "" {
		t.Errorf("the server got %q", got)
	}
}

// heldPastTheEnd is a session on a registered host's connection whose only
// request the watch still looked at when the session ended.
func heldPastTheEnd(t *testing.T, typ string) *session {
	t.Helper()
	ss := &session{srv: &Server{}, c: &conn{fwd: forwardPerms{agent: true}}}
	ss.target.Agent.Kind = pki.KindHost
	ss.c.setRegistered(hostConn{})
	held, release, ended := make(chan struct{}), make(chan struct{}), make(chan struct{})
	s := newClosedSessionOn(t, connTap{ss: ss, slot: &SessionSlot{started: true, uncounted: true}, used: func() { close(ended) },
		SessionTap: heldTap{during: func() { close(held); <-release }}}, false)
	let := sync.OnceFunc(func() { close(release) })
	t.Cleanup(let)
	s.try("the request to be read", func() { s.fromUser <- &ssh.Request{Type: typ} })
	recv(t, "the watch to get the request", held)
	close(s.fromUser)
	s.due(limitEndWait)
	s.clk.Advance(limitEndWait)
	recv(t, "the session's end", ended)
	let()
	_ = s.out.Close()
	close(s.fromServer)
	recv(t, "the channel's end", s.done)
	// The user's requests end apart from the channel: the close follows them.
	eventually(t, "the last close", func() bool { return s.up.closed.Load() > 1 })
	return ss
}

// An agent request that isn't sent any more doesn't count as asked for.
func TestAnAgentRequestHeldPastTheEndDoesNotCount(t *testing.T) {
	t.Parallel()
	if n := heldPastTheEnd(t, reqAgent).agent.Load(); n != 0 {
		t.Errorf("%d agent requests count, want none", n)
	}
}

// A session that ended while its start was recorded isn't one of its
// connection's, whose policies a change of the host's is held against.
func TestAStartHeldPastTheEndHasNoPolicy(t *testing.T) {
	t.Parallel()
	h, _ := heldPastTheEnd(t, "shell").c.hostOf()
	if policy, open := h.leastRecorded(); open {
		t.Errorf("the session counts as open, recorded as %q", policy)
	}
}

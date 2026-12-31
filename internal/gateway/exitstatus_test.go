package gateway

import (
	"context"
	"io"
	"slices"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// sharedSession is a command's session as OpenSSH opens one over a shared
// connection.
type sharedSession struct {
	ssh.Channel
	reqs <-chan *ssh.Request
}

func shared(t *testing.T, c *ssh.Client) sharedSession {
	t.Helper()
	ch, reqs, err := c.OpenChannel("session", nil)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := ch.SendRequest("exec", true, ssh.Marshal(struct{ Command string }{"run"})); err != nil || !ok {
		t.Fatalf("exec = %v, %v", ok, err)
	}
	return sharedSession{ch, reqs}
}

// status is the exit status the client gets until the gateway closes the
// channel, or -1.
func (s sharedSession) status() int {
	status := -1
	for req := range s.reqs {
		if req.Type == "exit-status" {
			var m struct{ Status uint32 }
			_ = ssh.Unmarshal(req.Payload, &m)
			status = int(m.Status)
		}
	}
	return status
}

// commandEnv is an env whose server runs its commands with run, and the
// user's connection to it.
func commandEnv(t *testing.T, run func(e *env, ch ssh.Channel) uint32, mods ...func(*envConfig)) (*env, *ssh.Client, auth.User) {
	t.Helper()
	e := newEnv(t, mods...)
	vera := e.user("vera", auth.RoleDeveloper)
	e.server(vera, "brave-otter", vms.StateRunning)
	e.sshd.mu.Lock()
	e.sshd.exec = func(_ string, ch ssh.Channel) uint32 { return run(e, ch) }
	e.sshd.mu.Unlock()
	return e, e.mustDial("brave-otter", e.key(vera)), vera
}

// A client on a shared connection closes its channel at the end of the
// output once its input ended too, and gets no exit status after, so one
// that comes later than the output's end is waited for.
func TestExitStatusAfterTheOutputsEnd(t *testing.T) {
	t.Parallel()
	waiting, ended := context.WithTimeout(t.Context(), 10*time.Second)
	defer ended()
	e, c, vera := commandEnv(t, func(e *env, ch ssh.Channel) uint32 {
		// Once the input's end is here, the gateway's wait before it,
		// which is as long, is over.
		_, _ = io.Copy(io.Discard, ch)
		_, _ = io.WriteString(ch, "out\n")
		_ = ch.CloseWrite()
		// The status comes once the gateway waits for it, or passed the
		// end on without.
		_ = e.clock.BlockUntilDue(waiting, exitWait)
		return 5
	})
	s := shared(t, c)
	_ = s.CloseWrite()
	out, err := io.ReadAll(s)
	ended()
	_ = s.Close()
	if status := s.status(); err != nil || string(out) != "out\n" || status != 5 {
		t.Errorf("the output %q, %v and status %d", out, err, status)
	}

	// A job's session gets it too.
	w, err := e.gw.OpenJob(e.ctx, JobRequest{User: vera, Server: vmID, Command: "run", Stderr: &syncBuffer{}})
	if err != nil {
		t.Fatal(err)
	}
	_ = w.CloseInput()
	if got := readWeb(w).waitEnd(t); got != "out\n" {
		t.Errorf("the job's output = %q", got)
	}
	if status, ok := w.Exit(); !ok || status != 5 {
		t.Errorf("the job's Exit() = %d, %v", status, ok)
	}
	_ = w.Close()
}

// The end of the input can wait for a request before it whose answer is
// late. That wait takes nothing from the time a command that ends with its
// input has for its exit status.
func TestExitStatusAfterALateAnswer(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	closed, left := make(chan struct{}), make(chan struct{})
	waited := make(chan error, 1)
	tap := newFakeTap()
	// The test's sshd answers no request while the command runs.
	e, c, _ := commandEnv(t, func(e *env, ch ssh.Channel) uint32 {
		_ = ch.CloseWrite()
		close(closed)
		_, _ = io.Copy(io.Discard, ch)
		// The status comes while the gateway waits for it.
		waited <- e.clock.BlockUntilDue(ctx, exitWait)
		return 5
	}, func(c *envConfig) { c.tap = tap })
	// A connection that closes ends whatever still waits on it.
	late := time.AfterFunc(10*time.Second, func() { _ = c.Close() })
	defer late.Stop()
	s := shared(t, c)
	select {
	case <-closed:
	case <-ctx.Done():
		t.Fatal("the command didn't run")
	}
	e.waitTimers(exitWait)
	e.clock.Advance(exitWait / 2)
	go func() { _, _ = s.SendRequest("signal", true, ssh.Marshal(struct{ Name string }{"USR1"})) }()
	eventually(t, "the signal", func() bool { return slices.Contains(tap.seen(), "user signal") })
	_ = s.CloseWrite()
	e.waitTimers(inputWait)
	// The client leaves at the end of the output.
	go func() {
		defer close(left)
		_, _ = io.Copy(io.Discard, s)
		_ = s.Close()
	}()
	// The time for the status would be over, then the input's end stops
	// waiting for the answer.
	e.clock.Advance(exitWait / 2)
	e.clock.Advance(inputWait / 2)
	select {
	case err := <-waited:
		if err != nil {
			t.Fatalf("the gateway doesn't wait for the status: %v", err)
		}
	case <-left:
		t.Fatal("the output ended before the command had its time")
	case <-ctx.Done():
		t.Fatal("the command never got the end of its input")
	}
	if status := s.status(); status != 5 {
		t.Errorf("status %d, want 5", status)
	}
	<-left
}

// heldEnd is a server's side whose output is over, and whose CloseWrite
// closes began and then blocks until release is closed.
type heldEnd struct {
	nopChannel
	began, release chan struct{}
}

func (c *heldEnd) CloseWrite() error { close(c.began); <-c.release; return nil }

// toldChannel is a user's side that sends nothing, and tells what it is
// sent.
type toldChannel struct {
	nopChannel
	told chan string
}

func (c *toldChannel) CloseWrite() error { c.told <- "the output's end"; return nil }
func (c *toldChannel) SendRequest(typ string, _ bool, _ []byte) (bool, error) {
	c.told <- typ
	return false, nil
}

// The time for the exit status starts once the end of the input was written
// to the server, which can block. The wait for that and for the requests before
// it is 2*inputWait at most.
func TestExitStatusAfterAHeldInputEnd(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct{ written, status bool }{
		"written late, a status": {true, true}, "written late, no status": {true, false}, "never written": {false, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			clk := clock.NewFake(time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC))
			due := func(d time.Duration) {
				t.Helper()
				if err := clk.BlockUntilDue(ctx, d); err != nil {
					t.Fatalf("waiting for a timer due in %v: %v", d, err)
				}
			}
			up, down := &heldEnd{began: make(chan struct{}), release: make(chan struct{})}, &toldChannel{told: make(chan string, 4)}
			release := sync.OnceFunc(func() { close(up.release) })
			fromServer, fromUser := make(chan *ssh.Request, 1), make(chan *ssh.Request)
			done := make(chan struct{})
			go func() {
				defer close(done)
				bridge(up, fromServer, down, fromUser, noTap{}, clk, true, nil)
			}()
			defer func() { release(); close(fromServer); close(fromUser); <-done }()
			next := func(want string) {
				t.Helper()
				select {
				case got := <-down.told:
					if got != want {
						t.Fatalf("the user got %q, want %q", got, want)
					}
				case <-ctx.Done():
					t.Fatalf("the user never got %q", want)
				}
			}
			select {
			case <-up.began:
			case <-ctx.Done():
				t.Fatal("the end of the input was never written")
			}
			due(2 * inputWait)
			clk.Advance(inputWait / 2)
			// Nothing else is due then: the time for the status didn't start.
			due(2*inputWait - inputWait/2)
			if c.written {
				release()
			} else {
				clk.Advance(2*inputWait - inputWait/2)
			}
			due(exitWait)
			if c.status {
				fromServer <- &ssh.Request{Type: "exit-status", Payload: ssh.Marshal(struct{ Status uint32 }{5})}
				next("exit-status")
			} else {
				clk.Advance(exitWait)
			}
			next("the output's end")
		})
	}
}

// A command that closes its output and runs on ends it for the client
// after exitWait, and goes on taking input.
func TestOutputEndsBeforeTheCommand(t *testing.T) {
	t.Parallel()
	closed := make(chan struct{})
	e, c, _ := commandEnv(t, func(e *env, ch ssh.Channel) uint32 {
		_, _ = io.WriteString(ch, "out\n")
		_ = ch.CloseWrite()
		close(closed)
		in, _ := io.ReadAll(ch)
		return uint32(len(in)) // #nosec G115 -- a few bytes.
	})
	s := shared(t, c)
	<-closed
	e.waitTimers(exitWait)
	e.clock.Advance(exitWait)
	if out, err := io.ReadAll(s); err != nil || string(out) != "out\n" {
		t.Fatalf("the output %q, %v", out, err)
	}
	if _, err := io.WriteString(s, "more"); err != nil {
		t.Fatal(err)
	}
	_ = s.CloseWrite()
	if status := s.status(); status != 4 {
		t.Errorf("status %d", status)
	}
}

// A session the server closes without a status waits for none.
func TestOutputEndsWithoutAStatus(t *testing.T) {
	t.Parallel()
	_, c, _ := commandEnv(t, func(_ *env, ch ssh.Channel) uint32 {
		_, _ = io.WriteString(ch, "out\n")
		_ = ch.CloseWrite()
		_ = ch.Close()
		return 0
	})
	s := shared(t, c)
	out, err := io.ReadAll(s)
	if status := s.status(); err != nil || string(out) != "out\n" || status != -1 {
		t.Errorf("the output %q, %v and status %d", out, err, status)
	}
}

// A session whose command ended was ended by the server, also when the
// user closes their channel or connection before the server closes its
// own; one the user closes while its command runs was ended by them.
func TestTheSideThatClosedFirst(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		exits bool
		close func(s sharedSession, c *ssh.Client)
		want  string
	}{
		"the channel, after the command":    {true, func(s sharedSession, _ *ssh.Client) { _ = s.Close() }, EndTarget},
		"the connection, after the command": {true, func(_ sharedSession, c *ssh.Client) { _ = c.Close() }, EndTarget},
		"the channel, while it runs":        {false, func(s sharedSession, _ *ssh.Client) { _ = s.Close() }, EndClient},
		"the connection, while it runs":     {false, func(_ sharedSession, c *ssh.Client) { _ = c.Close() }, EndClient},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tap := newFakeTap()
			_, cl, _ := commandEnv(t, func(_ *env, ch ssh.Channel) uint32 {
				_, _ = io.WriteString(ch, "out\n")
				if c.exits {
					_ = ch.CloseWrite()
					_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{5}))
				}
				// The channel stays open until the user's side is gone.
				_, _ = io.Copy(io.Discard, ch)
				return 5
			}, func(c *envConfig) { c.tap = tap })
			s := shared(t, cl)
			if _, err := io.ReadFull(s, make([]byte, 4)); err != nil {
				t.Fatal(err)
			}
			if c.exits {
				if req := <-s.reqs; req == nil || req.Type != "exit-status" {
					t.Fatalf("the client got %+v", req)
				}
			}
			c.close(s, cl)
			if r := tap.waitClosed(t); r != c.want {
				t.Errorf("closed %q, want %q", r, c.want)
			}
		})
	}
}

// endedChannel is a session channel on which nothing more arrives and
// where, once left, nothing more can be sent, as the ssh package leaves
// one its peer closed.
type endedChannel struct {
	ssh.Channel
	left bool
	// eof, when set, is told that the end of the input was passed on.
	eof func()
}

func (c endedChannel) send() error {
	if c.left {
		return io.EOF
	}
	return nil
}

func (c endedChannel) Stderr() io.ReadWriter       { return c }
func (c endedChannel) Read([]byte) (int, error)    { return 0, io.EOF }
func (c endedChannel) Write(p []byte) (int, error) { return len(p), c.send() }
func (c endedChannel) CloseWrite() error {
	if c.eof != nil {
		c.eof()
	}
	return c.send()
}

func (c endedChannel) Close() error { return c.send() }
func (c endedChannel) SendRequest(string, bool, []byte) (bool, error) {
	return false, c.send()
}

// The end of the user's input reaches the server, and ends its command,
// before the gateway heard whether the user closed the channel or only
// has no more to send. What can still be sent to them tells.
func TestTheEndOfTheInputIsNotAClose(t *testing.T) {
	t.Parallel()
	for name, left := range map[string]bool{"the input ended": false, "the channel closed": true} {
		for how, status := range map[string]bool{"with a status": true, "without one": false} {
			t.Run(name+", "+how, func(t *testing.T) {
				t.Parallel()
				tap := newFakeTap()
				fromServer, fromUser := make(chan *ssh.Request, 1), make(chan *ssh.Request)
				defer close(fromUser)
				ends := func() {
					if status {
						fromServer <- &ssh.Request{Type: "exit-status", Payload: ssh.Marshal(struct{ Status uint32 }{0})}
					}
					close(fromServer)
				}
				bridge(endedChannel{eof: ends}, fromServer, endedChannel{left: left}, fromUser, tap.Open(t.Context(), TapInfo{}), clock.Real{}, true, nil)
				want := EndTarget
				if left {
					want = EndClient
				}
				if r := tap.waitClosed(t); r != want {
					t.Errorf("closed %q, want %q", r, want)
				}
			})
		}
	}
}

// The same goes while the end of the input waits for a request before it: a
// server that closes meanwhile didn't close first when the user had.
func TestTheEndOfTheInputIsNotACloseWhileItWaits(t *testing.T) {
	t.Parallel()
	for name, left := range map[string]bool{"the input ended": false, "the channel closed": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tap := newFakeTap()
			release := tap.holdSignals(t)
			clk := clock.NewFake(time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC))
			fromServer, fromUser := make(chan *ssh.Request), make(chan *ssh.Request, 1)
			fromUser <- &ssh.Request{Type: "signal"}
			close(fromUser)
			done := make(chan struct{})
			go func() {
				defer close(done)
				bridge(endedChannel{}, fromServer, endedChannel{left: left}, fromUser, tap.Open(t.Context(), TapInfo{}), clk, true, nil)
			}()
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			// The output's end waits for the input's, so that came.
			if err := clk.BlockUntilDue(ctx, 2*inputWait); err != nil {
				t.Errorf("the end of the input doesn't wait: %v", err)
			}
			close(fromServer)
			want := EndTarget
			if left {
				want = EndClient
			}
			if r := tap.waitClosed(t); r != want {
				t.Errorf("closed %q, want %q", r, want)
			}
			release()
			<-done
		})
	}
}

package gateway

import (
	"bytes"
	"io"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/clock"
)

// earlyChannel is a session channel of a server that starts commands as
// sshd does: it loses the input, and its end, that come before the
// command started (early). It waits a moment for them before it answers.
type earlyChannel struct {
	ssh.Channel
	refuse bool
	early  chan struct{}
	closed chan struct{}
	once   sync.Once

	mu    sync.Mutex
	began bool
	in    bytes.Buffer
	ended chan struct{}
}

func (c *earlyChannel) input() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.began {
		select {
		case c.early <- struct{}{}:
		default:
		}
	}
	return c.began
}

func (c *earlyChannel) Write(p []byte) (int, error) {
	if c.input() {
		c.in.Write(p)
	}
	return len(p), nil
}

func (c *earlyChannel) CloseWrite() error {
	if c.input() {
		close(c.ended)
	}
	return nil
}

func (c *earlyChannel) Read([]byte) (int, error) { <-c.closed; return 0, io.EOF }

func (c *earlyChannel) Stderr() io.ReadWriter { return c }

func (c *earlyChannel) Close() error { c.once.Do(func() { close(c.closed) }); return nil }

func (c *earlyChannel) SendRequest(typ string, _ bool, _ []byte) (bool, error) {
	if !startRequests[typ] {
		return true, nil
	}
	select {
	case <-c.early:
	case <-time.After(100 * time.Millisecond):
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.began = !c.refuse
	return c.began, nil
}

// endedInput is a user's channel whose input is sent, and has ended,
// before the server hears of the command.
type endedInput struct {
	ssh.Channel
	in io.Reader
}

func (c endedInput) Read(p []byte) (int, error)                     { return c.in.Read(p) }
func (c endedInput) Write(p []byte) (int, error)                    { return len(p), nil }
func (c endedInput) CloseWrite() error                              { return nil }
func (c endedInput) Close() error                                   { return nil }
func (c endedInput) Stderr() io.ReadWriter                          { return c }
func (c endedInput) SendRequest(string, bool, []byte) (bool, error) { return true, nil }

// TestInputWaitsForTheCommand: the user's input and its end reach the
// server only once it started the session's command, however early the
// user sent them, and never when it refused to.
func TestInputWaitsForTheCommand(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		in, typ string
		refuse  bool
	}{
		"empty":     {typ: "exec"},
		"a shell":   {typ: "shell"},
		"sftp":      {typ: "subsystem", in: "x"},
		"some":      {typ: "exec", in: "some input"},
		"a refusal": {typ: "exec", refuse: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			up := &earlyChannel{refuse: c.refuse, early: make(chan struct{}, 1), closed: make(chan struct{}), ended: make(chan struct{})}
			upReqs, downReqs := make(chan *ssh.Request), make(chan *ssh.Request, 1)
			downReqs <- &ssh.Request{Type: c.typ, Payload: ssh.Marshal(struct{ Command string }{"cat"})}
			done := make(chan struct{})
			go func() {
				defer close(done)
				bridge(up, upReqs, endedInput{in: bytes.NewBufferString(c.in)}, downReqs, noTap{}, clock.New(), false, nil)
			}()
			if !c.refuse {
				select {
				case <-up.ended:
				case <-time.After(10 * time.Second):
					t.Error("the input's end never came")
				}
			}
			close(downReqs)
			<-up.closed
			close(upReqs)
			<-done
			up.mu.Lock()
			defer up.mu.Unlock()
			if got := up.in.String(); got != c.in {
				t.Errorf("the command read %q, want %q", got, c.in)
			}
		})
	}
}

package gateway

import (
	"context"
	"errors"
	"io"
	"sync"
	"sync/atomic"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/auth"
)

// Tap watches the session channels the gateway proxies, for session
// metadata and recording (§7.15, internal/recording).
type Tap interface {
	// Open is called when a session channel to t opens, before the
	// client asks for anything. The SessionTap it returns sees the
	// session until it ends.
	Open(ctx context.Context, info TapInfo) SessionTap
}

// TapInfo is who opened a session channel, and to what.
type TapInfo struct {
	User     auth.User
	Target   Target
	ClientIP string
}

// SessionTap watches one session channel. Its methods are called from
// several goroutines.
type SessionTap interface {
	// Request sees a request on the session before it is passed on:
	// fromUser for one the user makes of the server (pty-req, shell,
	// exec, subsystem, window-change), and otherwise one the server
	// makes of the user (exit-status, exit-signal). An error refuses a
	// request from the user and ends the session (End); it is ignored
	// for the server's.
	Request(fromUser bool, typ string, payload []byte) error
	// Output sees the server's output (stdout and stderr) before it
	// reaches the user, and Input the user's before it reaches the
	// server. An error ends the session.
	Output(p []byte) error
	Input(p []byte) error
	// Close is called once, when the session has ended, with why:
	// EndClient when the user's side closed first and EndTarget when
	// the server's did.
	Close(reason string)
}

// Why a session ended, for SessionTap.Close.
const (
	EndClient = "client_closed"
	EndTarget = "target_closed"
)

// noTap watches nothing.
type noTap struct{}

func (noTap) Request(bool, string, []byte) error { return nil }
func (noTap) Output([]byte) error                { return nil }
func (noTap) Input([]byte) error                 { return nil }
func (noTap) Close(string)                       {}

// openTap returns the watcher of a session channel of ss to t.
func (ss *session) openTap(ctx context.Context, t Target) SessionTap {
	if ss.srv.o.Tap == nil {
		return noTap{}
	}
	if st := ss.srv.o.Tap.Open(ctx, TapInfo{User: ss.user, Target: t, ClientIP: ss.c.ip}); st != nil {
		return connTap{SessionTap: st, ss: ss}
	}
	return noTap{}
}

// connTap is a session's watch with its connection, which tells close
// whether the user's connection ended first.
type connTap struct {
	SessionTap
	ss *session
}

// tapped is a proxied session channel's watch: the user's channel, the
// server's, and how the session ended.
type tapped struct {
	tap      SessionTap
	down, up ssh.Channel
	ended    sync.Once
	// first is the side whose requests ended first: 1 the user's, 2 the
	// server's.
	first atomic.Int32
}

// tapMessage is what the user sees when the watch ends a session for an
// error that isn't a Refusal.
const tapMessage = "the gateway couldn't record this session, so it ended"

// end ends the session for err, which the watch returned: its message on
// the user's stderr, exit status 1, and both channels closed.
func (t *tapped) end(err error) {
	t.ended.Do(func() {
		msg := tapMessage
		if r := (&Refusal{}); errors.As(err, &r) {
			msg = r.Message
		}
		_, _ = io.WriteString(t.down.Stderr(), "tidepool: "+msg+"\r\n")
		_, _ = t.down.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{1}))
		_ = t.up.Close()
		_ = t.down.Close()
	})
}

// output is the server's side as the user's channel is written to: what
// the watch sees, then the user.
type tapWriter struct {
	t   *tapped
	dst io.Writer
	see func([]byte) error
}

func (w tapWriter) Write(p []byte) (int, error) {
	if err := w.see(p); err != nil {
		w.t.end(err)
		return 0, err
	}
	return w.dst.Write(p)
}

// tapReader is the user's channel as it is read: what the watch sees on
// the way to the server.
type tapReader struct {
	t   *tapped
	src io.Reader
}

func (r tapReader) Read(p []byte) (int, error) {
	n, err := r.src.Read(p)
	if n > 0 {
		if terr := r.t.tap.Input(p[:n]); terr != nil {
			r.t.end(terr)
			return 0, terr
		}
	}
	return n, err
}

// request is forward's view of a request for the watch: false refuses
// it.
func (t *tapped) request(fromUser bool) func(req *ssh.Request) bool {
	return func(req *ssh.Request) bool {
		if err := t.tap.Request(fromUser, req.Type, req.Payload); err != nil && fromUser {
			// The request isn't passed on; the user reads why on
			// stderr, with exit status 1, as for a refused connection.
			if req.WantReply {
				_ = req.Reply(true, nil)
			}
			t.end(err)
			return false
		}
		return true
	}
}

// close tells the watch the session ended, naming the side that closed
// first.
func (t *tapped) close() {
	reason := EndTarget
	if t.first.Load() == 1 {
		reason = EndClient
	}
	// The user's connection ending closes the hop to the server too,
	// whose requests can then end before the user's are seen to.
	if ct, ok := t.tap.(connTap); ok && ct.ss.userLeft.Load() {
		reason = EndClient
	}
	t.tap.Close(reason)
}

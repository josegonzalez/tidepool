package directsession

import (
	"encoding/json"
	"errors"
	"net"
	"sync"
	"time"
)

// Reconnecting to an agent that restarted, as when it upgrades itself
// (§7.6.4, §7.12): the wrapper holds what it hasn't seen the agent save,
// at most MaxBuffer of it, and stops passing the session on while the
// agent is away, so nothing reaches the user or the program unrecorded;
// it tries the socket again every resumeRetry for ResumeWindow, then
// sends a restarted agent what it holds past what the agent saved.
const (
	// DefaultResumeWindow is how long a wrapper waits for its agent.
	DefaultResumeWindow = 60 * time.Second
	// DefaultMaxBuffer is the most a wrapper holds that its agent hasn't
	// saved.
	DefaultMaxBuffer = 1 << 20
	// resumeRetry is how often the wrapper tries the socket meanwhile.
	resumeRetry = 500 * time.Millisecond
	// resumeTimeout is how long the wrapper waits for a restarted agent
	// to answer, while it reads a recording of up to 1 GiB through.
	resumeTimeout = 2 * time.Minute
	// maxNotices is the most notices that wait for a client that doesn't
	// read.
	maxNotices = 16
)

// errLinkDown means the session's link to the agent ended for good.
var errLinkDown = errors.New("directsession: the agent is gone")

// heldFrame is a frame the agent hasn't said it saved.
type heldFrame struct {
	seq uint64
	typ byte
	b   []byte
	// last is set for the session's Close when it couldn't be written:
	// the link ends once a restarted agent got it.
	last bool
}

// link is a wrapper's connection to the agent: a frame is sent once
// every frame before it was, and, for a session the agent can resume,
// kept until the agent says it saved it.
type link struct {
	w      *wrapper
	window time.Duration
	max    int

	mu   sync.Mutex
	cond *sync.Cond
	conn net.Conn
	// up is false while the agent is away; dead once the link ended.
	up, dead bool
	// id and token resume the session; resumable is set when it has
	// them.
	id, token string
	resumable bool
	sent      uint64
	acked     uint64
	held      []heldFrame
	heldBytes int
}

func newLink(w *wrapper, c net.Conn, acc Accepted) *link {
	l := &link{w: w, conn: c, up: true, id: acc.ID, token: acc.Token, resumable: acc.ID != "" && acc.Token != "",
		window: w.o.ResumeWindow, max: w.o.MaxBuffer}
	l.cond = sync.NewCond(&l.mu)
	return l
}

// send sends a frame, waiting while the agent is away or holds MaxBuffer
// it hasn't saved, and fails once the link ended.
func (l *link) send(typ byte, b []byte) error { return l.write(typ, b, false) }

// finish sends the session's last frame, its Close, and ends the link
// with it: the agent closes the connection once it read the frame,
// which the reader must not take for the agent going away, or it would
// ask the agent to resume a session that ended. A Close that couldn't
// be written, as the agent just went away, is held like any frame, and
// ends the link once a restarted agent got it.
func (l *link) finish(typ byte, b []byte) error { return l.write(typ, b, true) }

// write sends a frame as send does, and when it is the last, ends the
// link once the agent has it.
func (l *link) write(typ byte, b []byte, last bool) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	for !l.dead && (!l.up || l.resumable && len(l.held) > 0 && l.heldBytes+len(b) > l.max) {
		l.cond.Wait()
	}
	if l.dead {
		return errLinkDown
	}
	l.sent++
	if l.resumable {
		l.held = append(l.held, heldFrame{seq: l.sent, typ: typ, b: append([]byte(nil), b...)})
		l.heldBytes += len(b)
	}
	err := WriteFrame(l.conn, typ, b)
	if last && err == nil {
		// The connection stays open for the agent to read the frame;
		// kill closes it.
		l.dead = true
		l.cond.Broadcast()
	}
	if err != nil && l.resumable {
		// The reader sees the agent go and resumes; the frame is held.
		l.held[len(l.held)-1].last = last
		return nil
	}
	return err
}

// ack drops the frames the agent saved.
func (l *link) ack(n uint64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.dropTo(n)
	l.cond.Broadcast()
}

// dropTo drops the held frames up to n. l.mu is held.
func (l *link) dropTo(n uint64) {
	if n > l.acked {
		l.acked = n
	}
	i := 0
	for i < len(l.held) && l.held[i].seq <= n {
		l.heldBytes -= len(l.held[i].b)
		i++
	}
	l.held = l.held[i:]
}

// kill ends the link: every send fails from now on.
func (l *link) kill() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.dead = true
	_ = l.conn.Close()
	l.cond.Broadcast()
}

// closed reports whether the link ended.
func (l *link) closed() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.dead
}

// current is the connection the reader reads.
func (l *link) current() net.Conn {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.conn
}

// watch reads the agent's frames: an Ack drops what it saved, a Notice
// is written to the session's stderr, and an End, or the agent going away
// for good, ends the session with a message. Notices are written apart, so
// a client that doesn't read holds up neither what follows them nor the
// session's end; those past maxNotices waiting are dropped.
func (l *link) watch(ended chan<- string) {
	notices := make(chan string, maxNotices)
	defer close(notices)
	go func() {
		for msg := range notices {
			l.w.notice(msg)
		}
	}()
	for {
		typ, b, err := ReadFrame(l.current())
		if err != nil {
			if l.closed() {
				return
			}
			if l.resumable && l.resume() {
				continue
			}
			l.kill()
			ended <- msgAgentGone
			return
		}
		switch typ {
		case FrameAck:
			var a Ack
			if json.Unmarshal(b, &a) == nil {
				l.ack(a.Frames)
			}
		case FrameNotice:
			var m Message
			if json.Unmarshal(b, &m) == nil && m.Message != "" {
				select {
				case notices <- m.Message:
				default:
				}
			}
		case FrameEnd:
			var m Message
			if json.Unmarshal(b, &m) != nil || m.Message == "" {
				m.Message = "the session's recording failed, so the session ended"
			}
			l.kill()
			ended <- m.Message
			return
		}
	}
}

// resume waits for a restarted agent and gives it the session, sending
// what it holds past what the agent saved. It reports whether it did.
func (l *link) resume() bool {
	l.mu.Lock()
	l.up = false
	_ = l.conn.Close()
	l.mu.Unlock()
	timeout := l.w.clk.After(l.window)
	for !l.closed() {
		c, acc, refused := l.w.dialResume(Resume{ID: l.id, Token: l.token})
		if c != nil {
			if l.replay(c, acc.Frames) {
				return true
			}
			_ = c.Close()
			return false
		}
		if refused {
			return false
		}
		select {
		case <-timeout:
			return false
		case <-l.w.clk.After(resumeRetry):
		}
	}
	return false
}

// replay sends a restarted agent the frames past the n it holds, and
// lets the session go on. A restarted agent that holds less than it
// saved, or more than was sent, can't go on.
func (l *link) replay(c net.Conn, n uint64) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if n < l.acked || n > l.sent {
		return false
	}
	l.dropTo(n)
	last := false
	for _, f := range l.held {
		if WriteFrame(c, f.typ, f.b) != nil {
			return false
		}
		last = last || f.last
	}
	l.conn, l.up = c, true
	// The session's Close was among them: the link ended with it.
	l.dead = l.dead || last
	l.cond.Broadcast()
	return true
}

// dialResume asks a restarted agent to go on recording the session. It
// returns the connection and the agent's answer, or whether the agent
// refused, rather than wasn't there.
func (w *wrapper) dialResume(r Resume) (net.Conn, Accepted, bool) {
	c, err := net.DialTimeout("unix", w.o.Socket, 5*time.Second)
	if err != nil {
		return nil, Accepted{}, false
	}
	// The agent reads the session's recording through to check it before
	// it answers, which takes a while for a large one.
	_ = c.SetDeadline(time.Now().Add(resumeTimeout))
	_ = WriteJSON(c, FrameResume, r)
	typ, b, err := ReadFrame(c)
	var acc Accepted
	if err != nil || typ != FrameAccept || json.Unmarshal(b, &acc) != nil {
		_ = c.Close()
		return nil, Accepted{}, err == nil
	}
	_ = c.SetDeadline(time.Time{})
	return c, acc, false
}

package gateway

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"

	"golang.org/x/crypto/ssh"
)

// Joining through the gateway (PRD §7.11.2, §7.17.2): the SSH user name
// join+<session id> watches a live session view-only, and
// join+<session id>+rw asks to join it read-write. The connection makes
// no hop; its first session, which needs a terminal, shows the session's
// output once the session's user accepts, and carries a read-write
// joiner's input to it. Ctrl-] then q leaves.

// joinPrefix and joinWrite shape a join address.
const (
	joinPrefix = "join+"
	joinWrite  = "+rw"
	idLen      = 26
)

// parseJoin reads a join address: the session id it names, and whether
// it asks to join read-write. The id must be shaped like one (26 of a-z
// and 2-7), so join+<server name> stays a login and a server.
func parseJoin(user string) (id string, write, ok bool) {
	rest, ok := strings.CutPrefix(user, joinPrefix)
	if !ok {
		return "", false, false
	}
	if r, rw := strings.CutSuffix(rest, joinWrite); rw {
		rest, write = r, true
	}
	if len(rest) != idLen || strings.Trim(rest, "abcdefghijklmnopqrstuvwxyz234567") != "" {
		return "", false, false
	}
	return rest, write, true
}

// join serves a join connection: it waits for the first session, asks to
// join, and relays the live session until either side leaves. While the
// request waits the joiner's keys are read for Ctrl-] then q, which
// withdraws it, and dropped otherwise, so nothing typed while waiting
// reaches the session.
func (ss *session) join(ctx context.Context, id string, write bool) {
	s := ss.srv
	f, err := ss.awaitSession(ctx)
	if err != nil {
		ss.fail(ctx, Target{}, err, "the gateway couldn't open the session")
		return
	}
	ss.first = f
	if !f.pty {
		ss.refuse(ctx, Target{}, &Refusal{Code: CodeJoinNeedsTerm,
			Message: "joining a session needs a terminal; connect with ssh -t"})
		return
	}
	f.pause()
	size := &joinSize{}
	if start := f.liveStart(true); start != nil {
		size.cols, size.rows = start.cols, start.rows
	}
	go size.watch(f.reqs)
	ss.globals.serve(refuseGlobal)
	go func() {
		// The connection carries nothing else.
		for {
			nc, ok := ss.nextChannel()
			if !ok {
				return
			}
			_ = nc.Reject(ssh.Prohibited, "a join connection carries only the session it joins")
		}
	}()
	asking, withdraw := context.WithCancel(ctx)
	defer withdraw()
	in := &joinInput{in: f.in, withdraw: withdraw}
	go in.relay(ctx)
	w, err := s.Join(asking, JoinRequest{User: ss.user, SessionID: id, Write: write, ClientIP: ss.c.ip, KeyID: ss.keyID,
		Status: func(msg string) { _, _ = io.WriteString(f.ch, "tidepool: "+msg+"\r\n") }})
	if err != nil {
		r := &Refusal{}
		switch {
		case errors.As(err, &r):
			ss.refuse(ctx, Target{}, r)
		case ctx.Err() == nil:
			// The joiner withdrew the request.
			_, _ = io.WriteString(f.ch, "tidepool: you withdrew your request to join\r\n")
			_, _ = f.ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
			_ = f.ch.Close()
			f.done()
		default:
			ss.closed(ctx, Target{})
		}
		return
	}
	defer f.done()
	info := w.Info()
	how := mode(write)
	if w.Silent() {
		how = "silently; the session's user isn't told"
	}
	// The input is joined before the joiner is told, so what they type
	// once they see it counts.
	in.joined(w)
	_, _ = io.WriteString(f.ch, fmt.Sprintf("tidepool: watching %s's session on %s (%s); press Ctrl-] then q to leave\r\n",
		info.Username, info.Target.Name, how))
	for {
		ev, err := w.Next(ctx)
		if err != nil {
			break
		}
		if ev.Data != nil {
			_, _ = f.ch.Write(ev.Data)
		} else if msg := size.session(ev.Cols, ev.Rows); msg != "" {
			_, _ = io.WriteString(f.ch, "\r\ntidepool: "+msg+"\r\n")
		}
	}
	w.Close()
	if why := w.Reason(); why != "" {
		_, _ = io.WriteString(f.ch, "\r\ntidepool: "+why+"\r\n")
	}
	_, _ = f.ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
	_ = f.ch.Close()
}

// joinSize is a joiner's terminal size beside the session's, for telling
// a joiner whose terminal differs what size the session is.
type joinSize struct {
	mu         sync.Mutex
	cols, rows int
	// told is the session size last told of.
	toldCols, toldRows int
}

// watch keeps the joiner's size from their window changes, and refuses
// any other request.
func (z *joinSize) watch(reqs <-chan *ssh.Request) {
	for req := range reqs {
		var w winchReq
		ok := req.Type == "window-change" && ssh.Unmarshal(req.Payload, &w) == nil
		if ok {
			z.mu.Lock()
			z.cols, z.rows = termSize(int(w.Columns)), termSize(int(w.Rows))
			z.mu.Unlock()
		}
		if req.WantReply {
			_ = req.Reply(ok, nil)
		}
	}
}

// session returns the notice for the session's size, cols by rows: what
// it is when it isn't the joiner's and wasn't told of last, "" otherwise.
func (z *joinSize) session(cols, rows int) string {
	z.mu.Lock()
	defer z.mu.Unlock()
	if (cols == z.cols && rows == z.rows) || (cols == z.toldCols && rows == z.toldRows) {
		return ""
	}
	z.toldCols, z.toldRows = cols, rows
	return fmt.Sprintf("the session is %dx%d", cols, rows)
}

// joinInput reads a joiner's keys: Ctrl-] then q withdraws the request
// while it waits and leaves once joined; a read-write joiner's other
// keys go to the session once joined, and are dropped before: what the
// gateway read from the joiner before the join is dropped even when the
// relay gets to it after, so nothing typed while waiting reaches the
// session. The joiner's input ending does as q does.
type joinInput struct {
	in       *input
	withdraw func()

	mu sync.Mutex
	w  *Watcher
	// from is the place of the last chunk read before the join; only
	// chunks after it go to the session.
	from uint64
	left bool
}

// joined hands the input the watcher, once the join went through; one
// that left meanwhile leaves now.
func (j *joinInput) joined(w *Watcher) {
	j.mu.Lock()
	j.w = w
	j.from = j.in.mark()
	left := j.left
	j.mu.Unlock()
	if left {
		w.Close()
	}
}

// leave withdraws the request, or leaves once joined.
func (j *joinInput) leave() {
	j.mu.Lock()
	j.left = true
	w := j.w
	j.mu.Unlock()
	if w != nil {
		w.Close()
	} else {
		j.withdraw()
	}
}

// relay reads the input until the joiner leaves or their input ends. ctx ends
// with their connection.
func (j *joinInput) relay(ctx context.Context) {
	defer j.leave()
	buf := make([]byte, 4096)
	esc := false
	for {
		n, seq, err := j.in.read(buf)
		out := make([]byte, 0, n+1)
		for _, b := range buf[:n] {
			switch {
			case esc:
				esc = false
				if b == 'q' || b == 'Q' {
					return
				}
				out = append(out, escKey, b)
			case b == escKey:
				esc = true
			default:
				out = append(out, b)
			}
		}
		// joined marks the input and sets the watcher under one lock,
		// so a chunk seen here without a watcher was read before the
		// join, and is at or before from once there is one.
		j.mu.Lock()
		w := j.w
		if seq <= j.from {
			w = nil
		}
		j.mu.Unlock()
		if len(out) > 0 && w != nil && w.Writable() {
			if w.Send(ctx, out) != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

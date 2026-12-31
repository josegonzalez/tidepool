package recording

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/gateway"
)

// Resuming direct sessions (§7.12): an agent that stops, as when it
// upgrades itself, leaves the sessions it can resume open in its spool,
// with what it saved of each (SpoolResume), and the next agent goes on
// recording each whose wrapper comes back with its token within the
// spool's ResumeWindow. A file transfer, whose checks follow its stream
// from the start, isn't resumed.

// SpoolResume is what an agent saved of a session it can resume.
type SpoolResume struct {
	// TokenHash is the SHA-256 of the token that resumes the session.
	TokenHash string `json:"token_hash"`
	// Frames is how many of the session's frames the recording holds,
	// and CastSize how much of its file, with Pending the end of a UTF-8
	// sequence the file doesn't hold yet, per event code.
	Frames   uint64            `json:"frames"`
	CastSize int64             `json:"cast_size,omitempty"`
	Pending  map[string][]byte `json:"pending,omitempty"`
	BytesIn  int64             `json:"bytes_in"`
	BytesOut int64             `json:"bytes_out"`
	// Policy and Input are the recording's policy, and whether it
	// records input.
	Policy string `json:"policy,omitempty"`
	Input  bool   `json:"input,omitempty"`
	Exit   *int   `json:"exit,omitempty"`
	Signal string `json:"signal,omitempty"`
}

// errNotResumable means a session can't be resumed.
var errNotResumable = errors.New("recording: the session can't be resumed")

// resumable reports whether the tap's session can be resumed. t.mu is
// held.
func (t *tap) resumable() bool {
	_, spooled := t.s.sink.(*spoolSink)
	return spooled && t.started && !t.ended && !t.failed && t.files == nil && t.sniff == nil
}

// Resumable returns the session's id and the token that resumes it,
// saving it, ok false when the session can't be resumed: it isn't a
// direct session, or it is a file transfer.
func (t *tap) Resumable() (id, token string, ok bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.resumable() {
		return "", "", false
	}
	if t.token == "" {
		b := make([]byte, 32)
		_, _ = rand.Read(b)
		t.token = hex.EncodeToString(b)
		if err := t.checkpoint(0); err != nil {
			t.token = ""
			return "", "", false
		}
	}
	return t.sess.ID, t.token, true
}

// Lease is the lease that the session logged in with, "" on a server.
func (t *tap) Lease() string { return t.info.Lease }

// EndMissing says that the last of what the session passed on may not have
// come to the agent, which its recording then says as it ends.
func (t *tap) EndMissing() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.endMissing = true
}

// Checkpoint saves the session's first n frames: the recording reaches
// its file, and the spool says how far.
func (t *tap) Checkpoint(n uint64) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.resumable() || t.token == "" {
		return errNotResumable
	}
	return t.checkpoint(n)
}

// checkpoint is Checkpoint. t.mu is held.
func (t *tap) checkpoint(n uint64) error {
	r := &SpoolResume{TokenHash: hashToken(t.token), Frames: n, BytesIn: t.bytesIn, BytesOut: t.bytesOut, Input: t.input,
		Exit: t.exit, Signal: t.signal}
	if t.cast != nil {
		size, pending, err := t.cast.checkpoint()
		if err != nil {
			return t.check(err)
		}
		r.CastSize, r.Pending, r.Policy = size, pending, t.sess.Recording.Policy
	}
	prev := t.resume
	t.resume = r
	k, _ := t.s.sink.(*spoolSink)
	if err := k.sp().write(k.entry(t)); err != nil {
		t.resume = prev
		return err
	}
	return nil
}

// Suspend saves the session's first n frames and leaves it open, for the
// next agent to resume: its recording is closed with no end.
func (t *tap) Suspend(n uint64) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.resumable() || t.token == "" {
		return errNotResumable
	}
	if err := t.checkpoint(n); err != nil {
		return err
	}
	t.ended, t.suspended = true, true
	if t.cast != nil {
		_, _ = t.cast.Close()
		t.cast = nil
	}
	return nil
}

func hashToken(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:])
}

// checkpoint writes what the cast holds to its file and returns the
// file's size, and the ends of UTF-8 sequences it holds back.
func (c *Cast) checkpoint() (int64, map[string][]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return 0, nil, ErrClosed
	}
	if c.err != nil {
		return 0, nil, c.err
	}
	if err := c.w.Flush(); err != nil {
		c.err = err
		return 0, nil, err
	}
	var pending map[string][]byte
	for code, b := range c.pending {
		if len(b) > 0 {
			if pending == nil {
				pending = map[string][]byte{}
			}
			pending[code] = append([]byte(nil), b...)
		}
	}
	return c.size, pending, nil
}

// continueCast goes on with a recording an agent saved, writing to f: the
// file, which rf reads from its start, is cut to size and hashed, and
// its events are timed from start.
func continueCast(f File, rf io.ReadSeeker, start time.Time, size int64, pending map[string][]byte, clk clock.Clock) (*Cast, error) {
	if err := f.Truncate(size); err != nil {
		return nil, err
	}
	c := &Cast{clk: clk, start: start, f: f, sum: sha256.New(), whole: size, size: size, pending: map[string][]byte{}}
	n, err := io.Copy(c.sum, bufio.NewReader(io.LimitReader(rf, size)))
	if err == nil && n != size {
		err = io.ErrUnexpectedEOF
	}
	if err != nil {
		return nil, err
	}
	if _, err := rf.Seek(size, io.SeekStart); err != nil {
		return nil, err
	}
	for code, b := range pending {
		if code == EventOutput || code == EventInput {
			c.pending[code] = append([]byte(nil), b...)
		}
	}
	c.w = bufio.NewWriterSize(writerFunc(c.write), bufferSize)
	return c, nil
}

// Resume goes on recording a session an agent that stopped left open:
// login's session id, whose token is token. It returns the session's
// watch and how many of its frames the recording holds. A session that
// can't be resumed is ended. The session stays held while the attempt
// reads and reopens it, and moves to live only once it succeeded.
func (sp *Spool) Resume(ctx context.Context, id, token, login string) (gateway.SessionTap, uint64, error) {
	if !sp.claim(id) {
		return nil, 0, errNotResumable
	}
	t, n, err := sp.resume(ctx, id, token, login)
	return sp.finish(id, t, n, err)
}

// finish ends a claimed session's attempt to resume it, with what
// resume returned.
func (sp *Spool) finish(id string, t *tap, n uint64, err error) (gateway.SessionTap, uint64, error) {
	if errors.Is(err, errBadResume) {
		// Another account's, or a wrong token: the session waits for its
		// own wrapper, within its window and its attempts.
		sp.release(id, false, true, nil)
		return nil, 0, errNotResumable
	}
	if err != nil {
		sp.release(id, false, false, nil)
		return nil, 0, err
	}
	// When its access was taken away meanwhile, the recording is closed,
	// with the marker the attempt wrote, before the session ends.
	if !sp.release(id, true, false, func() {
		t.suspended = true
		if t.cast != nil {
			_, _ = t.cast.Close()
		}
	}) {
		return nil, 0, errNotResumable
	}
	return t, n, nil
}

// errBadResume means an attempt to resume a session named another
// account, or a wrong token.
var errBadResume = errors.New("recording: not this session's wrapper")

// resume reads and reopens a claimed session.
func (sp *Spool) resume(ctx context.Context, id, token, login string) (*tap, uint64, error) {
	e, err := sp.read(id)
	if err != nil {
		return nil, 0, err
	}
	r := e.Resume
	if e.End != nil || r == nil {
		return nil, 0, errNotResumable
	}
	if e.Login != login || subtle.ConstantTimeCompare([]byte(hashToken(token)), []byte(r.TokenHash)) != 1 {
		return nil, 0, errBadResume
	}
	t := &tap{s: sp.svc, ctx: context.WithoutCancel(ctx), width: defaultWidth, height: defaultHeight,
		info: gateway.TapInfo{User: auth.User{Username: e.Login}, Target: gateway.Target{Login: e.Login},
			ClientIP: e.ClientAddr, Key: e.KeyFingerprint, Lease: e.Lease},
		pty: e.PTY, started: true, input: r.Input, bytesIn: r.BytesIn, bytesOut: r.BytesOut, exit: r.Exit, signal: r.Signal,
		token: token, resume: r, uptime: e.Uptime,
		sess: Session{ID: e.ID, Kind: e.Kind, Login: e.Login, Command: e.Command,
			CommandBytes: e.CommandBytes, Transfer: e.Transfer, PTY: e.PTY, StartedAt: e.StartedAt,
			ClientAddr: e.ClientAddr, Path: PathDirect}}
	if e.Recorded {
		c, err := sp.reopen(e, r)
		if err == nil {
			err = c.Marker("recording resumed: the agent that records the session restarted")
		}
		if err != nil {
			if c != nil {
				_, _ = c.Close()
			}
			return nil, 0, err
		}
		t.cast, t.sess.Recording = c, &Recording{SessionID: e.ID, Policy: r.Policy, State: StateRecording}
	}
	return t, r.Frames, nil
}

// reopen opens a resumed session's recording where the agent saved it.
// The file counts toward the spool's total as it is: the spool counted
// it when it started.
func (sp *Spool) reopen(e SpoolEntry, r *SpoolResume) (*Cast, error) {
	path := filepath.Clean(sp.CastPath(e.ID))
	f, err := os.OpenFile(path, os.O_RDWR|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	c, err := continueCast(&cappedFile{File: f, sp: sp, size: info.Size()}, f, e.StartedAt, r.CastSize, r.Pending, sp.svc.clk)
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return c, nil
}

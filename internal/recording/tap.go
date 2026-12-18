package recording

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/activity"
	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/gateway"
)

var _ gateway.Tap = (*Service)(nil)

// Open returns the watch of a session channel the gateway opened, for
// gateway.Options.Tap. Nothing is written until the client asks for a
// shell, a command or a subsystem.
func (s *Service) Open(ctx context.Context, info gateway.TapInfo) gateway.SessionTap {
	return &tap{s: s, ctx: context.WithoutCancel(ctx), info: info, width: defaultWidth, height: defaultHeight}
}

// tap is one session channel's watch.
type tap struct {
	s    *Service
	ctx  context.Context
	info gateway.TapInfo

	mu       sync.Mutex
	pty      bool
	term     string
	width    int
	height   int
	started  bool
	sess     Session
	owner    string
	cast     *Cast
	input    bool
	failed   bool
	exit     *int
	signal   string
	bytesIn  int64
	bytesOut int64
}

// The payloads of the session requests a tap reads (RFC 4254 §6).
type (
	ptyReq struct {
		Term          string
		Columns, Rows uint32
		Width, Height uint32
		Modes         string
	}
	windowChange struct {
		Columns, Rows uint32
		Width, Height uint32
	}
	execReq struct {
		Command string
	}
	exitStatus struct {
		Status uint32
	}
	exitSignal struct {
		Signal     string
		CoreDumped bool
		Error      string
		Lang       string
	}
)

// size is a terminal dimension from a request, within what a player
// shows: at least 1 and at most 1000.
func size(n uint32, def int) int {
	switch {
	case n == 0:
		return def
	case n > 1000:
		return 1000
	}
	return int(n)
}

func (t *tap) Request(fromUser bool, typ string, payload []byte) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !fromUser {
		switch typ {
		case "exit-status":
			var m exitStatus
			if ssh.Unmarshal(payload, &m) == nil {
				n := int(m.Status)
				t.exit = &n
			}
		case "exit-signal":
			var m exitSignal
			if ssh.Unmarshal(payload, &m) == nil {
				t.signal = cut(m.Signal, 32)
			}
		}
		return nil
	}
	switch typ {
	case "pty-req":
		var m ptyReq
		if ssh.Unmarshal(payload, &m) == nil && !t.started {
			t.pty, t.term = true, cut(m.Term, 64)
			t.width, t.height = size(m.Columns, defaultWidth), size(m.Rows, defaultHeight)
		}
	case "window-change":
		var m windowChange
		if ssh.Unmarshal(payload, &m) == nil {
			t.width, t.height = size(m.Columns, t.width), size(m.Rows, t.height)
			if t.cast != nil {
				return t.check(t.cast.Resize(t.width, t.height))
			}
		}
	case "shell":
		return t.start(KindSSH, "")
	case "exec", "subsystem":
		var m execReq
		if err := ssh.Unmarshal(payload, &m); err != nil {
			// The server refuses a request it can't read; nothing starts.
			return nil
		}
		kind := KindExec
		if typ == "subsystem" && m.Command == "sftp" {
			kind = KindSFTP
		}
		return t.start(kind, m.Command)
	}
	return nil
}

// check turns a recording's write error into the refusal that ends the
// session. t.mu is held.
func (t *tap) check(err error) error {
	if err == nil || errors.Is(err, ErrClosed) {
		return nil
	}
	if !t.failed {
		t.failed = true
		t.s.log.Error("recording: writing a recording; ending the session", slog.String("session", t.sess.ID),
			slog.String("error", err.Error()))
	}
	return refuseRecording
}

func (t *tap) Output(p []byte) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.bytesOut += int64(len(p))
	if t.cast == nil {
		return nil
	}
	return t.check(t.cast.Event(EventOutput, p))
}

func (t *tap) Input(p []byte) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.bytesIn += int64(len(p))
	if t.cast == nil || !t.input {
		return nil
	}
	return t.check(t.cast.Event(EventInput, p))
}

// start starts the session: its row, its audit entry and activity line,
// and its recording when the policy asks for one. A second shell, command
// or subsystem on the channel starts nothing; the server refuses it.
// t.mu is held.
func (t *tap) start(kind, command string) error {
	if t.started {
		return nil
	}
	s, ctx := t.s, t.ctx
	target := t.info.Target
	ti, err := s.o.Lookup(ctx, target)
	if err != nil {
		s.log.Error("recording: looking up a session's target", slog.String("target", target.Agent.String()),
			slog.String("error", err.Error()))
		return refuseStart
	}
	now := s.clk.Now()
	t.owner = ti.OwnerID
	t.sess = Session{ID: newID(), TargetKind: target.Agent.Kind, TargetID: target.Agent.ID, TargetName: target.Name,
		OwnerID: ti.OwnerID, UserID: t.info.User.ID, Username: t.info.User.Username, Login: target.Login, Kind: kind,
		Path: PathGateway, Command: cut(command, maxCommand), PTY: t.pty, StartedAt: now, ClientAddr: t.info.ClientIP}
	policy := ti.Policy
	if fileTransfer(kind, command) {
		policy = PolicyOff
	}
	var rec *Recording
	var abs string
	if policy == PolicyOutput || policy == PolicyOutputInput {
		rec = &Recording{ID: newID(), SessionID: t.sess.ID, Policy: policy, State: StateRecording}
		rec.LocalPath = localPath(rec.ID, now)
		if t.cast, abs, err = t.create(rec, now); err != nil {
			s.log.Error("recording: opening a recording; refusing the session", slog.String("user", t.info.User.Username),
				slog.String("target", target.Agent.String()), slog.String("error", err.Error()))
			s.auditRefused(ctx, t.info, kind, err)
			return refuseRecording
		}
		t.input = policy == PolicyOutputInput && t.pty
		t.sess.Recording = rec
	}
	ret := s.o.Retention()
	err = s.o.Feed.Tx(ctx, func(tx *sql.Tx, record activity.RecordFunc) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO sessions (id, seq, target_kind, target_id, target_name, user_id, login, kind,
			path, command, pty, started_at, client_addr)
			VALUES (?, (SELECT coalesce(max(seq), 0) + 1 FROM sessions), ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			t.sess.ID, t.sess.TargetKind, t.sess.TargetID, t.sess.TargetName, t.sess.UserID, nullString(t.sess.Login),
			kind, PathGateway, nullString(t.sess.Command), t.pty, now.UTC(), nullString(t.sess.ClientAddr)); err != nil {
			return err
		}
		details := map[string]any{"session_id": t.sess.ID, "kind": kind, "login": t.sess.Login, "policy": PolicyOff}
		if rec != nil {
			if _, err := tx.ExecContext(ctx, `INSERT INTO recordings (id, session_id, policy, state, local_path, archive_after,
				local_retention, archive_retention) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
				rec.ID, t.sess.ID, rec.Policy, rec.State, rec.LocalPath, seconds(ret.ArchiveAfter), seconds(ret.Local),
				seconds(ret.Archive)); err != nil {
				return err
			}
			details["policy"], details["recording_id"] = rec.Policy, rec.ID
		}
		if err := s.o.Recorder.RecordTx(ctx, tx, audit.Entry{At: now, Action: auditStart, Actor: t.actor(),
			Target: t.target(), Details: details}); err != nil {
			return err
		}
		return record(activity.Entry{At: now, Kind: activity.KindSession, Action: auditStart, ActorID: t.sess.UserID,
			ActorName: t.sess.Username, OwnerID: t.owner, TargetType: t.sess.TargetKind, TargetID: t.sess.TargetID,
			TargetName: t.sess.TargetName, Summary: kind + " session started"})
	})
	if err != nil {
		s.log.Error("recording: starting a session", slog.String("error", err.Error()))
		if t.cast != nil {
			_, _ = t.cast.Close()
			_ = os.Remove(abs)
			t.cast = nil
		}
		return refuseStart
	}
	t.started = true
	return nil
}

// create opens a recording's file and writes its header.
func (t *tap) create(rec *Recording, now time.Time) (*Cast, string, error) {
	abs, err := t.s.abs(rec.LocalPath)
	if err != nil {
		return nil, "", err
	}
	if err := os.MkdirAll(filepath.Dir(abs), 0o700); err != nil {
		return nil, "", err
	}
	f, err := t.s.create(abs)
	if err != nil {
		return nil, "", err
	}
	h := Header{Width: t.width, Height: t.height, Timestamp: now.Unix(), Title: t.info.User.Username + " on " + t.info.Target.Name}
	if t.sess.Kind != KindSSH {
		h.Command = t.sess.Command
	}
	if t.term != "" {
		h.Env = map[string]string{"TERM": t.term}
	}
	c, err := NewCast(f, h, t.s.clk)
	if err == nil {
		// The session's start is the timeline's first marker; its end,
		// the last event, is past where the player shows markers.
		err = c.Marker(t.sess.Kind + " session started")
	}
	if err != nil {
		_ = f.Close()
		_ = os.Remove(abs)
		return nil, "", err
	}
	return c, abs, nil
}

func (t *tap) actor() *audit.Actor {
	return &audit.Actor{Kind: audit.KindUser, ID: t.info.User.ID, Name: t.info.User.Username}
}

func (t *tap) target() audit.Target {
	return audit.Target{Type: t.info.Target.Agent.Kind, ID: t.info.Target.Agent.ID, Name: t.info.Target.Name}
}

// auditRefused audits a session refused because its recording couldn't
// be opened.
func (s *Service) auditRefused(ctx context.Context, info gateway.TapInfo, kind string, err error) {
	actx := audit.WithRequest(ctx, audit.Request{ClientIP: info.ClientIP, Pattern: "ssh"})
	if rerr := s.o.Recorder.Record(actx, audit.Entry{Action: auditStart, Outcome: audit.OutcomeFailure, Code: EndRecordingFailed,
		Actor:   &audit.Actor{Kind: audit.KindUser, ID: info.User.ID, Name: info.User.Username},
		Target:  audit.Target{Type: info.Target.Agent.Kind, ID: info.Target.Agent.ID, Name: info.Target.Name},
		Details: map[string]any{"kind": kind, "error": err.Error()}}); rerr != nil {
		s.log.Error("recording: auditing a refused session", slog.String("error", rerr.Error()))
	}
}

// Close ends the session: the recording gets a marker saying how it
// ended and is flushed, fsynced and closed, and the row its end.
func (t *tap) Close(reason string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.started {
		return
	}
	s, ctx := t.s, t.ctx
	now := s.clk.Now()
	var label string
	switch {
	case t.failed:
		reason, label = EndRecordingFailed, "recording failed; session ended"
	case t.exit != nil:
		reason, label = EndExit, fmt.Sprintf("session ended: exit %d", *t.exit)
	case t.signal != "":
		reason, label = EndSignal, "session ended: signal "+t.signal
	case reason == gateway.EndClient:
		label = "session ended: the client disconnected"
	default:
		label = "session ended: the server closed the connection"
	}
	var res *Result
	state := ""
	if t.cast != nil {
		if !t.failed {
			_ = t.cast.Marker(label)
		}
		out, err := t.cast.Close()
		if err != nil {
			s.log.Error("recording: closing a recording", slog.String("session", t.sess.ID), slog.String("error", err.Error()))
			reason = EndRecordingFailed
		}
		res, state = &out, StateLocal
	}
	dur := now.Sub(t.sess.StartedAt)
	err := s.o.Feed.Tx(ctx, func(tx *sql.Tx, record activity.RecordFunc) error {
		var exit any
		if t.exit != nil {
			exit = *t.exit
		}
		if _, err := tx.ExecContext(ctx, `UPDATE sessions SET ended_at = ?, end_reason = ?, exit_status = ?, bytes_in = ?,
			bytes_out = ? WHERE id = ?`, now.UTC(), reason, exit, t.bytesIn, t.bytesOut, t.sess.ID); err != nil {
			return err
		}
		details := map[string]any{"session_id": t.sess.ID, "kind": t.sess.Kind, "reason": reason, "bytes_in": t.bytesIn,
			"bytes_out": t.bytesOut, "duration_seconds": int64(dur.Seconds())}
		if t.exit != nil {
			details["exit_status"] = *t.exit
		}
		if t.sess.Recording != nil {
			if err := finishRecording(ctx, tx, t.sess.Recording.ID, state, res, reason == EndRecordingFailed); err != nil {
				return err
			}
			details["recording_id"], details["size_bytes"], details["sha256"] = t.sess.Recording.ID, res.Size, res.SHA256
		}
		e := audit.Entry{At: now, Action: auditEnd, Actor: t.actor(), Target: t.target(), Details: details}
		if reason == EndRecordingFailed {
			e.Outcome, e.Code = audit.OutcomeFailure, EndRecordingFailed
		}
		if err := s.o.Recorder.RecordTx(ctx, tx, e); err != nil {
			return err
		}
		return record(activity.Entry{At: now, Kind: activity.KindSession, Action: auditEnd, ActorID: t.sess.UserID,
			ActorName: t.sess.Username, OwnerID: t.owner, TargetType: t.sess.TargetKind, TargetID: t.sess.TargetID,
			TargetName: t.sess.TargetName, Summary: t.sess.Kind + " session ended  " + Short(dur)})
	})
	if err != nil {
		// The row stays open; Recover closes it at the next start.
		s.log.Error("recording: ending a session", slog.String("session", t.sess.ID), slog.String("error", err.Error()))
	}
	t.cast = nil
	if s.onEnd != nil {
		s.onEnd(t.sess.ID)
	}
}

func nullString(s string) sql.NullString { return sql.NullString{String: s, Valid: s != ""} }

// seconds is a retention value as stored: whole seconds, null when unset.
func seconds(d time.Duration) sql.NullInt64 {
	return sql.NullInt64{Int64: int64(d / time.Second), Valid: d > 0}
}

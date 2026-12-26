package recording

import (
	"context"
	"database/sql"
	"log/slog"
	"time"

	"github.com/josegonzalez/tidepool/internal/activity"
	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/gateway"
)

// sink is where a tap keeps its sessions: the control server's database
// and recordings folder (the Service itself), or a server's agent's
// spool for a direct session (Spool), which uploads them later (§7.12).
// The tap decides what is recorded; the sink only keeps it.
type sink interface {
	// lookup finds the owner of a session's target and the policy it is
	// recorded with.
	lookup(ctx context.Context, info gateway.TapInfo) (TargetInfo, error)
	// path is the sessions' path: gateway or direct.
	path() string
	// file sets a new recording's LocalPath, for a session that started
	// at start, and returns the absolute path its file is made at.
	file(rec *Recording, start time.Time) (string, error)
	// started keeps a session that has just started, with its recording
	// when it has one; an error refuses the session.
	started(ctx context.Context, t *tap, rec *Recording) error
	// recorded keeps a recording that starts after its session did, as
	// a transfer's that stopped speaking its protocol.
	recorded(ctx context.Context, t *tap, rec *Recording) error
	// ended keeps a session's end.
	ended(ctx context.Context, t *tap, e ending) error
	// refused keeps a session refused because its recording couldn't be
	// opened.
	refused(ctx context.Context, info gateway.TapInfo, kind string, err error)
}

// ending is how a session ended, for sink.ended.
type ending struct {
	at     time.Time
	reason string
	// files is a transfer's file list, nil for any other session.
	files *fileLog
	// res and state are the closed recording's, when it has one.
	res   *Result
	state string
}

var _ sink = (*Service)(nil)

func (s *Service) lookup(ctx context.Context, info gateway.TapInfo) (TargetInfo, error) {
	return s.o.Lookup(ctx, info)
}

func (s *Service) path() string { return PathGateway }

func (s *Service) file(rec *Recording, start time.Time) (string, error) {
	rec.LocalPath = localPath(rec.ID, start)
	return s.abs(rec.LocalPath)
}

// retention is the retention a recording of a target with the
// retention ti stores: ti's values, and the global ones for those it
// doesn't set (§7.16).
func (s *Service) retention(ti Retention) Retention { return ti.or(s.o.Retention()) }

func (s *Service) started(ctx context.Context, t *tap, rec *Recording) error {
	ret := s.retention(t.retention)
	now := t.sess.StartedAt
	kind := t.sess.Kind
	return s.o.Feed.Tx(ctx, func(tx *sql.Tx, record activity.RecordFunc) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO sessions (id, seq, target_kind, target_id, target_name, user_id, login, kind,
			path, command, command_bytes, pty, started_at, client_addr, transfer, env_vars)
			VALUES (?, (SELECT coalesce(max(seq), 0) + 1 FROM sessions), ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			t.sess.ID, t.sess.TargetKind, t.sess.TargetID, t.sess.TargetName, t.sess.UserID, nullString(t.sess.Login),
			kind, PathGateway, nullString(t.sess.Command), nullBytes(t.sess.CommandBytes), t.sess.PTY, now.UTC(), nullString(t.sess.ClientAddr),
			nullString(t.sess.Transfer), nullBytes(int64(t.sess.EnvVars))); err != nil {
			return err
		}
		details := map[string]any{"session": t.sess.ID, "kind": kind, "login": t.sess.Login, "policy": PolicyOff}
		if rec != nil {
			if err := insertRecording(ctx, tx, rec, ret); err != nil {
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
}

// insertRecording adds a recording's row, with the retention in force.
func insertRecording(ctx context.Context, tx *sql.Tx, rec *Recording, ret Retention) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO recordings (id, session_id, policy, state, local_path, archive_after,
		local_retention, archive_retention) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		rec.ID, rec.SessionID, rec.Policy, rec.State, rec.LocalPath, seconds(ret.ArchiveAfter), seconds(ret.Local),
		seconds(ret.Archive))
	return err
}

func (s *Service) recorded(ctx context.Context, t *tap, rec *Recording) error {
	ret := s.retention(t.retention)
	return s.st.Tx(ctx, func(tx *sql.Tx) error { return insertRecording(ctx, tx, rec, ret) })
}

func (s *Service) ended(ctx context.Context, t *tap, e ending) error {
	dur := e.at.Sub(t.sess.StartedAt)
	return s.o.Feed.Tx(ctx, func(tx *sql.Tx, record activity.RecordFunc) error {
		var exit any
		if t.exit != nil {
			exit = *t.exit
		}
		if _, err := tx.ExecContext(ctx, `UPDATE sessions SET ended_at = ?, end_reason = ?, exit_status = ?, bytes_in = ?,
			bytes_out = ? WHERE id = ?`, e.at.UTC(), e.reason, exit, t.bytesIn, t.bytesOut, t.sess.ID); err != nil {
			return err
		}
		if e.files != nil {
			if err := saveFiles(ctx, tx, t.sess.ID, e.files); err != nil {
				return err
			}
		}
		details := map[string]any{"session": t.sess.ID, "kind": t.sess.Kind, "reason": e.reason, "bytes_in": t.bytesIn,
			"bytes_out": t.bytesOut, "duration_seconds": int64(dur.Seconds())}
		if t.exit != nil {
			details["exit_status"] = *t.exit
		}
		if t.sess.Recording != nil {
			if err := s.finishRecording(ctx, tx, t.sess.Recording.ID, e.state, e.res, e.reason == EndRecordingFailed); err != nil {
				return err
			}
			details["recording_id"], details["size_bytes"], details["sha256"] = t.sess.Recording.ID, e.res.Size, e.res.SHA256
		}
		ae := audit.Entry{At: e.at, Action: auditEnd, Actor: t.actor(), Target: t.target(), Details: details}
		if e.reason == EndRecordingFailed {
			ae.Outcome, ae.Code = audit.OutcomeFailure, EndRecordingFailed
		}
		if err := s.o.Recorder.RecordTx(ctx, tx, ae); err != nil {
			return err
		}
		return record(activity.Entry{At: e.at, Kind: activity.KindSession, Action: auditEnd, ActorID: t.sess.UserID,
			ActorName: t.sess.Username, OwnerID: t.owner, TargetType: t.sess.TargetKind, TargetID: t.sess.TargetID,
			TargetName: t.sess.TargetName, Summary: t.sess.Kind + " session ended  " + Short(dur)})
	})
}

// refused audits a session refused because its recording couldn't be
// opened.
func (s *Service) refused(ctx context.Context, info gateway.TapInfo, kind string, err error) {
	pattern := "ssh"
	switch {
	case info.Web:
		pattern = "web"
	case info.Mosh:
		pattern = "mosh"
	case info.Job != "":
		pattern = "job"
	}
	actx := audit.WithRequest(ctx, audit.Request{ClientIP: info.ClientIP, Pattern: pattern})
	if rerr := s.o.Recorder.Record(actx, audit.Entry{Action: auditStart, Outcome: audit.OutcomeFailure, Code: EndRecordingFailed,
		Actor:   &audit.Actor{Kind: audit.KindUser, ID: info.User.ID, Name: info.User.Username},
		Target:  audit.Target{Type: info.Target.Agent.Kind, ID: info.Target.Agent.ID, Name: info.Target.Name},
		Details: map[string]any{"kind": kind, "error": err.Error()}}); rerr != nil {
		s.log.Error("recording: auditing a refused session", slog.String("error", rerr.Error()))
	}
}

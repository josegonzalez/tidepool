package recording

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// sessionQuery reads sessions with their target's owner, their user's
// name and their recording.
const sessionQuery = `SELECT s.id, s.seq, s.target_kind, s.target_id, s.target_name, COALESCE(v.owner_id, ''), s.user_id,
	COALESCE(u.username, ''), COALESCE(s.login, ''), s.kind, s.path, COALESCE(s.command, ''), COALESCE(s.command_bytes, 0), s.pty, s.started_at, s.ended_at,
	COALESCE(s.end_reason, ''), s.exit_status, COALESCE(s.client_addr, ''), s.bytes_in, s.bytes_out,
	r.id, r.policy, r.state, r.local_path, r.size_bytes, r.sha256, COALESCE(r.incomplete, 0),
	COALESCE(s.transfer, ''), s.files_incomplete, s.files_omitted, COALESCE(s.forward_answer, ''), COALESCE(s.forward_port, 0),
	r.archive_ref, r.archived_at, r.rehydrated_at, r.deleted_at, COALESCE(r.legal_hold, 0), r.archive_after,
	r.local_retention, r.archive_retention, r.archive_error, COALESCE(r.legal_hold_reason, ''), COALESCE(r.legal_hold_by, ''),
	COALESCE(hu.username, ''), r.legal_hold_at, r.deleting_at
	FROM sessions s
	LEFT JOIN vms v ON s.target_kind = 'vm' AND v.id = s.target_id
	LEFT JOIN users u ON u.id = s.user_id
	LEFT JOIN recordings r ON r.session_id = s.id
	LEFT JOIN users hu ON hu.id = r.legal_hold_by`

type scanner interface{ Scan(dest ...any) error }

func scanSession(sc scanner) (Session, error) {
	var s Session
	var ended sql.NullTime
	var exit sql.NullInt64
	var rid, policy, state, path, sum sql.NullString
	var size sql.NullInt64
	var incomplete, hold bool
	var ref, archErr sql.NullString
	var archivedAt, rehydratedAt, deletedAt, heldAt, deletingAt sql.NullTime
	var holdReason, holdBy, holdByName string
	var after, local, arch sql.NullInt64
	err := sc.Scan(&s.ID, &s.Seq, &s.TargetKind, &s.TargetID, &s.TargetName, &s.OwnerID, &s.UserID, &s.Username, &s.Login,
		&s.Kind, &s.Path, &s.Command, &s.CommandBytes, &s.PTY, &s.StartedAt, &ended, &s.EndReason, &exit, &s.ClientAddr, &s.BytesIn, &s.BytesOut,
		&rid, &policy, &state, &path, &size, &sum, &incomplete, &s.Transfer, &s.FilesIncomplete, &s.FilesOmitted, &s.ForwardAnswer, &s.ForwardPort,
		&ref, &archivedAt, &rehydratedAt, &deletedAt, &hold, &after, &local, &arch, &archErr,
		&holdReason, &holdBy, &holdByName, &heldAt, &deletingAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Session{}, ErrNotFound
	}
	if err != nil {
		return Session{}, err
	}
	if ended.Valid {
		s.EndedAt = ended.Time
	}
	if exit.Valid {
		n := int(exit.Int64)
		s.ExitStatus = &n
	}
	if rid.Valid {
		s.Recording = &Recording{ID: rid.String, SessionID: s.ID, Policy: policy.String, State: state.String,
			LocalPath: path.String, Size: size.Int64, SHA256: sum.String, Incomplete: incomplete,
			ArchiveRef: ref.String, ArchivedAt: archivedAt.Time, RehydratedAt: rehydratedAt.Time, DeletedAt: deletedAt.Time,
			DeletingAt: deletingAt.Time,
			LegalHold:  hold, ArchiveError: archErr.String,
			Hold:      Hold{Reason: holdReason, ByID: holdBy, ByName: holdByName, At: heldAt.Time},
			Retention: Retention{ArchiveAfter: secs(after), Local: secs(local), Archive: secs(arch)}}
	}
	return s, nil
}

// secs is a stored retention value, 0 when unset.
func secs(n sql.NullInt64) time.Duration { return time.Duration(n.Int64) * time.Second }

func scanSessions(rows *sql.Rows) ([]Session, error) {
	defer func() { _ = rows.Close() }()
	var out []Session
	for rows.Next() {
		s, err := scanSession(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// Filter selects sessions, newest first.
type Filter struct {
	// TargetKind and TargetID limit the list to one target's sessions.
	TargetKind string
	TargetID   string
	// UserID limits it to one user's sessions.
	UserID string
	// VisibleTo limits it to the sessions a user may see without
	// acting as an admin: their own, and those on their servers.
	VisibleTo string
	// SharedTargets are servers whose sessions VisibleTo's user sees
	// too, whoever's they are: those shared with them with
	// view_sessions (§7.17.1).
	SharedTargets []string
	// TargetIDs, when set, limits it to these targets, for an API token
	// limited to servers.
	TargetIDs []string
	// From and To bound when the session started: From <= started_at <
	// To. Zero is open.
	From, To time.Time
	// Where, when set, is one more condition, SQL over the list's
	// aliases (s sessions, v vms, u users, r recordings) with Args for
	// its placeholders, as a search compiles (PRD §7.30.1).
	Where string
	Args  []any
	// Before is the seq to list from, exclusive; 0 lists from the
	// newest.
	Before int64
	// Limit is the most sessions returned; 50 when 0.
	Limit int
}

// List returns the sessions f selects, newest first.
func (s *Service) List(ctx context.Context, f Filter) ([]Session, error) {
	cond, args := f.where()
	var where []string
	if cond != "" {
		where = append(where, cond)
	}
	if f.Before > 0 {
		where = append(where, "s.seq < ?")
		args = append(args, f.Before)
	}
	q := sessionQuery
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	limit := f.Limit
	if limit <= 0 {
		limit = 50
	}
	q += " ORDER BY s.seq DESC LIMIT ?"
	args = append(args, limit)
	rows, err := s.st.ReadDB().QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	return scanSessions(rows)
}

// where returns f's conditions as SQL over the list's aliases, with
// their arguments, "" when it has none. Before and Limit aren't part of
// it.
func (f Filter) where() (string, []any) {
	var where []string
	var args []any
	if f.TargetID != "" {
		where = append(where, "s.target_kind = ? AND s.target_id = ?")
		args = append(args, f.TargetKind, f.TargetID)
	}
	if f.UserID != "" {
		where = append(where, "s.user_id = ?")
		args = append(args, f.UserID)
	}
	if f.VisibleTo != "" {
		cond := "s.user_id = ? OR v.owner_id = ?"
		args = append(args, f.VisibleTo, f.VisibleTo)
		if len(f.SharedTargets) > 0 {
			cond += " OR (s.target_kind = 'vm' AND s.target_id IN (?" + strings.Repeat(", ?", len(f.SharedTargets)-1) + "))"
			for _, id := range f.SharedTargets {
				args = append(args, id)
			}
		}
		where = append(where, "("+cond+")")
	}
	if len(f.TargetIDs) > 0 {
		where = append(where, "s.target_id IN (?"+strings.Repeat(", ?", len(f.TargetIDs)-1)+")")
		for _, id := range f.TargetIDs {
			args = append(args, id)
		}
	}
	if !f.From.IsZero() {
		where = append(where, "s.started_at >= ?")
		args = append(args, f.From.UTC())
	}
	if !f.To.IsZero() {
		where = append(where, "s.started_at < ?")
		args = append(args, f.To.UTC())
	}
	if f.Where != "" {
		where = append(where, "("+f.Where+")")
		args = append(args, f.Args...)
	}
	return strings.Join(where, " AND "), args
}

// Get returns a session.
func (s *Service) Get(ctx context.Context, id string) (Session, error) {
	return scanSession(s.st.ReadDB().QueryRowContext(ctx, sessionQuery+` WHERE s.id = ?`, id))
}

// ByRecording returns the session a recording belongs to.
func (s *Service) ByRecording(ctx context.Context, recordingID string) (Session, error) {
	return scanSession(s.st.ReadDB().QueryRowContext(ctx, sessionQuery+` WHERE r.id = ?`, recordingID))
}

// Files returns the files a transfer session listed, in the order they
// started: none while it runs, since they are kept when it ends.
func (s *Service) Files(ctx context.Context, sessionID string) ([]TransferFile, error) {
	rows, err := s.st.ReadDB().QueryContext(ctx, `SELECT path, direction, size_bytes, transferred_bytes, outcome,
		COALESCE(error, '') FROM session_files WHERE session_id = ? ORDER BY seq`, sessionID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []TransferFile{}
	for rows.Next() {
		var f TransferFile
		if err := rows.Scan(&f.Path, &f.Direction, &f.Size, &f.Transferred, &f.Outcome, &f.Error); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// OpenFile opens a recording's local copy for reading. A recording still
// being recorded, or not on this disk, answers ErrNotReady.
func (s *Service) OpenFile(r Recording) (*os.File, error) {
	if !r.OnDisk() {
		return nil, ErrNotReady
	}
	path, err := s.abs(r.LocalPath)
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Clean(path), os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotReady
	}
	return f, err
}

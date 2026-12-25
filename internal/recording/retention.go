package recording

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/josegonzalez/tidepool/internal/activity"
	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/jobs"
	"github.com/josegonzalez/tidepool/internal/recording/archive"
)

// Recording retention and archive (PRD §7.16). Recordings follow the
// Logpond archive model: each is copied to the archive backend
// archive_after its session ended, its local copy deleted local after
// that once archived, and its archive copy deleted archive after it
// ended. The values are the ones stored with the recording when its
// session started; one that is unset takes the global value of
// retention.recordings, and the deletions never come before
// retention.recordings.floor as it is then. A recording under legal
// hold (§7.30.4) is never deleted; the next sweep after its hold is
// lifted deletes what is due. A rehydrated copy, fetched back for
// playback, is deleted local after it was fetched.
//
// Without an archive backend (archive.backend none) a recording is kept
// on the disk and deleted once its archive retention has passed. The
// default backend, s3, without storage.object_storage archives and
// deletes nothing, and says so on "Needs attention".
//
// The sweep is a job (KindRetention), queued at startup and every
// RetentionEvery. It queues an archive job per recording due
// (KindArchive), deletes the local copies due itself, queues an archive
// deletion per recording due (KindArchiveDelete), and removes recording
// files no row names, which a removal that failed or a crash left.
//
// An archived recording's archive_ref names its backend and the object's
// whole key there (archive.MakeRef). A recording whose backend isn't
// the one configured now is never looked for elsewhere nor marked
// deleted: rehydrating it is refused with ErrArchiveUnavailable, its
// deletion waits, and "Needs attention" lists it.

// Job kinds.
const (
	KindRetention     = "recording.retention"
	KindArchive       = "recording.archive"
	KindArchiveDelete = "recording.archive_delete"
	KindRehydrate     = "recording.rehydrate"
)

// RetentionEvery is how often the retention sweep runs.
const RetentionEvery = time.Hour

// Attempts and timeouts of the jobs.
const (
	archiveAttempts   = 5
	rehydrateAttempts = 3
	transferTimeout   = 30 * time.Minute
	sweepTimeout      = 10 * time.Minute
	// sweepBatch is the most recordings a sweep acts on per kind, so a
	// long backlog is worked through over several sweeps.
	sweepBatch = 1000
	// ArchiveRetryAfter is how long after an archive failed for good the
	// sweep tries it again, so recordings that keep failing don't keep
	// the others waiting behind them.
	ArchiveRetryAfter = 6 * time.Hour
)

// Audit and feed actions.
const (
	auditRehydrate      = "recording.rehydrate"
	auditDelete         = "recording.delete"
	actionArchiveFailed = "recording.archive_failed"
)

// ErrDeleted means a recording was deleted for good: it is in neither
// the recordings folder nor the archive.
var ErrDeleted = errors.New("recording: the recording was deleted under its retention")

// ErrArchiveUnavailable means a recording is in an archive backend that
// isn't configured now.
var ErrArchiveUnavailable = errors.New("recording: the recording's archive backend isn't configured")

// recordingPayload is the payload of the jobs about one recording.
type recordingPayload struct {
	RecordingID string `json:"recording_id"`
}

// registerJobs registers the archive's job handlers on the queue.
func (s *Service) registerJobs(q *jobs.Queue) {
	q.Register(KindRetention, s.runSweep, jobs.AttemptTimeout(sweepTimeout), jobs.Concurrency(1))
	q.Register(KindArchive, s.runArchive, jobs.AttemptTimeout(transferTimeout), jobs.Concurrency(2))
	q.Register(KindArchiveDelete, s.runArchiveDelete, jobs.AttemptTimeout(transferTimeout), jobs.Concurrency(2))
	q.Register(KindRehydrate, s.runRehydrate, jobs.AttemptTimeout(transferTimeout), jobs.Concurrency(2))
}

// RunJob runs one attempt of a job of the archive's kinds with its
// handler, for tests and tools that run jobs without the queue's
// workers.
func (s *Service) RunJob(ctx context.Context, job jobs.Job) error {
	switch job.Kind {
	case KindRetention:
		return s.runSweep(ctx, job)
	case KindArchive:
		return s.runArchive(ctx, job)
	case KindArchiveDelete:
		return s.runArchiveDelete(ctx, job)
	case KindRehydrate:
		return s.runRehydrate(ctx, job)
	}
	return fmt.Errorf("recording: no handler for the job kind %q", job.Kind)
}

func (s *Service) runSweep(ctx context.Context, _ jobs.Job) error { return s.Sweep(ctx) }

// backend returns the archive backend in force, archive.ErrNoBackend
// when there is none.
func (s *Service) backend() (archive.Backend, error) {
	if s.o.Config == nil {
		return nil, archive.ErrNoBackend
	}
	return archive.For(archive.Options{Config: s.o.Config, HTTP: s.o.HTTP, Clock: s.clk})
}

// backendOf returns the backend of an archived recording's ref, with
// ErrArchiveUnavailable when it isn't the backend configured now.
func (s *Service) backendOf(ref string) (archive.Backend, error) {
	name, _, err := archive.ParseRef(ref)
	if err != nil {
		return nil, err
	}
	b, err := s.backend()
	switch {
	case errors.Is(err, archive.ErrNoBackend):
		return nil, fmt.Errorf("%w: it is in the %s archive, which isn't configured", ErrArchiveUnavailable, name)
	case err != nil:
		return nil, err
	case b.Name() != name:
		return nil, fmt.Errorf("%w: it is in the %s archive, and archive.backend is %s", ErrArchiveUnavailable, name, b.Name())
	}
	return b, nil
}

// ArchiveAvailable reports whether an archived recording can be fetched
// back now: nil, or ErrArchiveUnavailable when its backend isn't the one
// configured.
func (s *Service) ArchiveAvailable(r Recording) error {
	_, err := s.backendOf(r.ArchiveRef)
	return err
}

// archiveOff reports whether recordings are kept without an archive
// on purpose (archive.backend none).
func (s *Service) archiveOff() bool {
	return s.o.Config != nil && s.o.Config().Archive.Backend == archive.BackendNone
}

// floor returns retention.recordings.floor as it is now.
func (s *Service) floor() Retention {
	if s.o.Config == nil {
		return Retention{}
	}
	f := s.o.Config().Retention.Recordings.Floor
	return Retention{Local: f.Local.Std(), Archive: f.Archive.Std()}
}

// RunRetention queues the retention sweep at once and every
// RetentionEvery until ctx ends. It does nothing without a queue.
func (s *Service) RunRetention(ctx context.Context) {
	if s.o.Queue == nil {
		return
	}
	t := s.clk.NewTicker(RetentionEvery)
	defer t.Stop()
	for {
		if _, _, err := s.o.Queue.Enqueue(ctx, KindRetention, struct{}{}, jobs.DedupeKey(KindRetention),
			jobs.MaxAttempts(1)); err != nil && ctx.Err() == nil {
			s.log.Error("recording: queueing the retention sweep", slog.String("error", err.Error()))
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C():
		}
	}
}

// due is a recording the sweep acts on.
type due struct {
	id, path, ref string
}

// dueQuery lists the recordings whose stage is due: cond on the
// recording r and its session s, with the delay in seconds from the
// time named by from, at most sweepBatch of them.
func (s *Service) dueQuery(ctx context.Context, cond, from, delay string, args ...any) ([]due, error) {
	q := `SELECT r.id, COALESCE(r.local_path, ''), COALESCE(r.archive_ref, '') FROM recordings r
		JOIN sessions s ON s.id = r.session_id
		WHERE ` + cond + ` AND ` + from + ` IS NOT NULL AND unixepoch(` + from + `) + (` + delay + `) <= ?
		ORDER BY ` + from + ` LIMIT ?`
	rows, err := s.st.ReadDB().QueryContext(ctx, q, append(args, s.clk.Now().Unix(), sweepBatch)...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []due
	for rows.Next() {
		var d due
		if err := rows.Scan(&d.id, &d.path, &d.ref); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// delayExpr is the delay of a stored retention column, the global value
// when it is unset, and at least floor.
func delayExpr(column string) string {
	return `max(COALESCE(` + column + `, ?), ?)`
}

// Sweep runs the retention once: it queues the archive of each
// recording due, deletes the local copies due, and queues the archive
// deletion of each recording due. Each step logs what fails and goes on.
func (s *Service) Sweep(ctx context.Context) error {
	g := s.o.Retention()
	fl := s.floor()
	var errs []error
	b, berr := s.backend()
	switch {
	case berr == nil:
		if err := s.queueArchives(ctx, g); err != nil {
			errs = append(errs, fmt.Errorf("queueing archives: %w", err))
		}
	case !errors.Is(berr, archive.ErrNoBackend):
		errs = append(errs, berr)
	}
	current := ""
	if berr == nil {
		current = b.Name()
	}
	if err := s.deleteLocal(ctx, g, fl, current); err != nil {
		errs = append(errs, fmt.Errorf("deleting local copies: %w", err))
	}
	if berr == nil {
		if err := s.queueArchiveDeletes(ctx, g, fl, b.Name()); err != nil {
			errs = append(errs, fmt.Errorf("queueing archive deletions: %w", err))
		}
	}
	if s.archiveOff() {
		if err := s.deleteUnarchived(ctx, g, fl); err != nil {
			errs = append(errs, fmt.Errorf("deleting recordings kept without an archive: %w", err))
		}
	}
	// Removals that failed, and files a crash left, go now.
	s.sweep(ctx)
	return errors.Join(errs...)
}

func (s *Service) queueArchives(ctx context.Context, g Retention) error {
	list, err := s.dueQuery(ctx, `r.state = 'local' AND r.local_path IS NOT NULL
		AND (r.archive_failed_at IS NULL OR unixepoch(r.archive_failed_at) + ? <= ?)`, `s.ended_at`,
		`COALESCE(r.archive_after, ?)`, int64(ArchiveRetryAfter/time.Second), s.clk.Now().Unix(),
		int64(g.ArchiveAfter/time.Second))
	if err != nil {
		return err
	}
	for _, d := range list {
		if _, _, err := s.o.Queue.Enqueue(ctx, KindArchive, recordingPayload{RecordingID: d.id},
			jobs.DedupeKey(d.id), jobs.MaxAttempts(archiveAttempts)); err != nil {
			return err
		}
	}
	return nil
}

// queueArchiveDeletes queues the deletion of the archived recordings due
// that are in the backend named name, the one configured.
func (s *Service) queueArchiveDeletes(ctx context.Context, g, fl Retention, name string) error {
	list, err := s.dueQuery(ctx, `r.state IN ('archived', 'rehydrated') AND (r.legal_hold = 0 OR r.deleting_at IS NOT NULL)
		AND r.archive_ref LIKE ?`, `s.ended_at`, delayExpr("r.archive_retention"), name+":%",
		int64(g.Archive/time.Second), int64(fl.Archive/time.Second))
	if err != nil {
		return err
	}
	for _, d := range list {
		if _, _, err := s.o.Queue.Enqueue(ctx, KindArchiveDelete, recordingPayload{RecordingID: d.id},
			jobs.DedupeKey(d.id), jobs.RetryForever()); err != nil {
			return err
		}
	}
	return nil
}

// deleteLocal deletes the local copies of archived recordings past
// their local retention from their session's end, and rehydrated
// copies past it from when they were fetched. Only those archived in
// the backend named name, the one configured, lose their local copy: a
// stranded recording's local copy is the only one that can be read.
func (s *Service) deleteLocal(ctx context.Context, g, fl Retention, name string) error {
	local, floor := int64(g.Local/time.Second), int64(fl.Local/time.Second)
	archived, err := s.dueQuery(ctx, `r.state = 'archived' AND r.local_path IS NOT NULL AND r.legal_hold = 0
		AND r.archive_ref LIKE ?`, `s.ended_at`, delayExpr("r.local_retention"), name+":%", local, floor)
	if err != nil {
		return err
	}
	rehydrated, err := s.dueQuery(ctx, `r.state = 'rehydrated' AND r.local_path IS NOT NULL AND r.legal_hold = 0
		AND r.archive_ref LIKE ?`, `r.rehydrated_at`, delayExpr("r.local_retention"), name+":%", local, floor)
	if err != nil {
		return err
	}
	for _, d := range append(archived, rehydrated...) {
		// The row goes first, so a crash leaves at worst a file no row
		// names, which the next sweep removes. The file removed is the one
		// the row named as it changed, read in the same transaction.
		var rel string
		err := s.st.Tx(ctx, func(tx *sql.Tx) error {
			if err := tx.QueryRowContext(ctx, `SELECT local_path FROM recordings WHERE id = ? AND local_path IS NOT NULL`,
				d.id).Scan(&rel); err != nil {
				return err
			}
			res, err := tx.ExecContext(ctx, `UPDATE recordings SET state = 'archived', local_path = NULL, rehydrated_at = NULL
				WHERE id = ? AND local_path = ? AND state IN ('archived', 'rehydrated') AND archive_ref IS NOT NULL
				AND legal_hold = 0`, d.id, rel)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n == 0 {
				return sql.ErrNoRows
			}
			return nil
		})
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return err
		}
		s.removeLocal(rel)
	}
	return nil
}

// deleteUnarchived deletes the recordings kept without an archive once
// their archive retention has passed.
func (s *Service) deleteUnarchived(ctx context.Context, g, fl Retention) error {
	list, err := s.dueQuery(ctx, `r.state = 'local' AND r.legal_hold = 0`, `s.ended_at`, delayExpr("r.archive_retention"),
		int64(g.Archive/time.Second), int64(fl.Archive/time.Second))
	if err != nil {
		return err
	}
	for _, d := range list {
		if _, err := s.markDeleted(ctx, d.id, StateLocal, StateLocal); err != nil {
			return err
		}
	}
	return nil
}

// removeLocal removes a local copy, logging what fails; the next sweep
// removes one that failed, as no row names it any more.
func (s *Service) removeLocal(rel string) {
	path, err := s.abs(rel)
	if err == nil {
		err = os.Remove(path)
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		s.log.Error("recording: deleting a local copy", slog.String("path", rel), slog.String("error", err.Error()))
	}
}

// markDeleted marks a recording deleted for good, when it is still in
// state a or b and isn't held (or its deletion was claimed before a
// hold), with a recording.delete entry by the system, and removes the
// local copy the row named.
func (s *Service) markDeleted(ctx context.Context, id, a, b string) (bool, error) {
	sess, err := s.ByRecording(ctx, id)
	if err != nil {
		return false, err
	}
	ok := false
	var rel sql.NullString
	err = s.st.Tx(ctx, func(tx *sql.Tx) error {
		if err := tx.QueryRowContext(ctx, `SELECT local_path FROM recordings WHERE id = ?`, id).Scan(&rel); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `UPDATE recordings SET state = 'deleted', local_path = NULL, rehydrated_at = NULL,
			deleted_at = ? WHERE id = ? AND local_path IS ? AND (legal_hold = 0 OR deleting_at IS NOT NULL) AND state IN (?, ?)`,
			s.clk.Now().UTC(), id, rel, a, b)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			rel = sql.NullString{}
			return nil
		}
		ok = true
		return s.o.Recorder.RecordTx(ctx, tx, audit.Entry{Action: auditDelete,
			Actor:  &audit.Actor{Kind: audit.KindSystem, Name: "system"},
			Target: audit.Target{Type: sess.TargetKind, ID: sess.TargetID, Name: sess.TargetName},
			Details: map[string]any{"recording_id": id, "session": sess.ID, "archived": sess.Recording.ArchiveRef != "",
				"reason": "retention"}})
	})
	if err == nil && rel.Valid {
		s.removeLocal(rel.String)
	}
	return ok, err
}

func (s *Service) payload(job jobs.Job) (Session, error) {
	var p recordingPayload
	if err := job.Decode(&p); err != nil {
		return Session{}, jobs.Permanent(err)
	}
	sess, err := s.ByRecording(context.Background(), p.RecordingID)
	if errors.Is(err, ErrNotFound) {
		return Session{}, jobs.Permanent(err)
	}
	return sess, err
}

// runArchive copies a recording to the archive backend.
func (s *Service) runArchive(ctx context.Context, job jobs.Job) error {
	sess, err := s.payload(job)
	if err != nil {
		return err
	}
	r := sess.Recording
	if r.State != StateLocal || r.LocalPath == "" {
		return nil
	}
	err = s.archiveOne(ctx, *r)
	if err == nil {
		return nil
	}
	s.log.Error("recording: archiving a recording", slog.String("recording", r.ID), slog.String("error", err.Error()))
	if job.MaxAttempts > 0 && job.Attempts >= job.MaxAttempts {
		s.archiveFailed(ctx, sess, err)
	}
	return jobs.Safe(err)
}

func (s *Service) archiveOne(ctx context.Context, r Recording) error {
	b, err := s.backend()
	if err != nil {
		return err
	}
	path, err := s.abs(r.LocalPath)
	if err != nil {
		return err
	}
	if r.SHA256 == "" {
		// A recording closed without its size and checksum, as one the
		// server couldn't repair after a crash, gets them from its file
		// first, so its archived copy can be checked when it comes back.
		if r.Size, r.SHA256, err = s.measure(ctx, r.ID, path); err != nil {
			return err
		}
	}
	// The archive layout mirrors the recordings folder (§10.2).
	ref, err := b.Put(ctx, filepath.ToSlash(r.LocalPath), path, r.Size, r.SHA256)
	if err != nil {
		return err
	}
	_, err = s.st.DB().ExecContext(ctx, `UPDATE recordings SET state = 'archived', archive_ref = ?, archived_at = ?, archive_error = NULL,
		archive_failed_at = NULL WHERE id = ? AND state = 'local'`, ref, s.clk.Now().UTC(), r.ID)
	return err
}

// measure reads a recording's file for its size and SHA-256 and stores
// them with it.
func (s *Service) measure(ctx context.Context, id, path string) (int64, string, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0) // #nosec G304 -- under the recordings folder (abs).
	if err != nil {
		return 0, "", fmt.Errorf("reading the recording for its checksum: %w", err)
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return 0, "", fmt.Errorf("reading the recording for its checksum: %w", err)
	}
	sum := hex.EncodeToString(h.Sum(nil))
	if _, err := s.st.DB().ExecContext(ctx, `UPDATE recordings SET size_bytes = ?, sha256 = ? WHERE id = ? AND state = 'local'`,
		n, sum, id); err != nil {
		return 0, "", err
	}
	return n, sum, nil
}

// archiveFailed keeps why a recording's archive failed for "Needs
// attention", and tells the admins' feed the first time in a row.
func (s *Service) archiveFailed(ctx context.Context, sess Session, cause error) {
	msg := cut(cause.Error(), 1024)
	ctx = context.WithoutCancel(ctx)
	err := s.o.Feed.Tx(ctx, func(tx *sql.Tx, record activity.RecordFunc) error {
		var first bool
		if err := tx.QueryRowContext(ctx, `SELECT archive_failed_at IS NULL FROM recordings WHERE id = ?`,
			sess.Recording.ID).Scan(&first); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE recordings SET archive_error = ?, archive_failed_at = ? WHERE id = ?`,
			msg, s.clk.Now().UTC(), sess.Recording.ID); err != nil {
			return err
		}
		if !first {
			return nil
		}
		return record(activity.Entry{Kind: activity.KindLifecycle, Action: actionArchiveFailed, TargetType: sess.TargetKind,
			TargetID: sess.TargetID, TargetName: sess.TargetName,
			Summary: "a session's recording couldn't be archived; it stays on the control server's disk and is tried again in 6 hours"})
	})
	if err != nil {
		s.log.Error("recording: keeping a failed archive", slog.String("recording", sess.Recording.ID),
			slog.String("error", err.Error()))
	}
}

// runArchiveDelete deletes a recording from the archive, and its local
// copy if it has one, once its archive retention has passed. It claims
// the row first (deleting_at), only while the recording isn't held, so
// a legal hold set while the archive deletes it can't leave a held
// recording without its archived copy: a hold sees the claim. A
// recording in a backend that isn't configured waits, and is never
// marked deleted.
func (s *Service) runArchiveDelete(ctx context.Context, job jobs.Job) error {
	sess, err := s.payload(job)
	if err != nil {
		return err
	}
	r := sess.Recording
	if r.State != StateArchived && r.State != StateRehydrated {
		return nil
	}
	b, err := s.backendOf(r.ArchiveRef)
	if err != nil {
		return jobs.Safe(err)
	}
	res, err := s.st.DB().ExecContext(ctx, `UPDATE recordings SET deleting_at = COALESCE(deleting_at, ?)
		WHERE id = ? AND state IN ('archived', 'rehydrated') AND (legal_hold = 0 OR deleting_at IS NOT NULL)`,
		s.clk.Now().UTC(), r.ID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil
	}
	if err := b.Delete(ctx, r.ArchiveRef); err != nil {
		return jobs.Safe(err)
	}
	_, err = s.markDeleted(ctx, r.ID, StateArchived, StateRehydrated)
	return err
}

// ArchiveFailure is a recording whose archive keeps failing.
type ArchiveFailure struct {
	RecordingID, SessionID string
	TargetName             string
	Error                  string
	At                     time.Time
}

// maxAttention is the most items of a kind "Needs attention" lists.
const maxAttention = 100

// ArchiveFailures returns the recordings whose archive failed, newest
// failure first, with how many there are in all, for "Needs attention".
func (s *Service) ArchiveFailures(ctx context.Context) ([]ArchiveFailure, int, error) {
	var total int
	if err := s.st.ReadDB().QueryRowContext(ctx, `SELECT count(*) FROM recordings WHERE archive_failed_at IS NOT NULL
		AND state = 'local'`).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.st.ReadDB().QueryContext(ctx, `SELECT r.id, r.session_id, s.target_name, COALESCE(r.archive_error, ''),
		r.archive_failed_at FROM recordings r JOIN sessions s ON s.id = r.session_id
		WHERE r.archive_failed_at IS NOT NULL AND r.state = 'local' ORDER BY r.archive_failed_at DESC LIMIT ?`, maxAttention)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = rows.Close() }()
	var out []ArchiveFailure
	for rows.Next() {
		var f ArchiveFailure
		if err := rows.Scan(&f.RecordingID, &f.SessionID, &f.TargetName, &f.Error, &f.At); err != nil {
			return nil, 0, err
		}
		out = append(out, f)
	}
	return out, total, rows.Err()
}

// Stranded returns the archived recordings whose archive backend isn't
// the one configured now, newest archived first, with how many there are
// in all, for "Needs attention": they can't be fetched back, and their
// deletion waits until that backend is configured again.
func (s *Service) Stranded(ctx context.Context) ([]ArchiveFailure, int, error) {
	if s.o.Config == nil {
		return nil, 0, nil
	}
	cond, args := `r.state IN ('archived', 'rehydrated') AND r.archive_ref IS NOT NULL`, []any{}
	if b, err := s.backend(); err == nil {
		cond += ` AND r.archive_ref NOT LIKE ?`
		args = append(args, b.Name()+":%")
	}
	var total int
	if err := s.st.ReadDB().QueryRowContext(ctx, `SELECT count(*) FROM recordings r WHERE `+cond, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.st.ReadDB().QueryContext(ctx, `SELECT r.id, r.session_id, s.target_name, r.archive_ref,
		r.archived_at FROM recordings r JOIN sessions s ON s.id = r.session_id
		WHERE `+cond+` ORDER BY r.archived_at DESC LIMIT ?`, append(args, maxAttention)...)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = rows.Close() }()
	var out []ArchiveFailure
	for rows.Next() {
		var f ArchiveFailure
		var ref string
		var at sql.NullTime
		if err := rows.Scan(&f.RecordingID, &f.SessionID, &f.TargetName, &ref, &at); err != nil {
			return nil, 0, err
		}
		f.At = at.Time
		f.Error = "can't be fetched or deleted"
		if _, err := s.backendOf(ref); err != nil {
			f.Error = err.Error()
		}
		out = append(out, f)
	}
	return out, total, rows.Err()
}

// ArchiveUnconfigured reports whether recordings would be archived but
// can't be: the backend is s3 without storage.object_storage, so they
// stay on the disk, for "Needs attention".
func (s *Service) ArchiveUnconfigured() bool {
	if s.o.Config == nil || s.archiveOff() {
		return false
	}
	_, err := s.backend()
	return errors.Is(err, archive.ErrNoBackend)
}

// Schedule is when a recording's next deletions are due, zero for none.
type Schedule struct {
	// LocalDeleteAt is when its local copy is deleted, once it is
	// archived or rehydrated.
	LocalDeleteAt time.Time
	// DeleteAt is when it is deleted for good.
	DeleteAt time.Time
}

// Effective returns the retention that applies to a recording: its
// stored values, the global ones for those unset, and the floor as it
// is now for the local and archive deletions (§7.16). Legal hold still
// keeps it past them.
func (s *Service) Effective(r Recording) Retention {
	out, fl := r.Retention.or(s.o.Retention()), s.floor()
	out.Local, out.Archive = max(out.Local, fl.Local), max(out.Archive, fl.Archive)
	return out
}

// Schedule returns when the session's recording's deletions are due, by
// its stored retention, the global values for those unset, and the floor
// as it is now. A recording under legal hold has none.
func (s *Service) Schedule(sess Session) Schedule {
	r := sess.Recording
	if r == nil || r.LegalHold || sess.EndedAt.IsZero() {
		return Schedule{}
	}
	eff := s.Effective(*r)
	local, keep := eff.Local, eff.Archive
	var out Schedule
	switch r.State {
	case StateArchived:
		out.DeleteAt = sess.EndedAt.Add(keep)
		if r.LocalPath != "" {
			out.LocalDeleteAt = sess.EndedAt.Add(local)
		}
	case StateRehydrated:
		out.DeleteAt = sess.EndedAt.Add(keep)
		out.LocalDeleteAt = r.RehydratedAt.Add(local)
	case StateLocal:
		if s.archiveOff() {
			out.DeleteAt = sess.EndedAt.Add(keep)
		}
	}
	return out
}

package recording

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/josegonzalez/tidepool/internal/audit"
)

// Legal hold (PRD §7.30.4): an admin places recordings under hold, which
// every retention deletion skips (retention.go checks legal_hold = 0),
// until the hold is lifted. A recording whose deletion from the archive
// has already begun (deleting_at, §7.16) can't be held, as its archived
// copy may be gone already, and neither can one deleted under its
// retention. Each hold and release is audited on its own, naming the
// recording and the session, so a recording's export bundle lists them.

// Audit actions of holds.
const (
	auditHold    = "recording.hold"
	auditRelease = "recording.release"
)

// MaxHoldReason is the longest reason a hold takes, in characters.
const MaxHoldReason = 500

// MaxHoldBatch is the most recordings one hold or release by search
// changes.
const MaxHoldBatch = 10000

// Hold is a recording's legal hold, while it is held.
type Hold struct {
	Reason string
	// ByID and ByName are the user who placed it.
	ByID, ByName string
	At           time.Time
}

// ErrDeleting means the recording's deletion from the archive has begun,
// so it can't be held.
var ErrDeleting = errors.New("recording: the recording is being deleted under its retention")

// ErrNotHeld means a release named a recording that isn't held.
var ErrNotHeld = errors.New("recording: the recording isn't under legal hold")

// ErrHoldReason means the reason to place or lift a hold is missing or
// too long.
var ErrHoldReason = errors.New("recording: placing or lifting a legal hold needs a reason of 1 to 500 characters")

// ErrTooMany means a hold by search matched more than MaxHoldBatch
// recordings.
var ErrTooMany = fmt.Errorf("recording: a hold or release changes at most %d recordings at once; narrow the search", MaxHoldBatch)

// CountMismatchError means a hold by search matched another number of
// recordings than the caller expected.
type CountMismatchError struct{ Expected, Matched int }

func (e *CountMismatchError) Error() string {
	return fmt.Sprintf("recording: %d recordings match now, not the %d expected; count them again", e.Matched, e.Expected)
}

// checkReason trims the reason to place or lift a hold and checks its
// length; a dry run's may be empty.
func checkReason(reason string, required bool) (string, error) {
	reason = strings.TrimSpace(reason)
	if (required && reason == "") || utf8.RuneCountInString(reason) > MaxHoldReason {
		return "", ErrHoldReason
	}
	return reason, nil
}

// UnheldSchedule returns when the session's recording would be deleted
// without its legal hold: what those who don't see holds are shown, so a
// held recording looks like any other (§7.30.4).
func (s *Service) UnheldSchedule(sess Session) Schedule {
	if sess.Recording != nil && sess.Recording.LegalHold {
		r := *sess.Recording
		r.LegalHold = false
		sess.Recording = &r
	}
	return s.Schedule(sess)
}

// CheckHoldReason trims the reason to place or lift a hold and checks
// it, as placing or lifting one does.
func CheckHoldReason(reason string) (string, error) { return checkReason(reason, true) }

// holdable is the condition on a recording (r) that a hold may be placed
// on.
const holdable = `r.deleting_at IS NULL AND r.state <> 'deleted'`

// PlaceHold places the recording under legal hold with the reason, by the
// user, or changes the reason of its hold. It returns the session with
// the recording as it is now, and whether anything changed.
func (s *Service) PlaceHold(ctx context.Context, recordingID, reason, byID string) (Session, bool, error) {
	reason, err := checkReason(reason, true)
	if err != nil {
		return Session{}, false, err
	}
	sess, err := s.ByRecording(ctx, recordingID)
	if err != nil {
		return Session{}, false, err
	}
	var changed bool
	err = s.st.Tx(ctx, func(tx *sql.Tx) error {
		var ok bool
		ok, changed, err = s.holdTx(ctx, tx, sess, reason, byID)
		if err == nil && !ok {
			err = s.unholdable(ctx, tx, recordingID)
		}
		return err
	})
	if err != nil {
		return Session{}, false, err
	}
	sess, err = s.ByRecording(ctx, recordingID)
	return sess, changed, err
}

// holdTx holds one recording in tx. ok is false when the recording can't
// be held; changed is false when it was already held with the reason.
func (s *Service) holdTx(ctx context.Context, tx *sql.Tx, sess Session, reason, byID string) (ok, changed bool, err error) {
	var held bool
	var before string
	err = tx.QueryRowContext(ctx, `SELECT r.legal_hold, COALESCE(r.legal_hold_reason, '') FROM recordings r
		WHERE r.id = ? AND `+holdable, sess.Recording.ID).Scan(&held, &before)
	if errors.Is(err, sql.ErrNoRows) {
		return false, false, nil
	}
	if err != nil || (held && before == reason) {
		return err == nil, false, err
	}
	now := s.clk.Now().UTC()
	if held {
		// A new reason keeps who placed the hold and when.
		_, err = tx.ExecContext(ctx, `UPDATE recordings SET legal_hold_reason = ? WHERE id = ?`, reason, sess.Recording.ID)
	} else {
		_, err = tx.ExecContext(ctx, `UPDATE recordings SET legal_hold = 1, legal_hold_reason = ?, legal_hold_by = ?,
			legal_hold_at = ? WHERE id = ?`, reason, nullString(byID), now, sess.Recording.ID)
	}
	if err != nil {
		return false, false, err
	}
	details := map[string]any{"recording_id": sess.Recording.ID, "session": sess.ID, "reason": reason}
	if held {
		details["previous_reason"] = before
	}
	return true, true, s.o.Recorder.RecordTx(ctx, tx, audit.Entry{At: now, Action: auditHold, Target: sessionTarget(sess),
		Details: details})
}

// unholdable returns why the recording can't be held.
func (s *Service) unholdable(ctx context.Context, tx *sql.Tx, recordingID string) error {
	var state string
	var deleting sql.NullTime
	err := tx.QueryRowContext(ctx, `SELECT state, deleting_at FROM recordings WHERE id = ?`, recordingID).Scan(&state, &deleting)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return ErrNotFound
	case err != nil:
		return err
	case state == StateDeleted:
		return ErrDeleted
	default:
		return ErrDeleting
	}
}

// LiftHold lifts the recording's legal hold, saying why. It returns the
// session with the recording as it is now.
func (s *Service) LiftHold(ctx context.Context, recordingID, reason string) (Session, error) {
	reason, err := checkReason(reason, true)
	if err != nil {
		return Session{}, err
	}
	sess, err := s.ByRecording(ctx, recordingID)
	if err != nil {
		return Session{}, err
	}
	err = s.st.Tx(ctx, func(tx *sql.Tx) error {
		ok, err := s.releaseTx(ctx, tx, sess, reason)
		if err == nil && !ok {
			err = ErrNotHeld
		}
		return err
	})
	if err != nil {
		return Session{}, err
	}
	return s.ByRecording(ctx, recordingID)
}

// releaseTx lifts one recording's hold in tx; ok is false when it isn't
// held.
func (s *Service) releaseTx(ctx context.Context, tx *sql.Tx, sess Session, reason string) (bool, error) {
	var held string
	err := tx.QueryRowContext(ctx, `SELECT COALESCE(legal_hold_reason, '') FROM recordings WHERE id = ? AND legal_hold = 1`,
		sess.Recording.ID).Scan(&held)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE recordings SET legal_hold = 0, legal_hold_reason = NULL, legal_hold_by = NULL,
		legal_hold_at = NULL WHERE id = ?`, sess.Recording.ID); err != nil {
		return false, err
	}
	details := map[string]any{"recording_id": sess.Recording.ID, "session": sess.ID, "hold_reason": held, "reason": reason}
	return true, s.o.Recorder.RecordTx(ctx, tx, audit.Entry{Action: auditRelease, Target: sessionTarget(sess), Details: details})
}

// sessionTarget is the audit target of an entry about a session or its
// recording: its server or host, as the session's own entries name.
func sessionTarget(sess Session) audit.Target {
	return audit.Target{Type: sess.TargetKind, ID: sess.TargetID, Name: sess.TargetName}
}

// HoldRequest is a hold or release of every recording a search selects.
type HoldRequest struct {
	// Filter selects the sessions; Before and Limit are ignored.
	Filter Filter
	// Hold places holds when true and lifts them when false.
	Hold bool
	// Reason is the holds' reason, or why they are lifted; required
	// unless DryRun.
	Reason string
	// ByID is the user placing the holds.
	ByID string
	// DryRun only counts the recordings that would change.
	DryRun bool
	// Expected is the count a dry run returned; the holds change
	// nothing and answer CountMismatchError when another number of
	// recordings match.
	Expected int
}

// HoldResult is what a hold by search changed, or would change.
type HoldResult struct {
	// Matched is how many recordings would change: not held yet (and
	// not being deleted) for a hold, or held for a release.
	Matched int
	// Changed is how many did; 0 for a dry run.
	Changed int
}

// HoldMatching places or lifts the holds of every recording the request
// selects, at most MaxHoldBatch. Recordings already in the state asked
// for, and those being or already deleted, aren't counted.
func (s *Service) HoldMatching(ctx context.Context, req HoldRequest) (HoldResult, error) {
	reason, err := checkReason(req.Reason, !req.DryRun)
	if err != nil {
		return HoldResult{}, err
	}
	cond, args := req.Filter.where()
	if req.Hold {
		cond = andWhere(cond, `r.legal_hold = 0 AND `+holdable)
	} else {
		cond = andWhere(cond, `r.legal_hold = 1`)
	}
	q := sessionQuery + " WHERE " + cond + " ORDER BY s.seq DESC LIMIT ?"
	args = append(args, MaxHoldBatch+1)
	var res HoldResult
	run := func(db interface {
		QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	}, tx *sql.Tx) error {
		rows, err := db.QueryContext(ctx, q, args...)
		if err != nil {
			return err
		}
		list, err := scanSessions(rows)
		if err != nil {
			return err
		}
		res.Matched = len(list)
		switch {
		case res.Matched > MaxHoldBatch:
			return ErrTooMany
		case tx == nil:
			return nil
		case res.Matched != req.Expected:
			return &CountMismatchError{Expected: req.Expected, Matched: res.Matched}
		}
		for _, sess := range list {
			var ok bool
			if req.Hold {
				ok, _, err = s.holdTx(ctx, tx, sess, reason, req.ByID)
			} else {
				ok, err = s.releaseTx(ctx, tx, sess, reason)
			}
			if err != nil {
				return err
			}
			if ok {
				res.Changed++
			}
		}
		return nil
	}
	if req.DryRun {
		return res, run(s.st.ReadDB(), nil)
	}
	err = s.st.Tx(ctx, func(tx *sql.Tx) error { return run(tx, tx) })
	if err != nil {
		res.Changed = 0
	}
	return res, err
}

// andWhere adds a condition to another, either of which may be "".
func andWhere(a, b string) string {
	if a == "" {
		return b
	}
	return a + " AND " + b
}

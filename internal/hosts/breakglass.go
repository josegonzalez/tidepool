package hosts

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/pki"
)

// Outcomes of a review.
const (
	OutcomeJustified    = "justified"
	OutcomeNotJustified = "not_justified"
)

const (
	// MaxNotes is the longest notes of a review, in characters.
	MaxNotes = 2000
	// maxReviews is how many Reviews lists at most, and maxReviewSessions
	// how many sessions one names.
	maxReviews        = 200
	maxReviewSessions = 100
)

var (
	// ErrReviewDone means the review was completed already.
	ErrReviewDone = errors.New("hosts: the review is completed")
	// ErrGrantRuns means the grant to review still runs.
	ErrGrantRuns = errors.New("hosts: the grant still runs")
	// ErrOwnReview means an admin tried to review their own use while
	// there is another who can.
	ErrOwnReview = errors.New("hosts: another admin has to review this")
)

// Review is that of a break-glass grant (§7.35.7), as an admin sees it.
type Review struct {
	Grant
	Username string
	Reason   string
	// TokenName is the API token it was made with, "" for none.
	TokenName string
	// Hosts are all the grant was for, by name.
	Hosts []ReviewHost
	// EndedAt is when the grant was over, zero while it runs.
	EndedAt time.Time
	// Sessions are the user's on the hosts while the grant ran, the first
	// first, also those that didn't need it: sudo is the account's, so a
	// session that was open before could use it. MoreSessions is how many
	// there are beyond them.
	Sessions     []ReviewSession
	MoreSessions int
	// Outcome is "" until an admin, the reviewer, completed it.
	Outcome      string
	Notes        string
	ReviewerID   string
	ReviewerName string
	CompletedAt  time.Time
}

// ReviewHost is a host that a reviewed grant was for.
type ReviewHost struct{ ID, Name string }

// ReviewSession is a session a review shows. RecordingID is "" for one
// that has no recording.
type ReviewSession struct {
	ID, HostID, Login, Kind, Command, RecordingID string
	StartedAt, EndedAt                            time.Time
}

// mayBreakGlass reports whether the caller may give themselves the login
// on a host whose profile has the settings, and sudo with it. It is what
// they could ask for: break-glass skips the approval, no more.
func (c Caller) mayBreakGlass(h Host, s config.HostProfileSettings, login string) (may, sudo bool) {
	if !s.Breakglass || !c.Admin && !c.Perms.BreakGlass {
		return false, false
	}
	return c.mayRequest(h, s, login)
}

// mayHave reports whether the caller may still have what a grant from the
// source gives. One this release doesn't know gives nothing.
func (c Caller) mayHave(source string, h Host, s config.HostProfileSettings, login string) (may, sudo bool) {
	switch source {
	case SourceJIT:
		return c.mayRequest(h, s, login)
	case SourceBreakglass:
		return c.mayBreakGlass(h, s, login)
	}
	return false, false
}

// openReviewTx opens the review of a break-glass grant.
func openReviewTx(ctx context.Context, tx *sql.Tx, grantID, reason, tokenName string) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO breakglass_reviews (grant_id, reason, token_name) VALUES (?, ?, NULLIF(?, ''))`, grantID, reason, tokenName)
	return err
}

// Reviews lists the reviews, for admins: the open ones, the oldest first,
// or those completed, the newest first; at most 200 of total.
func (s *Service) Reviews(ctx context.Context, open bool) (list []Review, total int, err error) {
	where, order := `b.completed_at IS NOT NULL`, `b.completed_at DESC, g.id`
	if open {
		where, order = `b.completed_at IS NULL`, `g.starts_at, g.id`
	}
	list = []Review{}
	err = s.st.ReadTx(ctx, func(tx *sql.Tx) error {
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM breakglass_reviews b WHERE `+where).Scan(&total); err != nil {
			return err
		}
		list, err = s.reviews(ctx, tx, where+` ORDER BY `+order+` LIMIT ?`, maxReviews)
		return err
	})
	return list, total, err
}

// Review returns the review of the grant with the id, for admins, or
// ErrNotFound.
func (s *Service) Review(ctx context.Context, grantID string) (Review, error) {
	var r Review
	err := s.st.ReadTx(ctx, func(tx *sql.Tx) (err error) {
		r, err = s.review(ctx, tx, grantID)
		return err
	})
	return r, err
}

func (s *Service) review(ctx context.Context, q querier, grantID string) (Review, error) {
	list, err := s.reviews(ctx, q, `b.grant_id = ?`, grantID)
	if err != nil {
		return Review{}, err
	}
	if len(list) == 0 {
		return Review{}, ErrNotFound
	}
	return list[0], nil
}

func (s *Service) reviews(ctx context.Context, q querier, where string, args ...any) ([]Review, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+grantColumns+`, COALESCE(u.username, ''), b.reason, COALESCE(b.token_name, ''), COALESCE(b.outcome, ''), b.notes,
		COALESCE(b.reviewer_id, ''), COALESCE(v.username, ''), b.completed_at
		FROM breakglass_reviews b JOIN access_grants g ON g.id = b.grant_id LEFT JOIN users u ON u.id = g.user_id LEFT JOIN users v ON v.id = b.reviewer_id
		WHERE `+where, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []Review{}
	for rows.Next() {
		var r Review
		var done sql.NullTime
		if r.Grant, err = scanGrant(rows, &r.Username, &r.Reason, &r.TokenName, &r.Outcome, &r.Notes, &r.ReviewerID, &r.ReviewerName, &done); err != nil {
			return nil, err
		}
		r.CompletedAt = done.Time
		out = append(out, r)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, err
	}
	for i := range out {
		if err := s.reviewUse(ctx, q, &out[i]); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// reviewUse reads the hosts of a reviewed grant, when it was over, and
// the user's sessions there while it ran.
func (s *Service) reviewUse(ctx context.Context, q querier, r *Review) error {
	rows, err := q.QueryContext(ctx, `SELECT h.id, h.name, c.ended_at FROM access_grant_hosts c JOIN hosts h ON h.id = c.host_id WHERE c.grant_id = ? ORDER BY h.name, h.id`, r.ID)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	over, last := true, time.Time{}
	for rows.Next() {
		var h ReviewHost
		var ended sql.NullTime
		if err := rows.Scan(&h.ID, &h.Name, &ended); err != nil {
			return err
		}
		if r.Hosts = append(r.Hosts, h); ended.Time.After(last) {
			last = ended.Time
		}
		over = over && ended.Valid
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	now := s.clock.Now().UTC()
	switch {
	case !r.RevokedAt.IsZero():
		r.EndedAt = r.RevokedAt
	case over && len(r.Hosts) > 0:
		// Its profiles' maximum durations can have brought it forward.
		r.EndedAt = last
	case !now.Before(r.ExpiresAt):
		r.EndedAt = r.ExpiresAt
	}
	until := now
	if !r.EndedAt.IsZero() {
		until = r.EndedAt
	}
	const during = ` FROM sessions s JOIN access_grant_hosts c ON c.host_id = s.target_id AND c.grant_id = ?
		LEFT JOIN recordings e ON e.session_id = s.id WHERE s.target_kind = ? AND s.user_id = ? AND s.started_at <= ? AND (s.ended_at IS NULL OR s.ended_at >= ?)`
	args := []any{r.ID, pki.KindHost, r.UserID, until, r.StartsAt}
	total := 0
	if err := q.QueryRowContext(ctx, `SELECT count(*)`+during, args...).Scan(&total); err != nil {
		return err
	}
	found, err := q.QueryContext(ctx, `SELECT s.id, s.target_id, COALESCE(s.login, ''), s.kind, COALESCE(s.command, ''), COALESCE(e.id, ''), s.started_at, s.ended_at`+
		during+` ORDER BY s.seq LIMIT ?`, append(args, maxReviewSessions)...)
	if err != nil {
		return err
	}
	defer func() { _ = found.Close() }()
	for found.Next() {
		var x ReviewSession
		var ended sql.NullTime
		if err := found.Scan(&x.ID, &x.HostID, &x.Login, &x.Kind, &x.Command, &x.RecordingID, &x.StartedAt, &ended); err != nil {
			return err
		}
		x.EndedAt = ended.Time
		r.Sessions = append(r.Sessions, x)
	}
	r.MoreSessions = total - len(r.Sessions)
	return found.Err()
}

// CompleteReview completes the review of a grant that is over, for good.
// An admin completes that of their own use only when nobody else can.
func (s *Service) CompleteReview(ctx context.Context, by Caller, grantID, outcome, notes string) (Review, error) {
	notes = strings.TrimSpace(notes)
	switch {
	case !by.Admin:
		return Review{}, ErrForbidden
	case outcome != OutcomeJustified && outcome != OutcomeNotJustified:
		return Review{}, invalid("outcome: must be justified or not_justified")
	case !validNotes(notes):
		return Review{}, invalid("notes: must be at most 2000 characters, without control characters")
	case outcome == OutcomeNotJustified && notes == "":
		return Review{}, invalid("notes: say why it wasn't justified")
	}
	// Read before the transaction, as asking who is an admin takes
	// connections of its own.
	other, err := s.otherAdmin(ctx, by.UserID)
	if err != nil {
		return Review{}, err
	}
	var r Review
	err = s.st.Tx(ctx, func(tx *sql.Tx) error {
		if r, err = s.review(ctx, tx, grantID); err != nil {
			return err
		}
		own := r.UserID == by.UserID
		switch {
		case r.Outcome != "":
			return ErrReviewDone
		case r.EndedAt.IsZero():
			return ErrGrantRuns
		case own && other:
			return ErrOwnReview
		}
		if _, err := tx.ExecContext(ctx, `UPDATE breakglass_reviews SET outcome = ?, notes = ?, reviewer_id = ?, completed_at = ? WHERE grant_id = ?`,
			outcome, notes, by.UserID, s.clock.Now().UTC(), grantID); err != nil {
			return err
		}
		if r, err = s.review(ctx, tx, grantID); err != nil {
			return err
		}
		return s.rec.RecordTx(ctx, tx, audit.Entry{Action: "breakglass.review", Target: grantTarget(r.Grant),
			After: map[string]any{"user_id": r.UserID, "outcome": outcome, "notes": notes, "own": own}})
	})
	if err != nil {
		return Review{}, err
	}
	return r, nil
}

// validNotes reports whether notes can be read as they are, on several
// lines.
func validNotes(s string) bool {
	if utf8.RuneCountInString(s) > MaxNotes {
		return false
	}
	return !slices.ContainsFunc(strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n"), func(l string) bool { return !readable(l) })
}

// otherAdmin reports whether there is an enabled admin beside the user.
func (s *Service) otherAdmin(ctx context.Context, userID string) (bool, error) {
	ids, err := stringsOf(ctx, s.st.ReadDB(), `SELECT id FROM users WHERE id <> ? AND disabled_at IS NULL ORDER BY role <> 'admin', id`, userID)
	if err != nil {
		return false, err
	}
	for _, id := range ids {
		// A proxy's admin group makes admins too, whatever their role.
		c, ok, err := s.creator(ctx, id)
		if err != nil {
			return false, err
		}
		if ok && c.Admin {
			return true, nil
		}
	}
	return false, nil
}

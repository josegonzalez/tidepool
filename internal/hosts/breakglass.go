package hosts

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/josegonzalez/tidepool/internal/activity"
	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/permissions"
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
	// how many sessions one names; ReviewSessions reads the others, at most
	// MaxSessionsPage at once.
	maxReviews        = 200
	maxReviewSessions = 100
	MaxSessionsPage   = 200
	// MaxBreakGlassAnHour is how often a user may break glass in an hour.
	MaxBreakGlassAnHour = 10
	// MaxUses is how many BreakGlassUses lists at most.
	MaxUses = 100
)

var (
	// ErrCantBreakGlass means the user may not break glass for that login
	// there, or can't see the host.
	ErrCantBreakGlass = errors.New("hosts: the login can't be had by break-glass")
	// ErrHaveAccess means the user has the login without a grant.
	ErrHaveAccess = errors.New("hosts: the user has that access already")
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
	// SessionCount is how many sessions the user had on the hosts while
	// the grant ran, also those that didn't need it: sudo is the
	// account's, so a session that was open before could use it. Sessions
	// are the first 100 of them, in ReviewSessions' order, NotShown how many
	// come after those, and NextSessions the cursor to read them with, ""
	// for none. OpenSessions is how many of all still run, as
	// they can with the profile's grant_expiry continue. AdminsLost are the
	// other admins who were made none in the 30 days before the grant and
	// since, until the review was completed. All are set only when a single review is read.
	SessionCount int
	OpenSessions int
	Sessions     []ReviewSession
	NotShown     SessionCounts
	NextSessions string
	AdminsLost   []AdminLost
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
// that has no recording. CommandBytes is the command's full length when
// Command holds only its start, 0 otherwise. Transfer is the protocol of a
// file transfer, "" for any other session, and BytesIn and BytesOut what
// the user and the host sent, 0 while it runs. EnvVars is how many
// environment variables came with a transfer, which aren't recorded.
type ReviewSession struct {
	ID, HostID, Login, Kind, Command, RecordingID, Transfer string
	CommandBytes, BytesIn, BytesOut                         int64
	EnvVars                                                 int
	StartedAt, EndedAt                                      time.Time
}

// AdminLost is a user who was made no admin any more, and by whom. How is
// disabled, demoted or unlinked (from their proxy identity).
type AdminLost struct {
	At               time.Time
	How              string
	UserID, Username string
	ByID, ByName     string
}

// mayBreakGlass reports whether the caller may give themselves the login
// on a host whose profile has the settings, and sudo with it. It is what
// they could ask for: break-glass skips the approval, no more.
func (c Caller) mayBreakGlass(h Host, s config.HostProfileSettings, login string) (may, sudo bool) {
	if !c.glass(s) {
		return false, false
	}
	return c.mayRequest(h, s, login)
}

// glass reports whether the caller may break glass on a host whose profile
// has the settings.
func (c Caller) glass(s config.HostProfileSettings) bool {
	return s.Breakglass && (c.Admin || c.Perms.BreakGlass)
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

// BreakGlass gives the caller at once what they could ask for with n, on
// the hosts whose profile allows it, and opens the grant's review. tokenID
// is the API token they use, "" for none. The admins read of it in their
// activity feed.
func (s *Service) BreakGlass(ctx context.Context, by Caller, n NewRequest, tokenID string) (Use, error) {
	user, c, r, err := s.glassFor(ctx, by, n)
	if err != nil {
		return Use{}, err
	}
	var g Grant
	var ids []string
	err = s.st.Tx(ctx, func(tx *sql.Tx) error {
		hs, _, err := s.glassHosts(ctx, tx, user, c, n, r)
		if err != nil {
			return err
		}
		now := s.clock.Now().UTC()
		token := ""
		if tokenID != "" {
			if err := tx.QueryRowContext(ctx, `SELECT name FROM api_tokens WHERE id = ?`, tokenID).Scan(&token); err != nil {
				return fmt.Errorf("hosts: reading the API token that breaks glass: %w", err)
			}
		}
		for _, h := range hs {
			ids = append(ids, h.ID)
		}
		if g, err = s.addGrantTx(ctx, tx, Grant{UserID: r.UserID, Login: r.Login, Sudo: r.Sudo, Selector: r.Selector, Source: SourceBreakglass,
			ExpiresAt: now.Add(r.Duration)}, ids); err != nil {
			return err
		}
		if err := openReviewTx(ctx, tx, g.ID, r.Reason, token); err != nil {
			return err
		}
		return s.recordGlass(ctx, tx, g, r, hs, ids, token)
	})
	if err != nil {
		return Use{}, err
	}
	for _, id := range ids {
		s.accessChanged(id)
	}
	for _, fn := range s.onBreakGlass {
		fn(g.ID)
	}
	uses, err := s.uses(ctx, c, `b.grant_id = ?`, g.ID)
	if err != nil {
		return Use{}, err
	}
	return uses[0], nil
}

// GlassHost is a host that breaking glass would give access to. Has is set
// when the user has it there already, without a grant.
type GlassHost struct {
	ID, Name string
	Has      bool
}

// CheckBreakGlass returns the hosts that BreakGlass would give the caller
// access to with n now, or the error it would return, and changes nothing.
func (s *Service) CheckBreakGlass(ctx context.Context, by Caller, n NewRequest) ([]GlassHost, error) {
	user, c, r, err := s.glassFor(ctx, by, n)
	if err != nil {
		return nil, err
	}
	var out []GlassHost
	err = s.st.ReadTx(ctx, func(tx *sql.Tx) error {
		hs, has, err := s.glassHosts(ctx, tx, user, c, n, r)
		for i, h := range hs {
			out = append(out, GlassHost{ID: h.ID, Name: h.Name, Has: has[i]})
		}
		return err
	})
	return out, err
}

// glassFor checks n, and returns whom it is for: user, by whom goes what
// they have already, as at the gateway, and c, by whom goes what they may
// do here, which the API token limits too.
func (s *Service) glassFor(ctx context.Context, by Caller, n NewRequest) (user, c Caller, r Request, err error) {
	if err := n.check(); err != nil {
		return user, c, r, err
	}
	if user, err = s.whole(ctx, Caller{UserID: by.UserID, Admin: true}); err != nil {
		return user, c, r, err
	}
	c = user
	c.Admin = user.Admin && by.Admin
	r = Request{UserID: c.UserID, Login: n.Login, Sudo: n.Sudo, Reason: n.Reason, Duration: n.Duration}
	if n.Host == "" {
		r.Selector = maps.Clone(n.Labels)
	}
	return user, c, r, nil
}

// glassHosts are the hosts that breaking glass for r gives access to, and
// on which of them the user has it already. It refuses what they can't
// have, what they have on all of them, and one use too many.
func (s *Service) glassHosts(ctx context.Context, tx *sql.Tx, user, c Caller, n NewRequest, r Request) (hs []Host, has []bool, err error) {
	if hs, err = s.requestable(ctx, tx, c, n, r, SourceBreakglass); err != nil {
		return nil, nil, err
	}
	if has, err = s.haveAlready(ctx, tx, user, r, hs); err != nil {
		return nil, nil, err
	}
	if !slices.Contains(has, false) {
		// It would only raise an alarm.
		return nil, nil, ErrHaveAccess
	}
	return hs, has, roomForGlass(ctx, tx, r.UserID, s.clock.Now().UTC())
}

// haveAlready reports on which of the hosts the user has what r asks for
// without a grant.
func (s *Service) haveAlready(ctx context.Context, q querier, user Caller, r Request, hs []Host) ([]bool, error) {
	login := r.Login
	if login == permissions.Self {
		login = user.Login
	}
	has := make([]bool, len(hs))
	for i, h := range hs {
		p, err := s.hostProfile(ctx, q, h)
		if err != nil {
			return nil, err
		}
		made, err := madeLogins(ctx, q, h.ID)
		if err != nil {
			return nil, err
		}
		a := accessOf(user, h, p, made, nil, s.clock.Now())
		has[i] = a.Allows(login) && (r.Login != permissions.Self || a.IsOwn(login)) && (!r.Sudo || a.Sudo)
	}
	return has, nil
}

// roomForGlass refuses a use beyond those a user may make in an hour.
func roomForGlass(ctx context.Context, tx *sql.Tx, userID string, now time.Time) error {
	var nth time.Time
	err := tx.QueryRowContext(ctx, `SELECT starts_at FROM access_grants WHERE user_id = ? AND source = ? AND starts_at > ? ORDER BY starts_at DESC LIMIT 1 OFFSET ?`,
		userID, SourceBreakglass, now.Add(-time.Hour), MaxBreakGlassAnHour-1).Scan(&nth)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil
	case err != nil:
		return err
	}
	return tooOften("broke glass", MaxBreakGlassAnHour, nth, now)
}

// glassTokenBytes is the most of a feed line that a token's name takes, which
// leaves room for the reason after the longest names.
const glassTokenBytes = 100

// quoteWithin quotes s in at most limit bytes. When that isn't all of it, the
// quoted part ends at a character and has "..." after its quotes.
func quoteWithin(s string, limit int) string {
	if q := strconv.Quote(s); len(q) <= limit {
		return q
	}
	end, size := 0, len(`""...`)
	for i, r := range s {
		if size += len(strconv.Quote(string(r))) - len(`""`); size > limit {
			break
		}
		end = i + utf8.RuneLen(r)
	}
	return strconv.Quote(s[:end]) + "..."
}

// recordGlass audits the use and alerts the admins in the activity feed.
func (s *Service) recordGlass(ctx context.Context, tx *sql.Tx, g Grant, r Request, hs []Host, ids []string, token string) error {
	after := grantView(g, ids)
	after["reason"] = r.Reason
	if token != "" {
		after["token_name"] = token
	}
	if err := s.rec.RecordTx(ctx, tx, audit.Entry{Action: "breakglass.use", Target: grantTarget(g), After: after}); err != nil || s.feed == nil {
		return err
	}
	name := ""
	if err := tx.QueryRowContext(ctx, `SELECT username FROM users WHERE id = ?`, g.UserID).Scan(&name); err != nil {
		return err
	}
	on := hs[0].Name
	if more := len(hs) - 1; more > 0 {
		on += fmt.Sprintf(" and %d more", more)
	}
	// Without this the feed doesn't say who, as it is their own grant.
	summary := name + " gave themselves " + describe(r) + " on " + on
	if token != "" {
		summary += " with the API token " + quoteWithin(token, glassTokenBytes)
	}
	a, err := s.feed.RecordTx(ctx, tx, activity.Entry{Kind: activity.KindLifecycle, Action: "breakglass.use", ActorID: g.UserID, ActorName: name, OwnerID: g.UserID,
		TargetType: "access_grant", TargetID: g.ID, TargetName: "break-glass", Summary: summary + ": " + quoteWithin(r.Reason, activity.MaxSummary-len(summary)-2)})
	if err == nil {
		s.st.AfterCommit(tx, func() { s.feed.Publish(a) })
	}
	return err
}

// OnBreakGlass registers fn to be called with the id of each break-glass
// grant once it was given, for the alerts on the admins' channels (§7.32).
// Call it before serving.
func (s *Service) OnBreakGlass(fn func(grantID string)) { s.onBreakGlass = append(s.onBreakGlass, fn) }

// Use is a break-glass grant of a user as they see it: what became of its
// review, but not who completed it or their notes.
type Use struct {
	Grant
	Reason string
	// Hosts are those it was for that the user can see, by name, and
	// Hidden how many more there are.
	Hosts  []ReviewHost
	Hidden int
	// EndedAt is when it was over, zero while it runs.
	EndedAt time.Time
	// Outcome is "" until the review is completed.
	Outcome     string
	CompletedAt time.Time
}

// BreakGlassUses lists the caller's own break-glass grants, the newest
// first, at most 100.
func (s *Service) BreakGlassUses(ctx context.Context, by Caller) ([]Use, error) {
	c, err := s.whole(ctx, by)
	if err != nil {
		return nil, err
	}
	return s.uses(ctx, c, `g.user_id = ? ORDER BY g.starts_at DESC, g.id LIMIT ?`, c.UserID, MaxUses)
}

func (s *Service) uses(ctx context.Context, c Caller, where string, args ...any) ([]Use, error) {
	out := []Use{}
	rd := newReads()
	err := s.st.ReadTx(ctx, func(tx *sql.Tx) error {
		list, err := s.reviews(ctx, tx, where, args...)
		if err != nil {
			return err
		}
		for _, r := range list {
			u := Use{Grant: r.Grant, Reason: r.Reason, EndedAt: r.EndedAt, Outcome: r.Outcome, CompletedAt: r.CompletedAt}
			for _, rh := range r.Hosts {
				h, err := s.readHost(ctx, tx, rd, rh.ID)
				if err != nil {
					return err
				}
				if c.sees(h.Host) {
					u.Hosts = append(u.Hosts, rh)
				} else {
					u.Hidden++
				}
			}
			out = append(out, u)
		}
		return nil
	})
	return out, err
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
	if err := reviewSessions(ctx, q, s.clock.Now().UTC(), &list[0]); err != nil {
		return Review{}, err
	}
	return list[0], adminsLost(ctx, q, &list[0])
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

// reviewUse reads the hosts of a reviewed grant, and when it was over.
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
	case over && len(r.Hosts) > 0:
		// Its profiles' maximum durations can have brought it forward.
		r.EndedAt = last
	case !now.Before(r.ExpiresAt):
		r.EndedAt = r.ExpiresAt
	}
	// One that lapsed can still be revoked, to end what goes on.
	if !r.RevokedAt.IsZero() && (r.EndedAt.IsZero() || r.RevokedAt.Before(r.EndedAt)) {
		r.EndedAt = r.RevokedAt
	}
	return nil
}

// during selects the user's sessions on the grant's hosts while it ran.
func (r *Review) during(now time.Time) (from string, args []any) {
	until := now
	if !r.EndedAt.IsZero() {
		until = r.EndedAt
	}
	return ` FROM sessions s JOIN access_grant_hosts c ON c.host_id = s.target_id AND c.grant_id = ?
		WHERE s.target_kind = ? AND s.user_id = ? AND s.started_at <= ? AND (s.ended_at IS NULL OR s.ended_at >= ?)`,
		[]any{r.ID, pki.KindHost, r.UserID, until, r.StartsAt}
}

// SessionCounts are how many sessions there are of each kind a review
// tells apart: shells, commands and all else with a recording, file
// transfers without one, and forwards, of ports or of the user's SSH agent.
type SessionCounts struct{ Sessions, Transfers, Forwards int }

// What tells the kinds apart. The kinds of forwards are recording.KindForward
// and KindAgent, which this package can't import.
const (
	isForward  = `s.kind IN ('forward', 'agent')`
	isTransfer = `(NOT ` + isForward + ` AND s.transfer IS NOT NULL AND NOT EXISTS (SELECT 1 FROM recordings e WHERE e.session_id = s.id))`
)

// sessionKinds selects each kind, in the order a review lists them, so that
// neither forwards nor transfers, however many, push a recording off the
// first page.
var sessionKinds = []string{`NOT ` + isForward + ` AND NOT ` + isTransfer, isTransfer, isForward}

// sessionsAfter is the place in a review's sessions a page starts after:
// a session's kind, as an index of sessionKinds, and its seq.
type sessionsAfter struct {
	kind int
	seq  int64
}

func (a sessionsAfter) String() string {
	return base64.RawURLEncoding.EncodeToString(fmt.Appendf(nil, "%d.%d", a.kind, a.seq))
}

func parseSessionsAfter(cursor string) (a sessionsAfter, err error) {
	if cursor == "" {
		return a, nil
	}
	b, err := base64.RawURLEncoding.DecodeString(cursor)
	if err == nil {
		_, err = fmt.Sscanf(string(b), "%d.%d", &a.kind, &a.seq)
	}
	// Another spelling of it isn't one this server returned.
	if err != nil || a.String() != cursor || a.kind < 0 || a.kind >= len(sessionKinds) || a.seq < 1 {
		return a, invalid("cursor: is not one this server returned")
	}
	return a, nil
}

// ReviewSessions returns a page of the sessions of the grant's review, for
// admins, and the cursor of the next, "" on the last: first the shells,
// commands and all else with a recording, then file transfers without one,
// then forwards, each in the order they started. While sessions run, a
// transfer that gets a recording between two pages can be missed, as it
// moves to those read before; reading them again finds it.
func (s *Service) ReviewSessions(ctx context.Context, grantID, cursor string, limit int) (list []ReviewSession, next string, err error) {
	after, err := parseSessionsAfter(cursor)
	if err != nil {
		return nil, "", err
	}
	if limit < 1 || limit > MaxSessionsPage {
		return nil, "", invalid(fmt.Sprintf("limit: must be a number from 1 to %d", MaxSessionsPage))
	}
	err = s.st.ReadTx(ctx, func(tx *sql.Tx) error {
		found, err := s.reviews(ctx, tx, `b.grant_id = ?`, grantID)
		if err != nil {
			return err
		}
		if len(found) == 0 {
			return ErrNotFound
		}
		list, _, next, err = sessionsPage(ctx, tx, s.clock.Now().UTC(), &found[0], after, limit)
		return err
	})
	return list, next, err
}

// reviewSessions counts those sessions and reads the first.
func reviewSessions(ctx context.Context, q querier, now time.Time, r *Review) error {
	from, args := r.during(now)
	all := &r.NotShown
	if err := q.QueryRowContext(ctx, `SELECT count(*), count(*) FILTER (WHERE s.ended_at IS NULL), count(*) FILTER (WHERE `+isTransfer+`), count(*) FILTER (WHERE `+isForward+`)`+
		from, args...).Scan(&r.SessionCount, &r.OpenSessions, &all.Transfers, &all.Forwards); err != nil {
		return err
	}
	all.Sessions = r.SessionCount - all.Transfers - all.Forwards
	list, shown, next, err := sessionsPage(ctx, q, now, r, sessionsAfter{}, maxReviewSessions)
	if err != nil {
		return err
	}
	r.Sessions, r.NextSessions = list, next
	all.Sessions, all.Transfers, all.Forwards = all.Sessions-shown[0], all.Transfers-shown[1], all.Forwards-shown[2]
	return nil
}

// sessionsPage reads at most limit of those sessions, those after the given
// place. It returns how many are of each of sessionKinds, and the cursor of
// the next page.
func sessionsPage(ctx context.Context, q querier, now time.Time, r *Review, after sessionsAfter, limit int) (list []ReviewSession, shown []int, next string, err error) {
	list, shown = []ReviewSession{}, make([]int, len(sessionKinds))
	last := after
	for kind := after.kind; kind < len(sessionKinds); kind++ {
		if kind > after.kind {
			after.seq = 0
		}
		// One more than fits says whether there is a next page.
		some, seqs, err := sessionsOf(ctx, q, now, r, sessionKinds[kind], after.seq, limit-len(list)+1)
		if err != nil {
			return nil, nil, "", err
		}
		for i, x := range some {
			if len(list) == limit {
				return list, shown, last.String(), nil
			}
			list, last = append(list, x), sessionsAfter{kind, seqs[i]}
			shown[kind]++
		}
	}
	return list, shown, "", nil
}

// sessionsOf reads the first limit of those sessions that kind selects,
// after the one with the seq, and their seqs.
func sessionsOf(ctx context.Context, q querier, now time.Time, r *Review, kind string, after int64, limit int) (list []ReviewSession, seqs []int64, err error) {
	from, args := r.during(now)
	found, err := q.QueryContext(ctx, `SELECT s.id, s.target_id, COALESCE(s.login, ''), s.kind, COALESCE(s.command, ''),
		COALESCE((SELECT e.id FROM recordings e WHERE e.session_id = s.id), ''), COALESCE(s.transfer, ''), COALESCE(s.command_bytes, 0),
		COALESCE(s.env_vars, 0), s.bytes_in, s.bytes_out, s.started_at, s.ended_at, s.seq`+
		from+` AND s.seq > ? AND `+kind+` ORDER BY s.seq LIMIT ?`, append(args, after, limit)...)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = found.Close() }()
	for found.Next() {
		var x ReviewSession
		var ended sql.NullTime
		var seq int64
		if err := found.Scan(&x.ID, &x.HostID, &x.Login, &x.Kind, &x.Command, &x.RecordingID, &x.Transfer, &x.CommandBytes, &x.EnvVars, &x.BytesIn, &x.BytesOut, &x.StartedAt, &ended, &seq); err != nil {
			return nil, nil, err
		}
		x.EndedAt = ended.Time
		list, seqs = append(list, x), append(seqs, seq)
	}
	return list, seqs, found.Err()
}

// adminsLostBefore is how long before a grant its review looks for admins
// who were made none, as that could have made room for the grant.
const adminsLostBefore = 30 * 24 * time.Hour

// adminsLost reads from the audit log which admins, beside the grant's
// user, were made none shortly before it or since. For each user, way and
// actor it takes the last time before the grant and the first since, those
// closest to it, so nobody can bury one under many.
func adminsLost(ctx context.Context, q querier, r *Review) error {
	until := r.CompletedAt
	if until.IsZero() {
		until = r.StartsAt.AddDate(100, 0, 0)
	}
	rows, err := q.QueryContext(ctx, `SELECT at, action, COALESCE(target_id, ''), COALESCE(target_name, ''), COALESCE(actor_id, ''), actor_name FROM audit_events
		WHERE id IN (SELECT CASE WHEN at >= ? THEN min(id) ELSE max(id) END FROM audit_events WHERE action IN ('user.disable', 'user.update', 'user.proxy_unlink')
			AND at >= ? AND at <= ? AND outcome = 'success' AND target_id <> ?
			AND (json_extract(details, '$.admin_lost') OR json_extract(details, '$.before.role') = 'admin')
			GROUP BY target_id, action, actor_id, at >= ?) ORDER BY id`, r.StartsAt, r.StartsAt.Add(-adminsLostBefore), until, r.UserID, r.StartsAt)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var a AdminLost
		var action string
		if err := rows.Scan(&a.At, &action, &a.UserID, &a.Username, &a.ByID, &a.ByName); err != nil {
			return err
		}
		a.How = map[string]string{"user.disable": "disabled", "user.update": "demoted", "user.proxy_unlink": "unlinked"}[action]
		r.AdminsLost = append(r.AdminsLost, a)
	}
	return rows.Err()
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
	// connections of its own, and the user's sessions can take long.
	seen, err := s.Review(ctx, grantID)
	if err != nil {
		return Review{}, err
	}
	own, other := seen.UserID == by.UserID, false
	if own {
		if other, err = s.otherAdmin(ctx, by.UserID); err != nil {
			return Review{}, err
		}
	}
	var r Review
	// read reads the review again, without its sessions.
	read := func(tx *sql.Tx) error {
		list, err := s.reviews(ctx, tx, `b.grant_id = ?`, grantID)
		if err == nil && len(list) == 0 {
			err = ErrNotFound
		}
		if err != nil {
			return err
		}
		r = list[0]
		r.Sessions, r.SessionCount, r.OpenSessions = seen.Sessions, seen.SessionCount, seen.OpenSessions
		r.NotShown, r.NextSessions = seen.NotShown, seen.NextSessions
		return adminsLost(ctx, tx, &r)
	}
	err = s.st.Tx(ctx, func(tx *sql.Tx) error {
		if err := read(tx); err != nil {
			return err
		}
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
		if err := read(tx); err != nil {
			return err
		}
		after := map[string]any{"user_id": r.UserID, "outcome": outcome, "notes": notes, "own": own, "open_sessions": r.OpenSessions}
		if len(r.AdminsLost) > 0 {
			lost := make([]map[string]any, len(r.AdminsLost))
			for i, a := range r.AdminsLost {
				lost[i] = map[string]any{"user_id": a.UserID, "username": a.Username, "how": a.How, "at": a.At, "by_id": a.ByID, "by_name": a.ByName}
			}
			after["admins_lost"] = lost
		}
		return s.rec.RecordTx(ctx, tx, audit.Entry{Action: "breakglass.review", Target: grantTarget(r.Grant), After: after})
	})
	if err != nil {
		return Review{}, err
	}
	return r, nil
}

// MayReview reports whether the admin may complete the review of the user's
// break-glass grants: anyone's but their own, and that only while no other
// admin can (ErrOwnReview).
func (s *Service) MayReview(ctx context.Context, by Caller, userID string) (bool, error) {
	if by.UserID != userID {
		return by.Admin, nil
	}
	other, err := s.otherAdmin(ctx, userID)
	return by.Admin && !other, err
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

// Package offboard carries out user offboarding (PRD §7.26.2).
//
// Disabling a user (internal/auth) ends their sessions and revokes their
// tokens at once, and sets the date their data is deleted. This package
// does the rest: it stops the user's servers as soon as they are
// disabled (UserDisabled, and every sweep, which catches servers that
// were still being made), warns admins 7 days and 1 day before the date
// in the activity feed and the audit log, and at the date deletes what
// the user owns: their servers, home and data volumes, snapshots, sync
// home, home credentials, SSH keys, group memberships and directly
// assigned permission sets. The data is never deleted before the 1-day
// warning has had a full day, nor while an offboarding hold keeps it.
// What it can't delete (snapshots a template seeds from, volumes and
// snapshots the provider can't delete) is listed on the user. The user
// row, the audit log, sessions and recordings (under their own
// retention and legal hold) and the cost ledger are kept.
package offboard

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/josegonzalez/tidepool/internal/activity"
	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/store"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// Interval is how often Run sweeps.
const Interval = 15 * time.Minute

// Warnings are how long before a user's data is deleted admins are
// warned, longest first.
var Warnings = []time.Duration{7 * 24 * time.Hour, auth.OffboardLastWarning}

// Servers is what offboarding needs of the servers service.
type Servers interface {
	StopUserServers(ctx context.Context, userID string) (int, error)
	DeleteUserData(ctx context.Context, userID string) (vms.OffboardResult, error)
	FinishSyncHomeDeletes(ctx context.Context) (int, error)
}

// Users is what offboarding needs of the auth service.
type Users interface {
	CompleteOffboarding(ctx context.Context, id string, kept []string,
		extra func(ctx context.Context, tx *sql.Tx) (map[string]any, error)) (auth.User, auth.RemovedAccess, error)
}

// Cleanup deletes more of a user's data in tx at the date, such as their
// home credentials, returning what it deleted for the user.offboard
// entry's details under its name, or nil for nothing.
type Cleanup struct {
	Name string
	Run  func(ctx context.Context, tx *sql.Tx, userID string) (any, error)
}

// Options configure a Service.
type Options struct {
	Store    *store.Store
	Recorder *audit.Recorder
	Feed     *activity.Feed
	Servers  Servers
	Users    Users
	// Cleanups run at the date, after the servers' data is gone.
	Cleanups []Cleanup
	Clock    clock.Clock
	Logger   *slog.Logger
}

// Service runs offboarding.
type Service struct {
	st       *store.Store
	rec      *audit.Recorder
	feed     *activity.Feed
	servers  Servers
	users    Users
	cleanups []Cleanup
	clock    clock.Clock
	log      *slog.Logger
}

// New returns a Service.
func New(o Options) *Service {
	if o.Clock == nil {
		o.Clock = clock.Real{}
	}
	if o.Logger == nil {
		o.Logger = slog.New(slog.DiscardHandler)
	}
	return &Service{st: o.Store, rec: o.Recorder, feed: o.Feed, servers: o.Servers, users: o.Users, cleanups: o.Cleanups,
		clock: o.Clock, log: o.Logger}
}

// UserDisabled stops the user's running servers; registered with
// auth.Service.OnUserDisabled. A failure is logged, and the next sweep
// tries again.
func (s *Service) UserDisabled(userID string) {
	if _, err := s.servers.StopUserServers(context.Background(), userID); err != nil {
		s.log.Error("offboard: stopping a disabled user's servers", "user", userID, "error", err.Error())
	}
}

// pending is a disabled user not yet offboarded, as Sweep reads them.
type pending struct {
	id, username string
	deleteAfter  time.Time
	held         bool
	warned       time.Duration
	warnedAt     time.Time
}

// Sweep stops the servers of every disabled user, warns admins of the
// deletions coming within a warning's lead, and deletes the data of the
// users whose date has come and whose last warning has had its full
// lead. It returns how many users' data it finished deleting.
func (s *Service) Sweep(ctx context.Context) (int, error) {
	ctx = audit.WithActor(ctx, audit.System)
	var errs []error
	// A sync home whose deletion started is deleted all the same, its
	// user held, enabled or their date moved since.
	if _, err := s.servers.FinishSyncHomeDeletes(ctx); err != nil {
		errs = append(errs, fmt.Errorf("offboard: finishing sync home deletes: %w", err))
	}
	list, err := s.pending(ctx)
	if err != nil {
		return 0, errors.Join(append(errs, err)...)
	}
	n := 0
	for _, p := range list {
		done, err := s.sweepOne(ctx, p)
		if err != nil {
			errs = append(errs, fmt.Errorf("offboard: %s: %w", p.username, err))
		}
		if done {
			n++
		}
	}
	return n, errors.Join(errs...)
}

// pending returns the disabled users not yet offboarded.
func (s *Service) pending(ctx context.Context) ([]pending, error) {
	rows, err := s.st.ReadDB().QueryContext(ctx, `SELECT id, username, volumes_delete_after, offboard_hold_reason IS NOT NULL,
		coalesce(offboard_warned, 0), offboard_warned_at FROM users WHERE disabled_at IS NOT NULL AND offboarded_at IS NULL
		ORDER BY disabled_at, id`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []pending
	for rows.Next() {
		var p pending
		var after, warnedAt sql.NullTime
		var warned int64
		if err := rows.Scan(&p.id, &p.username, &after, &p.held, &warned, &warnedAt); err != nil {
			return nil, err
		}
		p.deleteAfter, p.warned, p.warnedAt = after.Time.UTC(), time.Duration(warned)*time.Second, warnedAt.Time
		out = append(out, p)
	}
	return out, rows.Err()
}

// sweepOne stops the user's servers, then warns of or deletes their
// data, reporting whether it finished deleting it.
func (s *Service) sweepOne(ctx context.Context, p pending) (bool, error) {
	if _, err := s.servers.StopUserServers(ctx, p.id); err != nil {
		return false, err
	}
	if p.held || p.deleteAfter.IsZero() {
		return false, nil
	}
	now := s.clock.Now().UTC()
	last := Warnings[len(Warnings)-1]
	left := p.deleteAfter.Sub(now)
	if p.warned < 0 {
		// Disabled before offboarding existed (migration 0035): the
		// first warning gets its full 7 days, however close the date.
		if left > Warnings[0] {
			return false, nil
		}
		return false, s.warn(ctx, p, Warnings[0], later(p.deleteAfter, now.Add(Warnings[0])), now)
	}
	if left <= 0 {
		if p.warned == last && now.Sub(p.warnedAt) >= last {
			return s.deleteData(ctx, p)
		}
		// The last warning hasn't had its lead: give it now, and put
		// the date back by it.
		return false, s.warn(ctx, p, last, now.Add(last), now)
	}
	if left > Warnings[0] {
		return false, nil
	}
	// The shortest lead the time left is within.
	lead := Warnings[0]
	for _, l := range Warnings {
		if left <= l {
			lead = l
		}
	}
	if p.warned > 0 && p.warned <= lead {
		return false, nil
	}
	at := p.deleteAfter
	if lead == last && at.Before(now.Add(last)) {
		// The last warning gets its full lead.
		at = now.Add(last)
	}
	return false, s.warn(ctx, p, lead, at, now)
}

// later is the later of a and b.
func later(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

// warn records the warning of lead before the user's data is deleted,
// at at, audited by the system as user.offboard_warn, and posts it to
// the admins' feed.
func (s *Service) warn(ctx context.Context, p pending, lead time.Duration, at, now time.Time) error {
	return s.feed.Tx(context.WithoutCancel(ctx), func(tx *sql.Tx, record activity.RecordFunc) error {
		ok, err := auth.OffboardWarnedTx(ctx, tx, p.id, p.deleteAfter, at, lead, now)
		if err != nil || !ok {
			// Enabled, held or moved since it was read.
			return err
		}
		if err := s.rec.RecordTx(ctx, tx, audit.Entry{Action: "user.offboard_warn", Target: userTarget(p),
			Details: map[string]any{"delete_after": at, "lead": config.FormatDuration(lead)}}); err != nil {
			return err
		}
		return record(activity.Entry{Kind: activity.KindLifecycle, Action: "user.offboard_warning", TargetType: "user",
			TargetID: p.id, TargetName: p.username, Summary: "the disabled user's servers, volumes, snapshots and home are deleted in " +
				in(at.Sub(now)) + "; hold or enable the user, or transfer their volumes, to keep them"})
	})
}

// in says how long d is, in days once it is a day or more.
func in(d time.Duration) string {
	if d >= 24*time.Hour {
		days := int((d + time.Hour) / (24 * time.Hour))
		if days == 1 {
			return "1 day"
		}
		return fmt.Sprintf("%d days", days)
	}
	return vms.Humanize(d)
}

func userTarget(p pending) audit.Target {
	return audit.Target{Type: "user", ID: p.id, Name: p.username}
}

// deleteData deletes the user's data, one step a sweep, and marks them
// offboarded once nothing is left to wait for.
func (s *Service) deleteData(ctx context.Context, p pending) (bool, error) {
	res, err := s.servers.DeleteUserData(ctx, p.id)
	if err != nil || !res.Done {
		return false, err
	}
	// The access, the cleanups and the mark go in one transaction that
	// checks the user is still due, so a hold, a date moved or an
	// enable meanwhile stops them all.
	details := map[string]any{}
	_, _, err = s.users.CompleteOffboarding(ctx, p.id, res.Kept, func(ctx context.Context, tx *sql.Tx) (map[string]any, error) {
		clear(details)
		for _, c := range s.cleanups {
			got, err := c.Run(ctx, tx, p.id)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", c.Name, err)
			}
			if got != nil {
				details[c.Name] = got
			}
		}
		return details, nil
	})
	if errors.Is(err, auth.ErrNotDue) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var notes []string
	if names, ok := details["home_creds"].([]string); ok && len(names) > 0 {
		notes = append(notes, "their home credentials ("+strings.Join(names, ", ")+
			") are deleted: revoke the user's principal or volume outside Tidepool too")
	}
	summary := "the user's servers, volumes, snapshots and home are deleted"
	if len(res.Kept) > 0 {
		summary += fmt.Sprintf("; %d kept, listed on the user's page", len(res.Kept))
	}
	for _, n := range notes {
		summary += "; " + n
	}
	if _, err := s.feed.Record(context.WithoutCancel(ctx), activity.Entry{Kind: activity.KindLifecycle, Action: "user.offboarded",
		TargetType: "user", TargetID: p.id, TargetName: p.username, Summary: summary}); err != nil {
		s.log.Error("offboard: recording an offboarding in the feed", "user", p.id, "error", err.Error())
	}
	return true, nil
}

// Run sweeps (Sweep) at once and every Interval, until ctx ends.
func (s *Service) Run(ctx context.Context) {
	for {
		if _, err := s.Sweep(ctx); err != nil && ctx.Err() == nil {
			s.log.Error("offboard: sweeping disabled users", "error", err.Error())
		}
		select {
		case <-ctx.Done():
			return
		case <-s.clock.After(Interval):
		}
	}
}

// Upcoming is a disabled user whose data is deleted soon, or held.
type Upcoming struct {
	UserID, Username string
	DeleteAfter      time.Time
	HoldReason       string
	HoldAt           time.Time
}

// Attention returns the disabled users whose data is deleted within the
// first warning's lead, soonest first, then the held ones, for the needs
// attention page.
func (s *Service) Attention(ctx context.Context) (soon, held []Upcoming, err error) {
	now := s.clock.Now().UTC()
	rows, err := s.st.ReadDB().QueryContext(ctx, `SELECT id, username, volumes_delete_after, coalesce(offboard_hold_reason, ''),
		offboard_hold_at FROM users WHERE disabled_at IS NOT NULL AND offboarded_at IS NULL
		AND (offboard_hold_reason IS NOT NULL OR volumes_delete_after <= ?) ORDER BY volumes_delete_after, username`, now.Add(Warnings[0]))
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var u Upcoming
		var after, holdAt sql.NullTime
		if err := rows.Scan(&u.UserID, &u.Username, &after, &u.HoldReason, &holdAt); err != nil {
			return nil, nil, err
		}
		u.DeleteAfter, u.HoldAt = after.Time, holdAt.Time
		if u.HoldReason != "" {
			held = append(held, u)
		} else {
			soon = append(soon, u)
		}
	}
	return soon, held, rows.Err()
}

package auth

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/josegonzalez/tidepool/internal/audit"
)

// Offboarding (§7.26.2). Disabling a user sets the date their data is
// deleted, retention.offboarded_volumes away; an admin moves it, or puts
// an offboarding hold that keeps the data past it until released. The
// offboarding sweep (internal/offboard) warns admins before the date,
// records the warnings here (OffboardWarnedTx), deletes the data while
// OffboardDueTx says it is due, and ends with CompleteOffboarding.
// Enabling the user clears all of it.

var (
	// ErrNotDisabled refuses an offboarding change to an enabled user.
	ErrNotDisabled = errors.New("auth: the user isn't disabled")
	// ErrOffboarded refuses an offboarding change to a user whose data
	// was already deleted.
	ErrOffboarded = errors.New("auth: the user's data was already deleted")
	// ErrNotHeld refuses releasing a hold that isn't there.
	ErrNotHeld = errors.New("auth: the user has no offboarding hold")
)

// MaxHoldReason is the longest an offboarding hold's reason may be, in
// characters.
const MaxHoldReason = 500

// ReasonOffboard is the reason of the deletes offboarding makes.
const ReasonOffboard = "offboard"

// offboardChange loads the disabled, not yet offboarded user in a write
// transaction, lets fn change it, writes it and records action with
// details.
func (s *Service) offboardChange(ctx context.Context, id, action string, fn func(tx *sql.Tx, u *User, details map[string]any) error) (User, error) {
	var u User
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		var err error
		if u, err = getUser(ctx, tx, id); err != nil {
			return err
		}
		switch {
		case !u.Disabled():
			return ErrNotDisabled
		case u.Offboarded():
			return ErrOffboarded
		}
		details := map[string]any{}
		if err := fn(tx, &u, details); err != nil {
			return err
		}
		if err := updateUser(ctx, tx, u); err != nil {
			return err
		}
		return s.rec.RecordTx(ctx, tx, audit.Entry{Action: action, Target: userTarget(u), Details: details})
	})
	if errors.Is(err, errUnchanged) {
		audit.Skip(ctx)
		return u, nil
	}
	return u, err
}

// SetDeleteAfter moves a disabled user's deletion date to at, earlier or
// later. The warnings start again from the new date, and the data is
// never deleted before the 1-day warning has had a full day, so a date
// sooner than that comes a day after the warning. Audited as
// user.offboard_date.
func (s *Service) SetDeleteAfter(ctx context.Context, id string, at time.Time) (User, error) {
	if at.IsZero() {
		return User{}, &InputError{Field: "delete_after", Msg: "is required"}
	}
	return s.offboardChange(ctx, id, "user.offboard_date", func(_ *sql.Tx, u *User, details map[string]any) error {
		details["was"], details["delete_after"] = u.VolumesDeleteAfter, at.UTC()
		u.VolumesDeleteAfter = at.UTC()
		u.OffboardWarned, u.OffboardWarnedAt = 0, time.Time{}
		return nil
	})
}

// SetHold puts an offboarding hold on a disabled user, with a required
// reason: nothing is deleted at the date while it holds. Putting one on
// a held user replaces the reason. Audited as user.offboard_hold.
func (s *Service) SetHold(ctx context.Context, by *Principal, id, reason string) (User, error) {
	reason = strings.TrimSpace(reason)
	switch {
	case reason == "":
		return User{}, &InputError{Field: "reason", Msg: "is required"}
	case utf8.RuneCountInString(reason) > MaxHoldReason:
		return User{}, &InputError{Field: "reason", Msg: "must be at most 500 characters"}
	case strings.ContainsFunc(reason, func(r rune) bool { return r < ' ' }):
		return User{}, &InputError{Field: "reason", Msg: "must be one line"}
	}
	return s.offboardChange(ctx, id, "user.offboard_hold", func(tx *sql.Tx, u *User, details map[string]any) error {
		if u.HoldReason == reason {
			return errUnchanged
		}
		details["reason"] = reason
		if err := noteSyncHomeDeletingTx(ctx, tx, u.ID, details); err != nil {
			return err
		}
		if u.Held() {
			details["was"] = u.HoldReason
		}
		u.HoldReason, u.HoldAt = reason, s.clock.Now().UTC()
		if by != nil {
			u.HoldBy = by.User.ID
		}
		return nil
	})
}

// ReleaseHold removes a user's offboarding hold. The warnings start
// again, so a date already past deletes the data only after a fresh
// 1-day warning has had its full day. Audited as user.offboard_release.
func (s *Service) ReleaseHold(ctx context.Context, id string) (User, error) {
	return s.offboardChange(ctx, id, "user.offboard_release", func(_ *sql.Tx, u *User, details map[string]any) error {
		if !u.Held() {
			return ErrNotHeld
		}
		details["reason"], details["held_since"] = u.HoldReason, u.HoldAt
		u.HoldReason, u.HoldBy, u.HoldAt = "", "", time.Time{}
		u.OffboardWarned, u.OffboardWarnedAt = 0, time.Time{}
		return nil
	})
}

// noteSyncHomeDeletingTx notes in details when offboarding already
// started deleting the user's sync home, which a hold or an enable
// doesn't stop (§7.26.2).
func noteSyncHomeDeletingTx(ctx context.Context, tx *sql.Tx, id string, details map[string]any) error {
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM sync_homes WHERE user_id = ? AND deleting_at IS NOT NULL`, id).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		details["sync_home_deleting"] = true
	}
	return nil
}

// OffboardWarnedTx records, in tx, that admins were warned lead before
// the user's deletion date, which is now at, when the user's date is
// still was and they aren't held. It reports whether it did.
func OffboardWarnedTx(ctx context.Context, tx *sql.Tx, id string, was, at time.Time, lead time.Duration, now time.Time) (bool, error) {
	res, err := tx.ExecContext(ctx, `UPDATE users SET offboard_warned = ?, offboard_warned_at = ?, volumes_delete_after = ?
		WHERE id = ? AND disabled_at IS NOT NULL AND offboarded_at IS NULL AND offboard_hold_reason IS NULL
		AND volumes_delete_after = ?`, int64(lead/time.Second), now.UTC(), at.UTC(), id, was.UTC())
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// OffboardLastWarning is the lead of the last offboarding warning: the
// data is never deleted before it has had this long.
const OffboardLastWarning = 24 * time.Hour

// ErrNotDue means the user's data isn't due for deletion: they were
// enabled, held or offboarded, or their date moved, since it was read.
var ErrNotDue = errors.New("auth: the user's data isn't due for deletion")

// rowQuerier reads one row, in a transaction or not.
type rowQuerier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// OffboardDueTx returns ErrNotDue unless the user's data is due for
// deletion at now: they are disabled, not offboarded, not held, their
// date has come, and the last warning has had its full lead. Every
// transaction that deletes for offboarding checks it, so a hold, a date
// moved or an enable that lands during a sweep stops it.
func OffboardDueTx(ctx context.Context, q rowQuerier, id string, now time.Time) error {
	var due bool
	err := q.QueryRowContext(ctx, `SELECT disabled_at IS NOT NULL AND offboarded_at IS NULL AND offboard_hold_reason IS NULL
		AND volumes_delete_after IS NOT NULL AND volumes_delete_after <= ? AND coalesce(offboard_warned, 0) = ?
		AND offboard_warned_at IS NOT NULL AND offboard_warned_at <= ? FROM users WHERE id = ?`,
		now.UTC(), int64(OffboardLastWarning/time.Second), now.UTC().Add(-OffboardLastWarning), id).Scan(&due)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if !due {
		return ErrNotDue
	}
	return nil
}

// RemovedAccess is what CompleteOffboarding removed of the user's access.
type RemovedAccess struct {
	Keys, Groups, PermissionSets int
	// Grants are the grants on servers shared with them.
	Grants int
}

// CompleteOffboarding is offboarding's last step, in one transaction
// that OffboardDueTx guards (ErrNotDue when it fails): it deletes the
// user's SSH keys and removes them from their groups and the permission
// sets assigned to them directly, each audited by the system
// (ssh_key.delete, group.member_remove, permission_set.unassign) with
// the reason offboard, runs extra for the other deletions (home
// credentials, home files), and marks the user offboarded with what the
// deletion kept, audited as user.offboard with extra's details.
func (s *Service) CompleteOffboarding(ctx context.Context, id string, kept []string,
	extra func(ctx context.Context, tx *sql.Tx) (map[string]any, error)) (User, RemovedAccess, error) {
	ctx = audit.WithActor(ctx, audit.System)
	var (
		u    User
		out  RemovedAccess
		keys []string
	)
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		out, keys = RemovedAccess{}, nil
		var err error
		if u, err = getUser(ctx, tx, id); err != nil {
			return err
		}
		if err := OffboardDueTx(ctx, tx, id, s.clock.Now()); err != nil {
			return err
		}
		if keys, out, err = s.removeAccessTx(ctx, tx, u); err != nil {
			return err
		}
		details := map[string]any{"ssh_keys": out.Keys, "groups": out.Groups, "permission_sets": out.PermissionSets}
		if extra != nil {
			more, err := extra(ctx, tx)
			if err != nil {
				return err
			}
			for k, v := range more {
				details[k] = v
			}
		}
		details["kept"] = kept
		u.OffboardedAt, u.OffboardKept = s.clock.Now().UTC(), kept
		if err := updateUser(ctx, tx, u); err != nil {
			return err
		}
		return s.rec.RecordTx(ctx, tx, audit.Entry{Action: "user.offboard", Target: userTarget(u), Details: details})
	})
	if err != nil {
		return User{}, RemovedAccess{}, err
	}
	for _, k := range keys {
		s.keyDeleted(id, k)
	}
	if out.Groups+out.PermissionSets > 0 {
		s.endUserStreams(id)
	}
	return u, out, nil
}

// removeAccessTx deletes the user's SSH keys, group memberships and
// directly assigned permission sets in tx, returning the deleted keys'
// ids and the counts.
func (s *Service) removeAccessTx(ctx context.Context, tx *sql.Tx, u User) ([]string, RemovedAccess, error) {
	var out RemovedAccess
	var keys []string
	id := u.ID
	ks, err := listKeys(ctx, tx, id)
	if err != nil {
		return nil, out, err
	}
	for _, k := range ks {
		if _, err := tx.ExecContext(ctx, `DELETE FROM ssh_keys WHERE id = ?`, k.ID); err != nil {
			return nil, out, err
		}
		if err := s.rec.RecordTx(ctx, tx, audit.Entry{Action: "ssh_key.delete", Target: audit.Target{Type: "ssh_key", ID: k.ID, Name: k.Name},
			Details: map[string]any{"fingerprint": k.Fingerprint, "type": k.Type, "user_id": id, "reason": ReasonOffboard}}); err != nil {
			return nil, out, err
		}
		keys = append(keys, k.ID)
	}
	groups, err := userGroups(ctx, tx, id)
	if err != nil {
		return nil, out, err
	}
	for _, m := range groups {
		if _, err := tx.ExecContext(ctx, `DELETE FROM group_members WHERE group_id = ? AND user_id = ?`, m.GroupID, id); err != nil {
			return nil, out, err
		}
		if err := s.rec.RecordTx(ctx, tx, audit.Entry{Action: "group.member_remove",
			Target:  audit.Target{Type: "group", ID: m.GroupID, Name: m.GroupName},
			Details: map[string]any{"user_id": id, "user": u.Username, "source": m.Source, "reason": ReasonOffboard}}); err != nil {
			return nil, out, err
		}
		out.Groups++
	}
	sets, err := userSetIDs(ctx, tx, id)
	if err != nil {
		return nil, out, err
	}
	for _, set := range sets {
		if _, err := tx.ExecContext(ctx, `DELETE FROM subject_permission_sets WHERE subject_kind = ? AND subject_id = ?
			AND permission_set_id = ?`, SubjectUser, id, set); err != nil {
			return nil, out, err
		}
		ps, err := s.getPermSet(ctx, tx, set)
		if err != nil {
			ps = PermissionSet{ID: set}
		}
		if err := s.rec.RecordTx(ctx, tx, audit.Entry{Action: "permission_set.unassign", Target: permSetTarget(ps),
			Details: map[string]any{"subject_kind": SubjectUser, "subject_id": id, "user": u.Username, "reason": ReasonOffboard}}); err != nil {
			return nil, out, err
		}
		out.PermissionSets++
	}
	// The servers shared with them (§7.17.1) no longer are.
	res, err := tx.ExecContext(ctx, `DELETE FROM vm_grants WHERE subject_kind = ? AND subject_id = ?`, SubjectUser, id)
	if err != nil {
		return nil, out, err
	}
	n, _ := res.RowsAffected()
	out.Grants = int(n)
	out.Keys = len(keys)
	return keys, out, nil
}

// userGroups returns the user's group memberships.
func userGroups(ctx context.Context, q querier, id string) ([]Membership, error) {
	rows, err := q.QueryContext(ctx, `SELECT m.group_id, coalesce(g.name, ''), m.source FROM group_members m
		LEFT JOIN groups g ON g.id = m.group_id WHERE m.user_id = ? ORDER BY m.group_id`, id)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []Membership
	for rows.Next() {
		var m Membership
		if err := rows.Scan(&m.GroupID, &m.GroupName, &m.Source); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// userSetIDs returns the ids of the permission sets assigned to the user
// directly.
func userSetIDs(ctx context.Context, q querier, id string) ([]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT permission_set_id FROM subject_permission_sets WHERE subject_kind = ? AND subject_id = ?
		ORDER BY permission_set_id`, SubjectUser, id)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var set string
		if err := rows.Scan(&set); err != nil {
			return nil, err
		}
		out = append(out, set)
	}
	return out, rows.Err()
}

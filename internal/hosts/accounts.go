package hosts

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/enroll"
	"github.com/josegonzalez/tidepool/internal/permissions"
)

// Account is a user's own account on a host, which its agent made or is
// about to make (§7.35.3).
type Account struct {
	HostID, UserID string
	Login          string
	UID, GID       int
	// Sudo is set from before the agent gives the account sudo until it
	// took it away.
	Sudo bool
	// Asked is set while it isn't known whether the agent, asked to make
	// or reopen the account, did.
	Asked bool
	// RevokedAt is when the user lost the account, zero while they have
	// it.
	RevokedAt time.Time
}

// ErrAccountTaken means the host has another user's account of the login,
// or the user's own of another one.
var ErrAccountTaken = errors.New("hosts: the host has another account made with that login or for that user")

// madeLogins are the logins of the accounts agents made on the host, also
// those ended since, which it still has, with the users they are for. One
// that an agent was asked for and hasn't confirmed isn't among them, since
// the host may have an account of its own with that login.
func madeLogins(ctx context.Context, q querier, hostID string) (map[string]string, error) {
	all, err := allMadeLogins(ctx, q, `made_at IS NOT NULL AND host_id = ?`, hostID)
	if err != nil {
		return nil, err
	}
	if all[hostID] == nil {
		return map[string]string{}, nil
	}
	return all[hostID], nil
}

// allMadeLogins is madeLogins by the id of the host, for the accounts for
// which where holds.
func allMadeLogins(ctx context.Context, q querier, where string, args ...any) (map[string]map[string]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT host_id, login, user_id FROM host_accounts WHERE `+where, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := map[string]map[string]string{}
	for rows.Next() {
		var host, login, user string
		if err := rows.Scan(&host, &login, &user); err != nil {
			return nil, err
		}
		if out[host] == nil {
			out[host] = map[string]string{}
		}
		out[host][login] = user
	}
	return out, rows.Err()
}

// account is a row of host_accounts.
type account struct {
	Account
	made, ended bool
	// given is whether the agent last said that it has sudo.
	given bool
}

// accountOf reads the user's account on the host, ok false for none.
func accountOf(ctx context.Context, q querier, hostID, userID string) (a account, ok bool, err error) {
	var revoked sql.NullTime
	err = q.QueryRowContext(ctx, `SELECT host_id, user_id, login, uid, gid, sudo, revoked_at, asked_at IS NOT NULL, made_at IS NOT NULL, ended_at IS NOT NULL, sudo_given
		FROM host_accounts WHERE host_id = ? AND user_id = ?`, hostID, userID).Scan(&a.HostID, &a.UserID, &a.Login, &a.UID, &a.GID, &a.Sudo,
		&revoked, &a.Asked, &a.made, &a.ended, &a.given)
	if errors.Is(err, sql.ErrNoRows) {
		return a, false, nil
	}
	a.RevokedAt = revoked.Time
	return a, err == nil, err
}

// auditAccount records what happened to an account.
func (s *Service) auditAccount(ctx context.Context, tx *sql.Tx, action string, a Account) error {
	h, err := getHost(ctx, tx, a.HostID)
	if err != nil {
		return err
	}
	return s.rec.RecordTx(ctx, tx, audit.Entry{Action: action, Target: hostTarget(h),
		Details: map[string]any{"user_id": a.UserID, "login": a.Login, "uid": a.UID, "sudo": a.Sudo}})
}

// RecordAccount records that the host's agent is about to be asked for the
// account, which isn't revoked then: until MadeAccount or RefusedAccount
// says what it did, one that wasn't there, or was ended, is due to be
// ended (Accounts). Its sudo is recorded when a says so and kept when it
// doesn't, until the agent said that it hasn't. It answers
// ErrAccountTaken when the login is another user's there.
func (s *Service) RecordAccount(ctx context.Context, a Account) error {
	return s.st.Tx(ctx, func(tx *sql.Tx) error {
		var by string
		err := tx.QueryRowContext(ctx, `SELECT user_id FROM host_accounts WHERE host_id = ? AND login = ?`, a.HostID, a.Login).Scan(&by)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if err == nil && by != a.UserID {
			return ErrAccountTaken
		}
		old, ok, err := accountOf(ctx, tx, a.HostID, a.UserID)
		if err != nil {
			return err
		}
		if ok && (old.Login != a.Login || old.UID != a.UID) {
			return ErrAccountTaken
		}
		now := s.clock.Now().UTC()
		_, err = tx.ExecContext(ctx, `INSERT INTO host_accounts (host_id, user_id, login, uid, gid, sudo, created_at, asked_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (host_id, user_id) DO UPDATE SET gid = excluded.gid, sudo = sudo OR excluded.sudo,
			sudo_lost_at = CASE WHEN excluded.sudo THEN NULL ELSE sudo_lost_at END, revoked_at = NULL,
			asked_at = CASE WHEN made_at IS NULL OR ended_at IS NOT NULL THEN excluded.asked_at END`,
			a.HostID, a.UserID, a.Login, a.UID, a.GID, a.Sudo, now, now)
		return err
	})
}

// MadeAccount records that the host has the account, made by its agent, and
// whether it has sudo.
func (s *Service) MadeAccount(ctx context.Context, hostID, userID string, sudo bool) error {
	return s.madeAccount(ctx, hostID, userID, sudo, false)
}

// FailedAccount records that the host has the account, though its agent
// failed to bring it in line, and that it has sudo when the agent says so.
// It never records that sudo is gone, which only MadeAccount does: what the
// account had stays to be taken away.
func (s *Service) FailedAccount(ctx context.Context, hostID, userID string, sudo bool) error {
	return s.madeAccount(ctx, hostID, userID, sudo, true)
}

func (s *Service) madeAccount(ctx context.Context, hostID, userID string, sudo, failed bool) error {
	return s.st.Tx(ctx, func(tx *sql.Tx) error {
		a, ok, err := accountOf(ctx, tx, hostID, userID)
		if err != nil || !ok {
			return err
		}
		had := a.given
		sudo = sudo || failed && had
		if _, err := tx.ExecContext(ctx, `UPDATE host_accounts SET made_at = coalesce(made_at, ?), asked_at = NULL, ended_at = NULL,
			sudo = CASE WHEN ? THEN sudo OR ? ELSE ? END, sudo_given = ?, sudo_lost_at = CASE WHEN ? THEN sudo_lost_at END
			WHERE host_id = ? AND user_id = ?`, s.clock.Now().UTC(), failed, sudo, sudo, sudo, failed, hostID, userID); err != nil {
			return err
		}
		a.Sudo = sudo
		switch {
		case !a.made:
			return s.auditAccount(ctx, tx, "host.account.create", a.Account)
		case a.ended:
			return s.auditAccount(ctx, tx, "host.account.reopen", a.Account)
		case had != sudo:
			return s.auditAccount(ctx, tx, "host.account.sudo", a.Account)
		}
		return nil
	})
}

// RefusedAccount records that the agent refused the account and changed
// nothing, or left it ended. made says that the host has one the agent
// made: a new account it hasn't is forgotten, so its login is no one's.
func (s *Service) RefusedAccount(ctx context.Context, hostID, userID string, made bool) error {
	return s.st.Tx(ctx, func(tx *sql.Tx) error {
		a, ok, err := accountOf(ctx, tx, hostID, userID)
		if err != nil || !ok || !a.Asked {
			return err
		}
		return s.settle(ctx, tx, a, made)
	})
}

// UnmadeAccount forgets an account that isn't known to have been made, as
// the host's agent makes none.
func (s *Service) UnmadeAccount(ctx context.Context, hostID, userID string) error {
	_, err := s.st.DB().ExecContext(ctx, `DELETE FROM host_accounts WHERE host_id = ? AND user_id = ? AND made_at IS NULL`, hostID, userID)
	return err
}

// EndedAccount records that the agent has ended a revoked account, or one
// it was asked for and that nobody used: it is locked, without sudo or
// processes, and still the user's. made says that the host has it.
func (s *Service) EndedAccount(ctx context.Context, hostID, userID string, made bool) error {
	return s.st.Tx(ctx, func(tx *sql.Tx) error {
		a, ok, err := accountOf(ctx, tx, hostID, userID)
		if err != nil || !ok || (!a.Asked && (a.ended || a.RevokedAt.IsZero())) {
			return err
		}
		return s.settle(ctx, tx, a, made)
	})
}

// settle records that the account is ended, or was never made.
func (s *Service) settle(ctx context.Context, tx *sql.Tx, a account, made bool) error {
	if !a.made && !made {
		_, err := tx.ExecContext(ctx, `DELETE FROM host_accounts WHERE host_id = ? AND user_id = ?`, a.HostID, a.UserID)
		return err
	}
	now := s.clock.Now().UTC()
	if _, err := tx.ExecContext(ctx, `UPDATE host_accounts SET made_at = coalesce(made_at, ?), ended_at = coalesce(ended_at, ?), asked_at = NULL,
		sudo = 0, sudo_given = 0, sudo_lost_at = NULL WHERE host_id = ? AND user_id = ?`, now, now, a.HostID, a.UserID); err != nil {
		return err
	}
	a.Sudo = false
	if !a.made {
		if err := s.auditAccount(ctx, tx, "host.account.create", a.Account); err != nil {
			return err
		}
	}
	if a.ended {
		return nil
	}
	return s.auditAccount(ctx, tx, "host.account.end", a.Account)
}

// Accounts returns the accounts that weren't ended on a live host (userID
// empty), of a user (hostID empty) or all; with due, only those that are
// revoked, whose sudo is to be taken away, or that the agent was asked for
// without it being known what it did.
func (s *Service) Accounts(ctx context.Context, hostID, userID string, due bool) ([]Account, error) {
	query, args := `SELECT a.host_id, a.user_id, a.login, a.uid, a.gid, a.sudo, a.asked_at IS NOT NULL, a.revoked_at FROM host_accounts a
		JOIN hosts h ON h.id = a.host_id AND h.deregistered_at IS NULL WHERE (a.ended_at IS NULL OR a.asked_at IS NOT NULL)`, []any{}
	if hostID != "" {
		query, args = query+` AND a.host_id = ?`, append(args, hostID)
	}
	if userID != "" {
		query, args = query+` AND a.user_id = ?`, append(args, userID)
	}
	if due {
		query += ` AND (a.revoked_at IS NOT NULL OR a.sudo_lost_at IS NOT NULL OR a.asked_at IS NOT NULL)`
	}
	rows, err := s.st.ReadDB().QueryContext(ctx, query+` ORDER BY a.host_id, a.user_id`, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []Account
	for rows.Next() {
		var a Account
		var at sql.NullTime
		if err := rows.Scan(&a.HostID, &a.UserID, &a.Login, &a.UID, &a.GID, &a.Sudo, &a.Asked, &at); err != nil {
			return nil, err
		}
		a.RevokedAt = at.Time
		out = append(out, a)
	}
	return out, rows.Err()
}

// RevokeAccount marks the user's account on the host as revoked, until
// the agent has ended it (EndedAccount).
func (s *Service) RevokeAccount(ctx context.Context, hostID, userID string) error {
	_, err := s.st.DB().ExecContext(ctx, `UPDATE host_accounts SET revoked_at = ? WHERE host_id = ? AND user_id = ? AND revoked_at IS NULL`,
		s.clock.Now().UTC(), hostID, userID)
	return err
}

// LoseAccountSudo marks the account's sudo as lost, until the agent has
// taken it away (MadeAccount).
func (s *Service) LoseAccountSudo(ctx context.Context, hostID, userID string) error {
	_, err := s.st.DB().ExecContext(ctx, `UPDATE host_accounts SET sudo_lost_at = ? WHERE host_id = ? AND user_id = ? AND sudo AND sudo_lost_at IS NULL`,
		s.clock.Now().UTC(), hostID, userID)
	return err
}

// reserveAccounts keeps the logins of the accounts an agent says it made on
// the host, as when the machine was registered before, for the users with
// their uids, and for no one when there is none. It reads what they have
// as if they had it all, so what a user may no longer do is taken away
// when the agent connects. The report only ever takes logins on that host
// from others. It returns how many it kept.
func (s *Service) reserveAccounts(ctx context.Context, tx *sql.Tx, hostID string, list []enroll.MadeAccount) (int, error) {
	n, now := 0, s.clock.Now().UTC()
	for _, r := range list {
		if !permissions.ValidLogin(r.Login) || r.UID <= 0 {
			continue
		}
		n++
		res, err := tx.ExecContext(ctx, `UPDATE host_accounts SET made_at = coalesce(made_at, ?) WHERE host_id = ? AND login = ?`, now, hostID, r.Login)
		if err != nil {
			return 0, err
		}
		// The driver always knows the count.
		if had, _ := res.RowsAffected(); had > 0 {
			continue
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO host_accounts (host_id, user_id, login, uid, gid, sudo, sudo_given, created_at, made_at)
			SELECT ?1, coalesce(u.id, 'made:' || ?2), ?2, ?3, coalesce(u.gid, ?3), 1, 1, ?4, ?4 FROM (SELECT 1)
			LEFT JOIN users u ON u.uid = ?3 AND NOT EXISTS (SELECT 1 FROM host_accounts a WHERE a.host_id = ?1 AND a.user_id = u.id)`,
			hostID, r.Login, r.UID, now); err != nil {
			return 0, err
		}
	}
	return n, nil
}

// ForgetAccounts deletes the accounts of deregistered hosts, once their
// agents have said what they removed.
func (s *Service) ForgetAccounts(ctx context.Context) error {
	if _, err := s.st.DB().ExecContext(ctx, `DELETE FROM host_accounts WHERE host_id NOT IN (SELECT id FROM hosts WHERE deregistered_at IS NULL OR cleanup = 'pending')`); err != nil {
		return fmt.Errorf("hosts: forgetting the accounts of deregistered hosts: %w", err)
	}
	return nil
}

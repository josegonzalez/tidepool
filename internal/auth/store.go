package auth

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// Roles (PRD §7.26.4).
const (
	RoleDeveloper = "developer"
	RoleAdmin     = "admin"
)

// ValidRole reports whether role is a role.
func ValidRole(role string) bool { return role == RoleDeveloper || role == RoleAdmin }

// User sources: a built-in user signs in with a password, a proxy user
// through the auth proxy's header.
const (
	SourceBuiltin = "builtin"
	SourceProxy   = "proxy"
)

// MaxSessionsPerUser is how many sessions a user keeps; a new sign-in
// beyond it ends the oldest, as in Logpond.
const MaxSessionsPerUser = 50

var (
	// ErrNotFound means the user, key or invite doesn't exist.
	ErrNotFound = errors.New("auth: not found")
	// ErrUsernameTaken means another user has the name, in any case.
	ErrUsernameTaken = errors.New("auth: username taken")
)

// User is an account.
type User struct {
	ID                 string
	Username           string
	Role               string
	Source             string
	DisplayName        string
	Email              string
	PasswordHash       string
	MustChangePassword bool
	UID                int
	GID                int
	DisabledAt         time.Time
	VolumesDeleteAfter time.Time
	LastSeenAt         time.Time
	// LastProxySignInAt is the user's last request signed in through
	// the auth proxy, kept to the minute; a proxy user's API tokens stop
	// working when it is older than auth.proxy.token_sign_in_window.
	LastProxySignInAt time.Time
	// ProxyName is the auth proxy user name a built-in account is
	// linked to (§7.26.2), or "": proxy sign-in with that name signs
	// into the account. Proxy-created accounts have none; their username
	// is their proxy name.
	ProxyName string
	// ProxyLinkedAt is when the link was made.
	ProxyLinkedAt time.Time
	// ProxyLinkedBy is the id of the admin whose link invite made it.
	ProxyLinkedBy string
	// The last link removed, by unlinking or bootstrap recovery: its
	// proxy name, when it was made and when it was removed. Cleared when
	// the account is linked again.
	UnlinkedProxyName     string
	UnlinkedProxyLinkedAt time.Time
	ProxyUnlinkedAt       time.Time
	CreatedAt             time.Time
	// HomeExcludes are the user's own exclude patterns for their sync
	// home and home snapshots (§7.9.5).
	HomeExcludes []string
	// LoginShell is the user's chosen login shell (§7.9.2), a catalog
	// name, or "" for the image's default.
	LoginShell string
	// Offboarding (§7.26.2): the lead of the last warning admins were
	// given before VolumesDeleteAfter, and when; the hold that keeps the
	// data past it, with its reason, admin and time; and when the
	// deletion finished, with what it left.
	// OffboardWarned is negative for a user disabled before offboarding
	// existed, not yet warned.
	OffboardWarned   time.Duration
	OffboardWarnedAt time.Time
	HoldReason       string
	HoldBy           string
	HoldAt           time.Time
	OffboardedAt     time.Time
	OffboardKept     []string
}

// Held reports whether an offboarding hold keeps the user's data.
func (u User) Held() bool { return u.HoldReason != "" }

// Offboarded reports whether the user's data was deleted.
func (u User) Offboarded() bool { return !u.OffboardedAt.IsZero() }

// clearOffboarding clears the deletion date and everything about the
// deletion, as enabling the user does.
func (u *User) clearOffboarding() map[string]any {
	var cleared map[string]any
	set := func(k string, v any) {
		if cleared == nil {
			cleared = map[string]any{}
		}
		cleared[k] = v
	}
	if !u.VolumesDeleteAfter.IsZero() {
		set("delete_after", u.VolumesDeleteAfter)
	}
	if u.Held() {
		set("hold_reason", u.HoldReason)
		set("hold_by", u.HoldBy)
		set("hold_at", u.HoldAt)
	}
	if u.Offboarded() {
		set("offboarded_at", u.OffboardedAt)
	}
	u.VolumesDeleteAfter, u.OffboardWarned, u.OffboardWarnedAt = time.Time{}, 0, time.Time{}
	u.HoldReason, u.HoldBy, u.HoldAt = "", "", time.Time{}
	u.OffboardedAt, u.OffboardKept = time.Time{}, nil
	return cleared
}

// unlink removes the account's link to its proxy identity, keeping what
// the link was for admins to review.
func (u *User) unlink(now time.Time) {
	u.UnlinkedProxyName, u.UnlinkedProxyLinkedAt, u.ProxyUnlinkedAt = u.ProxyName, u.ProxyLinkedAt, now
	u.ProxyName, u.ProxyLinkedAt, u.ProxyLinkedBy = "", time.Time{}, ""
}

// Linked reports whether the account is a built-in one linked to a proxy
// identity.
func (u User) Linked() bool { return u.ProxyName != "" }

// Disabled reports whether the user is disabled.
func (u User) Disabled() bool { return !u.DisabledAt.IsZero() }

// querier is a *sql.DB or a *sql.Tx.
type querier interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

const userColumns = `id, username, role, source, display_name, email, password_hash, must_change_password,
	uid, gid, disabled_at, volumes_delete_after, last_seen_at, last_proxy_sign_in_at, proxy_name, proxy_linked_at,
	proxy_linked_by, unlinked_proxy_name, unlinked_proxy_linked_at, proxy_unlinked_at, created_at, home_excludes,
	offboard_warned, offboard_warned_at, offboard_hold_reason, offboard_hold_by, offboard_hold_at, offboarded_at,
	coalesce(offboard_kept, ''), login_shell`

type scanner interface{ Scan(dest ...any) error }

func scanUser(s scanner) (User, error) {
	var u User
	var display, email, hash, proxyName, linkedBy, oldName sql.NullString
	var disabled, volumes, seen, proxied, linked, oldLinked, unlinked sql.NullTime
	var excludes, kept string
	var warned sql.NullInt64
	var warnedAt, holdAt, offboarded sql.NullTime
	var holdReason, holdBy sql.NullString
	err := s.Scan(&u.ID, &u.Username, &u.Role, &u.Source, &display, &email, &hash, &u.MustChangePassword,
		&u.UID, &u.GID, &disabled, &volumes, &seen, &proxied, &proxyName, &linked,
		&linkedBy, &oldName, &oldLinked, &unlinked, &u.CreatedAt, &excludes,
		&warned, &warnedAt, &holdReason, &holdBy, &holdAt, &offboarded, &kept, &u.LoginShell)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrNotFound
	}
	if err != nil {
		return User{}, err
	}
	u.DisplayName, u.Email, u.PasswordHash = display.String, email.String, hash.String
	u.DisabledAt, u.VolumesDeleteAfter, u.LastSeenAt, u.LastProxySignInAt = disabled.Time, volumes.Time, seen.Time, proxied.Time
	u.ProxyName, u.ProxyLinkedAt, u.ProxyLinkedBy = proxyName.String, linked.Time, linkedBy.String
	u.UnlinkedProxyName, u.UnlinkedProxyLinkedAt, u.ProxyUnlinkedAt = oldName.String, oldLinked.Time, unlinked.Time
	u.OffboardWarned, u.OffboardWarnedAt = time.Duration(warned.Int64)*time.Second, warnedAt.Time
	u.HoldReason, u.HoldBy, u.HoldAt, u.OffboardedAt = holdReason.String, holdBy.String, holdAt.Time, offboarded.Time
	// A list that doesn't decode reads as none.
	_ = json.Unmarshal([]byte(excludes), &u.HomeExcludes)
	if kept != "" {
		_ = json.Unmarshal([]byte(kept), &u.OffboardKept)
	}
	return u, nil
}

func getUser(ctx context.Context, q querier, id string) (User, error) {
	return scanUser(q.QueryRowContext(ctx, `SELECT `+userColumns+` FROM users WHERE id = ?`, id))
}

func getUserByName(ctx context.Context, q querier, name string) (User, error) {
	return scanUser(q.QueryRowContext(ctx, `SELECT `+userColumns+` FROM users WHERE username = ?`, name))
}

// getUserByProxyName returns the built-in account linked to the proxy
// user name, matched without regard to case, or ErrNotFound.
func getUserByProxyName(ctx context.Context, q querier, name string) (User, error) {
	return scanUser(q.QueryRowContext(ctx, `SELECT `+userColumns+` FROM users WHERE proxy_name = ?`, name))
}

func nullString(s string) sql.NullString { return sql.NullString{String: s, Valid: s != ""} }

func nullTime(t time.Time) sql.NullTime { return sql.NullTime{Time: t.UTC(), Valid: !t.IsZero()} }

func isUnique(err error) bool {
	return err != nil && strings.Contains(err.Error(), "UNIQUE constraint failed")
}

// insertUser adds u, giving it the next UID and GID: the highest
// assigned plus one, and at least uidBase. Users are never deleted, so
// an id is never handed out twice.
func insertUser(ctx context.Context, tx *sql.Tx, u *User, uidBase int) error {
	var next int
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(MAX(uid), MAX(gid)) + 1, 0) FROM users`).Scan(&next); err != nil {
		return err
	}
	u.UID, u.GID = max(next, uidBase), max(next, uidBase)
	_, err := tx.ExecContext(ctx, `INSERT INTO users (id, username, role, source, display_name, email, password_hash,
		must_change_password, uid, gid, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		u.ID, u.Username, u.Role, u.Source, nullString(u.DisplayName), nullString(u.Email), nullString(u.PasswordHash),
		u.MustChangePassword, u.UID, u.GID, u.CreatedAt.UTC())
	if isUnique(err) {
		return ErrUsernameTaken
	}
	return err
}

// updateUser writes u's changeable fields.
func updateUser(ctx context.Context, tx *sql.Tx, u User) error {
	_, err := tx.ExecContext(ctx, `UPDATE users SET role = ?, source = ?, display_name = ?, email = ?, password_hash = ?,
		must_change_password = ?, disabled_at = ?, volumes_delete_after = ?, proxy_name = ?, proxy_linked_at = ?,
		proxy_linked_by = ?, unlinked_proxy_name = ?, unlinked_proxy_linked_at = ?, proxy_unlinked_at = ?, home_excludes = ?,
		offboard_warned = ?, offboard_warned_at = ?, offboard_hold_reason = ?, offboard_hold_by = ?, offboard_hold_at = ?,
		offboarded_at = ?, offboard_kept = ?, login_shell = ?
		WHERE id = ?`,
		u.Role, u.Source, nullString(u.DisplayName), nullString(u.Email), nullString(u.PasswordHash),
		u.MustChangePassword, nullTime(u.DisabledAt), nullTime(u.VolumesDeleteAfter), nullString(u.ProxyName),
		nullTime(u.ProxyLinkedAt), nullString(u.ProxyLinkedBy), nullString(u.UnlinkedProxyName),
		nullTime(u.UnlinkedProxyLinkedAt), nullTime(u.ProxyUnlinkedAt), excludesJSON(u.HomeExcludes),
		sql.NullInt64{Int64: int64(u.OffboardWarned / time.Second), Valid: u.OffboardWarned != 0}, nullTime(u.OffboardWarnedAt),
		nullString(u.HoldReason), nullString(u.HoldBy), nullTime(u.HoldAt), nullTime(u.OffboardedAt), keptJSON(u.OffboardKept),
		u.LoginShell, u.ID)
	return err
}

// keptJSON is what an offboarding left, as stored: a JSON array, or
// null for none.
func keptJSON(list []string) sql.NullString {
	if len(list) == 0 {
		return sql.NullString{}
	}
	b, _ := json.Marshal(list)
	return sql.NullString{String: string(b), Valid: true}
}

// excludesJSON is a list of exclude patterns as stored: a JSON array.
func excludesJSON(list []string) string {
	if len(list) == 0 {
		return "[]"
	}
	b, _ := json.Marshal(list)
	return string(b)
}

func touchUserSeen(ctx context.Context, q querier, id string, now time.Time) error {
	_, err := q.ExecContext(ctx, `UPDATE users SET last_seen_at = ? WHERE id = ?`, now.UTC(), id)
	return err
}

// listUsers returns up to limit users ordered by name, after the name
// after (case ignored).
func listUsers(ctx context.Context, q querier, after string, limit int) ([]User, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+userColumns+` FROM users WHERE username > ? ORDER BY username LIMIT ?`, after, limit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func countEnabledAdmins(ctx context.Context, q querier) (int, error) {
	var n int
	err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE role = ? AND disabled_at IS NULL`, RoleAdmin).Scan(&n)
	return n, err
}

// session is a row of web_sessions.
type session struct {
	IDHash            string
	UserID            string
	CreatedAt         time.Time
	LastSeenAt        time.Time
	ExpiresAt         time.Time
	AbsoluteExpiresAt time.Time
}

// insertSession adds s, first deleting the user's expired sessions, and
// ends the user's oldest sessions beyond MaxSessionsPerUser (ties broken
// by insertion order, so the new session always stays). It returns the
// hashes of the sessions it ended for the cap.
func insertSession(ctx context.Context, tx *sql.Tx, s session) ([]string, error) {
	now := s.CreatedAt.UTC()
	if _, err := tx.ExecContext(ctx, `DELETE FROM web_sessions WHERE user_id = ? AND (expires_at <= ? OR absolute_expires_at <= ?)`,
		s.UserID, now, now); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO web_sessions (id_hash, user_id, created_at, last_seen_at, expires_at,
		absolute_expires_at) VALUES (?, ?, ?, ?, ?, ?)`, s.IDHash, s.UserID, now, s.LastSeenAt.UTC(),
		s.ExpiresAt.UTC(), s.AbsoluteExpiresAt.UTC()); err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT id_hash FROM web_sessions WHERE user_id = ?
		ORDER BY created_at DESC, rowid DESC LIMIT -1 OFFSET ?`, s.UserID, MaxSessionsPerUser)
	if err != nil {
		return nil, err
	}
	var evicted []string
	for rows.Next() {
		var h string
		if err := rows.Scan(&h); err != nil {
			_ = rows.Close()
			return nil, err
		}
		evicted = append(evicted, h)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	for _, h := range evicted {
		if err := deleteSession(ctx, tx, h); err != nil {
			return nil, err
		}
	}
	return evicted, nil
}

// lookupSession returns the session hashed hash and its user.
func lookupSession(ctx context.Context, q querier, hash string) (session, User, error) {
	var s session
	err := q.QueryRowContext(ctx, `SELECT id_hash, user_id, created_at, last_seen_at, expires_at, absolute_expires_at
		FROM web_sessions WHERE id_hash = ?`, hash).Scan(&s.IDHash, &s.UserID, &s.CreatedAt, &s.LastSeenAt, &s.ExpiresAt,
		&s.AbsoluteExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return session{}, User{}, ErrNotFound
	}
	if err != nil {
		return session{}, User{}, err
	}
	u, err := getUser(ctx, q, s.UserID)
	return s, u, err
}

func touchSession(ctx context.Context, q querier, hash string, now, expires time.Time) error {
	_, err := q.ExecContext(ctx, `UPDATE web_sessions SET last_seen_at = ?, expires_at = ? WHERE id_hash = ?`,
		now.UTC(), expires.UTC(), hash)
	return err
}

// slideLiveSession is touchSession for a session that hasn't expired at
// now, reporting whether there was one.
func slideLiveSession(ctx context.Context, q querier, hash string, now, expires time.Time) (bool, error) {
	res, err := q.ExecContext(ctx, `UPDATE web_sessions SET last_seen_at = ?, expires_at = ? WHERE id_hash = ? AND expires_at > ?`,
		now.UTC(), expires.UTC(), hash, now.UTC())
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

func deleteSession(ctx context.Context, q querier, hash string) error {
	_, err := q.ExecContext(ctx, `DELETE FROM web_sessions WHERE id_hash = ?`, hash)
	return err
}

// deleteUserSessions ends the user's sessions except the one hashed
// except, returning how many ended.
func deleteUserSessions(ctx context.Context, q querier, userID, except string) (int64, error) {
	res, err := q.ExecContext(ctx, `DELETE FROM web_sessions WHERE user_id = ? AND id_hash != ?`, userID, except)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func deleteExpiredSessions(ctx context.Context, q querier, now time.Time) (int64, error) {
	res, err := q.ExecContext(ctx, `DELETE FROM web_sessions WHERE expires_at <= ? OR absolute_expires_at <= ?`, now.UTC(), now.UTC())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

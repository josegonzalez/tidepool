package auth

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/server"
)

// Invite lifetimes: 7 days unless the admin chooses, at most 30.
const (
	DefaultInviteTTL = 7 * 24 * time.Hour
	MaxInviteTTL     = 30 * 24 * time.Hour
)

// InvitePrefix starts every invite token.
const InvitePrefix = "tpi_"

// InvitePage is the UI page an invite link opens, with the token in the
// query, which the request log never records.
const InvitePage = "/invite"

// InviteURL is the link for an invite token on server.public_url, or on
// the request's own host when that is unset.
func InviteURL(cfg *config.Config, r *http.Request, token string) string {
	base := strings.TrimSuffix(cfg.Server.PublicURL, "/")
	if base == "" {
		scheme := "http"
		if server.RequestHTTPS(r, cfg.Auth.Proxy) {
			scheme = "https"
		}
		base = scheme + "://" + r.Host
	}
	return base + InvitePage + "?token=" + url.QueryEscape(token)
}

// ErrInviteInvalid means an invite token doesn't name a usable invite:
// unknown, used, revoked or expired.
var ErrInviteInvalid = errors.New("auth: the invite is not valid")

// Invite is an invitation to create an account with a role.
type Invite struct {
	ID        string
	Role      string
	CreatedBy string
	CreatedAt time.Time
	ExpiresAt time.Time
}

// CreateInvite makes an invite for role that lasts ttl (DefaultInviteTTL
// when zero), returning its token, which is stored only hashed and shown
// this once.
func (s *Service) CreateInvite(r *http.Request, role string, ttl time.Duration) (string, Invite, error) {
	if !ValidRole(role) {
		return "", Invite{}, &InputError{Field: "role", Msg: "must be developer or admin"}
	}
	if ttl == 0 {
		ttl = DefaultInviteTTL
	}
	if ttl < time.Hour || ttl > MaxInviteTTL {
		return "", Invite{}, &InputError{Field: "expires_in_hours", Msg: "must be from 1 to 720 hours"}
	}
	ctx := r.Context()
	by := FromContext(ctx)
	now := s.clock.Now().UTC()
	token := InvitePrefix + rand.Text()
	inv := Invite{ID: newID(), Role: role, CreatedBy: by.User.ID, CreatedAt: now, ExpiresAt: now.Add(ttl)}
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO invites (id, token_hash, role, created_by, created_at, expires_at)
			VALUES (?, ?, ?, ?, ?, ?)`, inv.ID, hashToken(token), inv.Role, inv.CreatedBy, inv.CreatedAt, inv.ExpiresAt); err != nil {
			return err
		}
		return s.rec.RecordTx(ctx, tx, audit.Entry{Action: "invite.create", Target: audit.Target{Type: "invite", ID: inv.ID},
			Details: map[string]any{"role": role, "expires_at": inv.ExpiresAt}})
	})
	return token, inv, err
}

// limitInviteKey is the limiter's "username" for invite acceptance, which
// is limited per client: no valid username looks like it.
const limitInviteKey = "<invite>"

// AcceptInvite uses an invite. Signed in through the proxy, the caller's
// account takes the invite's role (it never loses admin). Otherwise it
// creates a built-in user with the username and password, the invite's
// role and the next UID, and signs them in.
//
// The token is checked before the password is hashed, and bad tokens
// count against the client like failed sign-ins, so a flood of guesses
// never reaches the hashing slot. Hashing here doesn't wait for the slot
// (sign-in comes first); a busy slot answers "try again".
func (s *Service) AcceptInvite(w http.ResponseWriter, r *http.Request, token, username, password string) (User, error) {
	ctx := r.Context()
	p := FromContext(ctx)
	proxy := p != nil && p.Method == MethodProxy
	now := s.clock.Now().UTC()
	key := s.clientKey(r)
	if wait := s.limiter.blocked(limitInvite, key, limitInviteKey, false, now); wait > 0 {
		return User{}, &RateLimitedError{Wait: wait}
	}
	if s.limiter.full(limitInvite, key, limitInviteKey, false, now) {
		return User{}, &RateLimitedError{Wait: time.Minute}
	}
	if !proxy {
		if err := checkNewAccount(username, password); err != nil {
			return User{}, err
		}
	}
	if _, _, err := s.usableInvite(ctx, s.st.ReadDB(), token, now); err != nil {
		if errors.Is(err, ErrInviteInvalid) && !s.limiter.fail(limitInvite, key, limitInviteKey, false, now) {
			return User{}, &RateLimitedError{Wait: time.Minute}
		}
		return User{}, err
	}
	hash := ""
	if !proxy {
		var err error
		if hash, err = s.hasher.HashNow(ctx, password); err != nil {
			return User{}, s.busy(err)
		}
	}
	var u User
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		id, role, err := s.usableInvite(ctx, tx, token, now)
		if err != nil {
			return err
		}
		var before map[string]any
		if proxy {
			if u, err = getUser(ctx, tx, p.User.ID); err != nil {
				return err
			}
			before = userView(u)
			if role == RoleAdmin {
				u.Role = RoleAdmin
			}
			if err := updateUser(ctx, tx, u); err != nil {
				return err
			}
		} else {
			u = User{ID: newID(), Username: username, Role: role, Source: SourceBuiltin, PasswordHash: hash, CreatedAt: now}
			if err := insertUser(ctx, tx, &u, s.cfg().Users.UIDBase); err != nil {
				return err
			}
			if err := s.startSession(ctx, tx, w, r, u, time.Time{}); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE invites SET used_at = ?, used_by = ? WHERE id = ?`, now, u.ID, id); err != nil {
			return err
		}
		actor := audit.Actor{Kind: audit.KindUser, ID: u.ID, Name: u.Username}
		return s.rec.RecordTx(ctx, tx, audit.Entry{Actor: &actor, Action: "invite.accept", Target: userTarget(u),
			Before: before, After: userView(u), Details: map[string]any{"invite_id": id, "uid": u.UID}})
	})
	if err == nil {
		s.limiter.success(limitInvite, key, limitInviteKey)
	}
	return u, err
}

// usableInvite returns the id and role of the invite token names, or
// ErrInviteInvalid when it is malformed, unknown, used, revoked or
// expired, or when its inviter is disabled or, for an admin invite, no
// longer an admin.
func (s *Service) usableInvite(ctx context.Context, q querier, token string, now time.Time) (string, string, error) {
	if !strings.HasPrefix(token, InvitePrefix) || len(token) > 64 {
		return "", "", ErrInviteInvalid
	}
	var id, role, by string
	err := q.QueryRowContext(ctx, `SELECT id, role, created_by FROM invites WHERE token_hash = ? AND used_at IS NULL
		AND revoked_at IS NULL AND expires_at > ?`, hashToken(token), now).Scan(&id, &role, &by)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", ErrInviteInvalid
	}
	if err != nil {
		return "", "", err
	}
	// created_by references users, which are never deleted.
	inviter, err := getUser(ctx, q, by)
	if err != nil {
		return "", "", err
	}
	if inviter.Disabled() || (role == RoleAdmin && inviter.Role != RoleAdmin) {
		return "", "", ErrInviteInvalid
	}
	return id, role, nil
}

// RevokeInvite revokes an unused invite. It returns ErrNotFound when no
// unused, unrevoked invite has the id.
func (s *Service) RevokeInvite(ctx context.Context, id string) error {
	now := s.clock.Now().UTC()
	return s.st.Tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE invites SET revoked_at = ? WHERE id = ? AND used_at IS NULL AND revoked_at IS NULL`, now, id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return s.rec.RecordTx(ctx, tx, audit.Entry{Action: "invite.revoke", Target: audit.Target{Type: "invite", ID: id}})
	})
}

// PendingInvite is an invite that hasn't been used or revoked and hasn't
// expired, as admins list them.
type PendingInvite struct {
	Invite
	// CreatedByName is the inviter's username.
	CreatedByName string
	// Usable is false when the inviter is disabled or, for an admin
	// invite, no longer an admin: the link then doesn't work, though the
	// invite can still be revoked.
	Usable bool
}

// MaxPendingInvites caps the invites ListInvites returns, newest first.
const MaxPendingInvites = 500

// ListInvites returns the pending invites, newest first, at most
// MaxPendingInvites. Used, revoked and expired invites are left out; the
// audit log keeps their history.
func (s *Service) ListInvites(ctx context.Context) ([]PendingInvite, error) {
	rows, err := s.st.ReadDB().QueryContext(ctx, `SELECT i.id, i.role, i.created_by, i.created_at, i.expires_at,
		u.username, u.role, u.disabled_at IS NOT NULL
		FROM invites i JOIN users u ON u.id = i.created_by
		WHERE i.used_at IS NULL AND i.revoked_at IS NULL AND i.expires_at > ?
		ORDER BY i.created_at DESC, i.id LIMIT ?`, s.clock.Now().UTC(), MaxPendingInvites)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []PendingInvite{}
	for rows.Next() {
		var p PendingInvite
		var inviterRole string
		var inviterDisabled bool
		if err := rows.Scan(&p.ID, &p.Role, &p.CreatedBy, &p.CreatedAt, &p.ExpiresAt, &p.CreatedByName,
			&inviterRole, &inviterDisabled); err != nil {
			return nil, err
		}
		p.CreatedAt, p.ExpiresAt = p.CreatedAt.UTC(), p.ExpiresAt.UTC()
		p.Usable = !inviterDisabled && (p.Role != RoleAdmin || inviterRole == RoleAdmin)
		out = append(out, p)
	}
	return out, rows.Err()
}

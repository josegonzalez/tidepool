package auth

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"maps"
	"net/http"
	"net/url"
	"slices"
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

var (
	// ErrInviteInvalid means an invite token doesn't name a usable
	// invite: unknown, used, revoked or expired.
	ErrInviteInvalid = errors.New("auth: the invite is not valid")
	// ErrProxyRequired means a link invite was accepted other than
	// through the trusted auth proxy, which names the identity to link.
	ErrProxyRequired = errors.New("auth: accept this invite through the auth proxy")
	// ErrProxyNameTaken means the proxy user name already signs into an
	// account: it is linked, a proxy-created account's, or another
	// account's username.
	ErrProxyNameTaken = errors.New("auth: the proxy name already belongs to an account")
	// ErrAlreadyLinked means the account is already linked to a proxy
	// identity.
	ErrAlreadyLinked = errors.New("auth: the account is already linked to a proxy identity")
	// ErrNotLinked means the account isn't linked to a proxy identity.
	ErrNotLinked = errors.New("auth: the account is not linked to a proxy identity")
	// ErrProxyNameMismatch means a link invite was accepted through the
	// proxy with another user name than the one it was made for.
	ErrProxyNameMismatch = errors.New("auth: the invite is for another proxy user name")
	// ErrWrongPassword means the account password given to accept a
	// link invite is wrong.
	ErrWrongPassword = errors.New("auth: the account's password is not right")
)

// Invite is an invitation to create an account with a role, or, for a
// link invite, to link a built-in account to an auth proxy identity.
type Invite struct {
	ID string
	// Role is the role a role invite gives, and "" for a link invite.
	Role string
	// UserID is the built-in account a link invite links, and "" for a
	// role invite.
	UserID string
	// Username is UserID's username.
	Username string
	// ProxyName is the proxy user name that may accept a link invite,
	// matched without regard to case.
	ProxyName string
	CreatedBy string
	CreatedAt time.Time
	ExpiresAt time.Time
	// Problem says why the invite won't work, or is "" (InviteInfo,
	// ListInvites): an Invite* code that InviteProblemText explains.
	Problem string
}

// Link reports whether the invite is a link invite.
func (i Invite) Link() bool { return i.UserID != "" }

// inviteTTL checks an invite lifetime, DefaultInviteTTL when zero.
func inviteTTL(ttl time.Duration) (time.Duration, error) {
	if ttl == 0 {
		ttl = DefaultInviteTTL
	}
	if ttl < time.Hour || ttl > MaxInviteTTL {
		return 0, &InputError{Field: "expires_in_hours", Msg: "must be from 1 to 720 hours"}
	}
	return ttl, nil
}

// CreateInvite makes an invite for role that lasts ttl (DefaultInviteTTL
// when zero), returning its token, which is stored only hashed and shown
// this once.
func (s *Service) CreateInvite(r *http.Request, role string, ttl time.Duration) (string, Invite, error) {
	if !ValidRole(role) {
		return "", Invite{}, &InputError{Field: "role", Msg: "must be developer or admin"}
	}
	ttl, err := inviteTTL(ttl)
	if err != nil {
		return "", Invite{}, err
	}
	ctx := r.Context()
	now := s.clock.Now().UTC()
	token := InvitePrefix + rand.Text()
	inv := Invite{ID: newID(), Role: role, CreatedBy: FromContext(ctx).User.ID, CreatedAt: now, ExpiresAt: now.Add(ttl)}
	err = s.st.Tx(ctx, func(tx *sql.Tx) error {
		if err := insertInvite(ctx, tx, inv, token); err != nil {
			return err
		}
		return s.rec.RecordTx(ctx, tx, audit.Entry{Action: "invite.create", Target: audit.Target{Type: "invite", ID: inv.ID},
			Details: map[string]any{"role": role, "expires_at": inv.ExpiresAt}})
	})
	return token, inv, err
}

// CreateLinkInvite makes a link invite for the built-in account with the
// id that lasts ttl (DefaultInviteTTL when zero), returning its token,
// shown this once. Accepted through the auth proxy as proxyName (matched
// without regard to case) with the account's password, it links the
// account to that proxy user name (§7.26.2); it never creates an account
// or changes a role. Linking an admin account gives as much as an admin
// invite, so only an admin by stored role can make one (ErrForbidden).
// The account must be an enabled built-in one, not yet linked
// (ErrAlreadyLinked) and without a temporary password
// (ErrMustChangePassword), and proxyName must sign into no other account
// (ErrProxyNameTaken). An account has at most one pending link invite:
// making one revokes the one before.
func (s *Service) CreateLinkInvite(r *http.Request, userID, proxyName string, ttl time.Duration) (string, Invite, error) {
	ctx := r.Context()
	by := FromContext(ctx)
	if by == nil || by.User.Role != RoleAdmin {
		return "", Invite{}, ErrForbidden
	}
	proxyName = strings.TrimSpace(proxyName)
	if !config.ValidUsername(proxyName) {
		return "", Invite{}, &InputError{Field: "proxy_name", Msg: "must be the proxy user name to link, a valid username"}
	}
	ttl, err := inviteTTL(ttl)
	if err != nil {
		return "", Invite{}, err
	}
	now := s.clock.Now().UTC()
	token := InvitePrefix + rand.Text()
	inv := Invite{ID: newID(), UserID: userID, ProxyName: proxyName, CreatedBy: by.User.ID, CreatedAt: now, ExpiresAt: now.Add(ttl)}
	err = s.st.Tx(ctx, func(tx *sql.Tx) error {
		u, err := getUser(ctx, tx, userID)
		switch {
		case errors.Is(err, ErrNotFound):
			return &InputError{Field: "user_id", Msg: "names no user"}
		case err != nil:
			return err
		case u.Source != SourceBuiltin:
			return &InputError{Field: "user_id", Msg: "names an account the proxy created; only built-in accounts are linked"}
		}
		inv.Username = u.Username
		switch problem, err := linkProblem(ctx, tx, inv, u); {
		case err != nil:
			return err
		case problem != "":
			return problemErr(problem)
		}
		if _, err := s.revokeLinkInvites(ctx, tx, u.ID, "replaced"); err != nil {
			return err
		}
		if err := insertInvite(ctx, tx, inv, token); err != nil {
			return err
		}
		return s.rec.RecordTx(ctx, tx, audit.Entry{Action: "invite.create", Target: audit.Target{Type: "invite", ID: inv.ID},
			Details: map[string]any{"kind": "link", "user_id": u.ID, "username": u.Username, "proxy_name": proxyName,
				"expires_at": inv.ExpiresAt}})
	})
	return token, inv, err
}

func insertInvite(ctx context.Context, tx *sql.Tx, inv Invite, token string) error {
	via := TokenViaSession
	if p := FromContext(ctx); p != nil && p.Method == MethodProxy {
		via = TokenViaProxy
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO invites (id, token_hash, role, user_id, proxy_name, created_by, created_via,
		created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`, inv.ID, hashToken(token), inv.Role, nullString(inv.UserID),
		nullString(inv.ProxyName), inv.CreatedBy, via, inv.CreatedAt, inv.ExpiresAt)
	return err
}

// revokeLinkInvites revokes the account's pending link invites inside tx,
// recording an invite.revoke entry with the reason for each, and returns
// their ids.
func (s *Service) revokeLinkInvites(ctx context.Context, tx *sql.Tx, userID, reason string) ([]string, error) {
	return s.revokeInvites(ctx, tx, userID, reason, `UPDATE invites SET revoked_at = ? WHERE user_id = ?
		AND used_at IS NULL AND revoked_at IS NULL RETURNING id`, userID)
}

// revokeProxyGrants revokes, inside tx, what the linked account u made
// signed in through the proxy while linked: the API tokens (its own and
// those it made for others) and the pending invites, each with a revoke
// entry with the reason. It returns the revoked tokens' ids.
func (s *Service) revokeProxyGrants(ctx context.Context, tx *sql.Tx, u User, reason string) ([]string, error) {
	tokens, err := s.revokeTokens(ctx, tx, reason, `SELECT `+issuedColumns+` FROM api_tokens
		WHERE created_via = ? AND (user_id = ? OR created_by = ?) AND created_at >= ?`, TokenViaProxy, u.ID, u.ID, u.ProxyLinkedAt)
	if err != nil {
		return nil, err
	}
	_, err = s.revokeInvites(ctx, tx, u.ID, reason, `UPDATE invites SET revoked_at = ? WHERE created_by = ?
		AND created_via = ? AND created_at >= ? AND used_at IS NULL AND revoked_at IS NULL RETURNING id`,
		u.ID, TokenViaProxy, u.ProxyLinkedAt)
	return tokens, err
}

// revokeInvites revokes pending invites inside tx with query, an UPDATE
// that sets revoked_at to its first argument (now) and returns the ids,
// recording an invite.revoke entry with the reason and the user's id for
// each, and returns their ids.
func (s *Service) revokeInvites(ctx context.Context, tx *sql.Tx, userID, reason, query string, args ...any) ([]string, error) {
	rows, err := tx.QueryContext(ctx, query, append([]any{s.clock.Now().UTC()}, args...)...)
	if err != nil {
		return nil, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	slices.Sort(ids)
	for _, id := range ids {
		if err := s.rec.RecordTx(ctx, tx, audit.Entry{Action: "invite.revoke", Target: audit.Target{Type: "invite", ID: id},
			Details: map[string]any{"reason": reason, "user_id": userID}}); err != nil {
			return nil, err
		}
	}
	return ids, nil
}

// limitInviteKey is the limiter's "username" for invite acceptance, which
// is limited per client: no valid username looks like it.
const limitInviteKey = "<invite>"

// Why an invite won't work (Invite.Problem, PendingInvite.Problem).
const (
	// InviteInviterDisabled: the inviter is disabled.
	InviteInviterDisabled = "inviter_disabled"
	// InviteInviterNotAdmin: the inviter of an admin or link invite is
	// no longer an admin by stored role.
	InviteInviterNotAdmin = "inviter_not_admin"
	// InviteAccountDisabled: the account a link invite links is
	// disabled.
	InviteAccountDisabled = "account_disabled"
	// InviteAccountLinked: the account is already linked.
	InviteAccountLinked = "account_linked"
	// InviteAccountMustChange: the account has a temporary password.
	InviteAccountMustChange = "account_must_change_password"
	// InviteProxyNameTaken: the proxy name a link invite expects
	// already signs into another account.
	InviteProxyNameTaken = "proxy_name_taken"
	// InviteProxyRequired: a link invite opened other than through the
	// trusted auth proxy.
	InviteProxyRequired = "proxy_required"
	// InviteProxyNameMismatch: the visitor's proxy name isn't the one a
	// link invite expects.
	InviteProxyNameMismatch = "proxy_name_mismatch"
	// InviteProxyNameBuiltin: a role invite opened through the proxy
	// with a built-in account's username, which the proxy never signs
	// into.
	InviteProxyNameBuiltin = "proxy_name_builtin"
)

// InviteProblemText says what an invite problem code means.
func InviteProblemText(code string) string {
	switch code {
	case InviteInviterDisabled:
		return "The admin who made this invite is disabled."
	case InviteInviterNotAdmin:
		return "The admin who made this invite is no longer an admin."
	case InviteAccountDisabled:
		return "The account this invite links is disabled."
	case InviteAccountLinked:
		return "The account this invite links is already linked to a proxy identity."
	case InviteAccountMustChange:
		return "The account this invite links has a temporary password; its owner must change it first."
	case InviteProxyNameTaken:
		return "The proxy name this invite is for already signs into another account."
	case InviteProxyRequired:
		return "Open this link through the auth proxy to accept it."
	case InviteProxyNameMismatch:
		return "This invite is for another proxy name than the one you are signed in to the proxy with."
	case InviteProxyNameBuiltin:
		return "Your proxy name is the username of an account that signs in with a password, so the proxy can't sign you in."
	}
	return ""
}

// problemErr is the error accepting or making a link invite returns for
// a problem with its account or proxy name.
func problemErr(problem string) error {
	switch problem {
	case InviteAccountLinked:
		return ErrAlreadyLinked
	case InviteAccountMustChange:
		return ErrMustChangePassword
	case InviteProxyNameTaken:
		return ErrProxyNameTaken
	case InviteProxyRequired:
		return ErrProxyRequired
	case InviteProxyNameMismatch:
		return ErrProxyNameMismatch
	case InviteProxyNameBuiltin:
		return ErrProxyBuiltin
	case InviteAccountDisabled:
		return &InputError{Field: "user_id", Msg: "names a disabled account"}
	}
	return ErrInviteInvalid
}

// proxyNameOwner returns the account the proxy user name signs into or
// is the username of, or ErrNotFound.
func proxyNameOwner(ctx context.Context, q querier, name string) (User, error) {
	u, err := getUserByProxyName(ctx, q, name)
	if errors.Is(err, ErrNotFound) {
		u, err = getUserByName(ctx, q, name)
	}
	return u, err
}

// linkProblem returns why link invite inv can't link its account u now,
// whoever accepts it, or "": u is disabled, linked or has a temporary
// password, or the expected proxy name signs into another account (it
// is linked, a proxy account's, or another account's username).
func linkProblem(ctx context.Context, q querier, inv Invite, u User) (string, error) {
	switch {
	case u.Source != SourceBuiltin || u.Disabled():
		return InviteAccountDisabled, nil
	case u.Linked():
		return InviteAccountLinked, nil
	case u.MustChangePassword:
		return InviteAccountMustChange, nil
	}
	other, err := proxyNameOwner(ctx, q, inv.ProxyName)
	switch {
	case errors.Is(err, ErrNotFound):
		return "", nil
	case err != nil:
		return "", err
	case other.ID != u.ID:
		return InviteProxyNameTaken, nil
	}
	return "", nil
}

// visitorProblem returns why the request's visitor can't accept inv, as
// far as their proxy identity goes, or "".
func visitorProblem(ctx context.Context, inv Invite) string {
	p, name := FromContext(ctx), ProxyIdentity(ctx)
	if p != nil && p.Method == MethodProxy {
		name = p.User.Username
		if p.User.Linked() {
			name = p.User.ProxyName
		}
	}
	switch {
	case !inv.Link():
		if name != "" && ProxyIdentityBuiltin(ctx) {
			return InviteProxyNameBuiltin
		}
	case name == "":
		return InviteProxyRequired
	case !strings.EqualFold(name, inv.ProxyName):
		return InviteProxyNameMismatch
	case p != nil && p.Method == MethodProxy:
		// The name signs into an account already: inv's own (it is
		// linked) or another.
		if p.User.ID == inv.UserID {
			return InviteAccountLinked
		}
		return InviteProxyNameTaken
	}
	return ""
}

// InviteInfo returns the invite token names, for the invite page to say
// what accepting it does, or ErrInviteInvalid when it isn't usable. Its
// Problem says up front why the request's visitor can't accept it. It
// counts nothing against the client: the page only shows a form.
func (s *Service) InviteInfo(ctx context.Context, token string) (Invite, error) {
	q := s.st.ReadDB()
	inv, err := s.usableInvite(ctx, q, token, s.clock.Now().UTC())
	if err != nil {
		return Invite{}, err
	}
	if inv.Link() {
		u, err := getUser(ctx, q, inv.UserID)
		if err != nil {
			return Invite{}, err
		}
		if inv.Problem, err = linkProblem(ctx, q, inv, u); err != nil {
			return Invite{}, err
		}
	}
	if inv.Problem == "" {
		inv.Problem = visitorProblem(ctx, inv)
	}
	return inv, nil
}

// AcceptInvite uses an invite.
//
// A link invite links its built-in account to the trusted auth proxy's
// user name and needs one (ErrProxyRequired otherwise), the one the
// invite names (ErrProxyNameMismatch), and the account's current
// password (ErrWrongPassword), checked and rate-limited like a sign-in
// to the account. A name that already signs into an account is refused
// (ErrProxyNameTaken), as is an account linked since (ErrAlreadyLinked)
// or given a temporary password (ErrMustChangePassword). Proxy sign-in
// with the name then signs into the account.
//
// A role invite accepted through the proxy gives the proxy account its
// role (it never loses admin), creating the account for a new name.
// Otherwise it creates a built-in user with the username and password,
// the invite's role and the next UID, and signs them in.
//
// The token is checked before the password is hashed, and bad tokens
// count against the client like failed sign-ins, so a flood of guesses
// never reaches the hashing slot. Hashing here doesn't wait for the slot
// (sign-in comes first); a busy slot answers "try again".
func (s *Service) AcceptInvite(w http.ResponseWriter, r *http.Request, token, username, password string) (User, error) {
	ctx := r.Context()
	p := FromContext(ctx)
	proxyName := ProxyIdentity(ctx)
	proxy := p != nil && p.Method == MethodProxy
	now := s.clock.Now().UTC()
	key := s.clientKey(r)
	if wait := s.limiter.blocked(limitInvite, key, limitInviteKey, false, now); wait > 0 {
		return User{}, &RateLimitedError{Wait: wait}
	}
	if s.limiter.full(limitInvite, key, limitInviteKey, false, now) {
		return User{}, &RateLimitedError{Wait: time.Minute}
	}
	inv, err := s.usableInvite(ctx, s.st.ReadDB(), token, now)
	if err != nil {
		if errors.Is(err, ErrInviteInvalid) && !s.limiter.fail(limitInvite, key, limitInviteKey, false, now) {
			return User{}, &RateLimitedError{Wait: time.Minute}
		}
		return User{}, err
	}
	var u User
	switch {
	case inv.Link():
		u, err = s.acceptLink(r, inv, token, password, now)
	case proxy || proxyName != "":
		u, err = s.acceptRoleProxy(ctx, p, proxyName, token, now)
	default:
		u, err = s.acceptRoleNew(w, r, token, username, password, now)
	}
	if err == nil {
		s.limiter.success(limitInvite, key, limitInviteKey)
	}
	return u, err
}

// acceptRoleNew creates a built-in user for a role invite.
func (s *Service) acceptRoleNew(w http.ResponseWriter, r *http.Request, token, username, password string, now time.Time) (User, error) {
	ctx := r.Context()
	if err := checkNewAccount(username, password); err != nil {
		return User{}, err
	}
	hash, err := s.hasher.HashNow(ctx, password)
	if err != nil {
		return User{}, s.busy(err)
	}
	var u User
	err = s.st.Tx(ctx, func(tx *sql.Tx) error {
		inv, err := s.usableInvite(ctx, tx, token, now)
		if err != nil {
			return err
		}
		u = User{ID: newID(), Username: username, Role: inv.Role, Source: SourceBuiltin, PasswordHash: hash, CreatedAt: now}
		if err := insertUser(ctx, tx, &u, s.cfg().Users.UIDBase); err != nil {
			return err
		}
		if err := s.startSession(ctx, tx, w, r, u, time.Time{}); err != nil {
			return err
		}
		return s.useInvite(ctx, tx, inv, u, nil, now, nil)
	})
	return u, err
}

// acceptRoleProxy gives a role invite's role to the proxy account: the
// principal's, or the one proxyName signs into, created when new.
func (s *Service) acceptRoleProxy(ctx context.Context, p *Principal, proxyName, token string, now time.Time) (User, error) {
	var u User
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		inv, err := s.usableInvite(ctx, tx, token, now)
		if err != nil {
			return err
		}
		if p != nil && p.Method == MethodProxy {
			u, err = getUser(ctx, tx, p.User.ID)
		} else {
			u, err = s.proxyAccountTx(ctx, tx, proxyName)
		}
		if errors.Is(err, ErrProxyBuiltin) {
			audit.Annotate(ctx, "invite.accept", audit.Target{Type: "user", Name: proxyName},
				map[string]any{"invite_id": inv.ID, "reason": "builtin_account"})
		}
		if err != nil {
			return err
		}
		before := userView(u)
		if inv.Role == RoleAdmin {
			u.Role = RoleAdmin
		}
		if err := updateUser(ctx, tx, u); err != nil {
			return err
		}
		return s.useInvite(ctx, tx, inv, u, before, now, nil)
	})
	return u, err
}

// acceptLink links link invite inv's account to the proxy user name,
// after checking the account's password.
func (s *Service) acceptLink(r *http.Request, inv Invite, token, password string, now time.Time) (User, error) {
	ctx := r.Context()
	proxyName := ProxyIdentity(ctx)
	if p := FromContext(ctx); p != nil && p.Method == MethodProxy {
		proxyName = p.User.Username
		if p.User.Linked() {
			proxyName = p.User.ProxyName
		}
	}
	if problem := visitorProblem(ctx, inv); problem != "" {
		return User{}, refuseLink(ctx, inv, proxyName, problem)
	}
	// The account's own state first, so a doomed accept costs no hashing,
	// and again in the transaction.
	target, err := linkTarget(ctx, s.st.ReadDB(), inv, proxyName)
	if err != nil {
		return User{}, err
	}
	if err := s.checkLinkPassword(r, inv, target, password, now); err != nil {
		return User{}, err
	}
	var u User
	err = s.st.Tx(ctx, func(tx *sql.Tx) error {
		inv, err := s.usableInvite(ctx, tx, token, now)
		if err != nil {
			return err
		}
		if u, err = linkTarget(ctx, tx, inv, proxyName); err != nil {
			return err
		}
		before := userView(u)
		u.ProxyName, u.ProxyLinkedAt, u.ProxyLinkedBy = proxyName, now, inv.CreatedBy
		u.UnlinkedProxyName, u.UnlinkedProxyLinkedAt, u.ProxyUnlinkedAt = "", time.Time{}, time.Time{}
		if err := updateUser(ctx, tx, u); err != nil {
			if isUnique(err) {
				err = refuseLink(ctx, inv, proxyName, InviteProxyNameTaken)
			}
			return err
		}
		// Accepting is a proxy sign-in, which keeps API tokens working.
		if _, err := tx.ExecContext(ctx, `UPDATE users SET last_seen_at = ?, last_proxy_sign_in_at = ? WHERE id = ?`,
			now, now, u.ID); err != nil {
			return err
		}
		u.LastSeenAt, u.LastProxySignInAt = now, now
		inviter, err := getUser(ctx, tx, inv.CreatedBy)
		if err != nil {
			return err
		}
		if err := s.useInvite(ctx, tx, inv, u, before, now, map[string]any{"proxy_name": proxyName,
			"invited_by": inviter.ID, "invited_by_name": inviter.Username}); err != nil {
			return err
		}
		_, err = s.revokeLinkInvites(ctx, tx, u.ID, "linked")
		return err
	})
	return u, err
}

// refuseLink records why the visitor, signed in to the proxy as name,
// can't accept link invite inv, and returns the error for the reason.
func refuseLink(ctx context.Context, inv Invite, name, reason string) error {
	audit.Annotate(ctx, "user.proxy_link", audit.Target{Type: "user", ID: inv.UserID, Name: inv.Username},
		map[string]any{"invite_id": inv.ID, "proxy_name": name, "reason": reason})
	return problemErr(reason)
}

// linkTarget returns the account link invite inv links, or why it can't
// be linked to proxyName now.
func linkTarget(ctx context.Context, q querier, inv Invite, proxyName string) (User, error) {
	u, err := getUser(ctx, q, inv.UserID)
	if err != nil {
		return User{}, err
	}
	switch problem, err := linkProblem(ctx, q, inv, u); {
	case err != nil:
		return User{}, err
	case problem == InviteAccountDisabled:
		return User{}, ErrInviteInvalid
	case problem != "":
		return User{}, refuseLink(ctx, inv, proxyName, problem)
	}
	return u, nil
}

// checkLinkPassword checks the password of link invite inv's account,
// counting against the sign-in limits for the client and the account
// like a sign-in, and recording a wrong one.
func (s *Service) checkLinkPassword(r *http.Request, inv Invite, u User, password string, now time.Time) error {
	ctx := r.Context()
	key, lname, ipRule := s.clientKey(r), limitUsername(inv.Username), s.ipRule()
	if wait := s.limiter.blocked(limitSignIn, key, lname, ipRule, now); wait > 0 {
		return &RateLimitedError{Wait: wait}
	}
	if s.limiter.full(limitSignIn, key, lname, ipRule, now) {
		return &RateLimitedError{Wait: time.Minute}
	}
	hash := ""
	if len(password) <= config.MaxPasswordBytes {
		hash = u.PasswordHash
	}
	ok, err := s.hasher.Verify(ctx, hash, password)
	if err != nil {
		return s.busy(err)
	}
	if !ok || hash == "" {
		audit.Annotate(ctx, "user.proxy_link", userTarget(u), map[string]any{"invite_id": inv.ID, "reason": "wrong_password"})
		if !s.limiter.fail(limitSignIn, key, lname, ipRule, now) {
			return &RateLimitedError{Wait: time.Minute}
		}
		return ErrWrongPassword
	}
	s.limiter.success(limitSignIn, key, lname)
	return nil
}

// useInvite marks the invite used by u and records it: invite.accept for
// a role invite, user.proxy_link for a link invite, with extra details.
func (s *Service) useInvite(ctx context.Context, tx *sql.Tx, inv Invite, u User, before map[string]any, now time.Time,
	extra map[string]any) error {
	if _, err := tx.ExecContext(ctx, `UPDATE invites SET used_at = ?, used_by = ? WHERE id = ?`, now, u.ID, inv.ID); err != nil {
		return err
	}
	action, details := "invite.accept", map[string]any{"invite_id": inv.ID, "uid": u.UID}
	if inv.Link() {
		action = "user.proxy_link"
		delete(details, "uid")
	}
	maps.Copy(details, extra)
	actor := audit.Actor{Kind: audit.KindUser, ID: u.ID, Name: u.Username}
	return s.rec.RecordTx(ctx, tx, audit.Entry{Actor: &actor, Action: action, Target: userTarget(u),
		Before: before, After: userView(u), Details: details})
}

// usableInvite returns the invite token names, or ErrInviteInvalid when
// it is malformed, unknown, used, revoked or expired, or when its
// inviter is disabled or, for an admin or link invite, no longer an
// admin by stored role.
func (s *Service) usableInvite(ctx context.Context, q querier, token string, now time.Time) (Invite, error) {
	if !strings.HasPrefix(token, InvitePrefix) || len(token) > 64 {
		return Invite{}, ErrInviteInvalid
	}
	var inv Invite
	var target, proxyName sql.NullString
	err := q.QueryRowContext(ctx, `SELECT i.id, i.role, i.user_id, i.proxy_name, COALESCE(u.username, ''), i.created_by,
		i.created_at, i.expires_at FROM invites i LEFT JOIN users u ON u.id = i.user_id WHERE i.token_hash = ?
		AND i.used_at IS NULL AND i.revoked_at IS NULL AND i.expires_at > ?`, hashToken(token), now).Scan(&inv.ID, &inv.Role,
		&target, &proxyName, &inv.Username, &inv.CreatedBy, &inv.CreatedAt, &inv.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Invite{}, ErrInviteInvalid
	}
	if err != nil {
		return Invite{}, err
	}
	inv.UserID, inv.ProxyName = target.String, proxyName.String
	// created_by references users, which are never deleted.
	inviter, err := getUser(ctx, q, inv.CreatedBy)
	if err != nil {
		return Invite{}, err
	}
	if inviterProblem(inv, inviter.Role, inviter.Disabled()) != "" {
		return Invite{}, ErrInviteInvalid
	}
	return inv, nil
}

// inviterProblem returns why an invite doesn't work for its inviter's
// stored role and state, or "": never when the inviter is disabled, and
// an admin or link invite only while the inviter is an admin.
func inviterProblem(inv Invite, inviterRole string, inviterDisabled bool) string {
	switch {
	case inviterDisabled:
		return InviteInviterDisabled
	case (inv.Role == RoleAdmin || inv.Link()) && inviterRole != RoleAdmin:
		return InviteInviterNotAdmin
	}
	return ""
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

// UnlinkProxy removes the link between the built-in account with the id
// and its proxy identity (ErrNotLinked when there is none), so proxy
// sign-in with that name no longer reaches the account. It also revokes
// the API tokens made through the proxy while the link lasted (the
// account's, and those it made for others) and the pending invites it
// made through the proxy, each with a revoke entry, removes the account from the groups the proxy put it in,
// revokes its pending link invites, and ends its event streams opened
// through the proxy, the SSH keys it added through the proxy while the
// link lasted (OnKeyDeleted), and its gateway connections
// (OnProxyUnlinked). Its password sessions, other tokens and other keys
// stay; the keys added while linked in another way are left for an
// admin to review (KeysAddedWhileLinked).
func (s *Service) UnlinkProxy(ctx context.Context, id string) (User, error) {
	var u User
	var revoked, groups, keys []string
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		var err error
		if u, err = getUser(ctx, tx, id); err != nil {
			return err
		}
		if !u.Linked() {
			return ErrNotLinked
		}
		before, details := userView(u), map[string]any{"proxy_name": u.ProxyName}
		if u.Role != RoleAdmin && s.StillAdmin(u) {
			details[AuditAdminLost] = true
		}
		if revoked, err = s.revokeProxyGrants(ctx, tx, u, "proxy_unlink"); err != nil {
			return err
		}
		if keys, err = s.deleteProxyKeys(ctx, tx, u); err != nil {
			return err
		}
		if groups, err = removeProxyMemberships(ctx, tx, u.ID); err != nil {
			return err
		}
		if _, err := s.revokeLinkInvites(ctx, tx, u.ID, "proxy_unlink"); err != nil {
			return err
		}
		u.unlink(s.clock.Now().UTC())
		if err := updateUser(ctx, tx, u); err != nil {
			return err
		}
		details["tokens_revoked"], details["keys_deleted"], details["groups_removed"] = len(revoked), len(keys), groups
		return s.rec.RecordTx(ctx, tx, audit.Entry{Action: "user.proxy_unlink", Target: userTarget(u), Before: before,
			After: userView(u), Details: details})
	})
	if err != nil {
		return u, err
	}
	s.endTokenStreams(revoked...)
	if len(groups) > 0 {
		// The account's streams were filtered for its old groups.
		s.endUserStreams(u.ID)
	} else {
		s.endProxyStreams(u.ID)
	}
	for _, k := range keys {
		s.keyDeleted(u.ID, k)
	}
	s.groupAdmins.forget(u.ID)
	s.proxyUnlinked(u.ID)
	return u, nil
}

// deleteProxyKeys deletes, inside tx, the SSH keys u added through the
// proxy since its link was made, each with an ssh_key.delete entry, and
// returns their ids.
func (s *Service) deleteProxyKeys(ctx context.Context, tx *sql.Tx, u User) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `DELETE FROM ssh_keys WHERE user_id = ? AND created_via = ? AND created_at >= ?
		RETURNING `+keyColumns, u.ID, TokenViaProxy, u.ProxyLinkedAt)
	if err != nil {
		return nil, err
	}
	var keys []SSHKey
	for rows.Next() {
		k, err := scanKey(rows)
		if err != nil {
			_ = rows.Close()
			return nil, err
		}
		keys = append(keys, k)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	slices.SortFunc(keys, func(a, b SSHKey) int { return strings.Compare(a.ID, b.ID) })
	ids := make([]string, 0, len(keys))
	for _, k := range keys {
		if err := s.rec.RecordTx(ctx, tx, audit.Entry{Action: "ssh_key.delete", Target: audit.Target{Type: "ssh_key", ID: k.ID, Name: k.Name},
			Details: map[string]any{"fingerprint": k.Fingerprint, "type": k.Type, "user_id": u.ID, "reason": "proxy_unlink"}}); err != nil {
			return nil, err
		}
		ids = append(ids, k.ID)
	}
	return ids, nil
}

// removeProxyMemberships removes the user from the groups the proxy put
// them in, inside tx, and returns those groups' names, sorted.
func removeProxyMemberships(ctx context.Context, tx *sql.Tx, userID string) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `DELETE FROM group_members WHERE user_id = ? AND source = ?
		RETURNING (SELECT name FROM groups WHERE id = group_id)`, userID, MemberProxy)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	names := []string{}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		names = append(names, name)
	}
	slices.Sort(names)
	return names, rows.Err()
}

// KeysAddedWhileLinked returns the SSH keys the account with the id
// added from when its last removed link was made, oldest first: after an
// unlink, whoever held the proxy identity may have added them. It
// returns none while the account is linked or when no link was removed.
func (s *Service) KeysAddedWhileLinked(ctx context.Context, id string) ([]SSHKey, error) {
	u, err := getUser(ctx, s.st.ReadDB(), id)
	if err != nil || u.Linked() || u.ProxyUnlinkedAt.IsZero() {
		return []SSHKey{}, err
	}
	keys, err := s.ListKeys(ctx, id)
	if err != nil {
		return nil, err
	}
	out := []SSHKey{}
	for _, k := range keys {
		if !k.CreatedAt.Before(u.UnlinkedProxyLinkedAt) {
			out = append(out, k)
		}
	}
	return out, nil
}

// PendingInvite is an invite that hasn't been used or revoked and hasn't
// expired, as admins list them.
type PendingInvite struct {
	Invite
	// CreatedByName is the inviter's username.
	CreatedByName string
	// Usable is false when the invite can't be accepted now, as Problem
	// says: the inviter is disabled or, for an admin or link invite, no
	// longer an admin; or a link invite's account or proxy name can't be
	// linked. The invite can still be revoked.
	Usable bool
}

// MaxPendingInvites caps the invites ListInvites returns, newest first.
const MaxPendingInvites = 500

// ListInvites returns the pending invites, newest first, at most
// MaxPendingInvites. Used, revoked and expired invites are left out; the
// audit log keeps their history.
func (s *Service) ListInvites(ctx context.Context) ([]PendingInvite, error) {
	q := s.st.ReadDB()
	rows, err := q.QueryContext(ctx, `SELECT i.id, i.role, COALESCE(i.user_id, ''), COALESCE(i.proxy_name, ''),
		COALESCE(t.username, ''), i.created_by, i.created_at, i.expires_at, u.username, u.role, u.disabled_at IS NOT NULL
		FROM invites i JOIN users u ON u.id = i.created_by LEFT JOIN users t ON t.id = i.user_id
		WHERE i.used_at IS NULL AND i.revoked_at IS NULL AND i.expires_at > ?
		ORDER BY i.created_at DESC, i.id LIMIT ?`, s.clock.Now().UTC(), MaxPendingInvites)
	if err != nil {
		return nil, err
	}
	out := []PendingInvite{}
	for rows.Next() {
		var p PendingInvite
		var inviterRole string
		var inviterDisabled bool
		if err := rows.Scan(&p.ID, &p.Role, &p.UserID, &p.ProxyName, &p.Username, &p.CreatedBy, &p.CreatedAt, &p.ExpiresAt,
			&p.CreatedByName, &inviterRole, &inviterDisabled); err != nil {
			_ = rows.Close()
			return nil, err
		}
		p.CreatedAt, p.ExpiresAt = p.CreatedAt.UTC(), p.ExpiresAt.UTC()
		p.Problem = inviterProblem(p.Invite, inviterRole, inviterDisabled)
		out = append(out, p)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	for i := range out {
		p := &out[i]
		if p.Problem == "" && p.Link() {
			u, err := getUser(ctx, q, p.UserID)
			if err != nil {
				return nil, err
			}
			if p.Problem, err = linkProblem(ctx, q, p.Invite, u); err != nil {
				return nil, err
			}
		}
		p.Usable = p.Problem == ""
	}
	return out, nil
}

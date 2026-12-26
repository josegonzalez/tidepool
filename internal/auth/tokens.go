package auth

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/josegonzalez/tidepool/internal/audit"
)

// API token scopes (PRD §7.26.3), from least to most: read is GET and
// HEAD only; vm_control adds server actions; admin is everything the
// user may do except session-only routes, and only for admins.
const (
	ScopeRead      = "read"
	ScopeVMControl = "vm_control"
	ScopeAdmin     = "admin"
)

// ValidScope reports whether s is a token scope.
func ValidScope(s string) bool { return scopeRank(s) > 0 }

func scopeRank(s string) int {
	switch s {
	case ScopeRead:
		return 1
	case ScopeVMControl:
		return 2
	case ScopeAdmin:
		return 3
	}
	return 0
}

// API token format and limits: "tp_" and 48 lowercase hex characters (24
// random bytes), as Logpond's "lp_" tokens.
const (
	TokenPrefix = "tp_"
	tokenHexLen = 48
	// tokenShownLen is how many hex characters after the prefix are kept
	// to tell tokens apart.
	tokenShownLen = 8
	// MaxTokensPerUser bounds a user's unexpired tokens.
	MaxTokensPerUser = 100
	// MaxTokenLifetime is the longest expiry a token can have.
	MaxTokenLifetime = 365 * 24 * time.Hour
	// MaxTokenServers bounds the servers a token is limited to.
	MaxTokenServers = 100
	maxTokenName    = 128
)

var (
	// ErrTooManyTokens means the user has MaxTokensPerUser tokens.
	ErrTooManyTokens = errors.New("auth: too many tokens")
	// ErrAdminScope means an admin-scope token was asked for a user whose
	// stored role isn't admin.
	ErrAdminScope = errors.New("auth: only admins can have admin-scope tokens")
	// ErrAdminScopeForOthers means an admin asked for an admin-scope
	// token for another user.
	ErrAdminScopeForOthers = errors.New("auth: admin-scope tokens can't be created for other users")
	// ErrMustChangePassword means the token's owner must change their
	// temporary password first.
	ErrMustChangePassword = errors.New("auth: the user must change their password first")
	// ErrForbidden means the principal may not do this.
	ErrForbidden = errors.New("auth: forbidden")
)

// How a token was made (Token.CreatedVia).
const (
	TokenViaSession = "session"
	TokenViaProxy   = "proxy"
)

var serverIDRE = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// Token is an API token, without its value.
type Token struct {
	ID     string
	UserID string
	Name   string
	// Prefix is "tp_" and the value's first hex characters, shown to
	// tell tokens apart.
	Prefix string
	Scope  string
	// Servers limits the token to these servers; empty means no limit.
	Servers   []string
	CreatedBy string
	// CreatedVia is how the token was made: TokenViaSession from a
	// password session, TokenViaProxy signed in through the auth proxy.
	CreatedVia string
	CreatedAt  time.Time
	ExpiresAt  time.Time
	LastUsedAt time.Time
}

// NewToken is a token to create.
type NewToken struct {
	Name      string
	Scope     string
	Servers   []string
	ExpiresAt time.Time
}

// newTokenValue returns a fresh token, its stored hash and its prefix.
func newTokenValue() (value, hash, prefix string) {
	b := make([]byte, tokenHexLen/2)
	_, _ = rand.Read(b)
	value = TokenPrefix + hex.EncodeToString(b)
	return value, hashToken(value), value[:len(TokenPrefix)+tokenShownLen]
}

// tokenShaped reports whether s looks like a Tidepool API token. Any
// other bearer value, such as an identity provider's JWT a proxy
// forwards, is ignored.
func tokenShaped(s string) bool {
	if len(s) != len(TokenPrefix)+tokenHexLen || !strings.HasPrefix(s, TokenPrefix) {
		return false
	}
	for _, c := range s[len(TokenPrefix):] {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// ParseBearer returns the token of an "Authorization: Bearer <token>"
// header value: the scheme in any case, a token without whitespace.
func ParseBearer(header string) (string, bool) {
	header = strings.TrimSpace(header)
	const scheme = "bearer "
	if len(header) <= len(scheme) || !strings.EqualFold(header[:len(scheme)], scheme) {
		return "", false
	}
	tok := strings.TrimSpace(header[len(scheme):])
	if tok == "" || strings.ContainsAny(tok, " \t\r\n") {
		return "", false
	}
	return tok, true
}

func (in *NewToken) check(owner User, now time.Time) error {
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || utf8.RuneCountInString(in.Name) > maxTokenName || !utf8.ValidString(in.Name) ||
		strings.IndexFunc(in.Name, unicode.IsControl) >= 0 {
		return &InputError{Field: "name", Msg: "must be 1-128 characters without control characters"}
	}
	if !ValidScope(in.Scope) {
		return &InputError{Field: "scope", Msg: "must be read, vm_control or admin"}
	}
	if in.Scope == ScopeAdmin && owner.Role != RoleAdmin {
		return ErrAdminScope
	}
	if len(in.Servers) > 0 && in.Scope == ScopeAdmin {
		return &InputError{Field: "servers", Msg: "can only limit read and vm_control tokens"}
	}
	if len(in.Servers) > MaxTokenServers {
		return &InputError{Field: "servers", Msg: "must name at most 100 servers"}
	}
	for _, id := range in.Servers {
		if !serverIDRE.MatchString(id) {
			return &InputError{Field: "servers", Msg: "must be server ids"}
		}
	}
	slices.Sort(in.Servers)
	in.Servers = slices.Compact(in.Servers)
	if in.ExpiresAt.IsZero() || !in.ExpiresAt.After(now) || in.ExpiresAt.Sub(now) > MaxTokenLifetime {
		return &InputError{Field: "expires_at", Msg: "must be in the future and at most 365 days away"}
	}
	return nil
}

// tokenTarget and tokenView describe a token to the audit log; the value
// and its hash are never recorded.
func tokenTarget(t Token) audit.Target { return audit.Target{Type: "token", ID: t.ID, Name: t.Name} }

func tokenView(t Token, owner User) map[string]any {
	return map[string]any{"token_id": t.ID, "token_name": t.Name, "prefix": t.Prefix, "scope": t.Scope,
		"servers": t.Servers, "owner_id": owner.ID, "owner": owner.Username, "expires_at": t.ExpiresAt}
}

// CreateToken makes an API token for the user ownerID and returns its
// value, shown only this once, and the token. The caller is the owner,
// or an admin making a token for another user; either way the token is
// capped by the owner's role. It must come from a browser session (the
// route is session-only).
func (s *Service) CreateToken(ctx context.Context, by *Principal, ownerID string, in NewToken) (string, Token, error) {
	return s.createToken(ctx, by, ownerID, in, nil, func(*sql.Tx, User) error { return nil })
}

// createToken is CreateToken with details for the audit entry, refusing
// the token with allow's error, which is asked inside the transaction.
func (s *Service) createToken(ctx context.Context, by *Principal, ownerID string, in NewToken, details map[string]any,
	allow func(tx *sql.Tx, owner User) error) (string, Token, error) {
	now := s.clock.Now().UTC()
	var value string
	var t Token
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		owner, err := getUser(ctx, tx, ownerID)
		if err != nil {
			return err
		}
		if owner.Disabled() {
			return ErrNotFound
		}
		if owner.MustChangePassword {
			return ErrMustChangePassword
		}
		if err := allow(tx, owner); err != nil {
			return err
		}
		if owner.ID != by.User.ID {
			// Only a stored admin (not one through the proxy's admin
			// group) makes tokens for others, and never admin ones.
			creator, err := getUser(ctx, tx, by.User.ID)
			if err != nil || creator.Role != RoleAdmin || creator.Disabled() {
				return ErrForbidden
			}
			if in.Scope == ScopeAdmin {
				return ErrAdminScopeForOthers
			}
		}
		if err := in.check(owner, now); err != nil {
			return err
		}
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM api_tokens WHERE user_id = ? AND expires_at > ?`,
			owner.ID, now).Scan(&n); err != nil {
			return err
		}
		if n >= MaxTokensPerUser {
			return ErrTooManyTokens
		}
		var hash string
		value, hash, t.Prefix = newTokenValue()
		t.ID, t.UserID, t.Name, t.Scope, t.Servers = newID(), owner.ID, in.Name, in.Scope, in.Servers
		t.CreatedBy, t.CreatedAt, t.ExpiresAt = by.User.ID, now, in.ExpiresAt.UTC()
		t.CreatedVia = TokenViaSession
		if by.Method == MethodProxy {
			t.CreatedVia = TokenViaProxy
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO api_tokens (id, user_id, name, token_hash, prefix, scope, servers,
			created_by, created_via, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, t.ID, t.UserID, t.Name,
			hash, t.Prefix, t.Scope, encodeServers(t.Servers), t.CreatedBy, t.CreatedVia, t.CreatedAt, t.ExpiresAt); err != nil {
			return err
		}
		return s.rec.RecordTx(ctx, tx, audit.Entry{Action: "token.create", Target: tokenTarget(t), After: tokenView(t, owner),
			Details: details})
	})
	if err != nil {
		return "", Token{}, err
	}
	return value, t, nil
}

func encodeServers(ids []string) sql.NullString {
	if len(ids) == 0 {
		return sql.NullString{}
	}
	b, _ := json.Marshal(ids)
	return sql.NullString{String: string(b), Valid: true}
}

// issuedColumns are the api_tokens columns scanToken reads.
const issuedColumns = `id, user_id, name, prefix, scope, servers, created_by, created_via, created_at, expires_at, last_used_at`

func scanToken(sc scanner) (Token, error) {
	var t Token
	var servers sql.NullString
	var used sql.NullTime
	err := sc.Scan(&t.ID, &t.UserID, &t.Name, &t.Prefix, &t.Scope, &servers, &t.CreatedBy, &t.CreatedVia, &t.CreatedAt, &t.ExpiresAt, &used)
	if errors.Is(err, sql.ErrNoRows) {
		return Token{}, ErrNotFound
	}
	if err != nil {
		return Token{}, err
	}
	if servers.Valid {
		if err := json.Unmarshal([]byte(servers.String), &t.Servers); err != nil {
			return Token{}, err
		}
	}
	t.LastUsedAt = used.Time
	return t, nil
}

// ListTokens returns the user's tokens, newest first. Expired tokens are
// listed until the hourly cleanup deletes them.
func (s *Service) ListTokens(ctx context.Context, userID string) ([]Token, error) {
	rows, err := s.st.ReadDB().QueryContext(ctx, `SELECT `+issuedColumns+` FROM api_tokens WHERE user_id = ?
		ORDER BY created_at DESC, rowid DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []Token{}
	for rows.Next() {
		t, err := scanToken(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// RevokeToken deletes the user's token and ends the streams it opened.
func (s *Service) RevokeToken(ctx context.Context, userID, tokenID string) error {
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		t, err := scanToken(tx.QueryRowContext(ctx, `SELECT `+issuedColumns+` FROM api_tokens WHERE id = ? AND user_id = ?`,
			tokenID, userID))
		if err != nil {
			return err
		}
		owner, err := getUser(ctx, tx, userID)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM api_tokens WHERE id = ?`, t.ID); err != nil {
			return err
		}
		return s.rec.RecordTx(ctx, tx, audit.Entry{Action: "token.revoke", Target: tokenTarget(t), Before: tokenView(t, owner)})
	})
	if err == nil {
		s.endTokenStreams(tokenID)
	}
	return err
}

// revokeUserTokens deletes the user's tokens inside tx, those of the
// scope only when scope isn't "", recording a token.revoke entry with
// the reason for each. It returns their ids, whose streams the caller
// ends after the commit.
func (s *Service) revokeUserTokens(ctx context.Context, tx *sql.Tx, owner User, scope, reason string) ([]string, error) {
	q := `SELECT ` + issuedColumns + ` FROM api_tokens WHERE user_id = ?`
	args := []any{owner.ID}
	if scope != "" {
		q += ` AND scope = ?`
		args = append(args, scope)
	}
	return s.revokeTokens(ctx, tx, reason, q, args...)
}

// revokeCreatedTokens deletes, inside tx, the tokens creator made for
// other users, as when an admin is demoted or disabled, recording a
// token.revoke entry with the reason for each. It returns their ids.
func (s *Service) revokeCreatedTokens(ctx context.Context, tx *sql.Tx, creator User, reason string) ([]string, error) {
	return s.revokeTokens(ctx, tx, reason, `SELECT `+issuedColumns+` FROM api_tokens WHERE created_by = ? AND user_id != ?`,
		creator.ID, creator.ID)
}

// revokeTokens deletes the tokens query selects inside tx, recording a
// token.revoke entry with the reason for each, and returns their ids.
func (s *Service) revokeTokens(ctx context.Context, tx *sql.Tx, reason, query string, args ...any) ([]string, error) {
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	var tokens []Token
	for rows.Next() {
		t, err := scanToken(rows)
		if err != nil {
			_ = rows.Close()
			return nil, err
		}
		tokens = append(tokens, t)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(tokens))
	owners := map[string]User{}
	for _, t := range tokens {
		owner, ok := owners[t.UserID]
		if !ok {
			if owner, err = getUser(ctx, tx, t.UserID); err != nil {
				return nil, err
			}
			owners[t.UserID] = owner
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM api_tokens WHERE id = ?`, t.ID); err != nil {
			return nil, err
		}
		if err := s.rec.RecordTx(ctx, tx, audit.Entry{Action: "token.revoke", Target: tokenTarget(t), Before: tokenView(t, owner),
			Details: map[string]any{"reason": reason}}); err != nil {
			return nil, err
		}
		ids = append(ids, t.ID)
	}
	return ids, nil
}

// lookupToken returns the token hashed hash and its user.
func lookupToken(ctx context.Context, q querier, hash string) (Token, User, error) {
	t, err := scanToken(q.QueryRowContext(ctx, `SELECT `+issuedColumns+` FROM api_tokens WHERE token_hash = ?`, hash))
	if err != nil {
		return Token{}, User{}, err
	}
	u, err := getUser(ctx, q, t.UserID)
	return t, u, err
}

// tokenLive reports whether the token id still signs its user in: it
// exists, hasn't expired, its user is enabled, and it isn't proxyStale.
func tokenLive(ctx context.Context, q querier, id string, now time.Time, window time.Duration) (bool, error) {
	t, err := scanToken(q.QueryRowContext(ctx, `SELECT `+issuedColumns+` FROM api_tokens WHERE id = ? AND expires_at > ?`,
		id, now.UTC()))
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	owner, err := getUser(ctx, q, t.UserID)
	if err != nil {
		return false, err
	}
	stale, err := proxyStale(ctx, q, t, owner, now, window)
	return err == nil && !owner.Disabled() && !stale, err
}

// proxyStale reports whether token t, owned by owner, doesn't work
// because someone has gone longer than window without signing in
// through the proxy (§7.26.3): a proxy user, for their tokens; and
// whoever made a token signed in through the proxy, for that token. A
// window of 0 never expires.
func proxyStale(ctx context.Context, q querier, t Token, owner User, now time.Time, window time.Duration) (bool, error) {
	if window <= 0 {
		return false, nil
	}
	if owner.Source == SourceProxy && now.Sub(owner.LastProxySignInAt) >= window {
		return true, nil
	}
	if t.CreatedVia != TokenViaProxy {
		return false, nil
	}
	maker := owner
	if t.CreatedBy != owner.ID {
		var err error
		if maker, err = getUser(ctx, q, t.CreatedBy); err != nil {
			return false, err
		}
	}
	return now.Sub(maker.LastProxySignInAt) >= window, nil
}

// tokenAuthenticator signs requests in by an API token in the
// Authorization header.
type tokenAuthenticator struct{ s *Service }

// Authenticate returns the principal of the request's API token, nil
// when the request carries none, and a *Denial for an unknown or expired
// token or a disabled user.
func (a tokenAuthenticator) Authenticate(_ http.ResponseWriter, r *http.Request) (*Principal, error) {
	s := a.s
	tok, ok := ParseBearer(r.Header.Get("Authorization"))
	if !ok || !tokenShaped(tok) {
		return nil, nil
	}
	shown := tok[:len(TokenPrefix)+tokenShownLen]
	deny := func(status int, code, msg, reason string) (*Principal, error) {
		return nil, &Denial{Status: status, Code: code, Message: msg, Action: "auth.token", Reason: reason, Target: shown,
			TargetType: "token"}
	}
	now := s.clock.Now()
	t, u, err := lookupToken(r.Context(), s.st.ReadDB(), hashToken(tok))
	stale := false
	if err == nil {
		stale, err = proxyStale(r.Context(), s.st.ReadDB(), t, u, now, s.cfg().Auth.Proxy.TokenSignInWindow.Std())
	}
	switch {
	case errors.Is(err, ErrNotFound):
		return deny(http.StatusUnauthorized, "unauthorized", "The API token is not valid.", "unknown_token")
	case err != nil:
		return nil, err
	case !now.Before(t.ExpiresAt):
		return deny(http.StatusUnauthorized, "unauthorized", "The API token has expired.", "expired")
	case u.Disabled():
		return deny(http.StatusForbidden, "forbidden", "The account is disabled.", "disabled")
	case stale:
		return deny(http.StatusUnauthorized, "unauthorized",
			"The account hasn't signed in through the auth proxy recently; sign in through it again for its API tokens to work.",
			"proxy_sign_in_stale")
	}
	if now.Sub(t.LastUsedAt) >= time.Minute {
		ctx := context.WithoutCancel(r.Context())
		_, _ = s.st.DB().ExecContext(ctx, `UPDATE api_tokens SET last_used_at = ? WHERE id = ?`, now.UTC(), t.ID)
		if now.Sub(u.LastSeenAt) >= time.Minute {
			_ = touchUserSeen(ctx, s.st.DB(), u.ID, now)
		}
	}
	return &Principal{User: u, Role: u.Role, Grants: s, Method: MethodToken, TokenID: t.ID, TokenBy: t.CreatedBy, Scope: t.Scope,
		Servers: t.Servers, absolute: t.ExpiresAt}, nil
}

// deleteExpiredTokens deletes tokens past their expiry.
func deleteExpiredTokens(ctx context.Context, q querier, now time.Time) (int64, error) {
	res, err := q.ExecContext(ctx, `DELETE FROM api_tokens WHERE expires_at <= ?`, now.UTC())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

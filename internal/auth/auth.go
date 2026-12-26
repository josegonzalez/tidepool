// Package auth is Tidepool's sign-in and access control (PRD §7.26),
// ported from Logpond's: users with argon2id passwords or an auth proxy's
// header, server-side sessions with a sliding idle timeout and an
// absolute lifetime, sign-in rate limiting, the bootstrap admin, invites,
// profiles and users' SSH keys, API tokens, groups (local and synced from
// the proxy's groups header), and permission sets from the database and
// the configuration file.
//
// Service.Middleware is the gate every request passes: it finds the
// request's principal (from an API token, another Authenticator, the
// proxy header, or the session cookie), names it as the audit actor,
// refuses cross-origin writes, and checks the route's Rule (DefaultRules):
// a route without a rule is refused for everyone. Handlers read the
// principal with FromContext. The JSON API is in internal/auth/authapi.
package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/store"
)

// Sign-in methods.
const (
	MethodSession = "session"
	MethodProxy   = "proxy"
	// MethodToken is an API token (§7.26.3).
	MethodToken = "token"
)

// Principal is who a request acts as.
type Principal struct {
	User User
	// Role is the effective role: the stored role, or admin through the
	// proxy's admin group.
	Role string
	// Method is how the request signed in: MethodSession, MethodProxy or
	// MethodToken.
	Method string
	// GroupAdmin is set when the proxy admin group made the user an
	// admin.
	GroupAdmin bool
	// TokenID is the API token, for MethodToken.
	TokenID string
	// TokenBy is the user who made the API token, for MethodToken: an
	// admin can make one for someone else.
	TokenBy string
	// Scope is the API token's scope, for MethodToken.
	Scope string
	// Servers are the servers an API token is limited to; empty means
	// no limit.
	Servers []string
	// Grants reads what the user may do on servers shared with them
	// (§7.17.1): the Service, for a principal it made. Without it no
	// server is shared with the principal.
	Grants GrantReader

	sessionHash     string
	sessionLastSeen time.Time
	absolute        time.Time
}

// GrantReader reads what a user may do on the servers shared with them.
type GrantReader interface {
	ServerAccess(ctx context.Context, userID, vmID string) (ServerAccess, error)
	SharedServers(ctx context.Context, userID string) (map[string]ServerAccess, error)
}

// ServerAccess returns what the principal may do on the server with the
// id when it is shared with them and their API token, if any, isn't
// limited to other servers; otherwise Shared is false.
func (p *Principal) ServerAccess(ctx context.Context, vmID string) (ServerAccess, error) {
	if p == nil || p.Grants == nil || !p.AllowsServer(vmID) {
		return ServerAccess{}, nil
	}
	return p.Grants.ServerAccess(ctx, p.User.ID, vmID)
}

// SharedServers returns what the principal may do on each server shared
// with them, by server id, leaving out those their API token isn't
// limited to.
func (p *Principal) SharedServers(ctx context.Context) (map[string]ServerAccess, error) {
	if p == nil || p.Grants == nil {
		return nil, nil
	}
	m, err := p.Grants.SharedServers(ctx, p.User.ID)
	for id := range m {
		if !p.AllowsServer(id) {
			delete(m, id)
		}
	}
	return m, err
}

// AllowsServer reports whether the principal's API token, if any, may
// act on the server: server routes check it besides the user's own
// access.
func (p *Principal) AllowsServer(id string) bool {
	return p != nil && (p.Method != MethodToken || len(p.Servers) == 0 || slices.Contains(p.Servers, id))
}

// ServerLimited reports whether the principal came with an API token
// limited to certain servers. Of servers, and of what belongs to them, it
// reaches only those, and it reaches no registered hosts. What belongs to
// the account itself, such as the user's profile and the list of their SSH
// keys, it reads as any other token does (PRD §7.26.3).
func (p *Principal) ServerLimited() bool {
	return p != nil && p.Method == MethodToken && len(p.Servers) > 0
}

// ByOthersToken reports whether the principal came with an API token that
// someone else made for them, so that another person may be acting.
func (p *Principal) ByOthersToken() bool {
	return p != nil && p.Method == MethodToken && p.TokenBy != p.User.ID
}

// ScopeAllows reports whether the principal may use a route that needs
// the token scope: always for a browser sign-in, and for an API token
// when its scope is at least scope.
func (p *Principal) ScopeAllows(scope string) bool {
	return p != nil && (p.Method != MethodToken || scopeRank(p.Scope) >= scopeRank(scope))
}

// IsAdmin reports whether the principal is an admin.
func (p *Principal) IsAdmin() bool { return p != nil && p.Role == RoleAdmin }

// ActsAsAdmin reports whether the principal reaches other users'
// servers and their activity: an admin signed in through the browser or
// the proxy, or with an admin-scope API token. An admin's read or
// vm_control token reaches only the admin's own (§7.26.3).
func (p *Principal) ActsAsAdmin() bool { return p.IsAdmin() && p.ScopeAllows(ScopeAdmin) }

// MustChangePassword reports whether the principal signed in with a
// temporary password that must be changed before anything else.
func (p *Principal) MustChangePassword() bool {
	return p != nil && p.Method == MethodSession && p.User.MustChangePassword
}

// Actor is the principal as an audit actor.
func (p *Principal) Actor() audit.Actor {
	a := audit.Actor{Kind: audit.KindUser, ID: p.User.ID, Name: p.User.Username}
	if p.Method == MethodToken {
		a.Kind, a.TokenID = audit.KindToken, p.TokenID
	}
	return a
}

type principalKey struct{}

// WithPrincipal returns ctx carrying p.
func WithPrincipal(ctx context.Context, p *Principal) context.Context {
	return context.WithValue(ctx, principalKey{}, p)
}

// FromContext returns the request's principal, or nil.
func FromContext(ctx context.Context) *Principal {
	p, _ := ctx.Value(principalKey{}).(*Principal)
	return p
}

type proxyIdentityKey struct{}

// pendingProxy is a trusted proxy user name that signs into no account:
// no account has it, or (builtin) it is an unlinked built-in account's
// username.
type pendingProxy struct {
	name    string
	builtin bool
}

// withProxyIdentity returns ctx carrying a pending proxy name, on a
// route whose Rule has ProxyLink.
func withProxyIdentity(ctx context.Context, pp pendingProxy) context.Context {
	return context.WithValue(ctx, proxyIdentityKey{}, pp)
}

// ProxyIdentity returns the trusted auth proxy's user name when the
// request came through the proxy to a ProxyLink route (the invite pages)
// and the name signs into no account: it is unknown, or a built-in
// account's username (ProxyIdentityBuiltin). It is "" otherwise,
// including when the name signs in (FromContext then has the
// principal).
func ProxyIdentity(ctx context.Context) string {
	pp, _ := ctx.Value(proxyIdentityKey{}).(pendingProxy)
	return pp.name
}

// ProxyIdentityBuiltin reports whether ProxyIdentity is an unlinked
// built-in account's username, which the proxy never signs into: a role
// invite can't create an account for it, though a link invite can link
// it to another account.
func ProxyIdentityBuiltin(ctx context.Context) bool {
	pp, _ := ctx.Value(proxyIdentityKey{}).(pendingProxy)
	return pp.builtin
}

// Denial is an Authenticator's refusal: the response's status, code and
// message, and the audit entry's action, reason and target name.
type Denial struct {
	Status  int
	Code    string
	Message string
	Action  string
	Reason  string
	Target  string
	// TargetType is the audit target's type; "user" when empty.
	TargetType string
}

func (d *Denial) Error() string { return "auth: " + d.Message }

// Authenticator finds a request's principal by one sign-in method. It
// returns nil and no error when the request doesn't use the method, and a
// *Denial when it does but is refused. API tokens are one, always
// tried first; the session cookie and the proxy header are built in.
type Authenticator interface {
	Authenticate(w http.ResponseWriter, r *http.Request) (*Principal, error)
}

// AuthenticatorFunc adapts a function to Authenticator.
type AuthenticatorFunc func(w http.ResponseWriter, r *http.Request) (*Principal, error)

// Authenticate calls f.
func (f AuthenticatorFunc) Authenticate(w http.ResponseWriter, r *http.Request) (*Principal, error) {
	return f(w, r)
}

// Options configures a Service.
type Options struct {
	// Store holds users and sessions. Required.
	Store *store.Store
	// Recorder records sign-ins and changes. Required.
	Recorder *audit.Recorder
	// Config returns the configuration in effect; it is read per
	// request, so reloads apply. Required.
	Config func() *config.Config
	// Clock is the system clock by default.
	Clock clock.Clock
	// Logger is slog.Default() by default.
	Logger *slog.Logger
	// HashParams are argon2id's costs; zero means DefaultHashParams.
	HashParams HashParams
	// Authenticators are tried before the proxy header and the session
	// cookie, such as API tokens.
	Authenticators []Authenticator
	// Rules adds or replaces route rules, keyed "METHOD /pattern" (chi
	// patterns), over DefaultRules. A route without a rule is refused.
	Rules map[string]Rule
	// Public adds routes open without sign-in, as "METHOD /pattern".
	Public []string
	// LimiterCapacity bounds each rate limiter table; zero means 10,000.
	LimiterCapacity int
	// Templates lists the templates, for the template names permission
	// sets give (§7.26.4). Without it there are no templates.
	Templates func(ctx context.Context) ([]TemplateRef, error)
	// HostProfiles lists the host profiles, for the profile names
	// enroll_hosts entries give (§7.26.4). Without it there are none.
	HostProfiles func(ctx context.Context) ([]TemplateRef, error)
}

// Service is sign-in.
type Service struct {
	st  *store.Store
	rec *audit.Recorder
	cfg func() *config.Config
	// sharingFilter is SetSharingFilter's.
	sharingFilter SharingFilter
	grantRate     grantRate
	clock         clock.Clock
	logger        *slog.Logger
	hasher        *hasher
	limiter       *limiter
	extra         []Authenticator
	rules         map[string]Rule
	cop           *http.CrossOriginProtection
	secret        []byte
	warn          warnTimer
	streams       streams
	cliLogins     cliLogins
	templates     func(ctx context.Context) ([]TemplateRef, error)
	profiles      func(ctx context.Context) ([]TemplateRef, error)
	matches       declaredMatches
	// The gateway's hooks (OnUserDisabled, OnKeyDeleted,
	// OnProxyUnlinked and OnAccessChanged), and OnKeyAdded.
	hooksMu       sync.Mutex
	disabledHooks []func(userID string)
	keyHooks      []func(userID, keyID string)
	addedHooks    []func(userID string)
	enabledHooks  []func(userID string)
	unlinkHooks   []func(userID string)
	accessHooks   []func(userIDs []string)
	groupAdmins   groupAdmins
}

// sessionSecretName is the auth_secrets row holding the generated
// session signing key.
const sessionSecretName = "session_hmac"

// New returns a Service. It loads the generated session signing key,
// creating it on first start.
func New(ctx context.Context, o Options) (*Service, error) {
	if o.Store == nil || o.Recorder == nil || o.Config == nil {
		return nil, errors.New("auth: Store, Recorder and Config are required")
	}
	s := &Service{st: o.Store, rec: o.Recorder, cfg: o.Config, clock: o.Clock, logger: o.Logger,
		cop: http.NewCrossOriginProtection(), templates: o.Templates, profiles: o.HostProfiles}
	if s.templates == nil {
		s.templates = func(context.Context) ([]TemplateRef, error) { return nil, nil }
	}
	if s.profiles == nil {
		s.profiles = func(context.Context) ([]TemplateRef, error) { return nil, nil }
	}
	// API tokens come first: a request that sends one acts as its token
	// even with a session cookie.
	s.extra = append([]Authenticator{tokenAuthenticator{s}}, o.Authenticators...)
	if s.clock == nil {
		s.clock = clock.New()
	}
	if s.logger == nil {
		s.logger = slog.Default()
	}
	params := o.HashParams
	if params == (HashParams{}) {
		params = DefaultHashParams
	}
	s.hasher = newHasher(params, s.clock)
	capacity := o.LimiterCapacity
	if capacity <= 0 {
		capacity = limiterMapCap
	}
	s.limiter = newLimiter(capacity)
	s.cliLogins = cliLogins{m: map[string]*cliLoginEntry{}, guesses: newClientLimiter(capacity)}
	s.rules = make(map[string]Rule, len(DefaultRules)+len(o.Rules)+len(o.Public))
	for k, v := range DefaultRules {
		s.rules[k] = v
	}
	for k, v := range o.Rules {
		s.rules[k] = v
	}
	for _, p := range o.Public {
		s.rules[p] = Rule{Public: true}
	}
	secret, err := loadSecret(ctx, o.Store, sessionSecretName)
	if err != nil {
		return nil, fmt.Errorf("auth: loading the session secret: %w", err)
	}
	s.secret = secret
	return s, nil
}

// loadSecret returns the generated secret called name, creating 32
// random bytes the first time.
func loadSecret(ctx context.Context, st *store.Store, name string) ([]byte, error) {
	var secret []byte
	err := st.Tx(ctx, func(tx *sql.Tx) error {
		err := tx.QueryRowContext(ctx, `SELECT value FROM auth_secrets WHERE name = ?`, name).Scan(&secret)
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		secret = make([]byte, 32)
		_, _ = rand.Read(secret)
		_, err = tx.ExecContext(ctx, `INSERT INTO auth_secrets (name, value) VALUES (?, ?)`, name, secret)
		return err
	})
	return secret, err
}

// Now returns the service clock's time.
func (s *Service) Now() time.Time { return s.clock.Now() }

// sessionSecret is auth.session.secret when set, else the generated key.
func (s *Service) sessionSecret() []byte {
	if sec := s.cfg().Auth.Session.Secret; sec != "" {
		return []byte(sec.Reveal())
	}
	return s.secret
}

// Run deletes expired sessions and API tokens hourly until ctx ends.
func (s *Service) Run(ctx context.Context) {
	t := s.clock.NewTicker(time.Hour)
	defer t.Stop()
	for {
		s.deleteExpired(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C():
		}
	}
}

func (s *Service) deleteExpired(ctx context.Context) {
	n, err := deleteExpiredSessions(ctx, s.st.DB(), s.clock.Now())
	switch {
	case err != nil:
		if ctx.Err() == nil {
			s.logger.Warn("auth: deleting expired sessions failed", slog.String("error", err.Error()))
		}
	case n > 0:
		s.logger.Info("auth: deleted expired sessions", slog.Int64("count", n))
	}
	n, err = deleteExpiredTokens(ctx, s.st.DB(), s.clock.Now())
	switch {
	case err != nil:
		if ctx.Err() == nil {
			s.logger.Warn("auth: deleting expired API tokens failed", slog.String("error", err.Error()))
		}
	case n > 0:
		s.logger.Info("auth: deleted expired API tokens", slog.Int64("count", n))
	}
}

// clientIP is the request's client address, following auth.proxy.
func (s *Service) clientIP(r *http.Request) string {
	return server.ClientIP(r, s.cfg().Auth.Proxy)
}

// clientKey is the client address for the rate limiter: an IPv6 address
// by its /64, since a host normally controls a whole /64.
func (s *Service) clientKey(r *http.Request) string {
	return ClientKey(s.clientIP(r))
}

// ipRule reports whether the per-client sign-in limit applies. With
// trusted_proxies explicitly empty every client may share the proxy's
// address, so the per-client block could lock everyone out.
func (s *Service) ipRule() bool {
	p := s.cfg().Auth.Proxy
	return !p.TrustedProxiesExplicit || len(p.TrustedProxies) > 0
}

// hashToken is the stored form of a session id or invite token.
func hashToken(v string) string {
	sum := sha256.Sum256([]byte(v))
	return hex.EncodeToString(sum[:])
}

func newID() string { return rand.Text() }

// warnTimer limits a warning to one per kind per interval. Kinds are
// fixed strings, so the map never grows with client input.
type warnTimer struct {
	mu   sync.Mutex
	last map[string]time.Time
}

func (w *warnTimer) allow(kind string, every time.Duration, now time.Time) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.last == nil {
		w.last = map[string]time.Time{}
	}
	if t, ok := w.last[kind]; ok && now.Sub(t) < every {
		return false
	}
	w.last[kind] = now
	return true
}

// recordFailure records a refused request: a write request's own entry
// is named (Middleware records it as failed), and a read gets an entry of
// its own.
func (s *Service) recordFailure(r *http.Request, action string, target audit.Target, details map[string]any, status int, code string) {
	ctx := r.Context()
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		_ = s.rec.Record(ctx, audit.Entry{Action: action, Outcome: audit.OutcomeFailure, Target: target,
			Details: details, Status: status, Code: code})
	default:
		audit.Annotate(ctx, action, target, details)
	}
}

// detached returns a context with ctx's request details but not its
// cancellation or its write request, for an entry of its own that
// mustn't stand for the request's.
func detached(ctx context.Context) context.Context {
	return audit.WithRequest(context.Background(), audit.RequestFrom(ctx))
}

// earlier returns the earlier of two times.
func earlier(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

func cutName(s string) string {
	if len(s) > 128 {
		return s[:128]
	}
	return s
}

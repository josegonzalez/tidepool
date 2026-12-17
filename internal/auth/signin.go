package auth

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/server"
)

// RateLimitedError is an attempt refused by the rate limiter, or because
// password hashing stayed busy.
type RateLimitedError struct {
	Wait time.Duration
	// Busy means the password hashing slot was taken, not that the client
	// failed too often: the message says the server is busy.
	Busy bool
}

// BusyWait is how long a client is told to wait when the password
// hashing slot is busy.
const BusyWait = 5 * time.Second

func (e *RateLimitedError) Error() string { return "auth: too many attempts" }

// Seconds is the wait rounded up to whole seconds, for Retry-After.
func (e *RateLimitedError) Seconds() int { return max(int(math.Ceil(e.Wait.Seconds())), 1) }

// Minutes is the wait rounded up to whole minutes (at least 1).
func (e *RateLimitedError) Minutes() int { return max(int(math.Ceil(e.Wait.Minutes())), 1) }

var (
	// ErrBadCredentials is the one sign-in failure callers see, whatever
	// the reason (unknown user, wrong password, disabled or proxy user),
	// so sign-in never says whether a name exists.
	ErrBadCredentials = errors.New("auth: that username and password don't match")
	// ErrWrongCurrentPassword means a password change named the wrong
	// current password.
	ErrWrongCurrentPassword = errors.New("auth: the current password is not right")
	// ErrNoPassword means the user signs in through the proxy, or the
	// request isn't a password session, so there is no password to
	// change.
	ErrNoPassword = errors.New("auth: no password session")
)

// InputError is a request value that breaks a rule.
type InputError struct {
	Field string
	Msg   string
}

func (e *InputError) Error() string { return e.Field + " " + e.Msg }

func userTarget(u User) audit.Target {
	return audit.Target{Type: "user", ID: u.ID, Name: u.Username}
}

// userView is a user as audit entries compare it.
func userView(u User) map[string]any {
	return map[string]any{
		"id": u.ID, "username": u.Username, "role": u.Role, "source": u.Source,
		"display_name": u.DisplayName, "email": u.Email, "disabled": u.Disabled(),
		"must_change_password": u.MustChangePassword,
	}
}

func (s *Service) limitedSignIn(r *http.Request, name string, wait time.Duration) error {
	s.recordFailure(r, "auth.sign_in", audit.Target{Type: "user", Name: cutName(name)}, map[string]any{"reason": "rate_limited"},
		http.StatusTooManyRequests, "rate_limited")
	return &RateLimitedError{Wait: wait}
}

// busySignIn records a sign-in refused because the hashing slot was busy.
func (s *Service) busySignIn(r *http.Request, name string) error {
	s.recordFailure(r, "auth.sign_in", audit.Target{Type: "user", Name: cutName(name)}, map[string]any{"reason": "busy"},
		http.StatusTooManyRequests, "rate_limited")
	return &RateLimitedError{Wait: BusyWait, Busy: true}
}

// SignIn checks a username and password and, when they match an enabled
// built-in user, starts a session and sets its cookie. It returns
// ErrBadCredentials or a *RateLimitedError otherwise.
func (s *Service) SignIn(w http.ResponseWriter, r *http.Request, name, password string) (User, error) {
	ctx := r.Context()
	now := s.clock.Now()
	key, lname, ipRule := s.clientKey(r), limitUsername(name), s.ipRule()
	if wait := s.limiter.blocked(limitSignIn, key, lname, ipRule, now); wait > 0 {
		return User{}, s.limitedSignIn(r, name, wait)
	}
	if s.limiter.full(limitSignIn, key, lname, ipRule, now) {
		return User{}, s.limitedSignIn(r, name, time.Minute)
	}
	u, lookupErr := User{}, ErrNotFound
	if lname != invalidUsername && len(password) <= config.MaxPasswordBytes {
		u, lookupErr = getUserByName(ctx, s.st.ReadDB(), name)
		if lookupErr != nil && !errors.Is(lookupErr, ErrNotFound) {
			return User{}, lookupErr
		}
	}
	hash := ""
	if lookupErr == nil && u.Source == SourceBuiltin {
		hash = u.PasswordHash
	}
	ok, err := s.hasher.Verify(ctx, hash, password)
	if errors.Is(err, ErrBusy) {
		return User{}, s.busySignIn(r, name)
	}
	if err != nil {
		return User{}, err
	}
	reason := ""
	switch {
	case lookupErr != nil:
		reason = "unknown_user"
	case hash == "":
		reason = "no_password"
	case !ok:
		reason = "bad_password"
	case u.Disabled():
		reason = "disabled"
	}
	if reason != "" {
		blockedBefore := s.limiter.blocked(limitSignIn, key, lname, ipRule, now) > 0
		counted := s.limiter.fail(limitSignIn, key, lname, ipRule, now)
		s.recordFailure(r, "auth.sign_in", audit.Target{Type: "user", Name: cutName(name)}, map[string]any{"reason": reason},
			http.StatusUnauthorized, "bad_credentials")
		if !counted {
			return User{}, &RateLimitedError{Wait: time.Minute}
		}
		if !blockedBefore && s.limiter.blocked(limitSignIn, key, lname, ipRule, now) > 0 {
			_ = s.rec.Record(detached(ctx), audit.Entry{Action: "auth.sign_in_blocked", Outcome: audit.OutcomeFailure,
				Target: audit.Target{Type: "user", Name: cutName(name)}, Status: http.StatusTooManyRequests, Code: "rate_limited"})
		}
		if s.warn.allow("sign_in_failed", time.Minute, now) {
			s.logger.Warn("auth: sign-in failed", slog.String("reason", reason))
		}
		return User{}, ErrBadCredentials
	}
	s.limiter.success(limitSignIn, key, lname)
	actor := audit.Actor{Kind: audit.KindUser, ID: u.ID, Name: u.Username}
	err = s.st.Tx(ctx, func(tx *sql.Tx) error {
		if err := s.startSession(ctx, tx, w, r, u, time.Time{}); err != nil {
			return err
		}
		return s.rec.RecordTx(ctx, tx, audit.Entry{Actor: &actor, Action: "auth.sign_in", Target: userTarget(u),
			Details: map[string]any{"method": MethodSession}})
	})
	if err != nil {
		return User{}, err
	}
	return u, nil
}

// ChangePassword sets the signed-in user's password. A voluntary change
// needs the current password, rate-limited per client and user like
// sign-in; a forced change (a temporary password) doesn't. The new
// password must follow the rules and differ from the current one. Other
// sessions end, and the request's session is replaced by a new one that
// keeps its absolute expiry.
func (s *Service) ChangePassword(w http.ResponseWriter, r *http.Request, current, next string) error {
	ctx := r.Context()
	p := FromContext(ctx)
	if p == nil || p.Method != MethodSession {
		return ErrNoPassword
	}
	u, err := getUser(ctx, s.st.ReadDB(), p.User.ID)
	if err != nil {
		return err
	}
	if msg := PasswordProblem(next); msg != "" {
		return &InputError{Field: "new_password", Msg: msg}
	}
	now := s.clock.Now()
	key, lname := s.clientKey(r), limitUsername(u.Username)
	if !u.MustChangePassword {
		if wait := s.limiter.blocked(limitCurrent, key, lname, false, now); wait > 0 {
			return &RateLimitedError{Wait: wait}
		}
		if s.limiter.full(limitCurrent, key, lname, false, now) {
			return &RateLimitedError{Wait: time.Minute}
		}
		ok, err := s.hasher.Verify(ctx, u.PasswordHash, current)
		if err != nil {
			return s.busy(err)
		}
		if !ok {
			audit.Annotate(ctx, "user.password_change", userTarget(u), map[string]any{"reason": "wrong_current_password"})
			if !s.limiter.fail(limitCurrent, key, lname, false, now) {
				return &RateLimitedError{Wait: time.Minute}
			}
			return ErrWrongCurrentPassword
		}
		s.limiter.success(limitCurrent, key, lname)
	}
	same, err := s.hasher.Verify(ctx, u.PasswordHash, next)
	if err != nil {
		return s.busy(err)
	}
	if same {
		return &InputError{Field: "new_password", Msg: "must differ from the current password"}
	}
	hash, err := s.hasher.Hash(ctx, next)
	if err != nil {
		return s.busy(err)
	}
	forced := u.MustChangePassword
	u.PasswordHash, u.MustChangePassword = hash, false
	err = s.st.Tx(ctx, func(tx *sql.Tx) error {
		if err := updateUser(ctx, tx, u); err != nil {
			return err
		}
		if _, err := deleteUserSessions(ctx, tx, u.ID, ""); err != nil {
			return err
		}
		if err := s.startSession(ctx, tx, w, r, u, p.absolute); err != nil {
			return err
		}
		return s.rec.RecordTx(ctx, tx, audit.Entry{Action: "user.password_change", Target: userTarget(u),
			Details: map[string]any{"forced": forced}})
	})
	if err == nil {
		// Every session was replaced, so every stream ends; the page's
		// stream reconnects with the new session.
		s.endUserStreams(u.ID)
	}
	return err
}

// busy turns ErrBusy into a busy refusal, and passes other errors on.
func (s *Service) busy(err error) error {
	if errors.Is(err, ErrBusy) {
		return &RateLimitedError{Wait: BusyWait, Busy: true}
	}
	return err
}

// Bootstrap creates or recovers the bootstrap admin when no enabled admin
// exists (Logpond §7.14): auth.bootstrap_admin names the user, and its
// password is the one given, or a generated one that is logged once. A
// missing user is created; an existing one is enabled, made a built-in
// admin, given the password and signed out everywhere. Either way the
// password must be changed at the first sign-in.
func (s *Service) Bootstrap(ctx context.Context) error {
	cfg := s.cfg()
	b := cfg.Auth.BootstrapAdmin
	n, err := countEnabledAdmins(ctx, s.st.ReadDB())
	if err != nil {
		return err
	}
	if n > 0 {
		if b.IsSet() {
			s.logger.Info("auth: bootstrap_admin is ignored because an enabled admin exists; you can remove it", slog.String("user", b.Name))
		}
		return nil
	}
	if !b.IsSet() {
		if cfg.Auth.Proxy.AdminGroup == "" {
			s.logger.Error("auth: there is no enabled admin; set auth.bootstrap_admin (TIDEPOOL_AUTH_BOOTSTRAP_ADMIN=name or name:password) and restart")
		}
		return nil
	}
	pw, generated := b.Password.Reveal(), false
	if pw == "" {
		pw, generated = generatePassword(), true
	}
	hash, err := s.hasher.Hash(ctx, pw)
	if err != nil {
		return err
	}
	now := s.clock.Now().UTC()
	created := false
	var u User
	err = s.st.Tx(ctx, func(tx *sql.Tx) error {
		var err error
		u, err = getUserByName(ctx, tx, b.Name)
		before := userView(u)
		switch {
		case errors.Is(err, ErrNotFound):
			created = true
			u = User{ID: newID(), Username: b.Name, Role: RoleAdmin, Source: SourceBuiltin, PasswordHash: hash,
				MustChangePassword: true, CreatedAt: now}
			if err := insertUser(ctx, tx, &u, cfg.Users.UIDBase); err != nil {
				return err
			}
			before = nil
		case err != nil:
			return err
		default:
			u.Role, u.Source, u.PasswordHash, u.MustChangePassword = RoleAdmin, SourceBuiltin, hash, true
			u.DisabledAt, u.VolumesDeleteAfter = time.Time{}, time.Time{}
			if err := updateUser(ctx, tx, u); err != nil {
				return err
			}
			if _, err := deleteUserSessions(ctx, tx, u.ID, ""); err != nil {
				return err
			}
			// Whoever held the account before keeps no way in.
			if _, err := s.revokeUserTokens(audit.WithActor(ctx, audit.System), tx, u, "", "bootstrap recovery"); err != nil {
				return err
			}
		}
		return s.rec.RecordTx(ctx, tx, audit.Entry{Actor: &audit.System, Action: "auth.bootstrap", Target: userTarget(u),
			Before: before, After: userView(u), Details: map[string]any{"created": created, "generated_password": generated}})
	})
	if err != nil {
		return fmt.Errorf("auth: bootstrap admin: %w", err)
	}
	switch {
	case generated:
		// The one place a generated password is shown: the operator
		// reads it from the log and must change it at the first sign-in.
		s.logger.Warn("auth: bootstrap admin ready with a temporary password; sign in and change it",
			slog.String("user", u.Username), slog.String("temporary_password", pw), slog.Bool("created", created))
	case created:
		s.logger.Info("auth: bootstrap admin created", slog.String("user", u.Username))
	default:
		s.logger.Warn("auth: bootstrap admin recovered: enabled, made admin and given the bootstrap password", slog.String("user", u.Username))
	}
	return nil
}

// Proxy groups header limits, as in Logpond.
const (
	maxGroupsHeader  = 8 << 10
	maxGroupsEntries = 256
)

// resolveProxy signs a request in by the trusted proxy's user header. It
// returns nil when the header is absent (or only blank), unconfigured,
// or not from a trusted peer. It signs in only to accounts the proxy
// created: a name that belongs to a built-in (password) account is
// refused.
func (s *Service) resolveProxy(r *http.Request) (*Principal, error) {
	pc := s.cfg().Auth.Proxy
	if pc.UserHeader == "" {
		return nil, nil
	}
	vals := r.Header.Values(pc.UserHeader)
	blank := true
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			blank = false
		}
	}
	if blank {
		return nil, nil
	}
	now := s.clock.Now()
	if !server.PeerTrusted(r, pc) {
		if s.warn.allow("proxy_untrusted", time.Minute, now) {
			s.logger.Warn("auth: ignoring the proxy user header from a peer that is not in auth.proxy.trusted_proxies",
				slog.String("peer", r.RemoteAddr))
		}
		return nil, nil
	}
	refuse := func(reason, name, msg string) (*Principal, error) {
		if s.warn.allow("proxy_"+reason, time.Minute, now) {
			s.logger.Warn("auth: refused a proxy sign-in", slog.String("reason", reason))
		}
		return nil, &Denial{Status: http.StatusForbidden, Code: "forbidden", Message: msg, Action: "auth.proxy", Reason: reason, Target: name}
	}
	if len(vals) > 1 {
		return refuse("duplicate_header", "", "The proxy user header arrived more than once.")
	}
	var groups []string
	if gh := pc.GroupsHeader; gh != "" {
		gvals := r.Header.Values(gh)
		if len(gvals) > 1 {
			return refuse("duplicate_header", "", "The proxy groups header arrived more than once.")
		}
		if len(gvals) == 1 {
			if len(gvals[0]) > maxGroupsHeader {
				return refuse("groups_too_large", "", "The proxy groups header is too large.")
			}
			for g := range strings.SplitSeq(gvals[0], ",") {
				if g = strings.TrimSpace(g); g != "" {
					groups = append(groups, g)
				}
			}
			if len(groups) > maxGroupsEntries {
				return refuse("groups_too_large", "", "The proxy groups header has too many groups.")
			}
		}
	}
	name := strings.TrimSpace(vals[0])
	if !config.ValidUsername(name) {
		return refuse("invalid_name", cutName(name), "The proxy user header is not a valid username.")
	}
	u, err := s.ensureProxyUser(r, name)
	if err != nil {
		return nil, err
	}
	if u.Source != SourceProxy {
		return refuse("builtin_account", name, "This name belongs to an account that signs in with a password.")
	}
	if u.Disabled() {
		return refuse("disabled", name, "The account is disabled.")
	}
	if pc.GroupsHeader != "" {
		// Without the header the proxy names no groups, so the user
		// leaves every group the proxy put them in.
		if err := s.syncProxyGroups(r, u, groups); err != nil {
			return nil, err
		}
	}
	p := &Principal{User: u, Role: u.Role, Method: MethodProxy}
	if ag := pc.AdminGroup; ag != "" {
		for _, g := range groups {
			if g == ag {
				p.Role, p.GroupAdmin = RoleAdmin, true
				break
			}
		}
	}
	if now.Sub(u.LastProxySignInAt) >= time.Minute {
		// Also keeps the user's API tokens working (§7.26.3).
		_, _ = s.st.DB().ExecContext(context.WithoutCancel(r.Context()),
			`UPDATE users SET last_seen_at = ?, last_proxy_sign_in_at = ? WHERE id = ?`, now.UTC(), now.UTC(), u.ID)
	}
	return p, nil
}

// ensureProxyUser returns the user called name (matched without regard
// to case, as usernames are), creating a developer signed in by the proxy
// the first time the name appears (Logpond §7.14). resolveProxy refuses
// a built-in user it returns.
func (s *Service) ensureProxyUser(r *http.Request, name string) (User, error) {
	ctx := r.Context()
	u, err := getUserByName(ctx, s.st.ReadDB(), name)
	if !errors.Is(err, ErrNotFound) {
		return u, err
	}
	// The entry is the account's own, not the request's.
	ctx = detached(ctx)
	err = s.st.Tx(ctx, func(tx *sql.Tx) error {
		u, err = getUserByName(ctx, tx, name)
		if !errors.Is(err, ErrNotFound) {
			return err
		}
		u = User{ID: newID(), Username: name, Role: RoleDeveloper, Source: SourceProxy, CreatedAt: s.clock.Now().UTC()}
		if err := insertUser(ctx, tx, &u, s.cfg().Users.UIDBase); err != nil {
			return err
		}
		actor := audit.Actor{Kind: audit.KindUser, ID: u.ID, Name: u.Username}
		s.logger.Info("auth: created a proxy user", slog.String("user", name))
		return s.rec.RecordTx(ctx, tx, audit.Entry{Actor: &actor, Action: "user.proxy_create", Target: userTarget(u),
			After: userView(u), Details: map[string]any{"uid": u.UID}})
	})
	return u, err
}

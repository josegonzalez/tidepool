package auth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/server"
)

// Cookie names: the __Host- prefix needs Secure, so plain HTTP uses the
// bare name. Only the name matching the request's Secure decision is
// read.
const (
	CookieSecure = "__Host-tidepool_session"
	CookiePlain  = "tidepool_session"
)

// maxCookieLen bounds a session cookie value before any work.
const maxCookieLen = 128

// secureCookie decides the cookie's Secure flag for a request:
// auth.session.secure_cookie auto follows whether the request came over
// HTTPS, directly or through a trusted proxy's X-Forwarded-Proto.
func (s *Service) secureCookie(r *http.Request) bool {
	c := s.cfg().Auth
	switch c.Session.SecureCookie {
	case "always":
		return true
	case "never":
		return false
	}
	return server.RequestHTTPS(r, c.Proxy)
}

// CookieName is the session cookie's name for r.
func (s *Service) CookieName(r *http.Request) string {
	if s.secureCookie(r) {
		return CookieSecure
	}
	return CookiePlain
}

func (s *Service) setCookie(w http.ResponseWriter, r *http.Request, id string, absolute time.Time) {
	maxAge := min(s.cfg().Auth.Session.IdleTimeout.Std(), absolute.Sub(s.clock.Now()))
	c := &http.Cookie{
		Name:     s.CookieName(r),
		Value:    signSession(s.sessionSecret(), id),
		Path:     "/",
		MaxAge:   max(int(maxAge.Seconds()), 1),
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	}
	// auth.session.secure_cookie decides, so plain HTTP works when the
	// operator allows it.
	c.Secure = s.secureCookie(r)
	http.SetCookie(w, c)
}

func (s *Service) clearCookie(w http.ResponseWriter, r *http.Request) {
	c := &http.Cookie{Name: s.CookieName(r), Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: true,
		SameSite: http.SameSiteLaxMode}
	c.Secure = s.secureCookie(r)
	http.SetCookie(w, c)
}

// signSession returns "<id>.<sig>" for a session id.
func signSession(secret []byte, id string) string {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(id))
	return id + "." + base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// verifySession checks a cookie value and returns the session id. A bad
// value is refused without a database read.
func verifySession(secret []byte, v string) (string, bool) {
	if len(v) > maxCookieLen || strings.Count(v, ".") != 1 {
		return "", false
	}
	id, _, _ := strings.Cut(v, ".")
	// Only the canonical encoding of a 32-byte id is accepted.
	if raw, err := base64.RawURLEncoding.Strict().DecodeString(id); err != nil || len(raw) != 32 {
		return "", false
	}
	if !hmac.Equal([]byte(signSession(secret, id)), []byte(v)) {
		return "", false
	}
	return id, true
}

// newSessionID returns 32 random bytes, base64url.
func newSessionID() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// sessionID returns the request's verified session id.
func (s *Service) sessionID(r *http.Request) (string, bool) {
	c, err := r.Cookie(s.CookieName(r))
	if err != nil {
		return "", false
	}
	return verifySession(s.sessionSecret(), c.Value)
}

// startSession creates a session for u inside tx and sets its cookie.
// absolute keeps an existing absolute expiry when a session is rotated
// (zero for a new sign-in).
func (s *Service) startSession(ctx context.Context, tx *sql.Tx, w http.ResponseWriter, r *http.Request, u User, absolute time.Time) error {
	id := newSessionID()
	now := s.clock.Now().UTC()
	sc := s.cfg().Auth.Session
	if absolute.IsZero() {
		absolute = now.Add(sc.MaxLifetime.Std())
	}
	expires := earlier(now.Add(sc.IdleTimeout.Std()), absolute)
	evicted, err := insertSession(ctx, tx, session{IDHash: hashToken(id), UserID: u.ID, CreatedAt: now, LastSeenAt: now,
		ExpiresAt: expires, AbsoluteExpiresAt: absolute})
	if err != nil {
		return err
	}
	s.endSessionStreams(evicted...)
	if err := touchUserSeen(ctx, tx, u.ID, now); err != nil {
		return err
	}
	s.setCookie(w, r, id, absolute)
	return nil
}

// resolveSession returns the principal of the request's session cookie,
// or nil when it has no live session.
func (s *Service) resolveSession(r *http.Request) (*Principal, error) {
	id, ok := s.sessionID(r)
	if !ok {
		return nil, nil
	}
	now := s.clock.Now()
	sess, u, err := lookupSession(r.Context(), s.st.ReadDB(), hashToken(id))
	if errors.Is(err, ErrNotFound) || (err == nil && (!now.Before(sess.ExpiresAt) || !now.Before(sess.AbsoluteExpiresAt) || u.Disabled())) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &Principal{User: u, Role: u.Role, Grants: s, Method: MethodSession, sessionHash: sess.IDHash,
		sessionLastSeen: sess.LastSeenAt, absolute: sess.AbsoluteExpiresAt}, nil
}

// slide extends a session's idle expiry, writing at most once a minute,
// and sends the cookie again with the new lifetime.
func (s *Service) slide(w http.ResponseWriter, r *http.Request, p *Principal) {
	now := s.clock.Now()
	if p.Method != MethodSession || now.Sub(p.sessionLastSeen) < time.Minute {
		return
	}
	expires := earlier(now.Add(s.cfg().Auth.Session.IdleTimeout.Std()), p.absolute)
	if err := touchSession(context.WithoutCancel(r.Context()), s.st.DB(), p.sessionHash, now, expires); err != nil {
		return
	}
	_ = touchUserSeen(context.WithoutCancel(r.Context()), s.st.DB(), p.User.ID, now)
	if id, ok := s.sessionID(r); ok {
		s.setCookie(w, r, id, p.absolute)
	}
}

// KeepAlive returns what a long-lived request calls each time its user
// is active, such as typing in the web terminal (§7.14): it slides p's
// session's idle expiry as a request does, writing at most once a
// minute, so the user isn't signed out mid-session by
// auth.session.idle_timeout. A session that already expired, or ended,
// isn't brought back, and the absolute expiry is kept. Principals not
// signed in with a session get a function that does nothing.
func (s *Service) KeepAlive(p *Principal) func(ctx context.Context) {
	if p == nil || p.Method != MethodSession {
		return func(context.Context) {}
	}
	var mu sync.Mutex
	last := p.sessionLastSeen
	return func(ctx context.Context) {
		now := s.clock.Now()
		mu.Lock()
		if now.Sub(last) < time.Minute {
			mu.Unlock()
			return
		}
		last = now
		mu.Unlock()
		ctx = context.WithoutCancel(ctx)
		expires := earlier(now.Add(s.cfg().Auth.Session.IdleTimeout.Std()), p.absolute)
		slid, err := slideLiveSession(ctx, s.st.DB(), p.sessionHash, now, expires)
		if err == nil && slid {
			_ = touchUserSeen(ctx, s.st.DB(), p.User.ID, now)
		}
	}
}

// SignOut ends the request's session, if any, and clears the cookie.
func (s *Service) SignOut(w http.ResponseWriter, r *http.Request) error {
	defer s.clearCookie(w, r)
	p := FromContext(r.Context())
	if p == nil || p.Method != MethodSession {
		audit.Skip(r.Context())
		return nil
	}
	ctx := r.Context()
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		if err := deleteSession(ctx, tx, p.sessionHash); err != nil {
			return err
		}
		return s.rec.RecordTx(ctx, tx, audit.Entry{Action: "auth.sign_out", Target: userTarget(p.User)})
	})
	if err == nil {
		s.endSessionStreams(p.sessionHash)
	}
	return err
}

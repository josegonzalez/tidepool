package auth

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"net/http"
	"time"
)

// What HTTP previews (PRD §7.18) need of sign-in. A private preview is
// served on a host of its own, which never sees the session cookie: the
// UI hands the preview's host a PreviewGrant naming the browser's
// sign-in, and the preview checks on every request that it still holds.

// PreviewGrant names a browser's sign-in for a private preview's host.
type PreviewGrant struct {
	UserID string
	// Session is the hash of the session the browser signed in with,
	// "" for the auth proxy.
	Session string
	// GroupAdmin is set when the auth proxy's admin group made the user
	// an admin.
	GroupAdmin bool
	// Absolute is when the session ends for good; zero for the proxy.
	Absolute time.Time
}

// PreviewGrantFor returns the grant of a principal signed in from a
// browser. An API token gets none, and neither does a session whose
// temporary password must be changed first.
func PreviewGrantFor(p *Principal) (PreviewGrant, bool) {
	if p == nil || p.Method == MethodToken || p.MustChangePassword() {
		return PreviewGrant{}, false
	}
	return PreviewGrant{UserID: p.User.ID, Session: p.sessionHash, GroupAdmin: p.GroupAdmin, Absolute: p.absolute}, true
}

// PreviewGrantLive returns the grant's user when the grant still holds:
// the user is enabled, and the session it names hasn't ended, expired or
// been signed out. A grant from the auth proxy holds while its user is
// enabled.
func (s *Service) PreviewGrantLive(ctx context.Context, g PreviewGrant) (User, bool, error) {
	q := s.st.ReadDB()
	if g.Session == "" {
		u, err := getUser(ctx, q, g.UserID)
		if errors.Is(err, ErrNotFound) {
			return User{}, false, nil
		}
		return u, err == nil && !u.Disabled(), err
	}
	sess, u, err := lookupSession(ctx, q, g.Session)
	if errors.Is(err, ErrNotFound) {
		return User{}, false, nil
	}
	if err != nil {
		return User{}, false, err
	}
	now := s.clock.Now()
	live := sess.UserID == g.UserID && now.Before(sess.ExpiresAt) && now.Before(sess.AbsoluteExpiresAt) && !u.Disabled() &&
		!u.MustChangePassword
	return u, live, nil
}

// TrackPreviewGrant registers a preview's long-lived connection under
// the grant's user and session, as TrackStreams does an event stream:
// the returned context ends when the session or the user's access does,
// and the function stops tracking it.
func (s *Service) TrackPreviewGrant(ctx context.Context, g PreviewGrant) (context.Context, func()) {
	e := streamEntry{userID: g.UserID, sessionHash: g.Session, proxy: g.Session == ""}
	if g.Session == "" {
		return s.track(ctx, e, time.Time{}, nil)
	}
	return s.track(ctx, e, g.Absolute, func(ctx context.Context, _ time.Time) (bool, error) {
		_, live, err := s.PreviewGrantLive(ctx, g)
		return live, err
	})
}

// PreviewKey returns the key that signs preview cookies and tickets,
// made from the session secret, so it changes when that does.
func (s *Service) PreviewKey() []byte { return s.derivedKey("tidepool preview key v1") }

// FormKey returns the key of the codes that forms send back to confirm what
// a page showed, made from the session secret likewise.
func (s *Service) FormKey() []byte { return s.derivedKey("tidepool form key v1") }

func (s *Service) derivedKey(purpose string) []byte {
	m := hmac.New(sha256.New, s.sessionSecret())
	m.Write([]byte(purpose))
	return m.Sum(nil)
}

// SecureCookies reports whether cookies set for the request are Secure,
// as auth.session.secure_cookie decides.
func (s *Service) SecureCookies(r *http.Request) bool { return s.secureCookie(r) }

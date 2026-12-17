package auth

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"
)

// StreamRecheck is how often a session's stream checks that its session
// is still live (not signed out, idle-expired or evicted), as in Logpond.
const StreamRecheck = 5 * time.Minute

// streamEntry is one open stream and who it belongs to.
type streamEntry struct {
	userID      string
	sessionHash string
	tokenID     string
	cancel      context.CancelFunc
}

// streams tracks open streams, so ending a session or changing an
// account can close the streams it opened.
type streams struct {
	mu   sync.Mutex
	next uint64
	m    map[uint64]streamEntry
}

func (st *streams) add(e streamEntry) uint64 {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.m == nil {
		st.m = map[uint64]streamEntry{}
	}
	st.next++
	st.m[st.next] = e
	return st.next
}

func (st *streams) remove(id uint64) {
	st.mu.Lock()
	defer st.mu.Unlock()
	delete(st.m, id)
}

// cancel ends the streams match selects.
func (st *streams) cancel(match func(streamEntry) bool) {
	st.mu.Lock()
	defer st.mu.Unlock()
	for _, e := range st.m {
		if match(e) {
			e.cancel()
		}
	}
}

func (st *streams) size() int {
	st.mu.Lock()
	defer st.mu.Unlock()
	return len(st.m)
}

// StreamCount returns how many streams are open.
func (s *Service) StreamCount() int { return s.streams.size() }

// endUserStreams closes every stream of the user.
func (s *Service) endUserStreams(userID string) {
	s.streams.cancel(func(e streamEntry) bool { return e.userID == userID })
}

// endSessionStreams closes the streams of the sessions hashed hashes.
func (s *Service) endSessionStreams(hashes ...string) {
	set := map[string]bool{}
	for _, h := range hashes {
		set[h] = true
	}
	s.streams.cancel(func(e streamEntry) bool { return e.sessionHash != "" && set[e.sessionHash] })
}

// endTokenStreams closes the streams of the API tokens.
func (s *Service) endTokenStreams(ids ...string) {
	set := map[string]bool{}
	for _, id := range ids {
		set[id] = true
	}
	s.streams.cancel(func(e streamEntry) bool { return e.tokenID != "" && set[e.tokenID] })
}

// TrackStreams is middleware for long-lived responses (event streams):
// it registers each request under its user and session, so signing out,
// changing the password, disabling the user, changing their role or
// evicting the session, revoking the API token or changing the user's
// groups or permission sets ends it. A session's stream also ends at the
// session's absolute expiry, and when a check every StreamRecheck finds
// the session gone or idle-expired; a token's at the token's expiry, and
// when the check finds it gone.
func (s *Service) TrackStreams(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := FromContext(r.Context())
		if p == nil {
			next.ServeHTTP(w, r)
			return
		}
		ctx, done := s.trackStream(r.Context(), p)
		defer done()
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (s *Service) trackStream(ctx context.Context, p *Principal) (context.Context, func()) {
	ctx, cancel := context.WithCancel(ctx)
	id := s.streams.add(streamEntry{userID: p.User.ID, sessionHash: p.sessionHash, tokenID: p.TokenID, cancel: cancel})
	stop := make(chan struct{})
	var deadline interface{ Stop() bool }
	switch p.Method {
	case MethodSession:
		deadline = s.clock.AfterFunc(s.clock.Until(p.absolute), cancel)
		go s.recheck(ctx, stop, cancel, func(ctx context.Context, now time.Time) (bool, error) {
			sess, u, err := lookupSession(ctx, s.st.ReadDB(), p.sessionHash)
			if errors.Is(err, ErrNotFound) {
				return false, nil
			}
			return err == nil && now.Before(sess.ExpiresAt) && now.Before(sess.AbsoluteExpiresAt) && !u.Disabled(), err
		})
	case MethodToken:
		deadline = s.clock.AfterFunc(s.clock.Until(p.absolute), cancel)
		go s.recheck(ctx, stop, cancel, func(ctx context.Context, now time.Time) (bool, error) {
			return tokenLive(ctx, s.st.ReadDB(), p.TokenID, now, s.cfg().Auth.Proxy.TokenSignInWindow.Std())
		})
	}
	return ctx, func() {
		close(stop)
		if deadline != nil {
			deadline.Stop()
		}
		s.streams.remove(id)
		cancel()
	}
}

// recheck ends a stream when live, called every StreamRecheck, reports
// that its session or token is gone. A database error isn't a
// revocation.
func (s *Service) recheck(ctx context.Context, stop <-chan struct{}, cancel context.CancelFunc,
	live func(context.Context, time.Time) (bool, error)) {
	t := s.clock.NewTicker(StreamRecheck)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ctx.Done():
			return
		case <-t.C():
			ok, err := live(context.WithoutCancel(ctx), s.clock.Now())
			if ok || err != nil {
				continue
			}
			cancel()
			return
		}
	}
}

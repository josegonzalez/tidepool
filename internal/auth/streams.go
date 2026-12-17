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

// TrackStreams is middleware for long-lived responses (event streams):
// it registers each request under its user and session, so signing out,
// changing the password, disabling the user, changing their role or
// evicting the session ends it. A session's stream also ends at the
// session's absolute expiry, and when a check every StreamRecheck finds
// the session gone or idle-expired.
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
	id := s.streams.add(streamEntry{userID: p.User.ID, sessionHash: p.sessionHash, cancel: cancel})
	stop := make(chan struct{})
	var deadline interface{ Stop() bool }
	if p.Method == MethodSession {
		deadline = s.clock.AfterFunc(s.clock.Until(p.absolute), cancel)
		go s.recheckSession(ctx, stop, p.sessionHash, cancel)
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

// recheckSession ends a stream when its session is no longer live.
func (s *Service) recheckSession(ctx context.Context, stop <-chan struct{}, hash string, cancel context.CancelFunc) {
	t := s.clock.NewTicker(StreamRecheck)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ctx.Done():
			return
		case <-t.C():
			sess, u, err := lookupSession(context.WithoutCancel(ctx), s.st.ReadDB(), hash)
			now := s.clock.Now()
			if err == nil && now.Before(sess.ExpiresAt) && now.Before(sess.AbsoluteExpiresAt) && !u.Disabled() {
				continue
			}
			if err != nil && !errors.Is(err, ErrNotFound) {
				continue // a database hiccup isn't a revocation
			}
			cancel()
			return
		}
	}
}

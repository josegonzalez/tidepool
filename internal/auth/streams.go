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
	// proxy is set for a stream signed in through the auth proxy.
	proxy  bool
	cancel context.CancelFunc
}

// streams tracks open streams, so ending a session or changing an
// account can close the streams it opened.
type streams struct {
	mu   sync.Mutex
	next uint64
	m    map[uint64]streamEntry
	// rechecked, when set, is called after each recheck with whether it
	// kept the stream. Tests set it before opening streams.
	rechecked func(e streamEntry, kept bool)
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

// endUserStreams closes every stream of the user, drops the CLI sign-ins
// they approved that aren't collected yet, and tells the
// OnAccessChanged functions: what the user may do may have changed.
func (s *Service) endUserStreams(userID string) {
	s.cliLogins.dropUser(userID)
	s.streams.cancel(func(e streamEntry) bool { return e.userID == userID })
	s.accessChanged([]string{userID})
}

// endProxyStreams closes the streams the user opened signed in through
// the auth proxy.
func (s *Service) endProxyStreams(userID string) {
	s.streams.cancel(func(e streamEntry) bool { return e.proxy && e.userID == userID })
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
	var live func(context.Context, time.Time) (bool, error)
	switch p.Method {
	case MethodSession:
		live = func(ctx context.Context, now time.Time) (bool, error) {
			sess, u, err := lookupSession(ctx, s.st.ReadDB(), p.sessionHash)
			if errors.Is(err, ErrNotFound) {
				return false, nil
			}
			return err == nil && now.Before(sess.ExpiresAt) && now.Before(sess.AbsoluteExpiresAt) && !u.Disabled(), err
		}
	case MethodToken:
		live = func(ctx context.Context, now time.Time) (bool, error) {
			return tokenLive(ctx, s.st.ReadDB(), p.TokenID, now, s.cfg().Auth.Proxy.TokenSignInWindow.Std())
		}
	}
	return s.track(ctx, streamEntry{userID: p.User.ID, sessionHash: p.sessionHash, tokenID: p.TokenID,
		proxy: p.Method == MethodProxy}, p.absolute, live)
}

// track registers a stream. With live set, the stream also ends at
// absolute and when a check every StreamRecheck finds it no longer live.
// The returned func ends the stream, cancelling a recheck in progress,
// and returns only once the recheck goroutine has, so nothing the stream
// started still reads the database after its response ends.
func (s *Service) track(ctx context.Context, e streamEntry, absolute time.Time,
	live func(context.Context, time.Time) (bool, error)) (context.Context, func()) {
	ctx, cancel := context.WithCancel(ctx)
	e.cancel = cancel
	id := s.streams.add(e)
	if live == nil {
		return ctx, func() {
			s.streams.remove(id)
			cancel()
		}
	}
	exited := make(chan struct{})
	deadline := s.clock.AfterFunc(s.clock.Until(absolute), cancel)
	go func() {
		defer close(exited)
		s.recheck(ctx, e, cancel, live)
	}()
	return ctx, func() {
		deadline.Stop()
		cancel()
		<-exited
		s.streams.remove(id)
	}
}

// recheck ends a stream when live, called every StreamRecheck, reports
// that its session or token is gone. A database error isn't a
// revocation, and neither is the stream ending during a check.
func (s *Service) recheck(ctx context.Context, e streamEntry, cancel context.CancelFunc,
	live func(context.Context, time.Time) (bool, error)) {
	t := s.clock.NewTicker(StreamRecheck)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C():
			ok, err := live(ctx, s.clock.Now())
			kept := ok || err != nil
			if s.streams.rechecked != nil {
				s.streams.rechecked(e, kept)
			}
			if kept {
				continue
			}
			cancel()
			return
		}
	}
}

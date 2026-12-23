package recording

import "sync"

// sessionLocks serializes what writes one session's recording: an
// agent's appends and end, and a sweep closing the session, so a sweep
// never repairs a file an append is writing, and a session isn't
// repaired twice.
type sessionLocks struct {
	mu sync.Mutex
	m  map[string]*sessionLock
}

type sessionLock struct {
	mu sync.Mutex
	n  int
}

// lock takes the session's lock and returns what releases it.
func (l *sessionLocks) lock(id string) func() {
	l.mu.Lock()
	if l.m == nil {
		l.m = map[string]*sessionLock{}
	}
	e := l.m[id]
	if e == nil {
		e = &sessionLock{}
		l.m[id] = e
	}
	e.n++
	l.mu.Unlock()
	e.mu.Lock()
	return func() {
		e.mu.Unlock()
		l.mu.Lock()
		if e.n--; e.n == 0 {
			delete(l.m, id)
		}
		l.mu.Unlock()
	}
}

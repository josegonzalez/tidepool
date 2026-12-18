// Package events is Tidepool's in-process publish/subscribe hub and the
// Server-Sent Events streams built on it (PRD §13.11).
//
// Anything in the process publishes a typed event with Hub.Publish: a
// server's lifecycle, a session, a job, an activity feed entry. Every
// subscriber whose filter matches gets it on a buffered channel. A
// subscriber that falls behind, so that its buffer is full when an event
// comes, is dropped (its Done channel closes) instead of making the
// publisher wait; an SSE client dropped this way reconnects and resumes.
//
// Each event gets an ID, "<epoch>-<seq>": the hub's epoch, random per
// process, and a sequence number. The hub keeps the last Options.Window
// events, so a subscriber that names the last ID it saw (an SSE client's
// Last-Event-ID) gets the events it missed first. When that ID is from
// another process, or older than the window, the missed events can't be
// replayed and the subscription says so with Reset, so the client can
// reload what it shows.
//
// Hub.Close ends every subscription, which ends the streams, so a server
// shutting down doesn't wait for SSE clients to leave.
package events

import (
	"crypto/rand"
	"errors"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/josegonzalez/tidepool/internal/clock"
)

// The defaults of Options.
const (
	// DefaultBuffer is how many events a subscriber may fall behind by
	// before it is dropped.
	DefaultBuffer = 64
	// DefaultWindow is how many recent events the hub keeps for resuming.
	// Servers' progress lines share it with activity entries, and a
	// bootstrap writes a few dozen, so it is sized for hundreds of them
	// before a client away for a while misses an activity entry.
	DefaultWindow = 8192
	// DefaultHeartbeat is how often a stream with nothing to send writes
	// a comment, so proxies and browsers keep the connection open.
	DefaultHeartbeat = 25 * time.Second
	// DefaultMaxLifetime is how long a stream lasts before the server
	// ends it, so the client reconnects and is checked again.
	DefaultMaxLifetime = time.Hour
	// DefaultMaxStreams is how many streams may be open at once.
	DefaultMaxStreams = 512
	// DefaultMaxStreamsPerKey is how many streams one key (a user, or a
	// client address) may have open at once.
	DefaultMaxStreamsPerKey = 16
)

// ErrClosed means the hub is closed: the server is shutting down.
var ErrClosed = errors.New("events: hub closed")

// Event is one published event.
type Event struct {
	// ID is "<epoch>-<seq>", set by Publish.
	ID string
	// Type names the event, such as "activity"; streams send it as the
	// SSE event name.
	Type string
	// At is when it was published, on the hub's clock.
	At time.Time
	// Data is the event's payload. Subscribers must not change it.
	Data any

	seq uint64
}

// Options configures a Hub.
type Options struct {
	// Clock stamps events and times heartbeats; the system clock by
	// default.
	Clock clock.Clock
	// Buffer is each subscriber's buffer; DefaultBuffer when zero.
	Buffer int
	// Window is how many recent events are kept for resuming;
	// DefaultWindow when zero.
	Window int
	// Heartbeat is how often an idle stream writes a comment;
	// DefaultHeartbeat when zero.
	Heartbeat time.Duration
	// MaxLifetime is how long a stream lasts; DefaultMaxLifetime when
	// zero.
	MaxLifetime time.Duration
	// MaxStreams caps the open streams; DefaultMaxStreams when zero.
	MaxStreams int
	// MaxStreamsPerKey caps the open streams of one key;
	// DefaultMaxStreamsPerKey when zero.
	MaxStreamsPerKey int
}

// Hub fans events out to subscribers. It is safe for concurrent use.
type Hub struct {
	clock       clock.Clock
	buffer      int
	heartbeat   time.Duration
	maxLifetime time.Duration
	maxStreams  int
	maxPerKey   int
	epoch       string

	mu     sync.Mutex
	seq    uint64
	ring   []Event // the last len(ring) events, event seq at ring[seq%len(ring)]
	subs   map[*Subscription]struct{}
	closed bool
	// streams counts the open streams, in all and by key.
	streams int
	perKey  map[string]int
}

// New returns a Hub.
func New(o Options) *Hub {
	if o.Clock == nil {
		o.Clock = clock.New()
	}
	if o.Buffer <= 0 {
		o.Buffer = DefaultBuffer
	}
	if o.Window <= 0 {
		o.Window = DefaultWindow
	}
	if o.Heartbeat <= 0 {
		o.Heartbeat = DefaultHeartbeat
	}
	if o.MaxLifetime <= 0 {
		o.MaxLifetime = DefaultMaxLifetime
	}
	if o.MaxStreams <= 0 {
		o.MaxStreams = DefaultMaxStreams
	}
	if o.MaxStreamsPerKey <= 0 {
		o.MaxStreamsPerKey = DefaultMaxStreamsPerKey
	}
	return &Hub{
		clock:       o.Clock,
		buffer:      o.Buffer,
		heartbeat:   o.Heartbeat,
		maxLifetime: o.MaxLifetime,
		maxStreams:  o.MaxStreams,
		maxPerKey:   o.MaxStreamsPerKey,
		perKey:      map[string]int{},
		// Eight base32 letters and digits: no "-", so IDs split cleanly.
		epoch: rand.Text()[:8],
		ring:  make([]Event, o.Window),
		subs:  map[*Subscription]struct{}{},
	}
}

// Publish sends an event of the given type to every subscriber whose
// filter matches, and returns it with its ID. It never blocks: a
// subscriber whose buffer is full is dropped.
func (h *Hub) Publish(typ string, data any) Event {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.seq++
	ev := Event{ID: h.id(h.seq), Type: typ, At: h.clock.Now(), Data: data, seq: h.seq}
	h.ring[h.seq%uint64(len(h.ring))] = ev
	for s := range h.subs {
		if !s.matches(ev) {
			continue
		}
		select {
		case s.c <- ev:
		default:
			h.drop(s, true)
		}
	}
	return ev
}

// Cursor returns the ID of the last event published, or of none yet. A
// page rendered from stored data passes it to the stream it opens, so the
// stream starts where the page left off.
func (h *Hub) Cursor() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.id(h.seq)
}

// Heartbeat returns how often an idle stream writes a comment.
func (h *Hub) Heartbeat() time.Duration { return h.heartbeat }

// Clock returns the hub's clock.
func (h *Hub) Clock() clock.Clock { return h.clock }

// SubscribeOptions configures a subscription.
type SubscribeOptions struct {
	// LastEventID is the ID of the last event the subscriber saw, to
	// resume after; "" starts with the next event.
	LastEventID string
	// Filter selects the events the subscriber gets; nil means all. It
	// runs inside Publish with the hub's lock held, so it must be quick
	// and must not use the hub.
	Filter func(Event) bool
}

// Subscription is one subscriber's events.
type Subscription struct {
	hub    *Hub
	c      chan Event
	done   chan struct{}
	filter func(Event) bool
	// reset and cursor are set at Subscribe and read-only after.
	reset   bool
	cursor  string
	dropped bool // guarded by hub.mu
}

// Subscribe returns a subscription to the events published from now on,
// after the events since o.LastEventID that are still in the window. It
// returns ErrClosed once the hub is closed.
func (h *Hub) Subscribe(o SubscribeOptions) (*Subscription, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return nil, ErrClosed
	}
	s := &Subscription{hub: h, done: make(chan struct{}), filter: o.Filter, cursor: h.id(h.seq)}
	var replay []Event
	if o.LastEventID != "" {
		var ok bool
		replay, ok = h.since(o.LastEventID)
		s.reset = !ok
	}
	n := 0
	for _, ev := range replay {
		if s.matches(ev) {
			replay[n] = ev
			n++
		}
	}
	// The buffer holds the whole replay as well, so resuming never drops.
	s.c = make(chan Event, h.buffer+n)
	for _, ev := range replay[:n] {
		s.c <- ev
	}
	h.subs[s] = struct{}{}
	return s, nil
}

// since returns the events after the one with the given ID, oldest first,
// and whether they could all be found: false when the ID is malformed,
// from another epoch, in the future, or older than the window. The caller
// holds h.mu.
func (h *Hub) since(id string) ([]Event, bool) {
	epoch, seqText, found := strings.Cut(id, "-")
	if !found || epoch != h.epoch {
		return nil, false
	}
	seq, err := strconv.ParseUint(seqText, 10, 64)
	if err != nil || seq > h.seq {
		return nil, false
	}
	// The ring keeps the last len(ring) events; resuming after seq needs
	// seq+1 onwards.
	if h.seq-seq > uint64(len(h.ring)) {
		return nil, false
	}
	out := make([]Event, 0, h.seq-seq)
	for s := seq + 1; s <= h.seq; s++ {
		out = append(out, h.ring[s%uint64(len(h.ring))])
	}
	return out, true
}

// id formats seq as an event ID. The caller holds h.mu.
func (h *Hub) id(seq uint64) string {
	return h.epoch + "-" + strconv.FormatUint(seq, 10)
}

// drop removes s and closes its Done channel. The caller holds h.mu.
func (h *Hub) drop(s *Subscription, slow bool) {
	if _, ok := h.subs[s]; !ok {
		return
	}
	delete(h.subs, s)
	s.dropped = slow
	close(s.done)
}

// Close ends every subscription, and makes Subscribe fail with ErrClosed.
// Publish still works, with nobody to send to.
func (h *Hub) Close() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.closed = true
	for s := range h.subs {
		h.drop(s, false)
	}
}

// acquire counts a new stream for key, or returns the code to refuse it
// with when the hub is closed or the caps are reached.
func (h *Hub) acquire(key string) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	switch {
	case h.closed:
		return CodeUnavailable
	case h.streams >= h.maxStreams:
		return CodeBusy
	case h.perKey[key] >= h.maxPerKey:
		return CodeTooManyStreams
	}
	h.streams++
	h.perKey[key]++
	return ""
}

// release uncounts a stream acquire counted.
func (h *Hub) release(key string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.streams--
	if h.perKey[key]--; h.perKey[key] == 0 {
		delete(h.perKey, key)
	}
}

// Streams returns how many streams are open.
func (h *Hub) Streams() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.streams
}

// Subscribers returns how many subscriptions are open.
func (h *Hub) Subscribers() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.subs)
}

// matches reports whether s wants ev.
func (s *Subscription) matches(ev Event) bool {
	return s.filter == nil || s.filter(ev)
}

// C returns the channel the subscription's events arrive on.
func (s *Subscription) C() <-chan Event { return s.c }

// Done returns a channel that is closed when the subscription ends: the
// subscriber fell behind and was dropped, the hub closed, or Close was
// called. Events still in C are not delivered after that.
func (s *Subscription) Done() <-chan struct{} { return s.done }

// Reset reports whether the subscription asked to resume after an event
// it couldn't replay from, so the subscriber missed events and should
// reload what it shows.
func (s *Subscription) Reset() bool { return s.reset }

// Cursor returns the ID of the last event published when the
// subscription began.
func (s *Subscription) Cursor() string { return s.cursor }

// Dropped reports whether the subscription ended because the subscriber
// fell behind.
func (s *Subscription) Dropped() bool {
	s.hub.mu.Lock()
	defer s.hub.mu.Unlock()
	return s.dropped
}

// Close ends the subscription.
func (s *Subscription) Close() {
	s.hub.mu.Lock()
	defer s.hub.mu.Unlock()
	s.hub.drop(s, false)
}

package events

import (
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/clock"
)

// epoch is where every test's fake clock starts.
var epoch = time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)

// guard bounds a real-time wait; it only matters when a test is broken.
const guard = 10 * time.Second

func newHub(o Options) (*Hub, *clock.Fake) {
	fc := clock.NewFake(epoch)
	o.Clock = fc
	return New(o), fc
}

func subscribe(t *testing.T, h *Hub, o SubscribeOptions) *Subscription {
	t.Helper()
	s, err := h.Subscribe(o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s
}

// drain returns the events waiting in s, without blocking.
func drain(s *Subscription) []Event {
	var out []Event
	for {
		select {
		case ev := <-s.C():
			out = append(out, ev)
		default:
			return out
		}
	}
}

func data(evs []Event) []any {
	out := make([]any, len(evs))
	for i, ev := range evs {
		out[i] = ev.Data
	}
	return out
}

func TestDefaults(t *testing.T) {
	t.Parallel()
	h := New(Options{})
	if h.buffer != DefaultBuffer || len(h.ring) != DefaultWindow || h.Heartbeat() != DefaultHeartbeat || h.Clock() == nil {
		t.Errorf("defaults = %d, %d, %v", h.buffer, len(h.ring), h.Heartbeat())
	}
	if strings.Contains(h.epoch, "-") || len(h.epoch) != 8 {
		t.Errorf("epoch = %q", h.epoch)
	}
}

func TestPublishFansOut(t *testing.T) {
	t.Parallel()
	h, _ := newHub(Options{})
	a := subscribe(t, h, SubscribeOptions{})
	b := subscribe(t, h, SubscribeOptions{Filter: func(ev Event) bool { return ev.Type == "keep" }})
	if h.Subscribers() != 2 {
		t.Fatalf("Subscribers = %d", h.Subscribers())
	}
	e1 := h.Publish("keep", 1)
	h.Publish("skip", 2)
	if e1.ID != h.epoch+"-1" || e1.Type != "keep" || !e1.At.Equal(epoch) {
		t.Errorf("event = %+v", e1)
	}
	if got := data(drain(a)); len(got) != 2 || got[0] != 1 || got[1] != 2 {
		t.Errorf("a got %v", got)
	}
	if got := data(drain(b)); len(got) != 1 || got[0] != 1 {
		t.Errorf("b got %v", got)
	}
	if h.Cursor() != h.epoch+"-2" {
		t.Errorf("Cursor = %s", h.Cursor())
	}
}

func TestSlowSubscriberIsDropped(t *testing.T) {
	t.Parallel()
	h, _ := newHub(Options{Buffer: 2})
	slow := subscribe(t, h, SubscribeOptions{})
	fast := subscribe(t, h, SubscribeOptions{})
	for i := range 3 {
		h.Publish("x", i)
		drain(fast)
	}
	select {
	case <-slow.Done():
	default:
		t.Fatal("the slow subscriber wasn't dropped")
	}
	if !slow.Dropped() {
		t.Error("Dropped = false")
	}
	select {
	case <-fast.Done():
		t.Fatal("the fast subscriber was dropped")
	default:
	}
	if h.Subscribers() != 1 {
		t.Errorf("Subscribers = %d", h.Subscribers())
	}
	// Publishing goes on without the dropped one.
	h.Publish("x", 9)
	if got := data(drain(fast)); len(got) != 1 || got[0] != 9 {
		t.Errorf("fast got %v", got)
	}
}

func TestResume(t *testing.T) {
	t.Parallel()
	h, _ := newHub(Options{Window: 4, Buffer: 1})
	var ids []string
	for i := range 6 {
		ids = append(ids, h.Publish("x", i).ID)
	}
	// The window keeps events 2..5 (seq 3..6).
	for _, tc := range []struct {
		name  string
		last  string
		reset bool
		want  []any
	}{
		{"none", "", false, nil},
		{"latest", ids[5], false, nil},
		{"inside the window", ids[3], false, []any{4, 5}},
		{"oldest resumable", ids[1], false, []any{2, 3, 4, 5}},
		{"older than the window", ids[0], true, nil},
		{"another process", "ZZZZZZZZ-3", true, nil},
		{"future", h.epoch + "-99", true, nil},
		{"malformed", "nope", true, nil},
		{"bad seq", h.epoch + "-x", true, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := subscribe(t, h, SubscribeOptions{LastEventID: tc.last})
			if s.Reset() != tc.reset {
				t.Errorf("Reset = %v", s.Reset())
			}
			if s.Cursor() != ids[5] {
				t.Errorf("Cursor = %s", s.Cursor())
			}
			got := data(drain(s))
			if len(got) != len(tc.want) {
				t.Fatalf("replay = %v, want %v", got, tc.want)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Fatalf("replay = %v, want %v", got, tc.want)
				}
			}
		})
	}
}

func TestResumeFilters(t *testing.T) {
	t.Parallel()
	h, _ := newHub(Options{})
	first := h.Publish("a", 0)
	h.Publish("b", 1)
	h.Publish("a", 2)
	s := subscribe(t, h, SubscribeOptions{LastEventID: first.ID, Filter: func(ev Event) bool { return ev.Type == "a" }})
	if got := data(drain(s)); len(got) != 1 || got[0] != 2 {
		t.Errorf("replay = %v", got)
	}
	// The replay doesn't count against the buffer.
	if cap(s.c) != DefaultBuffer+1 {
		t.Errorf("cap = %d", cap(s.c))
	}
}

func TestResumeBeforeTheWindowFills(t *testing.T) {
	t.Parallel()
	h, _ := newHub(Options{Window: 8})
	zero := h.Cursor()
	h.Publish("x", 1)
	s := subscribe(t, h, SubscribeOptions{LastEventID: zero})
	if s.Reset() {
		t.Fatal("Reset after the cursor of an empty hub")
	}
	if got := data(drain(s)); len(got) != 1 || got[0] != 1 {
		t.Errorf("replay = %v", got)
	}
}

func TestClose(t *testing.T) {
	t.Parallel()
	h, _ := newHub(Options{})
	s := subscribe(t, h, SubscribeOptions{})
	h.Close()
	select {
	case <-s.Done():
	default:
		t.Fatal("Close didn't end the subscription")
	}
	if s.Dropped() {
		t.Error("a closed subscription counts as dropped")
	}
	if _, err := h.Subscribe(SubscribeOptions{}); err != ErrClosed {
		t.Errorf("Subscribe after Close = %v", err)
	}
	h.Publish("x", 1) // no subscribers, no panic
	s.Close()         // twice is fine
}

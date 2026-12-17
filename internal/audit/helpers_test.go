package audit

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/logtest"
	"github.com/josegonzalez/tidepool/internal/store"
	"github.com/josegonzalez/tidepool/internal/store/storetest"
)

// start is the fake clock's starting time in every test.
var start = time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)

type harness struct {
	rec   *Recorder
	store *store.Store
	clock *clock.Fake
	logs  *logtest.Buffer
}

// newHarness returns a recorder on a fresh database with a fake clock and
// debug logs captured.
func newHarness(t *testing.T, o Options) *harness {
	t.Helper()
	h := &harness{store: storetest.New(t), clock: clock.NewFake(start), logs: &logtest.Buffer{}}
	o.Store, o.Clock = h.store, h.clock
	o.Logger = slog.New(slog.NewJSONHandler(h.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	h.rec = New(o)
	return h
}

// all returns every entry, newest first.
func (h *harness) all(t *testing.T) []Event {
	t.Helper()
	evs, err := h.rec.list(context.Background(), Filter{}, 0, 1<<20)
	if err != nil {
		t.Fatalf("listing entries: %v", err)
	}
	return evs
}

// record records e, failing the test on error.
func (h *harness) record(t *testing.T, ctx context.Context, e Entry) {
	t.Helper()
	if err := h.rec.Record(ctx, e); err != nil {
		t.Fatalf("Record(%s): %v", e.Action, err)
	}
}

// wait returns a context for waiting on goroutines, ended with the test.
func wait(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	t.Cleanup(cancel)
	return ctx
}

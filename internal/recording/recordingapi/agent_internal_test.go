package recordingapi

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/agentlimit"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/recording"
)

func TestAcquireAndErrors(t *testing.T) {
	t.Parallel()
	// The defaults.
	MountAgent(AgentOptions{})(chi.NewRouter())
	clk := clock.NewFake(time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC))
	a := &agentAPI{clk: clk, log: slog.New(slog.DiscardHandler), sending: map[string]int{},
		limit: agentlimit.New(pieceBurst, pieceEvery, maxAgents)}
	id := pki.Identity{Kind: pki.KindVM, ID: "vm-1"}
	for range maxUploads {
		if !a.acquire(httptest.NewRecorder(), id) {
			t.Fatal("refused a piece")
		}
	}
	w := httptest.NewRecorder()
	if a.acquire(w, id) || w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") != "1" {
		t.Errorf("third piece = %d", w.Code)
	}
	a.release(id)
	a.release(id)
	if len(a.sending) != 0 {
		t.Errorf("sending = %v", a.sending)
	}
	for name, tc := range map[string]struct {
		err  error
		code int
	}{
		"body":  {&http.MaxBytesError{Limit: MaxPiece}, http.StatusRequestEntityTooLarge},
		"other": {errors.New("disk"), http.StatusInternalServerError},
		"disk":  {recording.ErrDiskFull, http.StatusServiceUnavailable},
	} {
		w := httptest.NewRecorder()
		a.writeErr(w, id, tc.err)
		if w.Code != tc.code {
			t.Errorf("%s = %d", name, w.Code)
		}
	}
}

func TestRehydrateJSONDetail(t *testing.T) {
	t.Parallel()
	st := recording.RehydrateStatus{State: recording.RehydrateFailed, Error: "the archive script failed", Detail: "stderr: bucket"}
	admin := auth.WithPrincipal(context.Background(), &auth.Principal{Role: auth.RoleAdmin})
	dev := auth.WithPrincipal(context.Background(), &auth.Principal{Role: auth.RoleDeveloper})
	if got := rehydrateJSON(admin, st); got.Error == nil || *got.Error != "stderr: bucket" {
		t.Errorf("admin sees %v", got.Error)
	}
	if got := rehydrateJSON(dev, st); got.Error == nil || *got.Error != "the archive script failed" {
		t.Errorf("developer sees %v", got.Error)
	}
}

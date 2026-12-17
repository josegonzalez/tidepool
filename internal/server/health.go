package server

import (
	"context"
	"log/slog"
	"net/http"
	"sort"
	"time"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/store"
)

// Check reports whether a subsystem works, returning nil when it does.
type Check func(ctx context.Context) error

// CheckTimeout bounds each health check.
const CheckTimeout = 5 * time.Second

// StoreCheck checks the database answers a query on its read pool.
func StoreCheck(s *store.Store) Check {
	return func(ctx context.Context) error {
		var one int
		return s.ReadDB().QueryRowContext(ctx, `SELECT 1`).Scan(&one)
	}
}

// health answers GET /healthz (PRD §13.14): 200 when every check passes
// and 503 otherwise. The body names each check's status but never its
// error, which only the log has: the endpoint needs no authentication.
func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	names := make([]string, 0, len(s.checks))
	for name := range s.checks {
		names = append(names, name)
	}
	sort.Strings(names)
	res := gen.Health{Status: gen.CheckStatusOk, Checks: map[string]gen.CheckStatus{}}
	for _, name := range names {
		ctx, cancel := context.WithTimeout(r.Context(), CheckTimeout)
		err := s.checks[name](ctx)
		cancel()
		if err != nil {
			s.logger.LogAttrs(r.Context(), slog.LevelWarn, "health check failing",
				slog.String("check", name),
				slog.String("error", err.Error()),
				slog.String("request_id", RequestID(r.Context())),
			)
			res.Checks[name] = gen.CheckStatusFailing
			res.Status = gen.CheckStatusFailing
			continue
		}
		res.Checks[name] = gen.CheckStatusOk
	}
	status := http.StatusOK
	if res.Status != gen.CheckStatusOk {
		status = http.StatusServiceUnavailable
	}
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodHead {
		w.WriteHeader(status)
		return
	}
	writeJSON(w, status, res)
}

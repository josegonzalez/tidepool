package server

import (
	"context"
	"log/slog"
	"os"

	"github.com/josegonzalez/tidepool/internal/config"
)

// Reloader reloads the configuration; *config.Manager is one.
type Reloader interface {
	Reload() (config.ReloadResult, error)
}

// Reload reloads the configuration through m and logs the outcome (PRD
// §7.25.2): the keys that applied and those that keep their running value
// until a restart, or why the reload failed and changed nothing. Key
// names are logged, never values. POST /api/admin/reload calls it too once
// it exists.
func Reload(m Reloader, logger *slog.Logger) (config.ReloadResult, error) {
	res, err := m.Reload()
	if err != nil {
		// Configuration errors never repeat a secret or a URL (§7.25).
		logger.Error("configuration reload failed; keeping the configuration in effect", slog.String("error", err.Error()))
		return res, err
	}
	logger.Info("configuration reloaded",
		slog.Any("applied", nonNil(res.Applied)),
		slog.Any("needs_restart", nonNil(res.NeedsRestart)),
	)
	for _, w := range res.Warnings {
		logger.Warn("configuration reload warning", slog.String("warning", w))
	}
	return res, nil
}

// nonNil logs an empty list as [] rather than null.
func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// ReloadOnSignal calls Reload for every value received on signals, such as
// SIGHUP from signal.Notify, until ctx ends.
func ReloadOnSignal(ctx context.Context, signals <-chan os.Signal, m Reloader, logger *slog.Logger) {
	for {
		select {
		case <-ctx.Done():
			return
		case sig := <-signals:
			logger.Info("reloading configuration", slog.String("signal", sig.String()))
			_, _ = Reload(m, logger)
		}
	}
}

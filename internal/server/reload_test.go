package server

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"strings"
	"syscall"
	"testing"

	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/logtest"
)

type fakeReloader struct {
	res   config.ReloadResult
	err   error
	calls chan struct{}
}

func (f *fakeReloader) Reload() (config.ReloadResult, error) {
	if f.calls != nil {
		f.calls <- struct{}{}
	}
	return f.res, f.err
}

func TestReload(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		r    *fakeReloader
		want []string
	}{
		{"applied and restart", &fakeReloader{res: config.ReloadResult{Applied: []string{"server.time_zone"}, NeedsRestart: []string{"server.http_listen"}}},
			[]string{`"msg":"configuration reloaded"`, `"applied":["server.time_zone"]`, `"needs_restart":["server.http_listen"]`}},
		{"nothing changed", &fakeReloader{}, []string{`"applied":[]`, `"needs_restart":[]`}},
		{"invalid", &fakeReloader{err: errors.New("server.time_zone: must be an IANA time zone")},
			[]string{`"level":"ERROR"`, `keeping the configuration in effect`, `server.time_zone: must be an IANA time zone`}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var logs logtest.Buffer
			res, err := Reload(tt.r, slog.New(slog.NewJSONHandler(&logs, nil)))
			if !errors.Is(err, tt.r.err) || len(res.Applied) != len(tt.r.res.Applied) {
				t.Errorf("Reload = %+v, %v", res, err)
			}
			for _, want := range tt.want {
				if !strings.Contains(logs.String(), want) {
					t.Errorf("the log lacks %s:\n%s", want, logs.String())
				}
			}
		})
	}
}

func TestReloadOnSignal(t *testing.T) {
	t.Parallel()
	var logs logtest.Buffer
	r := &fakeReloader{calls: make(chan struct{})}
	signals := make(chan os.Signal)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		ReloadOnSignal(ctx, signals, r, slog.New(slog.NewJSONHandler(&logs, nil)))
	}()
	for range 2 {
		signals <- syscall.SIGHUP
		<-r.calls
	}
	if err := logs.WaitFor(t.Context(), `"signal":"hangup"`); err != nil {
		t.Fatal(err)
	}
	cancel()
	<-done
}

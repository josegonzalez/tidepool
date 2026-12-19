package commands

import (
	"context"
	"log/slog"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/store/storetest"
	"github.com/josegonzalez/tidepool/internal/templates"
)

// TestAfterReloadFailures checks a reload's warnings when the templates
// can't be stored or read.
func TestAfterReloadFailures(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st := storetest.New(t)
	cfg := config.Default()
	cfg.Templates = config.Templates{{Name: "go", Spec: `{"provider":"docker"}`}}
	cfgFn := func() *config.Config { return cfg }
	logger := slog.New(slog.DiscardHandler)
	rec := audit.New(audit.Options{Store: st, Logger: logger})
	tpl := templates.New(templates.Options{Store: st, Recorder: rec, Config: cfgFn, Logger: logger})
	authSvc, err := auth.New(ctx, auth.Options{Store: st, Recorder: rec, Config: cfgFn, Logger: logger, Templates: templateRefs(tpl),
		HashParams: auth.HashParams{Memory: 64, Time: 1, Threads: 1}})
	if err != nil {
		t.Fatal(err)
	}
	// The template names a provider the configuration doesn't declare.
	got := afterReload(ctx, tpl, authSvc)
	if len(got) != 1 || got[0] != `the declared template "go" can't be used: provider: no provider is named "docker"` {
		t.Errorf("warnings = %q", got)
	}
	cfg.Providers = config.Providers{{Name: "docker", Type: config.ProviderTypeScript, Script: config.ProviderScript{Path: "/d"}}}
	if got := afterReload(ctx, tpl, authSvc); len(got) != 0 {
		t.Errorf("warnings = %q", got)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	got = afterReload(ctx, tpl, authSvc)
	if len(got) != 3 || !strings.Contains(got[0], "storing the templates") || !strings.Contains(got[1], "listing the templates") ||
		!strings.Contains(got[2], "checking the permission sets") {
		t.Errorf("warnings = %q", got)
	}
}

func TestTemplateTextHelpers(t *testing.T) {
	t.Parallel()
	name := "ada"
	if publisher("U1", &name) != "ada" || publisher("config", nil) != "config" {
		t.Error("publisher")
	}
	if listOrNone(nil) != "none" || listOrNone([]string{"a", "b"}) != "\n  a\n  b" {
		t.Error("listOrNone")
	}
	if got := printable("a\x1b[2Jb\r\n\tc\x07\u009b"); got != "a[2Jb\n\tc" {
		t.Errorf("printable = %q", got)
	}
}

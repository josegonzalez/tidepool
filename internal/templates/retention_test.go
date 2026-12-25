package templates

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/config"
)

// TestRecordingRetentionFloor checks a template's recording retention
// below retention.recordings.floor is refused on create and publish,
// naming the key, and a declared one is listed with the problem and
// can't be used (§7.16).
func TestRecordingRetentionFloor(t *testing.T) {
	t.Parallel()
	floor := func(c *config.Config) {
		c.Retention.Recordings.Floor.Local = config.Duration(90 * config.Day)
	}
	e := newEnv(t, func(c *config.Config) {
		floor(c)
		declare(c, "decl", `{"provider":"docker","recording_retention":{"local":"7d"}}`)
	})
	ctx := context.Background()
	want := []string{"recording_retention.local: must be at least retention.recordings.floor.local (90d); got 7d"}
	_, err := e.svc.Create(ctx, "u1", "go", spec(t, `{"provider":"docker","recording_retention":{"local":"7d"}}`))
	var ie *InvalidError
	if !errors.As(err, &ie) || !slices.Equal(ie.Problems, want) || ie.Field() != "recording_retention.local" {
		t.Fatalf("create: %v", err)
	}
	tpl, err := e.svc.Create(ctx, "u1", "go", spec(t, `{"provider":"docker","recording_retention":{"local":"90d","archive_after":"1d"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if r := tpl.Settings.RecordingRetention; r.Local.Std() != 90*config.Day || r.ArchiveAfter.Std() != config.Day ||
		r.Archive.Std() != 365*config.Day {
		t.Errorf("settings = %+v", r)
	}
	short := spec(t, `{"provider":"docker","recording_retention":{"local":"1d"}}`)
	if _, err := e.svc.Update(ctx, "u1", tpl.ID, Change{Spec: &short}); !errors.As(err, &ie) || ie.Field() != "recording_retention.local" {
		t.Errorf("publish: %v", err)
	}
	if _, err := e.svc.SyncConfig(ctx); err != nil {
		t.Fatal(err)
	}
	decl, err := e.svc.Get(ctx, ConfigID("decl"))
	if err != nil {
		t.Fatal(err)
	}
	if decl.Usable() || !slices.Equal(decl.Problems, want) {
		t.Errorf("declared = %+v", decl)
	}
	// Raising the floor later lists the database template's problem too.
	e.setConfig(func(c *config.Config) { c.Retention.Recordings.Floor.Local = config.Duration(100 * 24 * time.Hour) })
	if got, _ := e.svc.Get(ctx, tpl.ID); got.Usable() {
		t.Error("a template below a raised floor is usable")
	}
	// An unset value inherits the global one, whatever the floor.
	e.setConfig(func(c *config.Config) {
		c.Retention.Recordings.Local = config.Duration(config.Day)
		c.Retention.Recordings.Floor.Local = config.Duration(90 * config.Day)
	})
	inherit, err := e.svc.Create(ctx, "u1", "inherit", spec(t, `{"provider":"docker"}`))
	if err != nil || inherit.Settings.RecordingRetention.Local.Std() != config.Day {
		t.Errorf("inherited = %+v, %v", inherit.Settings.RecordingRetention, err)
	}
}

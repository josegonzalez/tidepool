package templates

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/config"
)

// wantPauseMaxProblem checks err refuses pause.max for passing
// pause.max_total.
func wantPauseMaxProblem(t *testing.T, err error, want string) {
	t.Helper()
	ie, ok := errors.AsType[*InvalidError](err)
	if !ok || ie.Field() != "pause.max" || !strings.Contains(ie.Error(), want) {
		t.Fatalf("err = %v, want pause.max refused with %q", err, want)
	}
}

func TestPauseMaxWithinTotal(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	ctx := context.Background()
	_, err := e.svc.Create(ctx, "u1", "long", spec(t, `{"provider":"docker","pause":{"max":"2d","max_total":"30h"}}`))
	wantPauseMaxProblem(t, err, "pause.max: must be at most pause.max_total (30h); got 2d")
	// With pausing off the rule doesn't apply.
	if _, err := e.svc.Create(ctx, "u1", "off", spec(t, `{"provider":"docker","pause":{"allowed":false,"max":"2d","max_total":"30h"}}`)); err != nil {
		t.Fatal(err)
	}
	tpl, err := e.svc.Create(ctx, "u1", "go", spec(t, `{"provider":"docker","pause":{"max":"1d","max_total":"1d"}}`))
	if err != nil {
		t.Fatal(err)
	}
	// An inherited pause.max counts too.
	short := spec(t, `{"provider":"docker","pause":{"max_total":"12h"}}`)
	_, err = e.svc.Update(ctx, "u1", tpl.ID, Change{Spec: &short})
	wantPauseMaxProblem(t, err, "pause.max: must be at most pause.max_total (12h); got 1d")

	// A version saved before the rule still loads, is usable, and can be
	// renamed, but not published over with another such version.
	legacy := spec(t, `{"provider":"docker","pause":{"max":"2d","max_total":"30h"}}`)
	if _, err := e.st.DB().Exec(`UPDATE template_versions SET spec = ? WHERE template_id = ?`, string(legacy), tpl.ID); err != nil {
		t.Fatal(err)
	}
	got, err := e.svc.Get(ctx, tpl.ID)
	if err != nil || !got.Usable() || got.Settings.Pause.Max != config.Duration(2*config.Day) {
		t.Fatalf("legacy = %+v, %v", got, err)
	}
	name := "renamed"
	pub, err := e.svc.Update(ctx, "u1", tpl.ID, Change{Name: &name, Spec: &legacy})
	if err != nil || pub.NewVersion || pub.Template.Name != name {
		t.Fatalf("rename = %+v, %v", pub, err)
	}
	longer := spec(t, `{"provider":"docker","pause":{"max":"3d","max_total":"30h"}}`)
	_, err = e.svc.Update(ctx, "u1", tpl.ID, Change{Spec: &longer})
	wantPauseMaxProblem(t, err, "got 3d")
}

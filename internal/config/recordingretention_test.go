package config

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestTemplateRecordingRetention(t *testing.T) {
	t.Parallel()
	c := Default()
	c.finish()
	c.Retention.Recordings.Local = Duration(40 * Day)
	// Each value the template doesn't set is the global one.
	s, err := resolve(t, c, `{"provider":"d","recording_retention":{"archive":"2y"}}`)
	if err != nil {
		t.Fatal(err)
	}
	want := RetentionTimes{ArchiveAfter: Duration(7 * Day), Local: Duration(40 * Day), Archive: Duration(2 * 365 * Day)}
	if s.RecordingRetention != want {
		t.Errorf("recording_retention = %+v; want %+v", s.RecordingRetention, want)
	}
	if got := s.FlatValues()["recording_retention.archive"]; got != "2y" {
		t.Errorf("flat archive = %q", got)
	}
	if c.TemplateBase().RecordingRetention != c.Retention.Recordings.RetentionTimes() {
		t.Error("the base doesn't inherit retention.recordings")
	}
	for spec, msg := range map[string]string{
		`{"provider":"d","recording_retention":{"local":"off"}}`:          "recording_retention.local: must be a duration of at least 1s",
		`{"provider":"d","recording_retention":{"archive_after":"soon"}}`: "recording_retention.archive_after: invalid duration",
		`{"provider":"d","recording_retention":{"bogus":"1d"}}`:           "recording_retention.bogus: is not a template field",
		`{"provider":"d","recording_retention":{"local":"500ms"}}`:        "recording_retention.local: must be a duration of at least 1s",
	} {
		_, err := resolve(t, c, spec)
		if err == nil || !strings.Contains(err.Error(), msg) {
			t.Errorf("%s: %v; want %q", spec, err, msg)
		}
	}
}

func TestTemplateRecordingFloor(t *testing.T) {
	t.Parallel()
	c := Default()
	c.finish()
	// With no floor any value goes.
	if _, err := resolve(t, c, `{"provider":"d","recording_retention":{"local":"1h","archive":"1h"}}`); err != nil {
		t.Fatal(err)
	}
	c.Retention.Recordings.Floor = RecordingFloor{Local: Duration(90 * Day), Archive: Duration(2 * 365 * Day)}
	_, err := resolve(t, c, `{"provider":"d","recording_retention":{"archive_after":"1h","local":"30d","archive":"1y"}}`)
	var ve *ValidationError
	if !errors.As(err, &ve) || len(ve.Problems) != 2 ||
		ve.Problems[0] != "recording_retention.local: must be at least retention.recordings.floor.local (90d); got 30d" ||
		ve.Problems[1] != "recording_retention.archive: must be at least retention.recordings.floor.archive (2y); got 1y" {
		t.Fatalf("below the floor = %v", err)
	}
	// At the floor is enough, and archive_after has none.
	if _, err := resolve(t, c, `{"provider":"d","recording_retention":{"archive_after":"1h","local":"90d","archive":"2y"}}`); err != nil {
		t.Errorf("at the floor: %v", err)
	}
	// Values inherited from retention.recordings aren't refused, even
	// below the floor.
	s, err := resolve(t, c, `{"provider":"d"}`)
	if err != nil || s.RecordingRetention.Local.Std() != 30*Day {
		t.Errorf("inherited = %+v, %v", s.RecordingRetention, err)
	}
	// A value that doesn't parse is reported once, not against the floor.
	_, err = resolve(t, c, `{"provider":"d","recording_retention":{"local":"soon"}}`)
	if !errors.As(err, &ve) || len(ve.Problems) != 1 || !strings.Contains(ve.Problems[0], "invalid duration") {
		t.Errorf("unparsed = %v", err)
	}
	// The floor problem comes with the others.
	_, err = resolve(t, c, `{"provider":"d","arch":"x","recording_retention":{"local":"1d"}}`)
	if !errors.As(err, &ve) || len(ve.Problems) != 2 {
		t.Errorf("with another problem = %v", err)
	}
	if got := c.RecordingFloorProblems("p.", RetentionTimes{Local: Duration(time.Hour)}, func(string) bool { return false }); len(got) != 0 {
		t.Errorf("unset keys checked: %v", got)
	}
}

// A declared template below the floor doesn't stop the configuration
// from loading: it is listed with the problem (§7.16).
func TestDeclaredTemplateBelowFloorLoads(t *testing.T) {
	t.Parallel()
	c := Default()
	c.Retention.Recordings.Floor.Local = Duration(90 * Day)
	spec, err := ParseTemplateSpec([]byte(`{"provider":"docker","recording_retention":{"local":"1d"}}`))
	if err != nil {
		t.Fatal(err)
	}
	c.Templates = Templates{{Name: "short", Spec: spec}}
	ch := &checker{}
	c.validateTemplates(ch)
	if len(ch.problems) != 0 {
		t.Errorf("validateTemplates = %v", ch.problems)
	}
}

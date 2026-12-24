package ui

import (
	"net/http"
	"testing"

	"github.com/josegonzalez/tidepool/internal/config"
)

// The editor's recording retention row inherits the global values,
// names the floor when there is one, and shows a value below it as the
// field's problem (§7.16).
func TestEditorRecordingRetention(t *testing.T) {
	t.Parallel()
	s := newEditorSite(t)
	base := s.svc.Base().FlatValues()
	w := s.send(http.MethodGet, "/admin/templates/new", nil)
	expectPage(t, w, http.StatusOK, `name="f.recording_retention.local" value="30d"`, `name="f.recording_retention.archive_after"`,
		"from the session&#39;s end")
	lacks(t, w, "at least the floor")

	s.mu.Lock()
	s.cfg.Retention.Recordings.Floor = config.RecordingFloor{Local: config.Duration(90 * config.Day), Archive: config.Duration(2 * config.Year)}
	s.mu.Unlock()
	expectPage(t, s.send(http.MethodGet, "/admin/templates/new", nil), http.StatusOK,
		"at least the floor: local copy 90d, archived copy 2y")

	form := editorForm(base)
	form.Set("name", "short")
	form.Set("f.provider", "docker")
	form.Set("f.recording_retention.local", "7d")
	expectPage(t, s.send(http.MethodPost, "/admin/templates", form), http.StatusBadRequest, "fix the fields below",
		`tf tf-set tf-error" data-key="recording_retention.local"`, "must be at least retention.recordings.floor.local (90d); got 7d")

	form.Set("f.recording_retention.local", "90d")
	if w := s.send(http.MethodPost, "/admin/templates", form); w.Code != http.StatusSeeOther {
		t.Fatalf("create = %d %s", w.Code, w.Body)
	}
	list, _ := s.svc.List(t.Context())
	if len(list) != 1 || list[0].Settings.RecordingRetention.Local.Std() != 90*config.Day {
		t.Fatalf("created = %+v", list)
	}

	s.mu.Lock()
	s.cfg.Retention.Recordings.Floor = config.RecordingFloor{Archive: config.Duration(2 * config.Year)}
	s.mu.Unlock()
	w = s.send(http.MethodGet, "/admin/templates/new", nil)
	expectPage(t, w, http.StatusOK, "at least the floor: archived copy 2y")
	lacks(t, w, "local copy 90d")
}

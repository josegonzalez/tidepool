package templatesapi

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/config"
)

// A template's recording retention below the floor answers 400 naming
// the key, and one at the floor is created with the unset values
// inherited (§7.16).
func TestTemplateRecordingRetention(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.mu.Lock()
	h.cfg.Retention.Recordings.Floor.Archive = config.Duration(2 * config.Year)
	h.mu.Unlock()
	resp := h.expect("ada", http.MethodPost, "/api/admin/templates",
		`{"name":"short","spec":{"provider":"docker","recording_retention":{"archive":"1y"}}}`, http.StatusBadRequest)
	var e gen.Error
	resp.JSON(t, &e)
	if e.Error.Code != "bad_request" || (*e.Error.Details)["field"] != "recording_retention.archive" ||
		fmt.Sprint((*e.Error.Details)["problems"]) != "[recording_retention.archive: must be at least retention.recordings.floor.archive (2y); got 1y]" {
		t.Errorf("below the floor = %+v", e.Error)
	}
	var created gen.Template
	h.expect("ada", http.MethodPost, "/api/admin/templates",
		`{"name":"long","spec":{"provider":"docker","recording_retention":{"archive":"3y","local":"1440h"}}}`, http.StatusCreated).
		JSON(t, &created)
	r := created.Settings.RecordingRetention
	if r.ArchiveAfter == nil || *r.ArchiveAfter != "7d" || *r.Local != "60d" || *r.Archive != "3y" ||
		created.Spec.RecordingRetention == nil || created.Spec.RecordingRetention.ArchiveAfter != nil {
		t.Errorf("created = %+v %+v", created.Settings.RecordingRetention, created.Spec.RecordingRetention)
	}
}

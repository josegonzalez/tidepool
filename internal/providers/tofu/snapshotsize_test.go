package tofu

import (
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/providers"
)

// The snapshot folder's optional size_bytes output reaches
// snapshot-create's result (§7.29).
func TestSnapshotSizeOutput(t *testing.T) {
	t.Parallel()
	o, err := parseOutputs([]byte(`{"snapshot_id":{"value":"s-1"},"size_bytes":{"value":2048}}`), false, folderSnapshot)
	if err != nil || o.SnapshotID != "s-1" || o.SnapshotSize != 2048 {
		t.Fatalf("outputs = %+v, %v", o, err)
	}
	resp, err := (&Runner{}).respond(providers.ModeSnapshotCreate, &record{}, o, "")
	if err != nil {
		t.Fatal(err)
	}
	var res providers.SnapshotResult
	if err := resp.Decode(&res); err != nil || res.SizeBytes != 2048 {
		t.Errorf("result = %+v, %v", res, err)
	}
	o, err = parseOutputs([]byte(`{"snapshot_id":{"value":"s-1"},"size_bytes":{"value":null}}`), false, folderSnapshot)
	if err != nil || o.SnapshotSize != 0 {
		t.Errorf("null size = %+v, %v", o, err)
	}
	for _, bad := range []string{`"2G"`, `-1`, `1.5`} {
		_, err := parseOutputs([]byte(`{"snapshot_id":{"value":"s-1"},"size_bytes":{"value":`+bad+`}}`), false, folderSnapshot)
		if err == nil || !strings.Contains(err.Error(), "size_bytes") {
			t.Errorf("size %s: %v", bad, err)
		}
	}
}

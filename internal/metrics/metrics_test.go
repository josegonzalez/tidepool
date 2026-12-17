package metrics

import (
	"runtime"
	"testing"
)

func TestNewRegistry(t *testing.T) {
	t.Parallel()
	families, err := NewRegistry("1.2.3").Gather()
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, f := range families {
		seen[f.GetName()] = true
		if f.GetName() != "tidepool_build_info" {
			continue
		}
		labels := map[string]string{}
		for _, l := range f.GetMetric()[0].GetLabel() {
			labels[l.GetName()] = l.GetValue()
		}
		if labels["version"] != "1.2.3" || labels["goversion"] != runtime.Version() {
			t.Errorf("build_info labels = %v", labels)
		}
		if v := f.GetMetric()[0].GetGauge().GetValue(); v != 1 {
			t.Errorf("build_info = %v, want 1", v)
		}
	}
	for _, name := range []string{"tidepool_build_info", "go_goroutines"} {
		if !seen[name] {
			t.Errorf("registry lacks %s", name)
		}
	}
}

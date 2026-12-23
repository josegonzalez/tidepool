package config

import (
	"fmt"
	"testing"
	"time"
)

func TestSaveProblems(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		pause Pause
		want  string
	}{
		{Pause{Allowed: true, Max: Duration(Day), MaxTotal: Duration(Day)}, "[]"},
		{Pause{Allowed: true, Max: Duration(2 * Day), MaxTotal: Duration(30 * time.Hour)}, "[pause.max: must be at most pause.max_total (30h); got 2d]"},
		{Pause{Max: Duration(2 * Day), MaxTotal: Duration(30 * time.Hour)}, "[]"},
	} {
		s := TemplateSettings{TemplateDefaults: TemplateDefaults{Pause: tc.pause}}
		if got := fmt.Sprint(s.SaveProblems()); got != tc.want {
			t.Errorf("%+v: problems = %s, want %s", tc.pause, got, tc.want)
		}
	}
}

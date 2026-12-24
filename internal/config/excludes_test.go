package config

import (
	"strings"
	"testing"
)

func TestCheckExclude(t *testing.T) {
	t.Parallel()
	for _, p := range []string{"~/.cache", "node_modules", "*.log", "build/", "src/*/tmp", "~/a b"} {
		if err := CheckExclude(p); err != nil {
			t.Errorf("CheckExclude(%q) = %v", p, err)
		}
	}
	for p, want := range map[string]string{
		"":                                   "empty",
		strings.Repeat("a", MaxExcludeLen+1): "longer",
		"a\nb":                               "control",
		"/etc":                               "absolute",
		"!keep":                              "negated",
		"src/**/x":                           "**",
		"~/":                                 "whole home",
		"~":                                  "whole home",
		".":                                  "whole home",
		"a/../b":                             `".."`,
		"a//b":                               "empty",
		"[":                                  "glob",
		"*":                                  "everything",
		"~/*/":                               "everything",
		"*/*":                                "everything",
	} {
		err := CheckExclude(p)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("CheckExclude(%q) = %v, want %q", p, err, want)
		}
	}
	if got := CheckExcludes([]string{"ok", "/bad"}); len(got) != 1 || got[1] == "" {
		t.Errorf("CheckExcludes = %v", got)
	}
}

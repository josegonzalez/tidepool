// Package visibletest checks the patterns that let pages and commands print a
// value as it is, without internal/visible: what such a pattern accepts can't
// hide anything.
package visibletest

import (
	"strings"
	"testing"
)

// hiding is what no value that is printed as it is may have in it.
var hiding = map[string]string{
	"a zero-width space":        "\u200b",
	"a joiner":                  "\u200d",
	"a direction character":     "\u202e",
	"an escape":                 "\x1b",
	"a line break":              "\n",
	"a tab":                     "\t",
	"a no-break space":          "\u00a0",
	"a byte that isn't UTF-8":   "\xff",
	"a run of 20 spaces":        strings.Repeat(" ", 20),
	"a typed escape":            `\u202e`,
	"a letter that looks alike": "\u0430",
}

// Plain fails t unless accepts, the check that a value has to pass, takes the
// good value and refuses it with anything hiding at its start, within it or at
// its end.
func Plain(t *testing.T, what, good string, accepts func(string) bool) {
	t.Helper()
	for _, problem := range problems(good, accepts) {
		t.Errorf("%s %s", what, problem)
	}
}

func problems(good string, accepts func(string) bool) []string {
	var out []string
	if !accepts(good) {
		out = append(out, "can't be "+good)
	}
	for what, h := range hiding {
		for where, at := range map[string]int{"at the start": 0, "within": len(good) / 2, "at the end": len(good)} {
			if accepts(good[:at] + h + good[at:]) {
				out = append(out, "can have "+what+" "+where)
			}
		}
	}
	return out
}

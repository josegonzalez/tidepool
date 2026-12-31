package visibletest

import (
	"slices"
	"strings"
	"testing"
)

func TestPlain(t *testing.T) {
	t.Parallel()
	only := func(chars string) func(string) bool {
		return func(s string) bool { return strings.Trim(s, chars) == "" }
	}
	Plain(t, "abc", "abc", only("abc"))
	if got, want := problems("x", only("abc")), []string{"can't be x"}; !slices.Equal(got, want) {
		t.Errorf("a refused value = %q, want %q", got, want)
	}
	got := problems("abc", only("abc "))
	slices.Sort(got)
	if want := []string{"can have a run of 20 spaces at the end", "can have a run of 20 spaces at the start", "can have a run of 20 spaces within"}; !slices.Equal(got, want) {
		t.Errorf("spaces = %q, want %q", got, want)
	}
}

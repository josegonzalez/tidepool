package directname

import (
	"errors"
	"strings"
	"testing"
)

func TestPrincipal(t *testing.T) {
	t.Parallel()
	if got, err := Principal("h1", "deploy", "abc"); err != nil || got != "tidepool:direct:h1:deploy:abc" {
		t.Errorf("Principal = %q, %v", got, err)
	}
	for _, bad := range [][3]string{{"", "deploy", "abc"}, {"h1", "", "abc"}, {"h1", "deploy", ""}, {"h1:x", "deploy", "abc"}, {"h1", "a b", "abc"},
		{"h1", "../x", "abc"}, {"h1", "a,b", "abc"}, {"h1", "deploy", "a\nb"}, {"h1", "deploy", `a"b`}, {"h1", "*", "abc"}, {"h1", strings.Repeat("a", 65), "abc"}} {
		if got, err := Principal(bad[0], bad[1], bad[2]); !errors.Is(err, ErrInvalid) || got != "" {
			t.Errorf("Principal(%q) = %q, %v", bad, got, err)
		}
	}
}

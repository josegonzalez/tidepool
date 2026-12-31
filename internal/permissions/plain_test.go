package permissions

import (
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/visible/visibletest"
)

// TestPlainValues: the pages and commands print these values as they are, so
// what they accept can't hide anything.
func TestPlainValues(t *testing.T) {
	t.Parallel()
	visibletest.Plain(t, "a template", "go-dev", ValidTemplateName)
	visibletest.Plain(t, "a template or its id", "config:go-dev", templateRE.MatchString)
	visibletest.Plain(t, "a label", "env", ValidLabelKey)
	visibletest.Plain(t, "a label's value", "prod", labelValRE.MatchString)
	visibletest.Plain(t, "a login", "deploy", ValidLogin)
	// Names of groups and permission sets may have spaces, which the pages and
	// commands show with internal/visible, but nothing else.
	if !ValidSetName("ops" + strings.Repeat(" ", 20) + "team") {
		t.Error("a set's name can't have spaces, so it needs no escapes")
	}
	visibletest.Plain(t, "a set's name without its spaces", "ops-team", func(s string) bool {
		return ValidSetName(s) && !strings.Contains(s, " ")
	})
}

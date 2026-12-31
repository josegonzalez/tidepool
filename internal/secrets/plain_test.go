package secrets

import (
	"testing"

	"github.com/josegonzalez/tidepool/internal/visible/visibletest"
)

// TestPlainValues: the pages and commands print these values as they are, so
// what they accept can't hide anything.
func TestPlainValues(t *testing.T) {
	t.Parallel()
	visibletest.Plain(t, "a store", "vault", ValidStoreName)
	visibletest.Plain(t, "a secret ref", "npm", refNameRE.MatchString)
	visibletest.Plain(t, "a variable", "NPM_TOKEN", envNameRE.MatchString)
	visibletest.Plain(t, "a region", "us-east-1", regionRE.MatchString)
	visibletest.Plain(t, "a mount", "kv/team", mountRE.MatchString)
}

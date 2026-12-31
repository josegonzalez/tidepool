package config

import (
	"testing"

	"github.com/josegonzalez/tidepool/internal/visible/visibletest"
)

// TestPlainValues: the pages and commands print these values as they are, so
// what they accept can't hide anything.
func TestPlainValues(t *testing.T) {
	t.Parallel()
	visibletest.Plain(t, "a username", "ada.l@example.com", ValidUsername)
	visibletest.Plain(t, "a provider", "aws-1", ValidProviderName)
	visibletest.Plain(t, "a region", "nyc3", regionRE.MatchString)
	visibletest.Plain(t, "an image or a size", "ghcr.io/a/b:1", providerIdentRE.MatchString)
	visibletest.Plain(t, "a mount path", "/srv/data", mountPathRE.MatchString)
	visibletest.Plain(t, "a variable", "NPM_TOKEN", envNameRE.MatchString)
	visibletest.Plain(t, "an address", "web1.example.com", ValidHost)
	visibletest.Plain(t, "a home credential", "nfs_key", HomeCredentialNameRE.MatchString)
	visibletest.Plain(t, "a snapshot", "abcdefghijklmnopqrstuvwxyz", ValidSnapshotID)
}

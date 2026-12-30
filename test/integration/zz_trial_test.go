//go:build integration

package integration

import "testing"

// TestTrialFailure fails on purpose, to see that the steps after it still
// run. It must not be merged. The next word is mispelled on purpose, too.
func TestTrialFailure(t *testing.T) {
	t.Fatal("trial: the integration tests' failure")
}

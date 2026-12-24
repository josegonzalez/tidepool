package commands

import (
	"testing"

	"github.com/josegonzalez/cli-skeleton/command"
)

func TestHomeSyncRunsTheWorker(t *testing.T) {
	t.Parallel()
	ran := false
	c := &HomeSyncCommand{Meta: *command.NewMeta(t.Context(), "tidepool", "dev"), run: func() int { ran = true; return 3 }}
	if code := c.Run(nil); code != 3 || !ran {
		t.Fatalf("code = %d, ran = %v", code, ran)
	}
	if !c.Hidden() || c.Synopsis() == "" || len(c.Examples()) == 0 || c.AutocompleteArgs() != nil || len(c.Arguments()) != 0 ||
		c.Help() == "" || c.AutocompleteFlags() == nil || c.Name() != "home-sync" {
		t.Error("the command's description is incomplete")
	}
	if code := c.Run([]string{"--nope"}); code == 0 {
		t.Error("a bad flag ran the worker")
	}
	if f := (&TerminateCommand{}).AutocompleteFlags(); !hasKey(f, "--force") {
		t.Error("terminate doesn't complete --force")
	}
}

// hasKey reports whether m has k.
func hasKey[M ~map[string]V, V any](m M, k string) bool {
	_, ok := m[k]
	return ok
}

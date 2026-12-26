package commands

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/josegonzalez/cli-skeleton/command"
)

func TestContainerSocket(t *testing.T) {
	t.Parallel()
	var got string
	var fail error
	c := &ContainerSocketCommand{Meta: *command.NewMeta(t.Context(), "tidepool", "dev"), serve: func(uid, gid int, name string, remove bool) error {
		got = fmt.Sprint(uid, gid, " ", name, remove)
		return fail
	}}
	args := []string{"--as-uid", "1000", "--as-gid", "1001", "--name", "tidepool-agent-0a", "--remove"}
	if code := c.Run(args); code != 0 || got != "1000 1001 tidepool-agent-0atrue" {
		t.Errorf("run = %d, made %q", code, got)
	}
	fail = errors.New("no")
	if code := c.Run(args); code == 0 {
		t.Error("a failed helper worked")
	}
	// Without the test's it is the agent's, which refuses what the agent
	// doesn't ask for.
	c = &ContainerSocketCommand{Meta: *command.NewMeta(t.Context(), "tidepool", "dev")}
	if code := c.Run(nil); code == 0 {
		t.Error("no ids worked")
	}
	_ = c.AutocompleteArgs()
	if c.Synopsis() == "" || !strings.Contains(c.Help(), "--as-uid") || c.AutocompleteFlags()["--as-gid"] == nil || !c.Hidden() ||
		len(c.Examples()) == 0 || c.Arguments() != nil {
		t.Error("the command's text is incomplete")
	}
}

package commands

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/josegonzalez/cli-skeleton/command"
)

func TestGuestKill(t *testing.T) {
	t.Parallel()
	var got []string
	var fail error
	run := func(args ...string) int {
		c := &GuestKillCommand{Meta: *command.NewMeta(t.Context(), "tidepool", "dev"), kill: func(uids []int, gid, as int) error {
			got = append(got, fmt.Sprint(uids, gid, as))
			return fail
		}}
		return c.Run(args)
	}
	for uids, want := range map[string]string{"10001": "[10001] 10002 64900", "10001,200005": "[10001 200005] 10002 64900"} {
		got = nil
		if code := run("--uid", uids, "--gid", "10002", "--as", "64900"); code != 0 || !slices.Equal(got, []string{want}) {
			t.Errorf("run = %d, killed %v", code, got)
		}
	}
	fail = errors.New("no")
	if code := run("--uid", "10001", "--gid", "10002"); code == 0 {
		t.Error("a failed kill worked")
	}
	// Without the test's kill it is the agent's, which refuses root's
	// ids and no ids before it does anything.
	c := &GuestKillCommand{Meta: *command.NewMeta(t.Context(), "tidepool", "dev")}
	if code := c.Run(nil); code == 0 {
		t.Error("no ids worked")
	}
	_ = c.AutocompleteArgs()
	if c.Synopsis() == "" || !strings.Contains(c.Help(), "--uid") || c.AutocompleteFlags()["--gid"] == nil || c.AutocompleteFlags()["--as"] == nil || !c.Hidden() ||
		len(c.Examples()) == 0 || c.Arguments() != nil {
		t.Error("the command's text is incomplete")
	}
}

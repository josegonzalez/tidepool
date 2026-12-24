package commands

import (
	"fmt"
	"net/http"
	"net/url"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// HomeSnapshotCommand takes a snapshot of a sync home (PRD §7.29,
// §7.9.5): the caller's own, or, for an admin, another user's.
type HomeSnapshotCommand struct {
	apiCommand
	user string
}

// Name returns the command's name.
func (c *HomeSnapshotCommand) Name() string { return "home snapshot" }

// Synopsis returns a one-line description of the command.
func (c *HomeSnapshotCommand) Synopsis() string { return "Take a snapshot of your sync home" }

// Help returns the command's help text.
func (c *HomeSnapshotCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *HomeSnapshotCommand) Examples() []command.Example {
	return []command.Example{
		{Description: "Take a snapshot of your sync home", Command: fmt.Sprintf("%s %s", c.AppName(), c.Name())},
		{Description: "Take a snapshot of another user's sync home, as an admin",
			Command: fmt.Sprintf("%s %s --user grace", c.AppName(), c.Name())},
	}
}

// Arguments returns the command's positional arguments: none.
func (c *HomeSnapshotCommand) Arguments() []command.Argument { return []command.Argument{} }

// FlagSet returns the command's flags.
func (c *HomeSnapshotCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), false)
	f.StringVar(&c.user, "user", "", "the user, by username or id, whose sync home to snapshot (admins)")
	return f
}

// Run runs the command.
func (c *HomeSnapshotCommand) Run(args []string) int {
	return command.Execute(c, args, func(map[string]command.Argument) error {
		path := "/api/me/home/snapshots"
		if c.user != "" {
			id, err := c.resolveUser(c.user)
			if err != nil {
				return err
			}
			path = "/api/users/" + url.PathEscape(id) + "/home/snapshots"
		}
		var n gen.Snapshot
		if err := c.call(http.MethodPost, path, nil, &n); err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(n)
		}
		c.Success(fmt.Sprintf("Taking snapshot %s of the sync home of %s; `tidepool snapshots list` shows when it is available",
			n.Id, n.Owner))
		return nil
	})
}

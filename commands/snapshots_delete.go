package commands

import (
	"fmt"
	"net/http"
	"net/url"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// SnapshotsDeleteCommand deletes a snapshot (PRD §7.29).
type SnapshotsDeleteCommand struct {
	apiCommand
}

// Name returns the command's name.
func (c *SnapshotsDeleteCommand) Name() string { return "snapshots delete" }

// Synopsis returns a one-line description of the command.
func (c *SnapshotsDeleteCommand) Synopsis() string { return "Delete a volume snapshot" }

// Help returns the command's help text.
func (c *SnapshotsDeleteCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *SnapshotsDeleteCommand) Examples() []command.Example {
	return []command.Example{
		{Description: "Delete a snapshot", Command: fmt.Sprintf("%s %s bt56jgqe2pth7oeotup2g2u7bt", c.AppName(), c.Name())},
		{Description: "Delete it without asking", Command: fmt.Sprintf("%s %s bt56jgqe2pth7oeotup2g2u7bt --force", c.AppName(), c.Name())},
	}
}

// Arguments returns the command's positional arguments.
func (c *SnapshotsDeleteCommand) Arguments() []command.Argument {
	return []command.Argument{snapshotArgument}
}

// FlagSet returns the command's flags.
func (c *SnapshotsDeleteCommand) FlagSet() *flag.FlagSet {
	return c.flagSet(c.Name(), false, command.FlagSetForce)
}

// Run runs the command.
func (c *SnapshotsDeleteCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		id := arguments["snapshot"].StringValue()
		yes, err := c.Confirm(fmt.Sprintf("Delete snapshot %s?", id))
		if err != nil {
			return err
		}
		if !yes {
			return command.NewUserError("nothing was deleted", "")
		}
		var n gen.Snapshot
		if err := c.call(http.MethodDelete, "/api/snapshots/"+url.PathEscape(id), nil, &n); err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(n)
		}
		c.Success(fmt.Sprintf("Deleting snapshot %s (%s, %s)", n.Id, n.Kind, n.Size))
		return nil
	})
}

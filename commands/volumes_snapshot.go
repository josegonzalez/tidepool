package commands

import (
	"fmt"
	"net/http"
	"net/url"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// VolumesSnapshotCommand takes a snapshot of a volume (PRD §7.29).
type VolumesSnapshotCommand struct {
	apiCommand
}

// Name returns the command's name.
func (c *VolumesSnapshotCommand) Name() string { return "volumes snapshot" }

// Synopsis returns a one-line description of the command.
func (c *VolumesSnapshotCommand) Synopsis() string { return "Take a snapshot of a home or data volume" }

// Help returns the command's help text.
func (c *VolumesSnapshotCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *VolumesSnapshotCommand) Examples() []command.Example {
	return []command.Example{{Description: "Take a snapshot of the data volume of brave-otter",
		Command: fmt.Sprintf("%s %s brave-otter", c.AppName(), c.Name())}}
}

// Arguments returns the command's positional arguments.
func (c *VolumesSnapshotCommand) Arguments() []command.Argument {
	return []command.Argument{volumeArgument}
}

// FlagSet returns the command's flags.
func (c *VolumesSnapshotCommand) FlagSet() *flag.FlagSet { return c.flagSet(c.Name(), false) }

// Run runs the command.
func (c *VolumesSnapshotCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		id, err := c.findVolume(arguments["volume"].StringValue())
		if err != nil {
			return err
		}
		var n gen.Snapshot
		if err := c.call(http.MethodPost, "/api/volumes/"+url.PathEscape(id)+"/snapshots", nil, &n); err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(n)
		}
		c.Success(fmt.Sprintf("Taking snapshot %s of volume %s; `tidepool snapshots list` shows when it is available", n.Id, id))
		return nil
	})
}

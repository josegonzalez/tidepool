package commands

import (
	"fmt"
	"net/http"
	"net/url"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// SnapshotsRestoreCommand restores a snapshot into a new volume (PRD
// §7.29).
type SnapshotsRestoreCommand struct {
	apiCommand
	name string
	home bool
	size string
}

// Name returns the command's name.
func (c *SnapshotsRestoreCommand) Name() string { return "snapshots restore" }

// Synopsis returns a one-line description of the command.
func (c *SnapshotsRestoreCommand) Synopsis() string { return "Restore a snapshot into a new volume" }

// Help returns the command's help text.
func (c *SnapshotsRestoreCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *SnapshotsRestoreCommand) Examples() []command.Example {
	return []command.Example{
		{Description: "Restore a snapshot into a data volume that the next server named copy-otter gets",
			Command: fmt.Sprintf("%s %s bt56jgqe2pth7oeotup2g2u7bt --name copy-otter", c.AppName(), c.Name())},
		{Description: "Restore a snapshot as your home, after deleting the old one",
			Command: fmt.Sprintf("%s %s bt56jgqe2pth7oeotup2g2u7bt --home", c.AppName(), c.Name())},
	}
}

// Arguments returns the command's positional arguments.
func (c *SnapshotsRestoreCommand) Arguments() []command.Argument {
	return []command.Argument{snapshotArgument}
}

// FlagSet returns the command's flags.
func (c *SnapshotsRestoreCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), false)
	f.StringVar(&c.name, "name", "", "the server name the new data volume belongs to")
	f.BoolVar(&c.home, "home", false, "make the new volume your home in the snapshot's provider and region")
	f.StringVar(&c.size, "size", "", "the new volume's size, such as 100G; the snapshot's volume's when left out")
	return f
}

// Run runs the command.
func (c *SnapshotsRestoreCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		if c.home == (c.name != "") {
			return command.NewUserError("pass either --name for a data volume or --home", "")
		}
		body := gen.SnapshotRestore{}
		if c.home {
			k := gen.SnapshotRestoreKindHome
			body.Kind = &k
		} else {
			body.Name = &c.name
		}
		if c.size != "" {
			body.Size = &c.size
		}
		var v gen.Volume
		if err := c.call(http.MethodPost, "/api/snapshots/"+url.PathEscape(arguments["snapshot"].StringValue())+"/restore", body, &v); err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(v)
		}
		c.Success(fmt.Sprintf("Restoring into volume %s (%s, %s)", v.Id, v.Kind, v.Size))
		return nil
	})
}

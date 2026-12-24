package commands

import (
	"fmt"
	"net/http"
	"net/url"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// snapshotArgument names a snapshot by its id.
var snapshotArgument = command.Argument{Name: "snapshot", Description: "the snapshot's id, as tidepool snapshots list shows it",
	Optional: false, Type: command.ArgumentString}

// SnapshotsListCommand lists the user's snapshots (PRD §7.29).
type SnapshotsListCommand struct {
	apiCommand
	volume string
}

// Name returns the command's name.
func (c *SnapshotsListCommand) Name() string { return "snapshots list" }

// Synopsis returns a one-line description of the command.
func (c *SnapshotsListCommand) Synopsis() string { return "List your volume snapshots" }

// Help returns the command's help text.
func (c *SnapshotsListCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *SnapshotsListCommand) Examples() []command.Example {
	return []command.Example{
		{Description: "List your snapshots", Command: fmt.Sprintf("%s %s", c.AppName(), c.Name())},
		{Description: "List the snapshots of the data volume of brave-otter", Command: fmt.Sprintf("%s %s --volume brave-otter", c.AppName(), c.Name())},
	}
}

// Arguments returns the command's positional arguments: none.
func (c *SnapshotsListCommand) Arguments() []command.Argument { return []command.Argument{} }

// FlagSet returns the command's flags.
func (c *SnapshotsListCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), true)
	f.StringVar(&c.volume, "volume", "", "only the snapshots of this volume: its id, or the server name of a data volume")
	return f
}

// Run runs the command.
func (c *SnapshotsListCommand) Run(args []string) int {
	return command.Execute(c, args, func(map[string]command.Argument) error {
		path := "/api/snapshots"
		if c.volume != "" {
			id, err := c.findVolume(c.volume)
			if err != nil {
				return err
			}
			path = "/api/volumes/" + url.PathEscape(id) + "/snapshots"
		}
		var list gen.SnapshotList
		if err := c.call(http.MethodGet, path, nil, &list); err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(list)
		}
		rows := make([][]string, 0, len(list.Items))
		for _, n := range list.Items {
			by := "schedule"
			if !n.Scheduled {
				by = orDash(stringValue(n.CreatedByName))
			}
			rows = append(rows, []string{n.Id, string(n.Kind), orDash(stringValue(n.VmName)), n.ProviderId, n.Region, n.Size,
				string(n.State), by, n.CreatedAt.UTC().Format("2006-01-02 15:04")})
		}
		return c.OutputTable([]string{"Id", "Kind", "Server name", "Provider", "Region", "Size", "State", "Taken by", "Taken"}, rows)
	})
}

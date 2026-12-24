package commands

import (
	"fmt"
	"net/http"
	"net/url"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// VolumesListCommand lists the user's home and data volumes (PRD §7.9).
type VolumesListCommand struct {
	apiCommand
}

// Name returns the command's name.
func (c *VolumesListCommand) Name() string { return "volumes list" }

// Synopsis returns a one-line description of the command.
func (c *VolumesListCommand) Synopsis() string { return "List your home and data volumes" }

// Help returns the command's help text.
func (c *VolumesListCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *VolumesListCommand) Examples() []command.Example {
	return []command.Example{{Description: "List your volumes", Command: fmt.Sprintf("%s %s", c.AppName(), c.Name())}}
}

// Arguments returns the command's positional arguments: none.
func (c *VolumesListCommand) Arguments() []command.Argument { return []command.Argument{} }

// FlagSet returns the command's flags.
func (c *VolumesListCommand) FlagSet() *flag.FlagSet { return c.flagSet(c.Name(), true) }

// Run runs the command.
func (c *VolumesListCommand) Run(args []string) int {
	return command.Execute(c, args, func(map[string]command.Argument) error {
		var list gen.VolumeList
		if err := c.call(http.MethodGet, "/api/volumes", nil, &list); err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(list)
		}
		rows := make([][]string, 0, len(list.Items))
		for _, v := range list.Items {
			cost := "-"
			if v.CostMonthlyCents != nil {
				cost = centsText(*v.CostMonthlyCents) + "/mo"
			}
			expires := "-"
			if v.DeleteAfter != nil {
				expires = v.DeleteAfter.UTC().Format("2006-01-02 15:04")
			}
			rows = append(rows, []string{v.Id, string(v.Kind), orDash(stringValue(v.VmName)), v.ProviderId, v.Region, v.Size,
				string(v.State), orDash(stringValue(v.AttachedVmName)), cost, expires})
		}
		return c.OutputTable([]string{"Id", "Kind", "Server name", "Provider", "Region", "Size", "State", "Attached to", "Cost",
			"Deleted after"}, rows)
	})
}

// volumeArgument names a volume: its id, or the server name its data
// volume keeps.
var volumeArgument = command.Argument{Name: "volume", Description: "the volume's id, or the server name of a data volume",
	Optional: false, Type: command.ArgumentString}

// findVolume returns the id of the user's volume ref names: a volume id,
// or the server name of a data volume, in any provider and region when
// only one has it.
func (c *apiCommand) findVolume(ref string) (string, error) {
	var list gen.VolumeList
	if err := c.call(http.MethodGet, "/api/volumes", nil, &list); err != nil {
		return "", err
	}
	var found []string
	for _, v := range list.Items {
		if v.Id == ref {
			return v.Id, nil
		}
		// A lost or deleting volume keeps its name but is never used
		// again.
		if v.Kind == gen.VolumeKindData && v.VmName != nil && *v.VmName == ref && v.State != gen.VolumeStateLost &&
			v.State != gen.VolumeStateDeleting {
			found = append(found, v.Id)
		}
	}
	switch len(found) {
	case 0:
		return "", command.NewUserError(fmt.Sprintf("you have no volume %q", ref), "List your volumes with `tidepool volumes list`.")
	case 1:
		return found[0], nil
	}
	return "", command.NewUserError(fmt.Sprintf("several of your data volumes keep the server name %q", ref),
		"Name the volume by its id; `tidepool volumes list` shows them.")
}

// volumeChange sends a change to the volume ref names and prints the
// volume it answers.
func (c *apiCommand) volumeChange(ref, method, suffix string, body any, verb string) error {
	id, err := c.findVolume(ref)
	if err != nil {
		return err
	}
	var v gen.Volume
	if err := c.call(method, "/api/volumes/"+url.PathEscape(id)+suffix, body, &v); err != nil {
		return err
	}
	if c.IsJSON() {
		return c.OutputJSON(v)
	}
	c.Success(fmt.Sprintf("%s volume %s (%s, %s), %s", verb, v.Id, v.Kind, v.Size, v.State))
	return nil
}

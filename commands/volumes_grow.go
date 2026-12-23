package commands

import (
	"fmt"
	"net/http"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// VolumesGrowCommand grows a data volume (PRD §7.9.4).
type VolumesGrowCommand struct {
	apiCommand
}

// Name returns the command's name.
func (c *VolumesGrowCommand) Name() string { return "volumes grow" }

// Synopsis returns a one-line description of the command.
func (c *VolumesGrowCommand) Synopsis() string { return "Grow a data volume" }

// Help returns the command's help text.
func (c *VolumesGrowCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *VolumesGrowCommand) Examples() []command.Example {
	return []command.Example{{Description: "Grow the data volume of brave-otter to 100G",
		Command: fmt.Sprintf("%s %s brave-otter 100G", c.AppName(), c.Name())}}
}

// Arguments returns the command's positional arguments.
func (c *VolumesGrowCommand) Arguments() []command.Argument {
	return []command.Argument{volumeArgument,
		{Name: "size", Description: "the new size, larger than the volume's, such as 100G", Optional: false, Type: command.ArgumentString}}
}

// FlagSet returns the command's flags.
func (c *VolumesGrowCommand) FlagSet() *flag.FlagSet { return c.flagSet(c.Name(), false) }

// Run runs the command.
func (c *VolumesGrowCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		return c.volumeChange(arguments["volume"].StringValue(), http.MethodPatch, "",
			gen.VolumeGrow{Size: arguments["size"].StringValue()}, "Grew")
	})
}

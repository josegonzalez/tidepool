package commands

import (
	"fmt"
	"net/http"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// VolumesAttachCommand attaches a data volume to another of the user's
// stopped servers (PRD §7.9.4).
type VolumesAttachCommand struct {
	apiCommand
}

// Name returns the command's name.
func (c *VolumesAttachCommand) Name() string { return "volumes attach" }

// Synopsis returns a one-line description of the command.
func (c *VolumesAttachCommand) Synopsis() string {
	return "Attach a data volume to a stopped server in its provider and region"
}

// Help returns the command's help text.
func (c *VolumesAttachCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *VolumesAttachCommand) Examples() []command.Example {
	return []command.Example{{Description: "Attach the data volume of old-otter to brave-otter",
		Command: fmt.Sprintf("%s %s old-otter brave-otter", c.AppName(), c.Name())}}
}

// Arguments returns the command's positional arguments.
func (c *VolumesAttachCommand) Arguments() []command.Argument {
	return []command.Argument{volumeArgument, serverArgument}
}

// FlagSet returns the command's flags.
func (c *VolumesAttachCommand) FlagSet() *flag.FlagSet { return c.flagSet(c.Name(), false) }

// Run runs the command.
func (c *VolumesAttachCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		return c.volumeChange(arguments["volume"].StringValue(), http.MethodPost, "/attach",
			gen.VolumeAttach{Vm: arguments["server"].StringValue()}, "Attached")
	})
}

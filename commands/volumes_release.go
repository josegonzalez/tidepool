package commands

import (
	"fmt"
	"net/http"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"
)

// VolumesReleaseCommand releases (detaches) a data volume from its stopped server,
// keeping it (PRD §7.9.4).
type VolumesReleaseCommand struct {
	apiCommand
}

// Name returns the command's name.
func (c *VolumesReleaseCommand) Name() string { return "volumes release" }

// Synopsis returns a one-line description of the command.
func (c *VolumesReleaseCommand) Synopsis() string {
	return "Release a data volume: detach it from its stopped server, keeping it"
}

// Help returns the command's help text.
func (c *VolumesReleaseCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *VolumesReleaseCommand) Examples() []command.Example {
	return []command.Example{{Description: "Detach the data volume of brave-otter",
		Command: fmt.Sprintf("%s %s brave-otter", c.AppName(), c.Name())}}
}

// Arguments returns the command's positional arguments.
func (c *VolumesReleaseCommand) Arguments() []command.Argument {
	return []command.Argument{volumeArgument}
}

// FlagSet returns the command's flags.
func (c *VolumesReleaseCommand) FlagSet() *flag.FlagSet { return c.flagSet(c.Name(), false) }

// Run runs the command.
func (c *VolumesReleaseCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		return c.volumeChange(arguments["volume"].StringValue(), http.MethodPost, "/detach", nil, "Detached")
	})
}

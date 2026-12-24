package commands

import (
	"fmt"
	"net/http"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"
)

// VolumesDestroyCommand deletes a volume that isn't attached (PRD §7.29).
type VolumesDestroyCommand struct {
	apiCommand
}

// Name returns the command's name.
func (c *VolumesDestroyCommand) Name() string { return "volumes destroy" }

// Synopsis returns a one-line description of the command.
func (c *VolumesDestroyCommand) Synopsis() string {
	return "Delete a volume that isn't attached, and everything on it"
}

// Help returns the command's help text.
func (c *VolumesDestroyCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *VolumesDestroyCommand) Examples() []command.Example {
	return []command.Example{
		{Description: "Delete the data volume of brave-otter, typing its name to confirm",
			Command: fmt.Sprintf("%s %s brave-otter", c.AppName(), c.Name())},
		{Description: "Delete it without a prompt", Command: fmt.Sprintf("%s %s brave-otter --confirm=brave-otter", c.AppName(), c.Name())},
	}
}

// Arguments returns the command's positional arguments.
func (c *VolumesDestroyCommand) Arguments() []command.Argument {
	return []command.Argument{volumeArgument}
}

// FlagSet returns the command's flags.
func (c *VolumesDestroyCommand) FlagSet() *flag.FlagSet {
	return c.flagSet(c.Name(), false, command.FlagSetConfirm)
}

// Run runs the command.
func (c *VolumesDestroyCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		ref := arguments["volume"].StringValue()
		if _, err := c.findVolume(ref); err != nil {
			return err
		}
		if err := c.ConfirmName(ref); err != nil {
			return err
		}
		return c.volumeChange(ref, http.MethodDelete, "", nil, "Deleting")
	})
}

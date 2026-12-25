package commands

import (
	"fmt"
	"net/http"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"
)

// HostProfilesDeleteCommand deletes a host profile.
type HostProfilesDeleteCommand struct {
	apiCommand
}

// Name returns the command's name.
func (c *HostProfilesDeleteCommand) Name() string { return "host-profiles delete" }

// Synopsis returns a one-line description of the command.
func (c *HostProfilesDeleteCommand) Synopsis() string {
	return "Delete a host profile and its versions (admins)"
}

// Help returns the command's help text.
func (c *HostProfilesDeleteCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *HostProfilesDeleteCommand) Examples() []command.Example {
	return []command.Example{{Description: "Delete the web profile, which no host uses", Command: fmt.Sprintf("%s %s web", c.AppName(), c.Name())}}
}

// Arguments returns the command's positional arguments.
func (c *HostProfilesDeleteCommand) Arguments() []command.Argument {
	return []command.Argument{hostProfileArgument}
}

// FlagSet returns the command's flags.
func (c *HostProfilesDeleteCommand) FlagSet() *flag.FlagSet { return c.flagSet(c.Name(), false) }

// Run runs the command.
func (c *HostProfilesDeleteCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		arg := arguments["profile"].StringValue()
		if err := c.call(http.MethodDelete, hostProfilePath(arg), nil, nil); err != nil {
			return err
		}
		c.Success("Deleted host profile " + arg)
		return nil
	})
}

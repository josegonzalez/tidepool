package commands

import (
	"fmt"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"
)

// GroupsRemoveMemberCommand removes a user from a group.
type GroupsRemoveMemberCommand struct {
	apiCommand
}

// Name returns the command's name.
func (c *GroupsRemoveMemberCommand) Name() string { return "groups remove-member" }

// Synopsis returns a one-line description of the command.
func (c *GroupsRemoveMemberCommand) Synopsis() string { return "Remove a user from a group (admins)" }

// Help returns the command's help text.
func (c *GroupsRemoveMemberCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *GroupsRemoveMemberCommand) Examples() []command.Example {
	return []command.Example{{Description: "Remove vera from the platform group", Command: fmt.Sprintf("%s %s platform vera", c.AppName(), c.Name())}}
}

// Arguments returns the command's positional arguments.
func (c *GroupsRemoveMemberCommand) Arguments() []command.Argument {
	return []command.Argument{groupArgument, userArgument}
}

// FlagSet returns the command's flags.
func (c *GroupsRemoveMemberCommand) FlagSet() *flag.FlagSet { return c.flagSet(c.Name(), false) }

// Run runs the command.
func (c *GroupsRemoveMemberCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		return c.setMember(arguments, false)
	})
}

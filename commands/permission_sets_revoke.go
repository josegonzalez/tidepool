package commands

import (
	"fmt"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"
)

// PermissionSetsRevokeCommand takes a permission set away from a user
// or a group.
type PermissionSetsRevokeCommand struct {
	apiCommand
	subject assignSubject
}

// Name returns the command's name.
func (c *PermissionSetsRevokeCommand) Name() string { return "permission-sets revoke" }

// Synopsis returns a one-line description of the command.
func (c *PermissionSetsRevokeCommand) Synopsis() string {
	return "Take a permission set away from a user or group (admins)"
}

// Help returns the command's help text.
func (c *PermissionSetsRevokeCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *PermissionSetsRevokeCommand) Examples() []command.Example {
	return []command.Example{{Description: "Take the user set away from vera", Command: fmt.Sprintf("%s %s user --user vera", c.AppName(), c.Name())}}
}

// Arguments returns the command's positional arguments.
func (c *PermissionSetsRevokeCommand) Arguments() []command.Argument {
	return []command.Argument{setArgument}
}

// FlagSet returns the command's flags.
func (c *PermissionSetsRevokeCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), false)
	c.subject.addFlags(f)
	return f
}

// Run runs the command.
func (c *PermissionSetsRevokeCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		return c.assign(arguments["set"].StringValue(), c.subject, false)
	})
}

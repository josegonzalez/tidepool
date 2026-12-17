package commands

import (
	"encoding/json"
	"fmt"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"
)

// PermissionSetsShowCommand shows a permission set.
type PermissionSetsShowCommand struct {
	apiCommand
}

// Name returns the command's name.
func (c *PermissionSetsShowCommand) Name() string { return "permission-sets show" }

// Synopsis returns a one-line description of the command.
func (c *PermissionSetsShowCommand) Synopsis() string { return "Show a permission set (admins)" }

// Help returns the command's help text.
func (c *PermissionSetsShowCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *PermissionSetsShowCommand) Examples() []command.Example {
	return []command.Example{{Description: "Show the viewer set", Command: fmt.Sprintf("%s %s viewer", c.AppName(), c.Name())}}
}

// Arguments returns the command's positional arguments.
func (c *PermissionSetsShowCommand) Arguments() []command.Argument {
	return []command.Argument{setArgument}
}

// FlagSet returns the command's flags.
func (c *PermissionSetsShowCommand) FlagSet() *flag.FlagSet { return c.flagSet(c.Name(), false) }

// Run runs the command.
func (c *PermissionSetsShowCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		s, err := c.resolveSet(arguments["set"].StringValue())
		if err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(s)
		}
		perms, err := json.MarshalIndent(s.Permissions, "", "  ")
		if err != nil {
			return command.Internal(err)
		}
		c.Ui.Output(fmt.Sprintf("ID:           %s\nName:         %s\nDescription:  %s\nSource:       %s\nRead only:    %t\nPermissions:\n%s",
			s.Id, s.Name, stringValue(s.Description), s.Source, s.ReadOnly, perms))
		return nil
	})
}

// setArgument is a permission set named by its name or id.
var setArgument = command.Argument{Name: "set", Description: "the permission set's name or id", Type: command.ArgumentString}

package commands

import (
	"fmt"
	"net/http"
	"net/url"

	"github.com/josegonzalez/cli-skeleton/command"
	"github.com/josegonzalez/tidepool/internal/visible"
	flag "github.com/spf13/pflag"
)

// PermissionSetsDeleteCommand deletes a permission set.
type PermissionSetsDeleteCommand struct {
	apiCommand
}

// Name returns the command's name.
func (c *PermissionSetsDeleteCommand) Name() string { return "permission-sets delete" }

// Synopsis returns a one-line description of the command.
func (c *PermissionSetsDeleteCommand) Synopsis() string {
	return "Delete a permission set and its assignments (admins)"
}

// Help returns the command's help text.
func (c *PermissionSetsDeleteCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *PermissionSetsDeleteCommand) Examples() []command.Example {
	return []command.Example{{Description: "Delete a set", Command: fmt.Sprintf("%s %s go-devs", c.AppName(), c.Name())}}
}

// Arguments returns the command's positional arguments.
func (c *PermissionSetsDeleteCommand) Arguments() []command.Argument {
	return []command.Argument{setArgument}
}

// FlagSet returns the command's flags.
func (c *PermissionSetsDeleteCommand) FlagSet() *flag.FlagSet { return c.flagSet(c.Name(), false) }

// Run runs the command.
func (c *PermissionSetsDeleteCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		s, err := c.resolveSet(arguments["set"].StringValue())
		if err != nil {
			return err
		}
		if err := c.call(http.MethodDelete, "/api/admin/permission-sets/"+url.PathEscape(s.Id), nil, nil); err != nil {
			return err
		}
		c.Success("Deleted permission set " + visible.Line(s.Name))
		return nil
	})
}

package commands

import (
	"fmt"
	"net/http"
	"net/url"

	"github.com/josegonzalez/cli-skeleton/command"
	"github.com/josegonzalez/tidepool/internal/visible"
	flag "github.com/spf13/pflag"
)

// GroupsDeleteCommand deletes a group.
type GroupsDeleteCommand struct {
	apiCommand
}

// Name returns the command's name.
func (c *GroupsDeleteCommand) Name() string { return "groups delete" }

// Synopsis returns a one-line description of the command.
func (c *GroupsDeleteCommand) Synopsis() string { return "Delete a group (admins)" }

// Help returns the command's help text.
func (c *GroupsDeleteCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *GroupsDeleteCommand) Examples() []command.Example {
	return []command.Example{{Description: "Delete a group", Command: fmt.Sprintf("%s %s platform", c.AppName(), c.Name())}}
}

// Arguments returns the command's positional arguments.
func (c *GroupsDeleteCommand) Arguments() []command.Argument {
	return []command.Argument{groupArgument}
}

// FlagSet returns the command's flags.
func (c *GroupsDeleteCommand) FlagSet() *flag.FlagSet { return c.flagSet(c.Name(), false) }

// Run runs the command.
func (c *GroupsDeleteCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		arg := arguments["group"].StringValue()
		id, err := c.resolveGroup(arg)
		if err != nil {
			return err
		}
		if err := c.call(http.MethodDelete, "/api/admin/groups/"+url.PathEscape(id), nil, nil); err != nil {
			return err
		}
		c.Success("Deleted group " + visible.Line(arg))
		return nil
	})
}

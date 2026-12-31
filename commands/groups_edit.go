package commands

import (
	"fmt"
	"net/http"
	"net/url"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/visible"
)

// GroupsEditCommand renames a group or changes its description.
type GroupsEditCommand struct {
	apiCommand
	name        string
	description string
	flags       *flag.FlagSet
}

// Name returns the command's name.
func (c *GroupsEditCommand) Name() string { return "groups edit" }

// Synopsis returns a one-line description of the command.
func (c *GroupsEditCommand) Synopsis() string {
	return "Rename a group or change its description (admins)"
}

// Help returns the command's help text.
func (c *GroupsEditCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *GroupsEditCommand) Examples() []command.Example {
	return []command.Example{{Description: "Rename a group", Command: fmt.Sprintf("%s %s platform --name infra", c.AppName(), c.Name())}}
}

// Arguments returns the command's positional arguments.
func (c *GroupsEditCommand) Arguments() []command.Argument {
	return []command.Argument{groupArgument}
}

// FlagSet returns the command's flags.
func (c *GroupsEditCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), false)
	f.StringVar(&c.name, "name", "", "the group's new name")
	f.StringVar(&c.description, "description", "", "what the group is for")
	c.flags = f
	return f
}

// Run runs the command.
func (c *GroupsEditCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		in := gen.GroupUpdate{Name: optional(c.flags, "name", c.name), Description: optional(c.flags, "description", c.description)}
		if in.Name == nil && in.Description == nil {
			return command.NewUsageError("pass --name or --description")
		}
		return c.updateGroup(arguments["group"].StringValue(), in, "Updated")
	})
}

// updateGroup applies in to the group named by arg.
func (c *apiCommand) updateGroup(arg string, in gen.GroupUpdate, verb string) error {
	id, err := c.resolveGroup(arg)
	if err != nil {
		return err
	}
	var g gen.Group
	if err := c.call(http.MethodPatch, "/api/admin/groups/"+url.PathEscape(id), in, &g); err != nil {
		return err
	}
	if c.IsJSON() {
		return c.OutputJSON(g)
	}
	c.Success(fmt.Sprintf("%s group %s", verb, visible.Line(g.Name)))
	return nil
}

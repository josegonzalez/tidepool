package commands

import (
	"fmt"
	"net/http"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/visible"
)

// GroupsCreateCommand creates a group.
type GroupsCreateCommand struct {
	apiCommand
	description string
	proxyGroup  string
	flags       *flag.FlagSet
}

// Name returns the command's name.
func (c *GroupsCreateCommand) Name() string { return "groups create" }

// Synopsis returns a one-line description of the command.
func (c *GroupsCreateCommand) Synopsis() string { return "Create a group (admins)" }

// Help returns the command's help text.
func (c *GroupsCreateCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *GroupsCreateCommand) Examples() []command.Example {
	app := c.AppName()
	return []command.Example{
		{Description: "Create a local group", Command: fmt.Sprintf("%s %s platform --description \"Platform team\"", app, c.Name())},
		{Description: "Create a group linked to a proxy group", Command: fmt.Sprintf("%s %s platform --proxy-group cn=platform", app, c.Name())},
	}
}

// Arguments returns the command's positional arguments.
func (c *GroupsCreateCommand) Arguments() []command.Argument {
	return []command.Argument{{Name: "name", Description: "the group's name", Type: command.ArgumentString}}
}

// FlagSet returns the command's flags.
func (c *GroupsCreateCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), false)
	f.StringVar(&c.description, "description", "", "what the group is for")
	f.StringVar(&c.proxyGroup, "proxy-group", "", "the auth proxy group whose members join it")
	c.flags = f
	return f
}

// Run runs the command.
func (c *GroupsCreateCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		in := gen.GroupCreate{Name: arguments["name"].StringValue(),
			Description: optional(c.flags, "description", c.description), ProxyGroup: optional(c.flags, "proxy-group", c.proxyGroup)}
		var g gen.Group
		if err := c.call(http.MethodPost, "/api/admin/groups", in, &g); err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(g)
		}
		c.Success(fmt.Sprintf("Created group %s (%s)", visible.Line(g.Name), g.Id))
		return nil
	})
}

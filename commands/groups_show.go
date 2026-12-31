package commands

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/visible"
)

// GroupsShowCommand shows a group with its members and permission sets.
type GroupsShowCommand struct {
	apiCommand
}

// Name returns the command's name.
func (c *GroupsShowCommand) Name() string { return "groups show" }

// Synopsis returns a one-line description of the command.
func (c *GroupsShowCommand) Synopsis() string {
	return "Show a group's members and permission sets (admins)"
}

// Help returns the command's help text.
func (c *GroupsShowCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *GroupsShowCommand) Examples() []command.Example {
	return []command.Example{{Description: "Show the platform group", Command: fmt.Sprintf("%s %s platform", c.AppName(), c.Name())}}
}

// Arguments returns the command's positional arguments.
func (c *GroupsShowCommand) Arguments() []command.Argument {
	return []command.Argument{groupArgument}
}

// FlagSet returns the command's flags.
func (c *GroupsShowCommand) FlagSet() *flag.FlagSet { return c.flagSet(c.Name(), false) }

// Run runs the command.
func (c *GroupsShowCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		id, err := c.resolveGroup(arguments["group"].StringValue())
		if err != nil {
			return err
		}
		var d gen.GroupDetail
		if err := c.call(http.MethodGet, "/api/admin/groups/"+url.PathEscape(id), nil, &d); err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(d)
		}
		sets := make([]string, 0, len(d.PermissionSets))
		for _, s := range d.PermissionSets {
			sets = append(sets, visible.Line(s.Name))
		}
		c.Ui.Output(fmt.Sprintf("ID:               %s\nName:             %s\nDescription:      %s\nProxy group:      %s\nPermission sets:  %s\n",
			d.Group.Id, visible.Line(d.Group.Name), visible.Line(stringValue(d.Group.Description)), visible.Line(stringValue(d.Group.ProxyGroup)), strings.Join(sets, ", ")))
		rows := make([][]string, 0, len(d.Members))
		for _, m := range d.Members {
			rows = append(rows, []string{m.Username, string(m.Source), m.AddedAt.UTC().Format(time.RFC3339)})
		}
		return c.OutputTable([]string{"Member", "Source", "Added"}, rows)
	})
}

// groupArgument is a group named by its name or id.
var groupArgument = command.Argument{Name: "group", Description: "the group's name or id", Type: command.ArgumentString}

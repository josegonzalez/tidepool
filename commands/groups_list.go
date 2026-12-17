package commands

import (
	"fmt"
	"net/http"
	"strconv"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// GroupsListCommand lists groups.
type GroupsListCommand struct {
	apiCommand
}

// Name returns the command's name.
func (c *GroupsListCommand) Name() string { return "groups list" }

// Synopsis returns a one-line description of the command.
func (c *GroupsListCommand) Synopsis() string { return "List groups (admins)" }

// Help returns the command's help text.
func (c *GroupsListCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *GroupsListCommand) Examples() []command.Example {
	return []command.Example{{Description: "List groups", Command: fmt.Sprintf("%s %s", c.AppName(), c.Name())}}
}

// Arguments returns the command's positional arguments: none.
func (c *GroupsListCommand) Arguments() []command.Argument { return []command.Argument{} }

// FlagSet returns the command's flags.
func (c *GroupsListCommand) FlagSet() *flag.FlagSet { return c.flagSet(c.Name(), true) }

// Run runs the command.
func (c *GroupsListCommand) Run(args []string) int {
	return command.Execute(c, args, func(map[string]command.Argument) error {
		var list gen.GroupList
		if err := c.call(http.MethodGet, "/api/admin/groups", nil, &list); err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(list.Items)
		}
		rows := make([][]string, 0, len(list.Items))
		for _, g := range list.Items {
			rows = append(rows, []string{g.Id, g.Name, strconv.Itoa(g.MemberCount), stringValue(g.ProxyGroup), stringValue(g.Description)})
		}
		return c.OutputTable([]string{"ID", "Name", "Members", "Proxy group", "Description"}, rows)
	})
}

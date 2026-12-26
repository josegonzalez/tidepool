package commands

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// AccessGrantsCommand lists the grants the caller may end.
type AccessGrantsCommand struct {
	apiCommand
}

// Name returns the command's name.
func (c *AccessGrantsCommand) Name() string { return "access grants" }

// Synopsis returns a one-line description of the command.
func (c *AccessGrantsCommand) Synopsis() string { return "List the running grants on registered hosts" }

// Help returns the command's help text.
func (c *AccessGrantsCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *AccessGrantsCommand) Examples() []command.Example {
	return []command.Example{
		{Description: "List your grants and those you can end", Command: fmt.Sprintf("%s %s", c.AppName(), c.Name())},
	}
}

// Arguments returns the command's positional arguments.
func (c *AccessGrantsCommand) Arguments() []command.Argument { return []command.Argument{} }

// FlagSet returns the command's flags.
func (c *AccessGrantsCommand) FlagSet() *flag.FlagSet { return c.flagSet(c.Name(), true) }

// Run runs the command.
func (c *AccessGrantsCommand) Run(args []string) int {
	return command.Execute(c, args, func(map[string]command.Argument) error {
		var list gen.AccessGrantList
		if err := c.call(http.MethodGet, "/api/access-grants", nil, &list); err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(list.Items)
		}
		rows := make([][]string, 0, len(list.Items))
		for _, g := range list.Items {
			hosts := make([]string, len(g.Hosts))
			for i, h := range g.Hosts {
				hosts[i] = h.Name + " until " + h.EndsAt.UTC().Format("2006-01-02T15:04:05Z")
			}
			rows = append(rows, []string{g.Id, g.Username, accessLogin(g.Login, g.Sudo), printable(strings.Join(hosts, ", "))})
		}
		return c.OutputTable([]string{"ID", "User", "Login", "Hosts"}, rows)
	})
}

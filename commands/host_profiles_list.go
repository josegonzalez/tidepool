package commands

import (
	"fmt"
	"net/http"
	"strconv"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// HostProfilesListCommand lists host profiles.
type HostProfilesListCommand struct {
	apiCommand
}

// Name returns the command's name.
func (c *HostProfilesListCommand) Name() string { return "host-profiles list" }

// Synopsis returns a one-line description of the command.
func (c *HostProfilesListCommand) Synopsis() string { return "List host profiles (admins)" }

// Help returns the command's help text.
func (c *HostProfilesListCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *HostProfilesListCommand) Examples() []command.Example {
	return []command.Example{{Description: "List every host profile with how many hosts use it",
		Command: fmt.Sprintf("%s %s", c.AppName(), c.Name())}}
}

// Arguments returns the command's positional arguments: none.
func (c *HostProfilesListCommand) Arguments() []command.Argument { return []command.Argument{} }

// FlagSet returns the command's flags.
func (c *HostProfilesListCommand) FlagSet() *flag.FlagSet { return c.flagSet(c.Name(), true) }

// Run runs the command.
func (c *HostProfilesListCommand) Run(args []string) int {
	return command.Execute(c, args, func(map[string]command.Argument) error {
		var list gen.HostProfileList
		if err := c.call(http.MethodGet, "/api/admin/host-profiles", nil, &list); err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(list.Items)
		}
		rows := make([][]string, 0, len(list.Items))
		for _, p := range list.Items {
			status := "ok"
			if len(p.Problems) > 0 {
				status = strconv.Itoa(len(p.Problems)) + " problem(s)"
			}
			rows = append(rows, []string{p.Id, p.Name, "v" + strconv.Itoa(p.Version), strconv.Itoa(p.Hosts), status})
		}
		return c.OutputTable([]string{"ID", "Name", "Version", "Hosts", "Status"}, rows)
	})
}

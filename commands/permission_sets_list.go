package commands

import (
	"fmt"
	"net/http"
	"strconv"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// PermissionSetsListCommand lists permission sets.
type PermissionSetsListCommand struct {
	apiCommand
}

// Name returns the command's name.
func (c *PermissionSetsListCommand) Name() string { return "permission-sets list" }

// Synopsis returns a one-line description of the command.
func (c *PermissionSetsListCommand) Synopsis() string { return "List permission sets (admins)" }

// Help returns the command's help text.
func (c *PermissionSetsListCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *PermissionSetsListCommand) Examples() []command.Example {
	return []command.Example{{Description: "List permission sets", Command: fmt.Sprintf("%s %s", c.AppName(), c.Name())}}
}

// Arguments returns the command's positional arguments: none.
func (c *PermissionSetsListCommand) Arguments() []command.Argument { return []command.Argument{} }

// FlagSet returns the command's flags.
func (c *PermissionSetsListCommand) FlagSet() *flag.FlagSet { return c.flagSet(c.Name(), true) }

// Run runs the command.
func (c *PermissionSetsListCommand) Run(args []string) int {
	return command.Execute(c, args, func(map[string]command.Argument) error {
		var list gen.PermissionSetList
		if err := c.call(http.MethodGet, "/api/admin/permission-sets", nil, &list); err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(list.Items)
		}
		rows := make([][]string, 0, len(list.Items))
		for _, s := range list.Items {
			source := string(s.Source)
			if boolValue(s.HiddenByConfig) {
				source += " (hidden by config)"
			}
			rows = append(rows, []string{s.Id, s.Name, source, strconv.FormatBool(s.ReadOnly), stringValue(s.Description)})
		}
		return c.OutputTable([]string{"ID", "Name", "Source", "Read only", "Description"}, rows)
	})
}

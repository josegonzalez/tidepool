package commands

import (
	"fmt"
	"net/http"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// QuotasListCommand lists every user's quota use.
type QuotasListCommand struct {
	apiCommand
}

// Name returns the command's name.
func (c *QuotasListCommand) Name() string { return "quotas list" }

// Synopsis returns a one-line description of the command.
func (c *QuotasListCommand) Synopsis() string { return "List every user's quota use (admins)" }

// Help returns the command's help text.
func (c *QuotasListCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *QuotasListCommand) Examples() []command.Example {
	return []command.Example{{Description: "List every user's quota use", Command: fmt.Sprintf("%s %s", c.AppName(), c.Name())}}
}

// Arguments returns the command's positional arguments: none.
func (c *QuotasListCommand) Arguments() []command.Argument { return []command.Argument{} }

// FlagSet returns the command's flags.
func (c *QuotasListCommand) FlagSet() *flag.FlagSet { return c.flagSet(c.Name(), true) }

// Run runs the command.
func (c *QuotasListCommand) Run(args []string) int {
	return command.Execute(c, args, func(map[string]command.Argument) error {
		var ov gen.QuotaOverview
		if err := c.call(http.MethodGet, "/api/admin/quotas", nil, &ov); err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(ov.Users)
		}
		rows := make([][]string, 0, len(ov.Users))
		for _, st := range ov.Users {
			row := []string{st.Username}
			for _, n := range []gen.QuotaName{"concurrent_vms", "storage", "vm_hours", "cost"} {
				for _, q := range st.Quotas {
					if q.Quota == n {
						row = append(row, quotaUsed(q, st.CostKnown)+" / "+q.Limit)
					}
				}
			}
			rows = append(rows, row)
		}
		return c.OutputTable([]string{"User", "Servers", "Storage", "Hours (" + ov.Period + ")", "Est. cost ($)"}, rows)
	})
}

package commands

import (
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// PoolsListCommand lists the warm pools (PRD §7.5).
type PoolsListCommand struct {
	apiCommand
}

// Name returns the command's name.
func (c *PoolsListCommand) Name() string { return "pools list" }

// Synopsis returns a one-line description of the command.
func (c *PoolsListCommand) Synopsis() string {
	return "List the warm pools and the pool budget (admins)"
}

// Help returns the command's help text.
func (c *PoolsListCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *PoolsListCommand) Examples() []command.Example {
	return []command.Example{{Description: "List the warm pools", Command: fmt.Sprintf("%s %s", c.AppName(), c.Name())}}
}

// Arguments returns the command's positional arguments: none.
func (c *PoolsListCommand) Arguments() []command.Argument { return []command.Argument{} }

// FlagSet returns the command's flags.
func (c *PoolsListCommand) FlagSet() *flag.FlagSet { return c.flagSet(c.Name(), true) }

// centsText writes cents as dollars, such as $24.10.
func centsText(cents float64) string { return fmt.Sprintf("$%.2f", cents/100) }

// Run runs the command.
func (c *PoolsListCommand) Run(args []string) int {
	return command.Execute(c, args, func(map[string]command.Argument) error {
		var list gen.PoolList
		if err := c.call(http.MethodGet, "/api/admin/pools", nil, &list); err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(list)
		}
		now := time.Now()
		rows := make([][]string, 0, len(list.Items))
		for _, p := range list.Items {
			age := "-"
			if p.OldestReadyAt != nil {
				age = shortDuration(now.Sub(*p.OldestReadyAt))
			}
			state := "ok"
			switch {
			case p.Mode == gen.PoolModeOff:
				state = "draining"
			case p.Failing || p.Problem != nil:
				state = "can't fill"
			case list.Exhausted && p.Ready+p.Booting < p.Target:
				state = "budget spent"
			}
			cost := "-"
			if list.SpendKnown {
				cost = centsText(p.SpendCents)
			}
			rows = append(rows, []string{p.Template, string(p.Mode), p.Region, strconv.Itoa(p.Target), strconv.Itoa(p.Ready),
				strconv.Itoa(p.Booting), age, cost, state})
		}
		if err := c.OutputTable([]string{"Template", "Mode", "Region", "Target", "Ready", "Booting", "Oldest", "Cost", "State"}, rows); err != nil {
			return err
		}
		budget := "off"
		if list.BudgetCents != nil {
			budget = centsText(*list.BudgetCents)
		}
		spend := "unknown"
		if list.SpendKnown {
			spend = centsText(list.SpendCents)
		}
		line := fmt.Sprintf("Pool budget: %s a month; spent this month: %s", budget, spend)
		if list.Exhausted {
			line += " (spent: pools don't refill until the month resets or the budget is raised)"
		}
		c.Ui.Output(line)
		return nil
	})
}

// shortDuration writes d as whole days, hours or minutes.
func shortDuration(d time.Duration) string {
	switch {
	case d >= 24*time.Hour:
		return fmt.Sprintf("%dd", int(d.Hours()/24))
	case d >= time.Hour:
		return fmt.Sprintf("%dh", int(d.Hours()))
	}
	return fmt.Sprintf("%dm", int(d.Minutes()))
}

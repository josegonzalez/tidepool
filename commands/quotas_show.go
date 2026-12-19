package commands

import (
	"fmt"
	"math"
	"net/http"
	"strconv"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/config"
)

// QuotasShowCommand shows the caller's quotas and their use.
type QuotasShowCommand struct {
	apiCommand
}

// Name returns the command's name.
func (c *QuotasShowCommand) Name() string { return "quotas show" }

// Synopsis returns a one-line description of the command.
func (c *QuotasShowCommand) Synopsis() string { return "Show your quotas and what you use" }

// Help returns the command's help text.
func (c *QuotasShowCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *QuotasShowCommand) Examples() []command.Example {
	return []command.Example{{Description: "Show your quotas", Command: fmt.Sprintf("%s %s", c.AppName(), c.Name())}}
}

// Arguments returns the command's positional arguments: none.
func (c *QuotasShowCommand) Arguments() []command.Argument { return []command.Argument{} }

// FlagSet returns the command's flags.
func (c *QuotasShowCommand) FlagSet() *flag.FlagSet { return c.flagSet(c.Name(), true) }

// Run runs the command.
func (c *QuotasShowCommand) Run(args []string) int {
	return command.Execute(c, args, func(map[string]command.Argument) error {
		var st gen.QuotaStatus
		if err := c.call(http.MethodGet, "/api/me/quotas", nil, &st); err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(st)
		}
		rows := make([][]string, 0, len(st.Quotas))
		for _, q := range st.Quotas {
			rows = append(rows, []string{quotaLabel(q.Quota), quotaUsed(q, st.CostKnown), q.Limit, quotaAction(q), quotaSource(q)})
		}
		return c.OutputTable([]string{"Quota", "Used (" + st.Period + ")", "Limit", "Action", "Set by"}, rows)
	})
}

// quotaLabel names a quota for tables.
func quotaLabel(n gen.QuotaName) string {
	return map[gen.QuotaName]string{
		"concurrent_vms": "concurrent servers", "storage": "storage", "vm_hours": "server hours / month",
		"cost": "est. cost / month ($)", "concurrent_jobs": "concurrent jobs", "job_hours": "job hours / month",
	}[n]
}

// quotaUsed writes a quota's use in its unit: "-" for an unknown cost
// and for a quota not enforced yet.
func quotaUsed(q gen.QuotaInEffect, costKnown bool) string {
	if q.Used == nil || !q.Enforced || (q.Quota == "cost" && !costKnown) {
		return "-"
	}
	u := *q.Used
	switch q.Quota {
	case "storage":
		return config.FormatSize(int64(u))
	case "cost":
		return fmt.Sprintf("%.2f", u)
	case "vm_hours", "job_hours":
		return strconv.FormatFloat(math.Round(u*10)/10, 'f', -1, 64)
	}
	return strconv.FormatFloat(u, 'f', -1, 64)
}

// quotaAction is a quota's action, "-" for none.
func quotaAction(q gen.QuotaInEffect) string {
	if q.Action == nil {
		return "-"
	}
	return string(*q.Action)
}

// quotaSource says where a quota comes from.
func quotaSource(q gen.QuotaInEffect) string {
	if q.Source == "group" && q.Group != nil {
		return "group " + *q.Group
	}
	return string(q.Source)
}

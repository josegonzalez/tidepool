package commands

import (
	"fmt"
	"net/http"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// QuotasSettingsCommand lists the default quotas and admins' settings.
type QuotasSettingsCommand struct {
	apiCommand
}

// Name returns the command's name.
func (c *QuotasSettingsCommand) Name() string { return "quotas settings" }

// Synopsis returns a one-line description of the command.
func (c *QuotasSettingsCommand) Synopsis() string {
	return "List the default quotas and the settings for users and groups (admins)"
}

// Help returns the command's help text.
func (c *QuotasSettingsCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *QuotasSettingsCommand) Examples() []command.Example {
	return []command.Example{{Description: "List the quota settings", Command: fmt.Sprintf("%s %s", c.AppName(), c.Name())}}
}

// Arguments returns the command's positional arguments: none.
func (c *QuotasSettingsCommand) Arguments() []command.Argument { return []command.Argument{} }

// FlagSet returns the command's flags.
func (c *QuotasSettingsCommand) FlagSet() *flag.FlagSet { return c.flagSet(c.Name(), true) }

// Run runs the command.
func (c *QuotasSettingsCommand) Run(args []string) int {
	return command.Execute(c, args, func(map[string]command.Argument) error {
		var ov gen.QuotaOverview
		if err := c.call(http.MethodGet, "/api/admin/quotas", nil, &ov); err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(map[string]any{"defaults": ov.Defaults, "overrides": ov.Overrides, "warn_at": ov.WarnAt})
		}
		rows := make([][]string, 0, len(ov.Defaults)+len(ov.Overrides))
		for _, q := range ov.Defaults {
			rows = append(rows, []string{"default", "", string(q.Quota), q.Limit, quotaAction(q)})
		}
		for _, o := range ov.Overrides {
			action := "-"
			if o.Action != nil {
				action = string(*o.Action)
			}
			rows = append(rows, []string{string(o.SubjectKind), o.Subject, string(o.Quota), o.Limit, action})
		}
		return c.OutputTable([]string{"For", "Name", "Quota", "Limit", "Action"}, rows)
	})
}

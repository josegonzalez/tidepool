package commands

import (
	"fmt"
	"net/http"
	"net/url"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/visible"
)

// QuotasSetCommand sets a quota for a user or a group.
type QuotasSetCommand struct {
	apiCommand
	action string
}

// Name returns the command's name.
func (c *QuotasSetCommand) Name() string { return "quotas set" }

// Synopsis returns a one-line description of the command.
func (c *QuotasSetCommand) Synopsis() string { return "Set a quota for a user or a group (admins)" }

// Help returns the command's help text.
func (c *QuotasSetCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *QuotasSetCommand) Examples() []command.Example {
	app := c.AppName()
	return []command.Example{
		{Description: "Let vera run 5 servers at once", Command: fmt.Sprintf("%s %s user vera concurrent_vms 5 --action block", app, c.Name())},
		{Description: "Cap the platform group at $300 a month, stopping servers past it", Command: fmt.Sprintf("%s %s group platform cost 300 --action stop", app, c.Name())},
		{Description: "Give lee unlimited server hours", Command: fmt.Sprintf("%s %s user lee vm_hours unlimited", app, c.Name())},
	}
}

// quotaArguments name a setting: whom it is for and the quota.
var quotaArguments = []command.Argument{
	{Name: "kind", Description: "user or group", Type: command.ArgumentString},
	{Name: "name", Description: "the user's username or the group's name, or their id", Type: command.ArgumentString},
	{Name: "quota", Description: "concurrent_vms, storage, vm_hours, cost, concurrent_jobs or job_hours", Type: command.ArgumentString},
}

// Arguments returns the command's positional arguments.
func (c *QuotasSetCommand) Arguments() []command.Argument {
	return append(append([]command.Argument{}, quotaArguments...), command.Argument{Name: "limit",
		Description: "unlimited, a whole number, a size such as 200G, or hours or dollars a month", Type: command.ArgumentString})
}

// FlagSet returns the command's flags.
func (c *QuotasSetCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), false)
	f.StringVar(&c.action, "action", "", "warn, block or stop; needed unless the limit is unlimited")
	return f
}

// quotaPath is the API path of the setting the arguments name.
func quotaPath(arguments map[string]command.Argument) (string, error) {
	kind := arguments["kind"].StringValue()
	if kind != "user" && kind != "group" {
		return "", command.NewUsageError("the kind must be user or group")
	}
	return "/api/admin/quotas/" + kind + "/" + url.PathEscape(arguments["name"].StringValue()) + "/" +
		url.PathEscape(arguments["quota"].StringValue()), nil
}

// Run runs the command.
func (c *QuotasSetCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		path, err := quotaPath(arguments)
		if err != nil {
			return err
		}
		body := gen.QuotaSettingInput{Limit: arguments["limit"].StringValue()}
		if c.action != "" {
			a := gen.QuotaAction(c.action)
			body.Action = &a
		}
		var out gen.QuotaOverride
		if err := c.call(http.MethodPut, path, body, &out); err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(out)
		}
		msg := fmt.Sprintf("Set %s for %s %s to %s", out.Quota, out.SubjectKind, visible.Line(out.Subject), out.Limit)
		if out.Action != nil {
			msg += " (" + string(*out.Action) + ")"
		}
		c.Success(msg)
		return nil
	})
}

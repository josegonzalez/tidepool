package commands

import (
	"fmt"
	"net/http"

	"github.com/josegonzalez/cli-skeleton/command"
	"github.com/josegonzalez/tidepool/internal/visible"
	flag "github.com/spf13/pflag"
)

// QuotasClearCommand removes a quota setting.
type QuotasClearCommand struct {
	apiCommand
}

// Name returns the command's name.
func (c *QuotasClearCommand) Name() string { return "quotas clear" }

// Synopsis returns a one-line description of the command.
func (c *QuotasClearCommand) Synopsis() string {
	return "Remove a user's or group's quota setting, so the defaults apply (admins)"
}

// Help returns the command's help text.
func (c *QuotasClearCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *QuotasClearCommand) Examples() []command.Example {
	return []command.Example{{Description: "Put vera back on the default concurrent servers quota",
		Command: fmt.Sprintf("%s %s user vera concurrent_vms", c.AppName(), c.Name())}}
}

// Arguments returns the command's positional arguments.
func (c *QuotasClearCommand) Arguments() []command.Argument { return quotaArguments }

// FlagSet returns the command's flags.
func (c *QuotasClearCommand) FlagSet() *flag.FlagSet { return c.flagSet(c.Name(), false) }

// Run runs the command.
func (c *QuotasClearCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		path, err := quotaPath(arguments)
		if err != nil {
			return err
		}
		if err := c.call(http.MethodDelete, path, nil, nil); err != nil {
			return err
		}
		c.Success(fmt.Sprintf("Removed the %s setting of %s %s", arguments["quota"].StringValue(),
			arguments["kind"].StringValue(), visible.Line(arguments["name"].StringValue())))
		return nil
	})
}

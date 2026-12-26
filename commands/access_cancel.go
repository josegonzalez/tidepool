package commands

import (
	"fmt"
	"net/http"
	"net/url"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// AccessCancelCommand withdraws an access request of the caller's.
type AccessCancelCommand struct {
	apiCommand
}

// Name returns the command's name.
func (c *AccessCancelCommand) Name() string { return "access cancel" }

// Synopsis returns a one-line description of the command.
func (c *AccessCancelCommand) Synopsis() string { return "Cancel your access request" }

// Help returns the command's help text.
func (c *AccessCancelCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *AccessCancelCommand) Examples() []command.Example {
	return []command.Example{
		{Description: "Cancel a request", Command: fmt.Sprintf("%s %s <request>", c.AppName(), c.Name())},
	}
}

// Arguments returns the command's positional arguments.
func (c *AccessCancelCommand) Arguments() []command.Argument {
	return []command.Argument{accessRequestArgument}
}

// FlagSet returns the command's flags.
func (c *AccessCancelCommand) FlagSet() *flag.FlagSet { return c.flagSet(c.Name(), false) }

// Run runs the command.
func (c *AccessCancelCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		var r gen.AccessRequest
		if err := c.call(http.MethodPost, "/api/access-requests/"+url.PathEscape(arguments["request"].StringValue())+"/cancel", nil, &r); err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(r)
		}
		c.Success("Cancelled access request " + r.Id)
		return nil
	})
}

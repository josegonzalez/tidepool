package commands

import (
	"fmt"
	"net/http"
	"net/url"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// StartCommand starts a stopped server.
type StartCommand struct {
	apiCommand
}

// Name returns the command's name.
func (c *StartCommand) Name() string { return "start" }

// Synopsis returns a one-line description of the command.
func (c *StartCommand) Synopsis() string { return "Start a stopped server" }

// Help returns the command's help text.
func (c *StartCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *StartCommand) Examples() []command.Example {
	return []command.Example{{Description: "Start brave-otter", Command: fmt.Sprintf("%s %s brave-otter", c.AppName(), c.Name())}}
}

// Arguments returns the command's positional arguments.
func (c *StartCommand) Arguments() []command.Argument { return []command.Argument{serverArgument} }

// FlagSet returns the command's flags.
func (c *StartCommand) FlagSet() *flag.FlagSet { return c.flagSet(c.Name(), false) }

// Run runs the command.
func (c *StartCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		return c.vmAction(arguments["server"].StringValue(), http.MethodPost, "/start", "Starting")
	})
}

// vmAction sends a server action, named by its method and the path after
// the server's, and reports the server's new state.
func (c *apiCommand) vmAction(arg, method, suffix, verb string) error {
	v, err := c.resolveVM(arg)
	if err != nil {
		return err
	}
	var out gen.VMAction
	if err := c.call(method, "/api/vms/"+url.PathEscape(v.Id)+suffix, nil, &out); err != nil {
		return err
	}
	c.quotaWarnings(out.Warnings)
	if c.IsJSON() {
		return c.OutputJSON(out)
	}
	c.Success(fmt.Sprintf("%s server %s (%s)", verb, out.Vm.Name, out.Vm.State))
	return nil
}

// quotaWarnings prints a create's or start's quota warnings (PRD
// §7.21.1) on stderr, so --json output stays the server alone.
func (c *apiCommand) quotaWarnings(warnings *[]string) {
	if warnings == nil {
		return
	}
	for _, w := range *warnings {
		c.Ui.Warn("Quota warning: " + w + ".")
	}
}

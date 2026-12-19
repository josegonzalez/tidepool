package commands

import (
	"fmt"
	"net/http"
	"net/url"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// ExtendCommand extends a server's lifetime (PRD §7.7.2).
type ExtendCommand struct {
	apiCommand
}

// Name returns the command's name.
func (c *ExtendCommand) Name() string { return "extend" }

// Synopsis returns a one-line description of the command.
func (c *ExtendCommand) Synopsis() string { return "Extend a server's lifetime" }

// Help returns the command's help text.
func (c *ExtendCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *ExtendCommand) Examples() []command.Example {
	return []command.Example{{Description: "Give brave-otter 4 more hours", Command: fmt.Sprintf("%s %s brave-otter 4h", c.AppName(), c.Name())}}
}

// Arguments returns the command's positional arguments.
func (c *ExtendCommand) Arguments() []command.Argument {
	return []command.Argument{serverArgument,
		{Name: "duration", Description: "how much to add, such as 4h or 1d", Type: command.ArgumentString}}
}

// FlagSet returns the command's flags.
func (c *ExtendCommand) FlagSet() *flag.FlagSet { return c.flagSet(c.Name(), false) }

// Run runs the command.
func (c *ExtendCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		v, err := c.resolveVM(arguments["server"].StringValue())
		if err != nil {
			return err
		}
		var out gen.VMTimerAction
		body := gen.VMExtendRequest{Duration: arguments["duration"].StringValue()}
		if err := c.call(http.MethodPost, "/api/vms/"+url.PathEscape(v.Id)+"/extend", body, &out); err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(out)
		}
		ends := "-"
		if out.Vm.Timers != nil {
			ends = timeValue(out.Vm.Timers.LifetimeAt)
		}
		c.Success(fmt.Sprintf("Extended server %s's lifetime by %s, to end at %s%s", out.Vm.Name, body.Duration, ends, overrideText(out)))
		return nil
	})
}

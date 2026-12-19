package commands

import (
	"fmt"
	"net/http"
	"net/url"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// ResumeCommand removes a server's pause, so its timers resume.
type ResumeCommand struct {
	apiCommand
}

// Name returns the command's name.
func (c *ResumeCommand) Name() string { return "resume" }

// Synopsis returns a one-line description of the command.
func (c *ResumeCommand) Synopsis() string { return "Remove a server's pause, so its timers resume" }

// Help returns the command's help text.
func (c *ResumeCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *ResumeCommand) Examples() []command.Example {
	return []command.Example{{Description: "Resume brave-otter's timers", Command: fmt.Sprintf("%s %s brave-otter", c.AppName(), c.Name())}}
}

// Arguments returns the command's positional arguments.
func (c *ResumeCommand) Arguments() []command.Argument { return []command.Argument{serverArgument} }

// FlagSet returns the command's flags.
func (c *ResumeCommand) FlagSet() *flag.FlagSet { return c.flagSet(c.Name(), false) }

// Run runs the command.
func (c *ResumeCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		v, err := c.resolveVM(arguments["server"].StringValue())
		if err != nil {
			return err
		}
		var out gen.VM
		if err := c.call(http.MethodDelete, "/api/vms/"+url.PathEscape(v.Id)+"/pause", nil, &out); err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(out)
		}
		c.Success(fmt.Sprintf("Resumed the timers of server %s", out.Name))
		return nil
	})
}

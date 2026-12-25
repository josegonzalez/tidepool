package commands

import (
	"fmt"
	"net/http"
	"net/url"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// JobsCancelCommand cancels a non-interactive job (PRD §7.31).
type JobsCancelCommand struct {
	apiCommand
}

// Name returns the command's name.
func (c *JobsCancelCommand) Name() string { return "jobs cancel" }

// Synopsis returns a one-line description of the command.
func (c *JobsCancelCommand) Synopsis() string { return "Cancel a job and terminate its server" }

// Help returns the command's help text.
func (c *JobsCancelCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *JobsCancelCommand) Examples() []command.Example {
	return []command.Example{
		{Description: "Stop a job's command and terminate its server", Command: fmt.Sprintf("%s %s 4f1cq2m3n4p5", c.AppName(), c.Name())},
	}
}

// Arguments returns the command's positional arguments.
func (c *JobsCancelCommand) Arguments() []command.Argument { return []command.Argument{jobArgument} }

// FlagSet returns the command's flags.
func (c *JobsCancelCommand) FlagSet() *flag.FlagSet { return c.flagSet(c.Name(), false) }

// Run runs the command.
func (c *JobsCancelCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		var j gen.RunJob
		if err := c.call(http.MethodPost, "/api/jobs/"+url.PathEscape(arguments["job"].StringValue())+"/cancel", nil, &j); err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(j)
		}
		c.Success(fmt.Sprintf("Canceling job %s", j.Id))
		return nil
	})
}

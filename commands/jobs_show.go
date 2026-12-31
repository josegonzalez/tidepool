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

// JobsShowCommand shows a non-interactive job (PRD §7.31).
type JobsShowCommand struct {
	apiCommand
}

// Name returns the command's name.
func (c *JobsShowCommand) Name() string { return "jobs show" }

// Synopsis returns a one-line description of the command.
func (c *JobsShowCommand) Synopsis() string { return "Show a job" }

// Help returns the command's help text.
func (c *JobsShowCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *JobsShowCommand) Examples() []command.Example {
	return []command.Example{
		{Description: "Show a job's state, exit status and artifacts", Command: fmt.Sprintf("%s %s 4f1cq2m3n4p5", c.AppName(), c.Name())},
	}
}

// Arguments returns the command's positional arguments.
func (c *JobsShowCommand) Arguments() []command.Argument { return []command.Argument{jobArgument} }

// FlagSet returns the command's flags.
func (c *JobsShowCommand) FlagSet() *flag.FlagSet { return c.flagSet(c.Name(), false) }

// Run runs the command.
func (c *JobsShowCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		var j gen.RunJob
		if err := c.call(http.MethodGet, "/api/jobs/"+url.PathEscape(arguments["job"].StringValue()), nil, &j); err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(j)
		}
		text := jobText(j)
		if j.Artifacts.List != nil && len(*j.Artifacts.List) > 0 {
			text += "\nFiles:"
			for _, f := range *j.Artifacts.List {
				text += fmt.Sprintf("\n  %s (%d bytes)", visible.Line(f.Path), f.Size)
			}
		}
		c.Ui.Output(printable(text))
		return nil
	})
}

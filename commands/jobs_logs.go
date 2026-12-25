package commands

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/clock"
)

// JobsLogsCommand prints a job's output (PRD §7.31).
type JobsLogsCommand struct {
	apiCommand
	follow bool

	// out gets the output; os.Stdout when nil.
	out   io.Writer
	clock clock.Clock
}

// Name returns the command's name.
func (c *JobsLogsCommand) Name() string { return "jobs logs" }

// Synopsis returns a one-line description of the command.
func (c *JobsLogsCommand) Synopsis() string { return "Print a job's output" }

// Help returns the command's help text.
func (c *JobsLogsCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *JobsLogsCommand) Examples() []command.Example {
	return []command.Example{
		{Description: "Print the output a job has so far", Command: fmt.Sprintf("%s %s 4f1cq2m3n4p5", c.AppName(), c.Name())},
		{Description: "Follow a job's output until it ends", Command: fmt.Sprintf("%s %s --follow 4f1cq2m3n4p5", c.AppName(), c.Name())},
	}
}

// Arguments returns the command's positional arguments.
func (c *JobsLogsCommand) Arguments() []command.Argument { return []command.Argument{jobArgument} }

// FlagSet returns the command's flags.
func (c *JobsLogsCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), false)
	f.BoolVar(&c.follow, "follow", false, "follow the output until the job ends")
	return f
}

// Run runs the command.
func (c *JobsLogsCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		var j gen.RunJob
		if err := c.call(http.MethodGet, "/api/jobs/"+url.PathEscape(arguments["job"].StringValue()), nil, &j); err != nil {
			return err
		}
		if j.OutputExpired {
			return command.NewUserError("the job's output was deleted at its retention", "")
		}
		f := &jobFollower{c: &c.apiCommand, clk: c.clock, out: c.out, until: j.OutputBytes, job: j}
		if f.out == nil {
			f.out = os.Stdout
		}
		if c.follow || jobFinal(j.State) {
			// A job that ended has all of its output; its stream ends
			// by itself.
			f.until = -1
		}
		j, err := f.follow(c.commandContext())
		if err != nil {
			return err
		}
		if j.OutputTruncated && jobFinal(j.State) && !c.IsQuiet() {
			c.Ui.Warn("The output was truncated: the command wrote more than is kept.")
		}
		return nil
	})
}

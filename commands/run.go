package commands

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/clock"
)

// RunCommand starts a non-interactive job (PRD §7.31) and follows it.
type RunCommand struct {
	apiCommand
	template      string
	region        string
	artifacts     string
	keepOnFailure bool
	detach        bool

	// out gets the job's output; os.Stdout when nil.
	out io.Writer
	// clock times the waits between streams; the real clock when nil.
	clock clock.Clock
}

// Name returns the command's name.
func (c *RunCommand) Name() string { return "run" }

// Synopsis returns a one-line description of the command.
func (c *RunCommand) Synopsis() string { return "Run a command as a job on a new server" }

// Help returns the command's help text.
func (c *RunCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *RunCommand) Examples() []command.Example {
	return []command.Example{
		{Description: "Run the tests on a server made from ci, and exit with their exit status",
			Command: fmt.Sprintf("%s %s --template ci -- make test", c.AppName(), c.Name())},
		{Description: "Collect the files the command leaves in dist",
			Command: fmt.Sprintf("%s %s --template ci --artifacts dist -- make release", c.AppName(), c.Name())},
		{Description: "Keep the server when the command fails, to look into it",
			Command: fmt.Sprintf("%s %s --template ci --keep-on-failure -- make test", c.AppName(), c.Name())},
		{Description: "Start a job without following it",
			Command: fmt.Sprintf("%s %s --template ci --detach -- make test", c.AppName(), c.Name())},
	}
}

// Arguments returns the command's positional arguments: the job's
// command.
func (c *RunCommand) Arguments() []command.Argument {
	return []command.Argument{{Name: "command", Description: "the command, run by your shell on the server; put it after --",
		Optional: false, Type: command.ArgumentList}}
}

// FlagSet returns the command's flags.
func (c *RunCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), false)
	f.StringVar(&c.template, "template", "", "the template's name or id; may be left out when you may use only one")
	f.StringVar(&c.region, "region", "", "the region; the template's first when left out")
	f.StringVar(&c.artifacts, "artifacts", "", "a folder on the server, absolute or under your home, whose files are collected when the command ends")
	f.BoolVar(&c.keepOnFailure, "keep-on-failure", false, "keep the server, as an ordinary one, when the command fails")
	f.BoolVar(&c.detach, "detach", false, "return once the job is started, without following its output")
	return f
}

// Run runs the command. It ends with the job's command's exit status,
// 124 for a job that timed out, 130 for one that was canceled and 125
// for one that couldn't run to its end.
func (c *RunCommand) Run(args []string) int {
	status := 0
	code := command.Execute(c, args, func(arguments map[string]command.Argument) error {
		body := gen.RunJobStart{Command: strings.Join(arguments["command"].ListValue(), " ")}
		if c.template != "" {
			body.Template = &c.template
		}
		if c.region != "" {
			body.Region = &c.region
		}
		if c.artifacts != "" {
			body.ArtifactPath = &c.artifacts
		}
		if c.keepOnFailure {
			body.KeepOnFailure = &c.keepOnFailure
		}
		var j gen.RunJob
		if err := c.call(http.MethodPost, "/api/jobs", body, &j); err != nil {
			return err
		}
		c.quotaWarnings(j.Warnings)
		if c.detach {
			if c.IsJSON() {
				return c.OutputJSON(j)
			}
			c.Success(fmt.Sprintf("Started job %s on server %s", j.Id, j.VmName))
			return nil
		}
		f := &jobFollower{c: &c.apiCommand, clk: c.clock, until: -1, job: j}
		if !c.IsJSON() {
			if f.out = c.out; f.out == nil {
				f.out = os.Stdout
			}
			if !c.IsQuiet() {
				c.Ui.Info(fmt.Sprintf("Job %s: starting server %s", j.Id, j.VmName))
			}
		}
		j, err := f.follow(c.commandContext())
		if err != nil {
			return err
		}
		status = jobExit(j)
		if c.IsJSON() {
			return c.OutputJSON(j)
		}
		if !c.IsQuiet() {
			c.Ui.Info(jobLine(j))
		}
		return nil
	})
	if code != 0 {
		return code
	}
	return status
}

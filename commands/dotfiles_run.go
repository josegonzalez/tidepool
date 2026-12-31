package commands

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/josegonzalez/cli-skeleton/command"
	"github.com/posener/complete"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/visible"
)

// DotfilesRunCommand runs the caller's dotfiles again on one of their
// servers (PRD §7.20.1): the dotfiles repository, its install command
// and their setup script, as when the home was new. The run goes on on
// the server; the command follows its progress lines until it ends.
type DotfilesRunCommand struct {
	apiCommand
	noWait      bool
	waitTimeout time.Duration

	// clock times the wait; the real clock when nil.
	clock clock.Clock
}

// Name returns the command's name.
func (c *DotfilesRunCommand) Name() string { return "dotfiles run" }

// Synopsis returns a one-line description of the command.
func (c *DotfilesRunCommand) Synopsis() string {
	return "Run your dotfiles and setup script on a server again"
}

// Help returns the command's help text.
func (c *DotfilesRunCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *DotfilesRunCommand) Examples() []command.Example {
	return []command.Example{
		{Description: "Run your dotfiles on brave-otter again", Command: fmt.Sprintf("%s %s brave-otter", c.AppName(), c.Name())},
		{Description: "Start them without following the run", Command: fmt.Sprintf("%s %s brave-otter --no-wait", c.AppName(), c.Name())},
	}
}

// Arguments returns the command's positional arguments.
func (c *DotfilesRunCommand) Arguments() []command.Argument {
	return []command.Argument{serverArgument}
}

// FlagSet returns the command's flags.
func (c *DotfilesRunCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), false)
	f.BoolVar(&c.noWait, "no-wait", false, "return once the run is started, without following it until it ends")
	f.DurationVar(&c.waitTimeout, "wait-timeout", 12*time.Minute, "how long to follow the run; a run has 10 minutes on the server")
	return f
}

// AutocompleteFlags completes the command's flags.
func (c *DotfilesRunCommand) AutocompleteFlags() complete.Flags {
	return command.MergeAutocompleteFlags(c.apiCommand.AutocompleteFlags(), complete.Flags{
		"--no-wait": complete.PredictNothing, "--wait-timeout": complete.PredictAnything})
}

// errDotfilesFailed is a run in which something failed.
var errDotfilesFailed = errors.New("the dotfiles didn't all run")

// Run runs the command.
func (c *DotfilesRunCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		v, err := c.resolveVM(arguments["server"].StringValue())
		if err != nil {
			return err
		}
		var out gen.DotfilesRunStarted
		if err := c.call(http.MethodPost, "/api/vms/"+url.PathEscape(v.Id)+"/dotfiles/run", nil, &out); err != nil {
			return err
		}
		if c.noWait {
			if c.IsJSON() {
				return c.OutputJSON(out)
			}
			c.Success(fmt.Sprintf("Started your dotfiles on %s; follow them with `tidepool info %s --events`", v.Name, v.Id))
			return nil
		}
		// The run's lines are the dotfiles step lines after the
		// request's, and its last says how it ended.
		var end gen.VMEvent
		f := &follower{c: &c.apiCommand, clk: c.clock, v: v, id: v.Id, wait: c.waitTimeout, after: out.EventId, late: "the dotfiles run"}
		f.until = func(e gen.VMEvent) (bool, error) {
			if e.Step == nil || e.Status == nil || *e.Step != gen.StepDotfiles {
				return false, nil
			}
			switch *e.Status {
			case gen.BootstrapStatusSucceeded:
				end = e
				return true, nil
			case gen.BootstrapStatusFailed:
				end = e
				what, _, _ := strings.Cut(e.Detail, "\n")
				return true, fmt.Errorf("%w on %s: %s", errDotfilesFailed, v.Name, visible.Line(what))
			}
			return false, nil
		}
		_, err = f.run()
		if c.IsJSON() && end.Id != 0 {
			if jerr := c.OutputJSON(end); jerr != nil {
				return jerr
			}
		}
		if err != nil {
			return err
		}
		if !c.IsJSON() {
			what, _, _ := strings.Cut(end.Detail, "\n")
			c.Success(fmt.Sprintf("Ran your dotfiles on %s: %s", v.Name, visible.Line(what)))
		}
		return nil
	})
}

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

// SecretsRefreshCommand fetches a running server's secrets again
// without a restart (PRD §7.19.2): the server's agent reads its plan
// again, fetches every ref and replaces the secret variables and files.
// The refresh goes on on the server; the command follows its progress
// lines until it ends.
type SecretsRefreshCommand struct {
	apiCommand
	noWait      bool
	waitTimeout time.Duration

	// clock times the wait; the real clock when nil.
	clock clock.Clock
}

// Name returns the command's name.
func (c *SecretsRefreshCommand) Name() string { return "secrets refresh" }

// Synopsis returns a one-line description of the command.
func (c *SecretsRefreshCommand) Synopsis() string {
	return "Fetch a running server's secrets again without a restart"
}

// Help returns the command's help text.
func (c *SecretsRefreshCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *SecretsRefreshCommand) Examples() []command.Example {
	return []command.Example{
		{Description: "Fetch brave-otter's secrets again; sessions started after it see new variables",
			Command: fmt.Sprintf("%s %s brave-otter", c.AppName(), c.Name())},
		{Description: "Start the refresh without following it", Command: fmt.Sprintf("%s %s brave-otter --no-wait", c.AppName(), c.Name())},
	}
}

// Arguments returns the command's positional arguments.
func (c *SecretsRefreshCommand) Arguments() []command.Argument {
	return []command.Argument{serverArgument}
}

// FlagSet returns the command's flags.
func (c *SecretsRefreshCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), false)
	f.BoolVar(&c.noWait, "no-wait", false, "return once the refresh is started, without following it until it ends")
	f.DurationVar(&c.waitTimeout, "wait-timeout", 3*time.Minute, "how long to follow the refresh; a refresh has 2 minutes on the server")
	return f
}

// AutocompleteFlags completes the command's flags.
func (c *SecretsRefreshCommand) AutocompleteFlags() complete.Flags {
	return command.MergeAutocompleteFlags(c.apiCommand.AutocompleteFlags(), complete.Flags{
		"--no-wait": complete.PredictNothing, "--wait-timeout": complete.PredictAnything})
}

// errSecretsRefreshFailed is a refresh that failed.
var errSecretsRefreshFailed = errors.New("the secrets weren't refreshed")

// Run runs the command.
func (c *SecretsRefreshCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		v, err := c.resolveVM(arguments["server"].StringValue())
		if err != nil {
			return err
		}
		var out gen.SecretsRefreshStarted
		if err := c.call(http.MethodPost, "/api/vms/"+url.PathEscape(v.Id)+"/secrets/refresh", nil, &out); err != nil {
			return err
		}
		if c.noWait {
			if c.IsJSON() {
				return c.OutputJSON(out)
			}
			c.Success(fmt.Sprintf("Started refreshing the secrets of %s; follow it with `tidepool info %s --events`", v.Name, v.Id))
			return nil
		}
		// The refresh's end is the first secrets step line after the
		// request's that succeeded or failed.
		var end gen.VMEvent
		f := &follower{c: &c.apiCommand, clk: c.clock, v: v, id: v.Id, wait: c.waitTimeout, after: out.EventId, late: "the secrets refresh"}
		f.until = func(e gen.VMEvent) (bool, error) {
			if e.Step == nil || e.Status == nil || *e.Step != gen.Secrets {
				return false, nil
			}
			switch *e.Status {
			case gen.BootstrapStatusSucceeded:
				end = e
				return true, nil
			case gen.BootstrapStatusFailed:
				end = e
				what, _, _ := strings.Cut(e.Detail, "\n")
				return true, fmt.Errorf("%w on %s: %s", errSecretsRefreshFailed, v.Name, visible.Line(what))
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
			c.Success(fmt.Sprintf("Refreshed the secrets of %s: %s. Sessions started from now on see new variables; running ones keep theirs.", v.Name, visible.Line(what)))
		}
		return nil
	})
}

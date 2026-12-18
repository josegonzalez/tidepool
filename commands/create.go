package commands

import (
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/clock"
)

// pollInterval is how often create reads the server while it waits.
const pollInterval = 2 * time.Second

// CreateCommand creates a server.
type CreateCommand struct {
	apiCommand
	template    string
	region      string
	noWait      bool
	waitTimeout time.Duration

	// clock times the wait; the real clock when nil.
	clock clock.Clock
}

// Name returns the command's name.
func (c *CreateCommand) Name() string { return "create" }

// Synopsis returns a one-line description of the command.
func (c *CreateCommand) Synopsis() string { return "Create a server" }

// Help returns the command's help text.
func (c *CreateCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *CreateCommand) Examples() []command.Example {
	return []command.Example{
		{Description: "Create a server with a generated name from your only template", Command: fmt.Sprintf("%s %s", c.AppName(), c.Name())},
		{Description: "Create brave-otter from go-dev in nyc3", Command: fmt.Sprintf("%s %s brave-otter --template go-dev --region nyc3", c.AppName(), c.Name())},
		{Description: "Create a server without waiting for it", Command: fmt.Sprintf("%s %s --no-wait", c.AppName(), c.Name())},
	}
}

// Arguments returns the command's positional arguments.
func (c *CreateCommand) Arguments() []command.Argument {
	return []command.Argument{{Name: "name", Description: "the server's name; generated when left out", Optional: true, Type: command.ArgumentString}}
}

// FlagSet returns the command's flags.
func (c *CreateCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), false)
	f.StringVar(&c.template, "template", "", "the template's name or id; may be left out when you may use only one")
	f.StringVar(&c.region, "region", "", "the region; the template's first when left out")
	f.BoolVar(&c.noWait, "no-wait", false, "return once the server is created, without waiting for it to be provisioned")
	f.DurationVar(&c.waitTimeout, "wait-timeout", 15*time.Minute, "how long to wait for the server to be provisioned")
	return f
}

// Run runs the command.
func (c *CreateCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		body := gen.VMCreate{}
		if name := arguments["name"].StringValue(); name != "" {
			body.Name = &name
		}
		if c.template != "" {
			body.Template = &c.template
		}
		if c.region != "" {
			body.Region = &c.region
		}
		var out gen.VMAction
		if err := c.call(http.MethodPost, "/api/vms", body, &out); err != nil {
			return err
		}
		v := out.Vm
		if !c.noWait {
			var err error
			if v, err = c.waitProvisioned(v); err != nil {
				return err
			}
		}
		if c.IsJSON() {
			return c.OutputJSON(v)
		}
		c.Success(fmt.Sprintf("Created server %s (%s), %s", v.Name, v.Id, v.State))
		return nil
	})
}

// waitProvisioned reads the server until the provider has made it
// (bootstrapping or later), printing each new state unless --quiet, and
// fails when the server failed, is being terminated, or the wait timed
// out.
func (c *CreateCommand) waitProvisioned(v gen.VM) (gen.VM, error) {
	clk := c.clock
	if clk == nil {
		clk = clock.New()
	}
	deadline := clk.Now().Add(c.waitTimeout)
	seen := v.State
	for {
		switch v.State {
		case gen.VMState("failed"):
			return v, command.NewUserError(fmt.Sprintf("server %s failed: %s", v.Name, stringValue(v.Error)),
				fmt.Sprintf("See its progress log with `tidepool info %s --events`.", v.Id))
		case gen.VMState("terminating"), gen.VMState("terminated"):
			return v, command.NewUserError(fmt.Sprintf("server %s was terminated before it was made", v.Name),
				fmt.Sprintf("See its progress log with `tidepool info %s --events`.", v.Id))
		case gen.VMState("pending"), gen.VMState("provisioning"):
		default:
			return v, nil
		}
		if !clk.Now().Before(deadline) {
			return v, command.NewUserError(fmt.Sprintf("server %s is still %s after %s", v.Name, v.State, c.waitTimeout),
				fmt.Sprintf("Check on it with `tidepool info %s`.", v.Id))
		}
		<-clk.After(pollInterval)
		if err := c.call(http.MethodGet, "/api/vms/"+url.PathEscape(v.Id), nil, &v); err != nil {
			return v, err
		}
		if v.State != seen && !c.IsQuiet() && !c.IsJSON() {
			c.Ui.Info(fmt.Sprintf("%s: %s", v.Name, v.State))
		}
		seen = v.State
	}
}

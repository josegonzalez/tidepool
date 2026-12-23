package commands

import (
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// PauseCommand pauses a server's idle and lifetime timers (PRD §7.8).
type PauseCommand struct {
	apiCommand
	duration string
	until    string
}

// Name returns the command's name.
func (c *PauseCommand) Name() string { return "pause" }

// Synopsis returns a one-line description of the command.
func (c *PauseCommand) Synopsis() string { return "Pause a server's idle and lifetime timers" }

// Help returns the command's help text.
func (c *PauseCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *PauseCommand) Examples() []command.Example {
	return []command.Example{
		{Description: "Pause brave-otter for as long as the template allows", Command: fmt.Sprintf("%s %s brave-otter", c.AppName(), c.Name())},
		{Description: "Pause it for 4 hours", Command: fmt.Sprintf("%s %s brave-otter --for 4h", c.AppName(), c.Name())},
		{Description: "Pause it until a time", Command: fmt.Sprintf("%s %s brave-otter --until 2026-12-20T18:00:00Z", c.AppName(), c.Name())},
	}
}

// Arguments returns the command's positional arguments.
func (c *PauseCommand) Arguments() []command.Argument { return []command.Argument{serverArgument} }

// FlagSet returns the command's flags.
func (c *PauseCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), false)
	f.StringVar(&c.duration, "for", "", "how long to pause, such as 4h or 1d; as long as the template allows when left out")
	f.StringVar(&c.until, "until", "", "when the pause ends, as an RFC 3339 time")
	return f
}

// Run runs the command.
func (c *PauseCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		var body gen.VMPauseRequest
		if c.duration != "" && c.until != "" {
			return command.NewUserError("give --for or --until, not both", "")
		}
		if c.duration != "" {
			body.Duration = &c.duration
		}
		if c.until != "" {
			t, err := time.Parse(time.RFC3339, c.until)
			if err != nil {
				return command.NewUserError(fmt.Sprintf("--until %q is not an RFC 3339 time", c.until), "Write it like 2026-12-20T18:00:00Z.")
			}
			body.ExpiresAt = &t
		}
		v, err := c.resolveVM(arguments["server"].StringValue())
		if err != nil {
			return err
		}
		var out gen.VMTimerAction
		if err := c.call(http.MethodPut, "/api/vms/"+url.PathEscape(v.Id)+"/pause", body, &out); err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(out)
		}
		until := "-"
		if out.Vm.Pause != nil {
			until = timeValue(&out.Vm.Pause.ExpiresAt)
		}
		c.Success(fmt.Sprintf("Paused server %s until %s%s", out.Vm.Name, until, overrideText(out)))
		return nil
	})
}

// overrideText says that an admin passed a template's limit, or is "".
func overrideText(out gen.VMTimerAction) string {
	if !out.Override {
		return ""
	}
	return fmt.Sprintf(" (admin override of the template's %s)", stringValue(out.Limit))
}

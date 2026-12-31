package commands

import (
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/visible"
)

// Offboarding (PRD §7.26.2): an admin moves the date a disabled user's
// data is deleted, or holds it past the date, and releases the hold.

// offboardingPath is the user's offboarding route, with suffix.
func offboardingPath(userID, suffix string) string {
	return "/api/users/" + url.PathEscape(userID) + "/offboarding" + suffix
}

// offboardText says when the user's data is deleted, or why it is kept.
func offboardText(u gen.User) string {
	switch {
	case u.OffboardedAt != nil:
		return "its data was deleted " + timeValue(u.OffboardedAt)
	case u.OffboardHold != nil:
		return "its data is held: " + visible.Quote(u.OffboardHold.Reason)
	case u.VolumesDeleteAfter != nil:
		return "its data is deleted after " + timeValue(u.VolumesDeleteAfter)
	}
	return "it isn't disabled"
}

// UsersOffboardDateCommand moves a disabled user's deletion date.
type UsersOffboardDateCommand struct {
	apiCommand
	in, at string
}

// Name returns the command's name.
func (c *UsersOffboardDateCommand) Name() string { return "users offboard-date" }

// Synopsis returns a one-line description of the command.
func (c *UsersOffboardDateCommand) Synopsis() string {
	return "Move the date a disabled user's data is deleted (admins)"
}

// Help returns the command's help text.
func (c *UsersOffboardDateCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *UsersOffboardDateCommand) Examples() []command.Example {
	return []command.Example{
		{Description: "Keep vera's data 90 days from now", Command: fmt.Sprintf("%s %s vera --in 90d", c.AppName(), c.Name())},
		{Description: "Delete vera's data at a time", Command: fmt.Sprintf("%s %s vera --at 2027-01-31T00:00:00Z", c.AppName(), c.Name())},
	}
}

// Arguments returns the command's positional arguments.
func (c *UsersOffboardDateCommand) Arguments() []command.Argument {
	return []command.Argument{userArgument}
}

// FlagSet returns the command's flags.
func (c *UsersOffboardDateCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), false)
	f.StringVar(&c.in, "in", "", "how long from now, such as 14d or 0s; nothing is deleted before a day after the last warning")
	f.StringVar(&c.at, "at", "", "when, as an RFC 3339 time")
	return f
}

// Run runs the command.
func (c *UsersOffboardDateCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		var at time.Time
		switch {
		case (c.in == "") == (c.at == ""):
			return command.NewUserError("give --in or --at", "")
		case c.in != "":
			d, err := config.ParseDuration(c.in)
			if err != nil || d < 0 {
				return command.NewUserError(fmt.Sprintf("--in %q is not a duration", c.in), "Write it like 14d or 12h.")
			}
			at = time.Now().UTC().Add(d)
		default:
			t, err := time.Parse(time.RFC3339, c.at)
			if err != nil {
				return command.NewUserError(fmt.Sprintf("--at %q is not an RFC 3339 time", c.at), "Write it like 2027-01-31T00:00:00Z.")
			}
			at = t
		}
		return c.offboardCall(arguments["user"].StringValue(), http.MethodPut, "", gen.OffboardDate{DeleteAfter: at})
	})
}

// offboardCall sends an offboarding change for the user and says what
// it left.
func (c *apiCommand) offboardCall(user, method, suffix string, body any) error {
	userID, err := c.resolveUser(user)
	if err != nil {
		return err
	}
	var out gen.User
	if err := c.call(method, offboardingPath(userID, suffix), body, &out); err != nil {
		return err
	}
	if c.IsJSON() {
		return c.OutputJSON(out)
	}
	c.Success(fmt.Sprintf("User %s: %s", out.Username, offboardText(out)))
	return nil
}

// UsersHoldCommand puts an offboarding hold on a disabled user.
type UsersHoldCommand struct {
	apiCommand
	reason string
}

// Name returns the command's name.
func (c *UsersHoldCommand) Name() string { return "users hold" }

// Synopsis returns a one-line description of the command.
func (c *UsersHoldCommand) Synopsis() string {
	return "Keep a disabled user's data past its deletion date (admins)"
}

// Help returns the command's help text.
func (c *UsersHoldCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *UsersHoldCommand) Examples() []command.Example {
	return []command.Example{{Description: "Hold vera's data for a legal case",
		Command: fmt.Sprintf("%s %s vera --reason \"legal hold, case 4411\"", c.AppName(), c.Name())}}
}

// Arguments returns the command's positional arguments.
func (c *UsersHoldCommand) Arguments() []command.Argument { return []command.Argument{userArgument} }

// FlagSet returns the command's flags.
func (c *UsersHoldCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), false)
	f.StringVar(&c.reason, "reason", "", "why the data is kept (required, one line, at most 500 characters)")
	return f
}

// Run runs the command.
func (c *UsersHoldCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		if c.reason == "" {
			return command.NewUserError("no reason given", "Pass --reason saying why the data is kept.")
		}
		return c.offboardCall(arguments["user"].StringValue(), http.MethodPut, "/hold", gen.OffboardHoldRequest{Reason: c.reason})
	})
}

// UsersReleaseCommand releases a disabled user's offboarding hold.
type UsersReleaseCommand struct {
	apiCommand
}

// Name returns the command's name.
func (c *UsersReleaseCommand) Name() string { return "users release" }

// Synopsis returns a one-line description of the command.
func (c *UsersReleaseCommand) Synopsis() string {
	return "Release a disabled user's offboarding hold (admins)"
}

// Help returns the command's help text.
func (c *UsersReleaseCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *UsersReleaseCommand) Examples() []command.Example {
	return []command.Example{{Description: "Release vera's hold; her data is deleted a day after a fresh warning at the soonest",
		Command: fmt.Sprintf("%s %s vera", c.AppName(), c.Name())}}
}

// Arguments returns the command's positional arguments.
func (c *UsersReleaseCommand) Arguments() []command.Argument { return []command.Argument{userArgument} }

// FlagSet returns the command's flags.
func (c *UsersReleaseCommand) FlagSet() *flag.FlagSet { return c.flagSet(c.Name(), false) }

// Run runs the command.
func (c *UsersReleaseCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		return c.offboardCall(arguments["user"].StringValue(), http.MethodDelete, "/hold", nil)
	})
}

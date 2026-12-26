package commands

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// BreakglassCommand gives the caller a login on registered hosts without an
// approval.
type BreakglassCommand struct {
	apiCommand
	labels                  []string
	login, duration, reason string
	sudo, yes               bool
}

// glassWarning is what whoever breaks glass has to know before.
const glassWarning = "Admins see this in their activity feed, and one of them reviews it. Your sessions are recorded with output and input. " +
	"Tidepool messages nobody about it yet, so tell an admin yourself."

// Name returns the command's name.
func (c *BreakglassCommand) Name() string { return "breakglass" }

// Synopsis returns a one-line description of the command.
func (c *BreakglassCommand) Synopsis() string {
	return "Give yourself a login on registered hosts in an emergency, without an approval"
}

// Help returns the command's help text.
func (c *BreakglassCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *BreakglassCommand) Examples() []command.Example {
	return []command.Example{
		{Description: "Get root on db-1 for an hour once you confirm", Command: fmt.Sprintf("%s %s db-1 --login root --duration 1h --reason \"INC-412: the disk is full\"", c.AppName(), c.Name())},
		{Description: "Get your own account with sudo on every production host that allows it", Command: fmt.Sprintf("%s %s --label env=prod --sudo --duration 30m --reason INC-412", c.AppName(), c.Name())},
	}
}

// Arguments returns the command's positional arguments.
func (c *BreakglassCommand) Arguments() []command.Argument {
	return []command.Argument{
		{Name: "host", Description: "the host's name or id; or pass --label", Optional: true, Type: command.ArgumentString}}
}

// FlagSet returns the command's flags.
func (c *BreakglassCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), false)
	f.StringArrayVar(&c.labels, "label", nil, "every host with the label now that allows it, as key=value (repeatable; a host must have them all)")
	f.StringVar(&c.login, "login", "@self", "the account to log in as; @self is your own on the hosts")
	f.BoolVar(&c.sudo, "sudo", false, "sudo too, for your own account only")
	f.StringVar(&c.duration, "duration", "", "how long you need it, such as 30m or 2h (required)")
	f.StringVar(&c.reason, "reason", "", "why, for the admins and the audit log (required)")
	f.BoolVarP(&c.yes, "yes", "y", false, "break the glass without asking")
	return f
}

// Run runs the command.
func (c *BreakglassCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		body, err := accessBody(arguments["host"], c.labels, c.login, c.sudo, c.duration, c.reason)
		if err != nil {
			return err
		}
		// The server says what it would do, so that nobody confirms less than
		// they get or what is refused.
		var check gen.BreakGlassCheck
		if err := c.call(http.MethodPost, "/api/breakglass/check", body, &check); err != nil {
			return err
		}
		// With --json, standard output is for the answer alone.
		show := c.Ui.Output
		if c.IsJSON() {
			show = c.Ui.Error
		}
		names, ids := make([]string, len(check.Hosts)), make([]string, len(check.Hosts))
		for i, h := range check.Hosts {
			ids[i] = h.Id
			if names[i] = h.Name; h.HaveAlready {
				names[i] += " (you have it there already)"
			}
		}
		show(printable(fmt.Sprintf("Login:  %s\nHosts:  %s\nReason: %s", accessLogin(c.login, c.sudo), strings.Join(names, ", "), reasonText(c.reason))))
		c.Ui.Warn(glassWarning)
		if !c.yes {
			yes, err := c.Confirm("Break the glass for " + c.duration + "?")
			if _, ok := errors.AsType[*command.UserError](err); ok {
				return command.NewUsageError("there is no terminal to ask on. Give --yes to break the glass")
			}
			if err != nil {
				return err
			}
			if !yes {
				return command.NewUserError("the glass wasn't broken, and nobody was alerted", "")
			}
		}
		// It is for the hosts they were shown: not for one that has the
		// name, or the labels, only since.
		if body.Host != nil && len(ids) == 1 {
			body.Host = &ids[0]
		}
		body.HostIds = &ids
		var out gen.BreakGlassUse
		if err := c.call(http.MethodPost, "/api/breakglass", body, &out); err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(out)
		}
		c.Success(printable(fmt.Sprintf("You have %s on %s until %s; the grant is %s", accessLogin(out.Login, out.Sudo), glassNames(out.Hosts), utc(out.ExpiresAt), out.Id)))
		c.Ui.Output("End it once you are done with: " + c.AppName() + " access revoke " + out.Id)
		return nil
	})
}

func glassNames(hosts []gen.BreakGlassHost) string {
	names := make([]string, len(hosts))
	for i, h := range hosts {
		names[i] = h.Name
	}
	return strings.Join(names, ", ")
}

package commands

import (
	"fmt"
	"net/http"
	"net/url"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"
)

// closedWarning is what stops working on a host once the gateway is the
// only way in (PRD §7.35.4).
const closedWarning = "once the gateway is the only way in, every login to the host's sshd with a key or password stops working, also those of automation: backups, deploys, Ansible and git over SSH"

// HostsConfirmCommand confirms that a host may be closed.
type HostsConfirmCommand struct {
	apiCommand
	yes bool
}

// Name returns the command's name.
func (c *HostsConfirmCommand) Name() string { return "hosts confirm-gateway-only" }

// Synopsis returns a one-line description of the command.
func (c *HostsConfirmCommand) Synopsis() string {
	return "Confirm that the gateway may become the only way in to a host (admins)"
}

// Help returns the command's help text.
func (c *HostsConfirmCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *HostsConfirmCommand) Examples() []command.Example {
	return []command.Example{
		{Description: "Show what stops working on web1", Command: fmt.Sprintf("%s %s web1", c.AppName(), c.Name())},
		{Description: "Confirm it", Command: fmt.Sprintf("%s %s web1 --yes", c.AppName(), c.Name())},
	}
}

// Arguments returns the command's positional arguments.
func (c *HostsConfirmCommand) Arguments() []command.Argument {
	return []command.Argument{hostArgument}
}

// FlagSet returns the command's flags.
func (c *HostsConfirmCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), false)
	f.BoolVarP(&c.yes, "yes", "y", false, "confirm it; without this the command only warns")
	return f
}

// Run runs the command.
func (c *HostsConfirmCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		h, err := c.findHost(arguments["host"].StringValue())
		if err != nil {
			return err
		}
		if !c.yes {
			return command.NewUsageError("%s: %s. Give --yes to confirm it", printable(h.Name), closedWarning)
		}
		if err := c.call(http.MethodPost, "/api/admin/hosts/"+url.PathEscape(h.Id)+"/confirm-gateway-only", nil, &h); err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(h)
		}
		c.Ui.Warn("Warning: " + closedWarning)
		text := ""
		if h.Enforcement != nil {
			text = ". Logins now: " + enforcementText(h.Mode, *h.Enforcement)
		}
		c.Success(printable("Confirmed " + h.Name + text))
		return nil
	})
}

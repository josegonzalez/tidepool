package commands

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// HostsEnrollTokenCommand creates a host join token.
type HostsEnrollTokenCommand struct {
	apiCommand
	profile, host, name string
	labels              []string
	confirm             bool
}

// Name returns the command's name.
func (c *HostsEnrollTokenCommand) Name() string { return "hosts enroll-token" }

// Synopsis returns a one-line description of the command.
func (c *HostsEnrollTokenCommand) Synopsis() string { return "Create a host join token" }

// Help returns the command's help text.
func (c *HostsEnrollTokenCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *HostsEnrollTokenCommand) Examples() []command.Example {
	return []command.Example{
		{Description: "A token for a web host in prod", Command: fmt.Sprintf("%s %s --profile web --label env=prod", c.AppName(), c.Name())},
		{Description: "A token to enroll web1 again", Command: fmt.Sprintf("%s %s --host web1", c.AppName(), c.Name())},
	}
}

// Arguments returns the command's positional arguments: none.
func (c *HostsEnrollTokenCommand) Arguments() []command.Argument { return []command.Argument{} }

// FlagSet returns the command's flags.
func (c *HostsEnrollTokenCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), false)
	f.StringVar(&c.profile, "profile", "", "the host profile's name or id")
	f.StringArrayVar(&c.labels, "label", nil, "a label the host enrolls with, as key=value; repeat for more")
	f.StringVar(&c.host, "host", "", "an agent-enrolled host, by name or id, to enroll again, which keeps its profile and labels")
	f.StringVar(&c.name, "name", "", "the host's name, instead of its hostname (admins)")
	f.BoolVar(&c.confirm, "confirm-gateway-only", false, "confirm in advance that the gateway may become the only way in to the host, which ends its logins with keys and passwords, also those of automation (admins)")
	return f
}

// Run runs the command.
func (c *HostsEnrollTokenCommand) Run(args []string) int {
	return command.Execute(c, args, func(map[string]command.Argument) error {
		if c.profile == "" && c.host == "" {
			return command.NewUsageError("--profile or --host is required")
		}
		labels, err := parseLabels("label", c.labels)
		if err != nil {
			return err
		}
		body := gen.HostJoinTokenCreate{}
		if c.profile != "" {
			body.Profile = &c.profile
		}
		if c.name != "" {
			body.Name = &c.name
		}
		if c.confirm {
			body.ConfirmGatewayOnly = &c.confirm
		}
		if labels != nil {
			l := gen.HostLabels(labels)
			body.Labels = &l
		}
		if c.host != "" {
			h, err := c.findHost(c.host)
			if err != nil {
				return err
			}
			body.HostId = &h.Id
		}
		var out gen.HostJoinToken
		if err := c.call(http.MethodPost, "/api/host-join-tokens", body, &out); err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(out)
		}
		if out.ConfirmGatewayOnly {
			c.Ui.Warn("Warning: " + closedWarning)
			c.Ui.Warn("No admin has accepted the host's SSH host keys then, so another host can put it on hold, and nobody could log in while it is closed. Run `tidepool hosts confirm-gateway-only` for it once it has enrolled.")
		}
		c.Ui.Output(printable(fmt.Sprintf("Token:    %s\nID:       %s\nProfile:  %s\nExpires:  %s\n\nOn the host, save this as tidepool-ca.pem:\n\n%s\n\nand within 15 minutes, as root, run this and paste the token when it asks:\n  tidepool agent enroll --agent-url %s --ca-file tidepool-ca.pem",
			out.Token, out.Id, out.ProfileName, out.ExpiresAt.UTC().Format("2006-01-02T15:04:05Z"), strings.TrimSpace(out.Ca), out.AgentUrl)))
		return nil
	})
}

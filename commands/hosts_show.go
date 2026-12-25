package commands

import (
	"cmp"
	"fmt"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// HostsShowCommand shows a registered host.
type HostsShowCommand struct {
	apiCommand
}

// Name returns the command's name.
func (c *HostsShowCommand) Name() string { return "hosts show" }

// Synopsis returns a one-line description of the command.
func (c *HostsShowCommand) Synopsis() string { return "Show a registered host" }

// Help returns the command's help text.
func (c *HostsShowCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *HostsShowCommand) Examples() []command.Example {
	return []command.Example{{Description: "Show the host web1", Command: fmt.Sprintf("%s %s web1", c.AppName(), c.Name())}}
}

// Arguments returns the command's positional arguments.
func (c *HostsShowCommand) Arguments() []command.Argument { return []command.Argument{hostArgument} }

// FlagSet returns the command's flags.
func (c *HostsShowCommand) FlagSet() *flag.FlagSet { return c.flagSet(c.Name(), false) }

// hostText is a host for people.
func hostText(h gen.Host) string {
	seen := "never"
	if h.AgentLastSeenAt != nil {
		seen = h.AgentLastSeenAt.UTC().Format("2006-01-02T15:04:05Z")
	}
	out := fmt.Sprintf("ID:           %s\nName:         %s\nMode:         %s\nProfile:      %s (%s)\nState:        %s\nLabels:       %s\nEnrolled:     %s",
		h.Id, h.Name, hostWhere(h), cmp.Or(h.ProfileName, "deleted"), h.ProfileId, h.State, labelsText(h.Labels), h.EnrolledAt.UTC().Format("2006-01-02T15:04:05Z"))
	if h.Mode == gen.HostModeAgent {
		out += "\nAgent seen:   " + seen + "\nSSH CA:       " + trustText(h)
	}
	return printable(out)
}

// trustText says whether the host's sshd follows the SSH CA's keys.
func trustText(h gen.Host) string {
	switch {
	case h.CaTrust == nil:
		return "not reported"
	case *h.CaTrust == gen.HostCaTrustOk && h.CaTrustMatchFile != nil:
		return "trusted by sshd, except logins of a Match block that uses " + *h.CaTrustMatchFile
	case *h.CaTrust == gen.HostCaTrustOk && h.CaTrustMatchBlock != nil && *h.CaTrustMatchBlock:
		return "trusted by sshd, except logins of a Match block that uses another file"
	case *h.CaTrust == gen.HostCaTrustOk:
		return "trusted by sshd"
	case h.CaTrustError == nil:
		return "not trusted by sshd"
	}
	return "not trusted by sshd: " + *h.CaTrustError
}

// Run runs the command.
func (c *HostsShowCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		h, err := c.findHost(arguments["host"].StringValue())
		if err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(h)
		}
		c.Ui.Output(hostText(h))
		return nil
	})
}

package commands

import (
	"fmt"
	"net/http"
	"net/url"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// HostsDeregisterCommand deregisters a host.
type HostsDeregisterCommand struct {
	apiCommand
	force bool
}

// Name returns the command's name.
func (c *HostsDeregisterCommand) Name() string { return "hosts deregister" }

// Synopsis returns a one-line description of the command.
func (c *HostsDeregisterCommand) Synopsis() string { return "Deregister a host" }

// Help returns the command's help text.
func (c *HostsDeregisterCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *HostsDeregisterCommand) Examples() []command.Example {
	return []command.Example{{Description: "Deregister web1, revoking its agent's certificates",
		Command: fmt.Sprintf("%s %s web1", c.AppName(), c.Name())}}
}

// Arguments returns the command's positional arguments.
func (c *HostsDeregisterCommand) Arguments() []command.Argument {
	return []command.Argument{hostArgument}
}

// FlagSet returns the command's flags.
func (c *HostsDeregisterCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), false)
	f.BoolVar(&c.force, "force", false, "deregister a host that is gone, although the gateway is the only way in to it: if it is still there, nobody can log in to it any more (admins only while its agent is connected)")
	return f
}

// Run runs the command.
func (c *HostsDeregisterCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		h, err := c.findHost(arguments["host"].StringValue())
		if err != nil {
			return err
		}
		var out gen.HostDeregistered
		path := "/api/hosts/" + url.PathEscape(h.Id) + "/deregister"
		if c.force {
			path += "?force=true"
		}
		if err := c.call(http.MethodPost, path, nil, &out); err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(out)
		}
		c.Success(fmt.Sprintf("Deregistered %s; revoked %d join token(s) and %d agent certificate(s)", out.Host.Name,
			out.JoinTokensRevoked, out.AgentCertsRevoked))
		return nil
	})
}

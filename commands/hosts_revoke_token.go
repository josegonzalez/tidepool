package commands

import (
	"fmt"
	"net/http"
	"net/url"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"
)

// HostsRevokeTokenCommand revokes a host join token.
type HostsRevokeTokenCommand struct {
	apiCommand
}

// Name returns the command's name.
func (c *HostsRevokeTokenCommand) Name() string { return "hosts revoke-token" }

// Synopsis returns a one-line description of the command.
func (c *HostsRevokeTokenCommand) Synopsis() string { return "Revoke a host join token" }

// Help returns the command's help text.
func (c *HostsRevokeTokenCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *HostsRevokeTokenCommand) Examples() []command.Example {
	return []command.Example{{Description: "Revoke the token enroll-token printed the id of",
		Command: fmt.Sprintf("%s %s 7KQ2M4ZQ3X5V6B7N8C9D0F1G2H", c.AppName(), c.Name())}}
}

// Arguments returns the command's positional arguments.
func (c *HostsRevokeTokenCommand) Arguments() []command.Argument {
	return []command.Argument{{Name: "token-id", Description: "the token's id (not its value)", Type: command.ArgumentString}}
}

// FlagSet returns the command's flags.
func (c *HostsRevokeTokenCommand) FlagSet() *flag.FlagSet { return c.flagSet(c.Name(), false) }

// Run runs the command.
func (c *HostsRevokeTokenCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		id := arguments["token-id"].StringValue()
		if err := c.call(http.MethodDelete, "/api/host-join-tokens/"+url.PathEscape(id), nil, nil); err != nil {
			return err
		}
		c.Success("Revoked host join token " + id)
		return nil
	})
}

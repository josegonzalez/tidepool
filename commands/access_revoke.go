package commands

import (
	"fmt"
	"net/http"
	"net/url"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"
)

// AccessRevokeCommand ends a grant and closes its connections.
type AccessRevokeCommand struct {
	apiCommand
}

// Name returns the command's name.
func (c *AccessRevokeCommand) Name() string { return "access revoke" }

// Synopsis returns a one-line description of the command.
func (c *AccessRevokeCommand) Synopsis() string { return "End a grant early" }

// Help returns the command's help text.
func (c *AccessRevokeCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *AccessRevokeCommand) Examples() []command.Example {
	return []command.Example{
		{Description: "End a grant from the list of access grants", Command: fmt.Sprintf("%s %s <grant>", c.AppName(), c.Name())},
	}
}

// Arguments returns the command's positional arguments.
func (c *AccessRevokeCommand) Arguments() []command.Argument {
	return []command.Argument{
		{Name: "grant", Description: "the grant's id", Type: command.ArgumentString}}
}

// FlagSet returns the command's flags.
func (c *AccessRevokeCommand) FlagSet() *flag.FlagSet { return c.flagSet(c.Name(), false) }

// Run runs the command.
func (c *AccessRevokeCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		id := arguments["grant"].StringValue()
		if err := c.call(http.MethodDelete, "/api/access-grants/"+url.PathEscape(id), nil, nil); err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(map[string]string{"revoked": id})
		}
		c.Success("Ended grant " + id + "; its connections are closed")
		return nil
	})
}

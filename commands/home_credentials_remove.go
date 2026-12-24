package commands

import (
	"fmt"
	"net/http"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"
)

// HomeCredentialsRemoveCommand removes one of a user's home credentials
// (§7.9.6.1).
type HomeCredentialsRemoveCommand struct {
	apiCommand
}

// Name returns the command's name.
func (c *HomeCredentialsRemoveCommand) Name() string { return "home-credentials remove" }

// Synopsis returns a one-line description of the command.
func (c *HomeCredentialsRemoveCommand) Synopsis() string {
	return "Remove one of a user's network home credentials (admins)"
}

// Help returns the command's help text.
func (c *HomeCredentialsRemoveCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *HomeCredentialsRemoveCommand) Examples() []command.Example {
	return []command.Example{{Description: "Remove vera's keytab", Command: fmt.Sprintf("%s %s vera keytab", c.AppName(), c.Name())}}
}

// Arguments returns the command's positional arguments.
func (c *HomeCredentialsRemoveCommand) Arguments() []command.Argument {
	return []command.Argument{userArgument, credentialArgument}
}

// FlagSet returns the command's flags.
func (c *HomeCredentialsRemoveCommand) FlagSet() *flag.FlagSet { return c.flagSet(c.Name(), false) }

// Run runs the command.
func (c *HomeCredentialsRemoveCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		user, name := arguments["user"].StringValue(), arguments["name"].StringValue()
		userID, err := c.resolveUser(user)
		if err != nil {
			return err
		}
		if err := c.call(http.MethodDelete, homeCredentialsPath(userID, name), nil, nil); err != nil {
			return err
		}
		c.Success(fmt.Sprintf("Removed %s's home credential %s", user, name))
		return nil
	})
}

package commands

import (
	"fmt"
	"net/http"
	"net/url"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"
)

// TokensRevokeCommand revokes an API token.
type TokensRevokeCommand struct {
	apiCommand
	user string
}

// Name returns the command's name.
func (c *TokensRevokeCommand) Name() string { return "tokens revoke" }

// Synopsis returns a one-line description of the command.
func (c *TokensRevokeCommand) Synopsis() string { return "Revoke an API token" }

// Help returns the command's help text.
func (c *TokensRevokeCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *TokensRevokeCommand) Examples() []command.Example {
	app := c.AppName()
	return []command.Example{
		{Description: "Revoke one of your tokens", Command: fmt.Sprintf("%s %s tok-123", app, c.Name())},
		{Description: "Revoke another user's token (admins)", Command: fmt.Sprintf("%s %s tok-123 --user vera", app, c.Name())},
	}
}

// Arguments returns the command's positional arguments.
func (c *TokensRevokeCommand) Arguments() []command.Argument {
	return []command.Argument{{Name: "token-id", Description: "the token's id, from tokens list", Type: command.ArgumentString}}
}

// FlagSet returns the command's flags.
func (c *TokensRevokeCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), false)
	f.StringVar(&c.user, "user", "", "another user's username or id (admins)")
	return f
}

// Run runs the command.
func (c *TokensRevokeCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		id := arguments["token-id"].StringValue()
		path := "/api/me/tokens/" + url.PathEscape(id)
		if c.user != "" {
			userID, err := c.resolveUser(c.user)
			if err != nil {
				return err
			}
			path = "/api/users/" + url.PathEscape(userID) + "/tokens/" + url.PathEscape(id)
		}
		if err := c.call(http.MethodDelete, path, nil, nil); err != nil {
			return err
		}
		c.Success("Revoked token " + id)
		return nil
	})
}

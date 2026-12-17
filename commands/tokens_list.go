package commands

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// TokensListCommand lists API tokens.
type TokensListCommand struct {
	apiCommand
	user string
}

// Name returns the command's name.
func (c *TokensListCommand) Name() string { return "tokens list" }

// Synopsis returns a one-line description of the command.
func (c *TokensListCommand) Synopsis() string { return "List API tokens" }

// Help returns the command's help text.
func (c *TokensListCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *TokensListCommand) Examples() []command.Example {
	app := c.AppName()
	return []command.Example{
		{Description: "List your tokens", Command: fmt.Sprintf("%s %s", app, c.Name())},
		{Description: "List another user's tokens (admins)", Command: fmt.Sprintf("%s %s --user vera", app, c.Name())},
	}
}

// Arguments returns the command's positional arguments: none.
func (c *TokensListCommand) Arguments() []command.Argument { return []command.Argument{} }

// FlagSet returns the command's flags.
func (c *TokensListCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), true)
	f.StringVar(&c.user, "user", "", "another user's username or id (admins)")
	return f
}

// Run runs the command.
func (c *TokensListCommand) Run(args []string) int {
	return command.Execute(c, args, func(map[string]command.Argument) error {
		path := "/api/me/tokens"
		if c.user != "" {
			id, err := c.resolveUser(c.user)
			if err != nil {
				return err
			}
			path = "/api/users/" + url.PathEscape(id) + "/tokens"
		}
		var list gen.TokenList
		if err := c.call(http.MethodGet, path, nil, &list); err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(list.Items)
		}
		rows := make([][]string, 0, len(list.Items))
		for _, t := range list.Items {
			servers := strings.Join(t.Servers, ",")
			if servers == "" {
				servers = "all"
			}
			rows = append(rows, []string{t.Id, t.Name, t.Prefix + "...", string(t.Scope), servers,
				t.ExpiresAt.UTC().Format(time.RFC3339), timeValue(t.LastUsedAt)})
		}
		return c.OutputTable([]string{"ID", "Name", "Prefix", "Scope", "Servers", "Expires", "Last used"}, rows)
	})
}

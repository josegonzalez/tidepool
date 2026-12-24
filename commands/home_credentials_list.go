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

// HomeCredentialsListCommand lists a user's home credentials (§7.9.6.1).
type HomeCredentialsListCommand struct {
	apiCommand
}

// Name returns the command's name.
func (c *HomeCredentialsListCommand) Name() string { return "home-credentials list" }

// Synopsis returns a one-line description of the command.
func (c *HomeCredentialsListCommand) Synopsis() string {
	return "List a user's network home credentials, without their values (admins)"
}

// Help returns the command's help text.
func (c *HomeCredentialsListCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *HomeCredentialsListCommand) Examples() []command.Example {
	return []command.Example{{Description: "List vera's home credentials", Command: fmt.Sprintf("%s %s vera", c.AppName(), c.Name())}}
}

// Arguments returns the command's positional arguments.
func (c *HomeCredentialsListCommand) Arguments() []command.Argument {
	return []command.Argument{userArgument}
}

// FlagSet returns the command's flags.
func (c *HomeCredentialsListCommand) FlagSet() *flag.FlagSet { return c.flagSet(c.Name(), true) }

// Run runs the command.
func (c *HomeCredentialsListCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		userID, err := c.resolveUser(arguments["user"].StringValue())
		if err != nil {
			return err
		}
		var list gen.HomeCredentialList
		if err := c.call(http.MethodGet, homeCredentialsPath(userID), nil, &list); err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(list.Items)
		}
		rows := make([][]string, 0, len(list.Items))
		for _, e := range list.Items {
			state := "not set"
			if e.Set && e.SetAt != nil {
				state = "set " + e.SetAt.UTC().Format(time.RFC3339)
				if e.SetBy != nil {
					state += " by " + *e.SetBy
				}
			}
			named := strings.Join(e.Templates, ", ")
			if named == "" {
				named = "-"
			}
			rows = append(rows, []string{e.Name, state, named})
		}
		return c.OutputTable([]string{"Name", "State", "Named by"}, rows)
	})
}

// homeCredentialsPath is the API path of a user's home credentials, or
// of one of them when name is given.
func homeCredentialsPath(userID string, name ...string) string {
	p := "/api/users/" + url.PathEscape(userID) + "/home-credentials"
	for _, n := range name {
		p += "/" + url.PathEscape(n)
	}
	return p
}

// credentialArgument is a home credential's name.
var credentialArgument = command.Argument{Name: "name", Description: "the credential's name, as templates name it, such as keytab",
	Type: command.ArgumentString}

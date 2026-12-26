package commands

import (
	"fmt"
	"net/http"
	"time"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// AccessListCommand lists the access requests the caller may see.
type AccessListCommand struct {
	apiCommand
}

// Name returns the command's name.
func (c *AccessListCommand) Name() string { return "access list" }

// Synopsis returns a one-line description of the command.
func (c *AccessListCommand) Synopsis() string { return "List access requests" }

// Help returns the command's help text.
func (c *AccessListCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *AccessListCommand) Examples() []command.Example {
	return []command.Example{
		{Description: "List your requests and those you can decide on", Command: fmt.Sprintf("%s %s", c.AppName(), c.Name())},
	}
}

// Arguments returns the command's positional arguments.
func (c *AccessListCommand) Arguments() []command.Argument { return []command.Argument{} }

// FlagSet returns the command's flags.
func (c *AccessListCommand) FlagSet() *flag.FlagSet { return c.flagSet(c.Name(), true) }

// Run runs the command.
func (c *AccessListCommand) Run(args []string) int {
	return command.Execute(c, args, func(map[string]command.Argument) error {
		var list gen.AccessRequestList
		if err := c.call(http.MethodGet, "/api/access-requests", nil, &list); err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(list.Items)
		}
		rows := make([][]string, 0, len(list.Items))
		for _, r := range list.Items {
			state := string(r.State)
			if r.CanDecide {
				state += ", you can decide"
			}
			rows = append(rows, []string{r.Id, r.Username, accessLogin(r.Login, r.Sudo), printable(requestHosts(r)), requestDuration(r), state, reasonText(r.Reason)})
		}
		return c.OutputTable([]string{"ID", "User", "Login", "Hosts", "For", "State", "Reason"}, rows)
	})
}

func requestDuration(r gen.AccessRequest) string {
	return (time.Duration(r.DurationSeconds) * time.Second).String()
}

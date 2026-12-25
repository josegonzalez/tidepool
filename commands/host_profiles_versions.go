package commands

import (
	"fmt"
	"net/http"
	"strconv"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// HostProfilesVersionsCommand lists a host profile's versions.
type HostProfilesVersionsCommand struct {
	apiCommand
}

// Name returns the command's name.
func (c *HostProfilesVersionsCommand) Name() string { return "host-profiles versions" }

// Synopsis returns a one-line description of the command.
func (c *HostProfilesVersionsCommand) Synopsis() string {
	return "List a host profile's versions (admins)"
}

// Help returns the command's help text.
func (c *HostProfilesVersionsCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *HostProfilesVersionsCommand) Examples() []command.Example {
	return []command.Example{{Description: "List web's versions, newest first", Command: fmt.Sprintf("%s %s web", c.AppName(), c.Name())}}
}

// Arguments returns the command's positional arguments.
func (c *HostProfilesVersionsCommand) Arguments() []command.Argument {
	return []command.Argument{hostProfileArgument}
}

// FlagSet returns the command's flags.
func (c *HostProfilesVersionsCommand) FlagSet() *flag.FlagSet { return c.flagSet(c.Name(), true) }

// Run runs the command.
func (c *HostProfilesVersionsCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		var list gen.HostProfileVersionList
		if err := c.call(http.MethodGet, hostProfilePath(arguments["profile"].StringValue())+"/versions", nil, &list); err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(list.Items)
		}
		rows := make([][]string, 0, len(list.Items))
		for _, v := range list.Items {
			rows = append(rows, []string{"v" + strconv.Itoa(v.Version), publisher(v.PublishedBy, v.PublishedByName),
				v.PublishedAt.UTC().Format("2006-01-02T15:04:05Z")})
		}
		return c.OutputTable([]string{"Version", "Published by", "Published at"}, rows)
	})
}

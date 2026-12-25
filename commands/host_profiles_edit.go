package commands

import (
	"fmt"
	"net/http"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// HostProfilesEditCommand renames a host profile.
type HostProfilesEditCommand struct {
	apiCommand
	name string
}

// Name returns the command's name.
func (c *HostProfilesEditCommand) Name() string { return "host-profiles edit" }

// Synopsis returns a one-line description of the command.
func (c *HostProfilesEditCommand) Synopsis() string { return "Rename a host profile (admins)" }

// Help returns the command's help text.
func (c *HostProfilesEditCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *HostProfilesEditCommand) Examples() []command.Example {
	return []command.Example{{Description: "Rename web to web-prod; permission sets keep covering it",
		Command: fmt.Sprintf("%s %s web --name web-prod", c.AppName(), c.Name())}}
}

// Arguments returns the command's positional arguments.
func (c *HostProfilesEditCommand) Arguments() []command.Argument {
	return []command.Argument{hostProfileArgument}
}

// FlagSet returns the command's flags.
func (c *HostProfilesEditCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), false)
	f.StringVar(&c.name, "name", "", "the profile's new name")
	return f
}

// Run runs the command.
func (c *HostProfilesEditCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		if c.name == "" {
			return command.NewUsageError("--name is required")
		}
		arg := arguments["profile"].StringValue()
		var out gen.HostProfile
		if err := c.call(http.MethodPatch, hostProfilePath(arg), map[string]string{"name": c.name}, &out); err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(out)
		}
		c.Success(fmt.Sprintf("Renamed host profile %s to %s", arg, out.Name))
		return nil
	})
}

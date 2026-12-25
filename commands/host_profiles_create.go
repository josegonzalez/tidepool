package commands

import (
	"fmt"
	"net/http"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// HostProfilesCreateCommand creates a host profile.
type HostProfilesCreateCommand struct {
	apiCommand
	specFile string
}

// Name returns the command's name.
func (c *HostProfilesCreateCommand) Name() string { return "host-profiles create" }

// Synopsis returns a one-line description of the command.
func (c *HostProfilesCreateCommand) Synopsis() string { return "Create a host profile (admins)" }

// Help returns the command's help text.
func (c *HostProfilesCreateCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *HostProfilesCreateCommand) Examples() []command.Example {
	return []command.Example{
		{Description: "Create web from a YAML or JSON file of the fields it sets",
			Command: fmt.Sprintf("%s %s web --spec-file web.yml", c.AppName(), c.Name())},
		{Description: "Create default, inheriting every field from host_defaults",
			Command: fmt.Sprintf("%s %s default", c.AppName(), c.Name())},
	}
}

// Arguments returns the command's positional arguments.
func (c *HostProfilesCreateCommand) Arguments() []command.Argument {
	return []command.Argument{{Name: "name", Description: "the profile's name", Type: command.ArgumentString}}
}

// FlagSet returns the command's flags.
func (c *HostProfilesCreateCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), false)
	f.StringVar(&c.specFile, "spec-file", "", "a YAML or JSON file of the fields the profile sets, or - for stdin; the others inherit from host_defaults")
	return f
}

// Run runs the command.
func (c *HostProfilesCreateCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		spec, err := readSpec(c.specFile)
		if err != nil {
			return err
		}
		var p gen.HostProfile
		body := map[string]any{"name": arguments["name"].StringValue(), "spec": spec}
		if err := c.call(http.MethodPost, "/api/admin/host-profiles", body, &p); err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(p)
		}
		c.Success(fmt.Sprintf("Created host profile %s (%s) at v%d", p.Name, p.Id, p.Version))
		return nil
	})
}

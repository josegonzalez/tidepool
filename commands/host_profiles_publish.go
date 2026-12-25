package commands

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// HostProfilesPublishCommand publishes a new version of a host profile.
type HostProfilesPublishCommand struct {
	apiCommand
	specFile    string
	baseVersion int
	flags       *flag.FlagSet
}

// Name returns the command's name.
func (c *HostProfilesPublishCommand) Name() string { return "host-profiles publish" }

// Synopsis returns a one-line description of the command.
func (c *HostProfilesPublishCommand) Synopsis() string {
	return "Publish a new version of a host profile (admins)"
}

// Help returns the command's help text.
func (c *HostProfilesPublishCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *HostProfilesPublishCommand) Examples() []command.Example {
	return []command.Example{
		{Description: "Publish web's next version, which applies to its hosts at once",
			Command: fmt.Sprintf("%s %s web --spec-file web.yml", c.AppName(), c.Name())},
		{Description: "Publish web's next version only if version 3 is still the current one",
			Command: fmt.Sprintf("%s %s web --spec-file web.yml --base-version 3", c.AppName(), c.Name())},
	}
}

// Arguments returns the command's positional arguments.
func (c *HostProfilesPublishCommand) Arguments() []command.Argument {
	return []command.Argument{hostProfileArgument}
}

// FlagSet returns the command's flags.
func (c *HostProfilesPublishCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), false)
	f.StringVar(&c.specFile, "spec-file", "", "a YAML or JSON file of every field the new version sets, or - for stdin; the others inherit, all of them with {}")
	f.IntVar(&c.baseVersion, "base-version", 0, "the version the file was made from; publishing is refused if another is current")
	c.flags = f
	return f
}

// Run runs the command.
func (c *HostProfilesPublishCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		if c.specFile == "" {
			return command.NewUsageError("--spec-file is required")
		}
		spec, err := readSpec(c.specFile)
		if err != nil {
			return err
		}
		var out gen.HostProfilePublished
		path := hostProfilePath(arguments["profile"].StringValue()) + "/versions"
		body := map[string]any{"spec": spec}
		if c.flags.Changed("base-version") {
			body["base_version"] = c.baseVersion
		}
		if err := c.call(http.MethodPost, path, body, &out); err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(out)
		}
		if len(out.Changed) == 0 {
			c.Success(fmt.Sprintf("Nothing to publish: the spec is %s's current one (v%d)", out.Profile.Name, out.Profile.Version))
			return nil
		}
		c.Success(fmt.Sprintf("Published %s v%d; changed: %s", out.Profile.Name, out.Profile.Version, strings.Join(out.Changed, ", ")))
		return nil
	})
}

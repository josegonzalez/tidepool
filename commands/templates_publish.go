package commands

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// TemplatesPublishCommand publishes a new version of a template.
type TemplatesPublishCommand struct {
	apiCommand
	specFile    string
	applyPolicy bool
}

// Name returns the command's name.
func (c *TemplatesPublishCommand) Name() string { return "templates publish" }

// Synopsis returns a one-line description of the command.
func (c *TemplatesPublishCommand) Synopsis() string {
	return "Publish a new version of a template (admins)"
}

// Help returns the command's help text.
func (c *TemplatesPublishCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *TemplatesPublishCommand) Examples() []command.Example {
	return []command.Example{
		{Description: "Publish go-dev's next version from a file of the fields it sets",
			Command: fmt.Sprintf("%s %s go-dev --spec-file go-dev.yml", c.AppName(), c.Name())},
		{Description: "Publish and apply the policy changes to running servers",
			Command: fmt.Sprintf("%s %s go-dev --spec-file go-dev.yml --apply-policy", c.AppName(), c.Name())},
	}
}

// Arguments returns the command's positional arguments.
func (c *TemplatesPublishCommand) Arguments() []command.Argument {
	return []command.Argument{templateArgument}
}

// FlagSet returns the command's flags.
func (c *TemplatesPublishCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), false)
	f.StringVar(&c.specFile, "spec-file", "", "a YAML or JSON file of every field the new version sets, or - for stdin; the others inherit, all of them with {}")
	f.BoolVar(&c.applyPolicy, "apply-policy", false, "apply the new version's policy changes to running servers")
	return f
}

// Run runs the command.
func (c *TemplatesPublishCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		if c.specFile == "" {
			return command.NewUsageError("--spec-file is required")
		}
		spec, err := readSpec(c.specFile)
		if err != nil {
			return err
		}
		t, err := c.resolveTemplate(arguments["template"].StringValue())
		if err != nil {
			return err
		}
		var out gen.TemplatePublished
		body := map[string]any{"spec": spec, "apply_policy_to_running": c.applyPolicy}
		if err := c.call(http.MethodPost, "/api/admin/templates/"+url.PathEscape(t.Id)+"/versions", body, &out); err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(out)
		}
		if out.Template.Version == t.Version {
			c.Success(fmt.Sprintf("Nothing to publish: the spec is %s's current one (v%d)", t.Name, t.Version))
			return nil
		}
		msg := fmt.Sprintf("Published %s v%d", out.Template.Name, out.Template.Version)
		if len(out.Changed) > 0 {
			msg += "; changed: " + strings.Join(out.Changed, ", ")
		}
		c.Success(msg)
		return nil
	})
}

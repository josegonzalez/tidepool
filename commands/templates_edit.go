package commands

import (
	"fmt"
	"net/http"
	"net/url"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// TemplatesEditCommand renames a template.
type TemplatesEditCommand struct {
	apiCommand
	name string
}

// Name returns the command's name.
func (c *TemplatesEditCommand) Name() string { return "templates edit" }

// Synopsis returns a one-line description of the command.
func (c *TemplatesEditCommand) Synopsis() string { return "Rename a template (admins)" }

// Help returns the command's help text.
func (c *TemplatesEditCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *TemplatesEditCommand) Examples() []command.Example {
	return []command.Example{{Description: "Rename go-dev to golang; permission sets keep allowing it",
		Command: fmt.Sprintf("%s %s go-dev --name golang", c.AppName(), c.Name())}}
}

// Arguments returns the command's positional arguments.
func (c *TemplatesEditCommand) Arguments() []command.Argument {
	return []command.Argument{templateArgument}
}

// FlagSet returns the command's flags.
func (c *TemplatesEditCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), false)
	f.StringVar(&c.name, "name", "", "the template's new name")
	return f
}

// Run runs the command.
func (c *TemplatesEditCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		if c.name == "" {
			return command.NewUsageError("--name is required")
		}
		t, err := c.resolveTemplate(arguments["template"].StringValue())
		if err != nil {
			return err
		}
		var out gen.Template
		if err := c.call(http.MethodPatch, "/api/admin/templates/"+url.PathEscape(t.Id), map[string]string{"name": c.name}, &out); err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(out)
		}
		c.Success(fmt.Sprintf("Renamed template %s to %s", t.Name, out.Name))
		return nil
	})
}

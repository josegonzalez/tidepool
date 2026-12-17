package commands

import (
	"fmt"
	"net/http"
	"net/url"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"
)

// TemplatesDeleteCommand deletes a template.
type TemplatesDeleteCommand struct {
	apiCommand
}

// Name returns the command's name.
func (c *TemplatesDeleteCommand) Name() string { return "templates delete" }

// Synopsis returns a one-line description of the command.
func (c *TemplatesDeleteCommand) Synopsis() string {
	return "Delete a template and its versions (admins)"
}

// Help returns the command's help text.
func (c *TemplatesDeleteCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *TemplatesDeleteCommand) Examples() []command.Example {
	return []command.Example{{Description: "Delete go-dev", Command: fmt.Sprintf("%s %s go-dev", c.AppName(), c.Name())}}
}

// Arguments returns the command's positional arguments.
func (c *TemplatesDeleteCommand) Arguments() []command.Argument {
	return []command.Argument{templateArgument}
}

// FlagSet returns the command's flags.
func (c *TemplatesDeleteCommand) FlagSet() *flag.FlagSet { return c.flagSet(c.Name(), false) }

// Run runs the command.
func (c *TemplatesDeleteCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		t, err := c.resolveTemplate(arguments["template"].StringValue())
		if err != nil {
			return err
		}
		if err := c.call(http.MethodDelete, "/api/admin/templates/"+url.PathEscape(t.Id), nil, nil); err != nil {
			return err
		}
		c.Success("Deleted template " + t.Name)
		return nil
	})
}

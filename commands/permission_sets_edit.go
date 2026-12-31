package commands

import (
	"fmt"
	"net/http"
	"net/url"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/visible"
)

// PermissionSetsEditCommand changes a permission set.
type PermissionSetsEditCommand struct {
	apiCommand
	name            string
	description     string
	permissionsFile string
	flags           *flag.FlagSet
}

// Name returns the command's name.
func (c *PermissionSetsEditCommand) Name() string { return "permission-sets edit" }

// Synopsis returns a one-line description of the command.
func (c *PermissionSetsEditCommand) Synopsis() string { return "Change a permission set (admins)" }

// Help returns the command's help text.
func (c *PermissionSetsEditCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *PermissionSetsEditCommand) Examples() []command.Example {
	app := c.AppName()
	return []command.Example{
		{Description: "Replace a set's permissions", Command: fmt.Sprintf("%s %s go-devs --permissions-file go-devs.yml", app, c.Name())},
		{Description: "Rename a set", Command: fmt.Sprintf("%s %s go-devs --name gophers", app, c.Name())},
	}
}

// Arguments returns the command's positional arguments.
func (c *PermissionSetsEditCommand) Arguments() []command.Argument {
	return []command.Argument{setArgument}
}

// FlagSet returns the command's flags.
func (c *PermissionSetsEditCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), false)
	f.StringVar(&c.name, "name", "", "the set's new name")
	f.StringVar(&c.description, "description", "", "what the set is for")
	f.StringVar(&c.permissionsFile, "permissions-file", "", "a YAML or JSON permissions document replacing the set's, or - for stdin")
	c.flags = f
	return f
}

// Run runs the command.
func (c *PermissionSetsEditCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		in := permSetBody{Name: optional(c.flags, "name", c.name), Description: optional(c.flags, "description", c.description)}
		if c.permissionsFile != "" {
			p, err := readPermissions(c.permissionsFile)
			if err != nil {
				return err
			}
			in.Permissions = p
		}
		if in.Name == nil && in.Description == nil && in.Permissions == nil {
			return command.NewUsageError("pass --name, --description or --permissions-file")
		}
		set, err := c.resolveSet(arguments["set"].StringValue())
		if err != nil {
			return err
		}
		var s gen.PermissionSet
		if err := c.call(http.MethodPatch, "/api/admin/permission-sets/"+url.PathEscape(set.Id), in, &s); err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(s)
		}
		c.Success("Updated permission set " + visible.Line(s.Name))
		return nil
	})
}

package commands

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/visible"
)

// PermissionSetsShowCommand shows a permission set.
type PermissionSetsShowCommand struct {
	apiCommand
}

// Name returns the command's name.
func (c *PermissionSetsShowCommand) Name() string { return "permission-sets show" }

// Synopsis returns a one-line description of the command.
func (c *PermissionSetsShowCommand) Synopsis() string { return "Show a permission set (admins)" }

// Help returns the command's help text.
func (c *PermissionSetsShowCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *PermissionSetsShowCommand) Examples() []command.Example {
	return []command.Example{{Description: "Show the viewer set", Command: fmt.Sprintf("%s %s viewer", c.AppName(), c.Name())}}
}

// Arguments returns the command's positional arguments.
func (c *PermissionSetsShowCommand) Arguments() []command.Argument {
	return []command.Argument{setArgument}
}

// FlagSet returns the command's flags.
func (c *PermissionSetsShowCommand) FlagSet() *flag.FlagSet { return c.flagSet(c.Name(), false) }

// Run runs the command.
func (c *PermissionSetsShowCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		s, err := c.resolveSet(arguments["set"].StringValue())
		if err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(s)
		}
		perms, err := json.MarshalIndent(s.Permissions, "", "  ")
		if err != nil {
			return command.Internal(err)
		}
		c.Ui.Output(fmt.Sprintf("ID:           %s\nName:         %s\nDescription:  %s\nSource:       %s\nRead only:    %t\nTemplates:    %s\nPermissions:\n%s",
			s.Id, visible.Line(s.Name), visible.Line(stringValue(s.Description)), s.Source, s.ReadOnly, templateRefsText(s.Templates), visible.JSON(string(perms))))
		return nil
	})
}

// setArgument is a permission set named by its name or id.
var setArgument = command.Argument{Name: "set", Description: "the permission set's name or id", Type: command.ArgumentString}

// templateRefsText lists a set's templates by name, with the id each is
// stored as or resolves to, and marks the ones that no longer exist.
func templateRefsText(refs *[]gen.TemplateRef) string {
	if refs == nil || len(*refs) == 0 {
		return "none"
	}
	parts := make([]string, len(*refs))
	for i, r := range *refs {
		switch {
		case r.Id == nil:
			parts[i] = stringValue(r.Name) + " (no such template)"
		case r.Name == nil:
			parts[i] = *r.Id + " (deleted)"
		case *r.Id == *r.Name:
			parts[i] = *r.Name
		default:
			parts[i] = *r.Name + " (" + *r.Id + ")"
		}
	}
	return strings.Join(parts, ", ")
}

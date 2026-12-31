package commands

import (
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"
	"go.yaml.in/yaml/v3"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/visible"
)

// PermissionSetsCreateCommand creates a permission set.
type PermissionSetsCreateCommand struct {
	apiCommand
	description     string
	permissionsFile string
	flags           *flag.FlagSet
}

// Name returns the command's name.
func (c *PermissionSetsCreateCommand) Name() string { return "permission-sets create" }

// Synopsis returns a one-line description of the command.
func (c *PermissionSetsCreateCommand) Synopsis() string { return "Create a permission set (admins)" }

// Help returns the command's help text.
func (c *PermissionSetsCreateCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *PermissionSetsCreateCommand) Examples() []command.Example {
	return []command.Example{{Description: "Create a set from a YAML or JSON permissions document",
		Command: fmt.Sprintf("%s %s go-devs --permissions-file go-devs.yml", c.AppName(), c.Name())}}
}

// Arguments returns the command's positional arguments.
func (c *PermissionSetsCreateCommand) Arguments() []command.Argument {
	return []command.Argument{{Name: "name", Description: "the set's name", Type: command.ArgumentString}}
}

// FlagSet returns the command's flags.
func (c *PermissionSetsCreateCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), false)
	f.StringVar(&c.description, "description", "", "what the set is for")
	f.StringVar(&c.permissionsFile, "permissions-file", "", "a YAML or JSON permissions document, or - for stdin (default: no permissions)")
	c.flags = f
	return f
}

// Run runs the command.
func (c *PermissionSetsCreateCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		name := arguments["name"].StringValue()
		in := permSetBody{Name: &name, Description: optional(c.flags, "description", c.description)}
		if c.permissionsFile != "" {
			p, err := readPermissions(c.permissionsFile)
			if err != nil {
				return err
			}
			in.Permissions = p
		}
		var s gen.PermissionSet
		if err := c.call(http.MethodPost, "/api/admin/permission-sets", in, &s); err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(s)
		}
		c.Success(fmt.Sprintf("Created permission set %s (%s)", visible.Line(s.Name), s.Id))
		return nil
	})
}

// permSetBody is the body of a permission set create or update.
type permSetBody struct {
	Name        *string                  `json:"name,omitempty"`
	Description *string                  `json:"description,omitempty"`
	Permissions *permissions.Permissions `json:"permissions,omitempty"`
}

// readPermissions reads a permissions document (PRD §7.26.4) in YAML or
// JSON from a file, or stdin for `-`.
func readPermissions(path string) (*permissions.Permissions, error) {
	r, err := command.OpenInput(path)
	if err != nil {
		return nil, command.NewUserError("can't read the permissions: "+err.Error(), "")
	}
	defer func() { _ = r.Close() }()
	dec := yaml.NewDecoder(r)
	dec.KnownFields(true)
	var p permissions.Permissions
	if err := dec.Decode(&p); err != nil && !errors.Is(err, io.EOF) {
		return nil, command.NewUserError("the permissions document isn't valid: "+err.Error(), "")
	}
	if err := p.Validate(); err != nil {
		return nil, command.NewUserError("the permissions document isn't valid: "+err.Error(), "")
	}
	return &p, nil
}

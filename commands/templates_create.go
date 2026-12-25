package commands

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"
	"go.yaml.in/yaml/v3"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// TemplatesCreateCommand creates a template.
type TemplatesCreateCommand struct {
	apiCommand
	specFile string
}

// Name returns the command's name.
func (c *TemplatesCreateCommand) Name() string { return "templates create" }

// Synopsis returns a one-line description of the command.
func (c *TemplatesCreateCommand) Synopsis() string { return "Create a template (admins)" }

// Help returns the command's help text.
func (c *TemplatesCreateCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *TemplatesCreateCommand) Examples() []command.Example {
	return []command.Example{{Description: "Create go-dev from a YAML or JSON file of the fields it sets",
		Command: fmt.Sprintf("%s %s go-dev --spec-file go-dev.yml", c.AppName(), c.Name())}}
}

// Arguments returns the command's positional arguments.
func (c *TemplatesCreateCommand) Arguments() []command.Argument {
	return []command.Argument{{Name: "name", Description: "the template's name", Type: command.ArgumentString}}
}

// FlagSet returns the command's flags.
func (c *TemplatesCreateCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), false)
	f.StringVar(&c.specFile, "spec-file", "", "a YAML or JSON file of the fields the template sets, or - for stdin; the others inherit from the defaults block")
	return f
}

// Run runs the command.
func (c *TemplatesCreateCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		spec, err := readSpec(c.specFile)
		if err != nil {
			return err
		}
		var t gen.Template
		body := map[string]any{"name": arguments["name"].StringValue(), "spec": spec}
		if err := c.call(http.MethodPost, "/api/admin/templates", body, &t); err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(t)
		}
		c.Success(fmt.Sprintf("Created template %s (%s) at v%d", t.Name, t.Id, t.Version))
		return nil
	})
}

// readSpec reads the fields a template version sets, in YAML or JSON,
// from a file or stdin for `-`; no path sets nothing. The file holds one
// document, an object. One with nothing in it is refused, as publishing
// it would clear every field: that takes an explicit {}.
func readSpec(path string) (json.RawMessage, error) {
	if path == "" {
		return json.RawMessage("{}"), nil
	}
	r, err := command.OpenInput(path)
	if err != nil {
		return nil, command.NewUserError("can't read the spec: "+err.Error(), "")
	}
	defer func() { _ = r.Close() }()
	dec := yaml.NewDecoder(r)
	var m map[string]any
	if err := dec.Decode(&m); err != nil && !errors.Is(err, io.EOF) {
		return nil, command.NewUserError("the spec isn't a YAML or JSON object: "+err.Error(), "")
	}
	if m == nil {
		return nil, command.NewUserError("the spec is empty", "write {} to set no fields, so that every one inherits")
	}
	if err := dec.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		return nil, command.NewUserError("the spec must be one YAML or JSON document", "")
	}
	data, err := json.Marshal(m)
	if err != nil {
		return nil, command.NewUserError("the spec holds values JSON can't carry: "+err.Error(), "")
	}
	return data, nil
}

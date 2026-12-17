package commands

import (
	"fmt"
	"net/http"
	"strconv"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// TemplatesListCommand lists templates.
type TemplatesListCommand struct {
	apiCommand
	all bool
}

// Name returns the command's name.
func (c *TemplatesListCommand) Name() string { return "templates list" }

// Synopsis returns a one-line description of the command.
func (c *TemplatesListCommand) Synopsis() string { return "List the templates you may use" }

// Help returns the command's help text.
func (c *TemplatesListCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *TemplatesListCommand) Examples() []command.Example {
	return []command.Example{
		{Description: "List the templates your permission sets allow", Command: fmt.Sprintf("%s %s", c.AppName(), c.Name())},
		{Description: "List every template, usable or not (admins)", Command: fmt.Sprintf("%s %s --all", c.AppName(), c.Name())},
	}
}

// Arguments returns the command's positional arguments: none.
func (c *TemplatesListCommand) Arguments() []command.Argument { return []command.Argument{} }

// FlagSet returns the command's flags.
func (c *TemplatesListCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), true)
	f.BoolVar(&c.all, "all", false, "list every template, including ones that can't be used (admins)")
	return f
}

// Run runs the command.
func (c *TemplatesListCommand) Run(args []string) int {
	return command.Execute(c, args, func(map[string]command.Argument) error {
		headers := []string{"ID", "Name", "Version", "Provider", "Status"}
		if c.all {
			var list gen.TemplateList
			if err := c.call(http.MethodGet, "/api/admin/templates", nil, &list); err != nil {
				return err
			}
			if c.IsJSON() {
				return c.OutputJSON(list.Items)
			}
			rows := make([][]string, 0, len(list.Items))
			for _, t := range list.Items {
				rows = append(rows, []string{t.Id, t.Name, "v" + strconv.Itoa(t.Version), t.Settings.Provider, templateStatus(t)})
			}
			return c.OutputTable(headers, rows)
		}
		// The templates the caller may use, all usable.
		var list gen.TemplateSummaryList
		if err := c.call(http.MethodGet, "/api/templates", nil, &list); err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(list.Items)
		}
		rows := make([][]string, 0, len(list.Items))
		for _, t := range list.Items {
			rows = append(rows, []string{t.Id, t.Name, "v" + strconv.Itoa(t.Version), t.Provider, "usable"})
		}
		return c.OutputTable(headers, rows)
	})
}

// templateStatus is whether servers can be made from t, and why not.
func templateStatus(t gen.Template) string {
	switch {
	case boolValue(t.HiddenByConfig):
		return "hidden by config"
	case len(t.Problems) > 0:
		return strconv.Itoa(len(t.Problems)) + " problem(s)"
	case t.Source == gen.TemplateSourceConfig:
		return "usable (config)"
	}
	return "usable"
}

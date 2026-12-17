package commands

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// TemplatesVersionsCommand lists a template's versions.
type TemplatesVersionsCommand struct {
	apiCommand
}

// Name returns the command's name.
func (c *TemplatesVersionsCommand) Name() string { return "templates versions" }

// Synopsis returns a one-line description of the command.
func (c *TemplatesVersionsCommand) Synopsis() string { return "List a template's versions (admins)" }

// Help returns the command's help text.
func (c *TemplatesVersionsCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *TemplatesVersionsCommand) Examples() []command.Example {
	return []command.Example{{Description: "List go-dev's versions, newest first", Command: fmt.Sprintf("%s %s go-dev", c.AppName(), c.Name())}}
}

// Arguments returns the command's positional arguments.
func (c *TemplatesVersionsCommand) Arguments() []command.Argument {
	return []command.Argument{templateArgument}
}

// FlagSet returns the command's flags.
func (c *TemplatesVersionsCommand) FlagSet() *flag.FlagSet { return c.flagSet(c.Name(), true) }

// Run runs the command.
func (c *TemplatesVersionsCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		t, err := c.resolveTemplate(arguments["template"].StringValue())
		if err != nil {
			return err
		}
		var list gen.TemplateVersionList
		if err := c.call(http.MethodGet, "/api/admin/templates/"+url.PathEscape(t.Id)+"/versions", nil, &list); err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(list.Items)
		}
		rows := make([][]string, 0, len(list.Items))
		for _, v := range list.Items {
			rows = append(rows, []string{"v" + strconv.Itoa(v.Version), publisher(v.PublishedBy, v.PublishedByName),
				v.PublishedAt.UTC().Format("2006-01-02T15:04:05Z"), strconv.FormatBool(v.ApplyPolicyToRunning)})
		}
		return c.OutputTable([]string{"Version", "Published by", "Published at", "Policy applied"}, rows)
	})
}

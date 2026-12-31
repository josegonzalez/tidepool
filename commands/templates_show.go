package commands

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/visible"
)

// TemplatesShowCommand shows a template and the settings in effect.
type TemplatesShowCommand struct {
	apiCommand
	version int
}

// Name returns the command's name.
func (c *TemplatesShowCommand) Name() string { return "templates show" }

// Synopsis returns a one-line description of the command.
func (c *TemplatesShowCommand) Synopsis() string { return "Show a template and its settings" }

// Help returns the command's help text.
func (c *TemplatesShowCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *TemplatesShowCommand) Examples() []command.Example {
	return []command.Example{
		{Description: "Show the go-dev template", Command: fmt.Sprintf("%s %s go-dev", c.AppName(), c.Name())},
		{Description: "Show version 3 of go-dev (admins)", Command: fmt.Sprintf("%s %s go-dev --version 3", c.AppName(), c.Name())},
	}
}

// Arguments returns the command's positional arguments.
func (c *TemplatesShowCommand) Arguments() []command.Argument {
	return []command.Argument{templateArgument}
}

// FlagSet returns the command's flags.
func (c *TemplatesShowCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), false)
	f.IntVar(&c.version, "version", 0, "show this version instead of the current one (admins)")
	return f
}

// Run runs the command.
func (c *TemplatesShowCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		arg := arguments["template"].StringValue()
		t, err := c.resolveTemplate(arg)
		if isStatus(err, http.StatusForbidden) && c.version == 0 {
			// Not an admin: the summary of a template the caller may use.
			s, err := c.resolveSummary(arg)
			if err != nil {
				return err
			}
			if c.IsJSON() {
				return c.OutputJSON(s)
			}
			c.Ui.Output(printable(fmt.Sprintf("ID:           %s\nName:         %s\nVersion:      %d\nSettings:\n%s",
				s.Id, s.Name, s.Version, valuesText(s, []string{"id", "name", "version"}, nil))))
			return nil
		}
		if err != nil {
			return err
		}
		if c.version > 0 {
			var v gen.TemplateVersion
			if err := c.call(http.MethodGet, "/api/admin/templates/"+url.PathEscape(t.Id)+"/versions/"+strconv.Itoa(c.version), nil, &v); err != nil {
				return err
			}
			if c.IsJSON() {
				return c.OutputJSON(v)
			}
			c.Ui.Output(printable(fmt.Sprintf("Template:     %s (%s)\nVersion:      %d\nPublished:    %s by %s\nProblems:     %s\nSettings (* set by this version):\n%s",
				t.Name, t.Id, v.Version, v.PublishedAt.UTC().Format("2006-01-02T15:04:05Z"), publisher(v.PublishedBy, v.PublishedByName),
				listOrNone(v.Problems), settingsText(v.Settings, specKeys(v.Spec)))))
			return nil
		}
		if c.IsJSON() {
			return c.OutputJSON(t)
		}
		c.Ui.Output(printable(fmt.Sprintf("ID:           %s\nName:         %s\nSource:       %s\nVersion:      %d\nPublished:    %s by %s\nStatus:       %s\nProblems:     %s\nSettings (* set by the template, the others inherit from the defaults):\n%s",
			t.Id, t.Name, t.Source, t.Version, t.PublishedAt.UTC().Format("2006-01-02T15:04:05Z"), publisher(t.PublishedBy, t.PublishedByName),
			templateStatus(t), listOrNone(t.Problems), settingsText(t.Settings, t.Overridden))))
		return nil
	})
}

// printable is text about to be printed, put together from Tidepool's words
// and pieces that went through visible.Line or its like, with whatever is
// still hidden in it escaped. It is a second line of defense: it can't tell a
// piece's line breaks and typed escapes from Tidepool's, so each piece that
// others wrote is escaped before it is put in.
func printable(s string) string { return visible.Rest(s) }

// templateArgument is a template named by its name or id.
var templateArgument = command.Argument{Name: "template", Description: "the template's name or id", Type: command.ArgumentString}

// resolveTemplate returns the template named by arg, an id or a name,
// from every template; it needs an admin.
func (c *apiCommand) resolveTemplate(arg string) (gen.Template, error) {
	var list gen.TemplateList
	if err := c.call(http.MethodGet, "/api/admin/templates", nil, &list); err != nil {
		return gen.Template{}, err
	}
	for _, t := range list.Items {
		if t.Id == arg {
			return t, nil
		}
	}
	for _, t := range list.Items {
		if strings.EqualFold(t.Name, arg) && !boolValue(t.HiddenByConfig) {
			return t, nil
		}
	}
	return gen.Template{}, command.NewUserError(fmt.Sprintf("no template %q", arg), "List templates with `tidepool templates list`.")
}

// resolveSummary returns the summary of the template named by arg, an id
// or a name, from the ones the caller may use.
func (c *apiCommand) resolveSummary(arg string) (gen.TemplateSummary, error) {
	var list gen.TemplateSummaryList
	if err := c.call(http.MethodGet, "/api/templates", nil, &list); err != nil {
		return gen.TemplateSummary{}, err
	}
	for _, t := range list.Items {
		if t.Id == arg {
			return t, nil
		}
	}
	for _, t := range list.Items {
		if strings.EqualFold(t.Name, arg) {
			return t, nil
		}
	}
	return gen.TemplateSummary{}, command.NewUserError(fmt.Sprintf("no template %q", arg), "List templates with `tidepool templates list`.")
}

func publisher(id string, name *string) string {
	if name != nil {
		return *name
	}
	return id
}

func listOrNone(items []string) string {
	if len(items) == 0 {
		return "none"
	}
	return "\n  " + strings.Join(shownLines(items), "\n  ")
}

// shownLines shows each of items on a line of its own.
func shownLines(items []string) []string {
	out := make([]string, len(items))
	for i, it := range items {
		out[i] = visible.Line(it)
	}
	return out
}

// shownUnder shows text of several lines, such as a script, with each line
// after the first below a bar at the indent, so that none can pass for a line
// of Tidepool's.
func shownUnder(s string, indent int) string {
	return strings.ReplaceAll(visible.Text(s), "\n", "\n"+strings.Repeat(" ", indent)+"| ")
}

// specKeys is the dotted keys a spec sets.
func specKeys(spec gen.TemplateSpec) []string { return specKeysOf(spec) }

// specKeysOf is the dotted keys a spec of any kind sets.
func specKeysOf(spec any) []string {
	var m map[string]any
	data, _ := json.Marshal(spec)
	_ = json.Unmarshal(data, &m)
	flat := map[string]string{}
	flatten("", m, flat)
	keys := make([]string, 0, len(flat))
	for k := range flat {
		keys = append(keys, k)
	}
	return keys
}

// settingsText lists the settings as "key: value", one per line, sorted,
// with a * before the keys in set.
func settingsText(settings gen.TemplateSettings, set []string) string {
	return valuesText(settings, nil, set)
}

// valuesText lists v's fields, as JSON names them, as "key: value", one
// per line, sorted, leaving out the keys in skip, with a * before the
// keys in set.
func valuesText(v any, skip, set []string) string {
	var m map[string]any
	data, _ := json.Marshal(v)
	_ = json.Unmarshal(data, &m)
	for _, k := range skip {
		delete(m, k)
	}
	flat := map[string]string{}
	flatten("", m, flat)
	keys := make([]string, 0, len(flat))
	for k := range flat {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		mark := " "
		if slices.Contains(set, k) {
			mark = "*"
		}
		fmt.Fprintf(&b, " %s %s: %s\n", mark, visible.Line(k), shownUnder(flat[k], 6))
	}
	return strings.TrimSuffix(b.String(), "\n")
}

func flatten(prefix string, m map[string]any, out map[string]string) {
	for k, v := range m {
		switch e := v.(type) {
		case map[string]any:
			flatten(prefix+k+".", e, out)
		case []any:
			parts := make([]string, len(e))
			for i, p := range e {
				parts[i] = fmt.Sprint(p)
			}
			out[prefix+k] = "[" + strings.Join(parts, ", ") + "]"
		default:
			out[prefix+k] = fmt.Sprint(e)
		}
	}
}

package commands

import (
	"fmt"
	"net/http"
	"net/url"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// HostsLabelsCommand shows or edits a host's labels.
type HostsLabelsCommand struct {
	apiCommand
	set, remove []string
}

// Name returns the command's name.
func (c *HostsLabelsCommand) Name() string { return "hosts labels" }

// Synopsis returns a one-line description of the command.
func (c *HostsLabelsCommand) Synopsis() string { return "Show or edit a host's labels" }

// Help returns the command's help text.
func (c *HostsLabelsCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *HostsLabelsCommand) Examples() []command.Example {
	return []command.Example{
		{Description: "Show web1's labels", Command: fmt.Sprintf("%s %s web1", c.AppName(), c.Name())},
		{Description: "Set env and remove zone", Command: fmt.Sprintf("%s %s web1 --label env=prod --unset-label zone", c.AppName(), c.Name())},
	}
}

// Arguments returns the command's positional arguments.
func (c *HostsLabelsCommand) Arguments() []command.Argument { return []command.Argument{hostArgument} }

// FlagSet returns the command's flags.
func (c *HostsLabelsCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), false)
	f.StringArrayVar(&c.set, "label", nil, "a label to set, as key=value; repeat for more")
	f.StringArrayVar(&c.remove, "unset-label", nil, "a label key to remove; repeat for more")
	return f
}

// Run runs the command.
func (c *HostsLabelsCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		set, err := parseLabels("label", c.set)
		if err != nil {
			return err
		}
		h, err := c.findHost(arguments["host"].StringValue())
		if err != nil {
			return err
		}
		if set != nil || c.remove != nil {
			body := gen.HostLabelsChange{}
			if set != nil {
				l := gen.HostLabels(set)
				body.Set = &l
			}
			if c.remove != nil {
				body.Remove = &c.remove
			}
			if err := c.call(http.MethodPatch, "/api/hosts/"+url.PathEscape(h.Id)+"/labels", body, &h); err != nil {
				return err
			}
		}
		if c.IsJSON() {
			return c.OutputJSON(h.Labels)
		}
		rows := make([][]string, 0, len(h.Labels))
		for _, l := range h.Labels {
			rows = append(rows, []string{l.Key, l.Value, string(l.Source)})
		}
		return c.OutputTable([]string{"Key", "Value", "Source"}, rows)
	})
}

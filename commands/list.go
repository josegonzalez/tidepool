package commands

import (
	"fmt"
	"net/http"
	"net/url"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// ListCommand lists servers.
type ListCommand struct {
	apiCommand
	owner    string
	state    string
	template string
}

// Name returns the command's name.
func (c *ListCommand) Name() string { return "list" }

// Synopsis returns a one-line description of the command.
func (c *ListCommand) Synopsis() string { return "List servers" }

// Help returns the command's help text.
func (c *ListCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *ListCommand) Examples() []command.Example {
	return []command.Example{
		{Description: "List your servers (every server, for admins)", Command: fmt.Sprintf("%s %s", c.AppName(), c.Name())},
		{Description: "List bob's running servers (admins)", Command: fmt.Sprintf("%s %s --owner bob --state running", c.AppName(), c.Name())},
		{Description: "List terminated servers", Command: fmt.Sprintf("%s %s --state terminated", c.AppName(), c.Name())},
	}
}

// Arguments returns the command's positional arguments: none.
func (c *ListCommand) Arguments() []command.Argument { return []command.Argument{} }

// FlagSet returns the command's flags.
func (c *ListCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), true)
	f.StringVar(&c.owner, "owner", "", "only this owner's servers, by username or id (admins)")
	f.StringVar(&c.state, "state", "", "only servers in this state; terminated ones are listed only with --state terminated")
	f.StringVar(&c.template, "template", "", "only servers made from this template, by id")
	return f
}

// Run runs the command.
func (c *ListCommand) Run(args []string) int {
	return command.Execute(c, args, func(map[string]command.Argument) error {
		q := url.Values{"limit": {"200"}}
		for k, v := range map[string]string{"owner": c.owner, "state": c.state, "template": c.template} {
			if v != "" {
				q.Set(k, v)
			}
		}
		items := []gen.VM{}
		for {
			var page gen.VMPage
			if err := c.call(http.MethodGet, "/api/vms?"+q.Encode(), nil, &page); err != nil {
				return err
			}
			items = append(items, page.Items...)
			if page.NextCursor == nil {
				break
			}
			q.Set("cursor", *page.NextCursor)
		}
		if c.IsJSON() {
			return c.OutputJSON(items)
		}
		rows := make([][]string, 0, len(items))
		for _, v := range items {
			state := string(v.State)
			if v.WaitingForProvider {
				state += " (waiting for provider)"
			}
			if v.AgentMissing {
				state += " (agent missing)"
			}
			if v.Warning != nil {
				state += " (" + warningText(*v.Warning) + ")"
			}
			if v.Access != nil {
				state += " (shared with you)"
			}
			rows = append(rows, []string{v.Id, v.Name, v.Owner, v.Template, v.Region, state})
		}
		return c.OutputTable([]string{"ID", "Name", "Owner", "Template", "Region", "State"}, rows)
	})
}

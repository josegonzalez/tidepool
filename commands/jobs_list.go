package commands

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// JobsListCommand lists non-interactive jobs (PRD §7.31).
type JobsListCommand struct {
	apiCommand
	owner string
	state string
}

// Name returns the command's name.
func (c *JobsListCommand) Name() string { return "jobs list" }

// Synopsis returns a one-line description of the command.
func (c *JobsListCommand) Synopsis() string { return "List jobs" }

// Help returns the command's help text.
func (c *JobsListCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *JobsListCommand) Examples() []command.Example {
	return []command.Example{
		{Description: "List your jobs (every job, for admins)", Command: fmt.Sprintf("%s %s", c.AppName(), c.Name())},
		{Description: "List bob's failed jobs (admins)", Command: fmt.Sprintf("%s %s --owner bob --state failed", c.AppName(), c.Name())},
	}
}

// Arguments returns the command's positional arguments: none.
func (c *JobsListCommand) Arguments() []command.Argument { return []command.Argument{} }

// FlagSet returns the command's flags.
func (c *JobsListCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), true)
	f.StringVar(&c.owner, "owner", "", "only this user's jobs, by username or id (admins)")
	f.StringVar(&c.state, "state", "", "only jobs in this state, such as running or failed")
	return f
}

// Run runs the command.
func (c *JobsListCommand) Run(args []string) int {
	return command.Execute(c, args, func(map[string]command.Argument) error {
		q := url.Values{"limit": {"200"}}
		if c.owner != "" {
			q.Set("owner", c.owner)
		}
		if c.state != "" {
			q.Set("state", c.state)
		}
		items := []gen.RunJob{}
		for {
			var page gen.RunJobPage
			if err := c.call(http.MethodGet, "/api/jobs?"+q.Encode(), nil, &page); err != nil {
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
		for _, j := range items {
			exit := ""
			if j.ExitCode != nil {
				exit = strconv.Itoa(*j.ExitCode)
			}
			cmd := strings.Join(strings.Fields(printable(j.Command)), " ")
			if len(cmd) > 48 {
				cmd = strings.ToValidUTF8(cmd[:45], "") + "..."
			}
			rows = append(rows, []string{j.Id, strings.ReplaceAll(string(j.State), "_", " "), exit, j.Owner, j.Template,
				j.CreatedAt.UTC().Format(time.RFC3339), cmd})
		}
		return c.OutputTable([]string{"ID", "State", "Exit", "Owner", "Template", "Created", "Command"}, rows)
	})
}

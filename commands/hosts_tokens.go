package commands

import (
	"cmp"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// HostsTokensCommand lists the host join tokens that can still be used.
type HostsTokensCommand struct {
	apiCommand
}

// Name returns the command's name.
func (c *HostsTokensCommand) Name() string { return "hosts tokens" }

// Synopsis returns a one-line description of the command.
func (c *HostsTokensCommand) Synopsis() string {
	return "List the host join tokens that can still be used"
}

// Help returns the command's help text.
func (c *HostsTokensCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *HostsTokensCommand) Examples() []command.Example {
	return []command.Example{{Description: "List everyone's unused join tokens, without their values, as an admin",
		Command: fmt.Sprintf("%s %s", c.AppName(), c.Name())}}
}

// Arguments returns the command's positional arguments: none.
func (c *HostsTokensCommand) Arguments() []command.Argument { return []command.Argument{} }

// FlagSet returns the command's flags.
func (c *HostsTokensCommand) FlagSet() *flag.FlagSet { return c.flagSet(c.Name(), true) }

// Run runs the command.
func (c *HostsTokensCommand) Run(args []string) int {
	return command.Execute(c, args, func(map[string]command.Argument) error {
		var list gen.HostJoinTokenList
		if err := c.call(http.MethodGet, "/api/admin/host-join-tokens", nil, &list); err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(list.Items)
		}
		rows := make([][]string, 0, len(list.Items))
		for _, t := range list.Items {
			rows = append(rows, tokenRow(t))
		}
		return c.OutputTable([]string{"ID", "Profile", "Labels", "Host", "Created by", "Expires"}, rows)
	})
}

// tokenRow is a join token for people: its host is the one it enrolls
// again or the name it gives a new one.
func tokenRow(t gen.HostJoinTokenInfo) []string {
	labels := make([]string, 0, len(t.Labels))
	for _, k := range slices.Sorted(maps.Keys(t.Labels)) {
		labels = append(labels, k+"="+t.Labels[k])
	}
	host := "new"
	switch {
	case t.HostId != nil:
		host = *t.HostId
	case t.Name != nil:
		host = "new, " + *t.Name
	}
	by := t.CreatedBy
	if t.CreatedByName != nil {
		by = *t.CreatedByName
	}
	return []string{t.Id, cmp.Or(t.ProfileName, t.ProfileId), cmp.Or(strings.Join(labels, ", "), "none"), host, by,
		t.ExpiresAt.UTC().Format("2006-01-02T15:04:05Z")}
}

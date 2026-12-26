package commands

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// HostsListCommand lists the registered hosts the caller can see.
type HostsListCommand struct {
	apiCommand
}

// hostArgument is a registered host named by its name or id.
var hostArgument = command.Argument{Name: "host", Description: "the host's name or id", Type: command.ArgumentString}

// findHost returns the live host the caller can see with the id or,
// without regard to case, the name; for an id it also finds a
// deregistered host, which admins see.
func (c *apiCommand) findHost(arg string) (gen.Host, error) {
	var h gen.Host
	err := c.call(http.MethodGet, "/api/hosts/"+url.PathEscape(arg), nil, &h)
	if err == nil {
		return h, nil
	}
	var list gen.HostList
	if lerr := c.call(http.MethodGet, "/api/hosts", nil, &list); lerr != nil {
		return gen.Host{}, lerr
	}
	for _, h := range list.Items {
		if strings.EqualFold(h.Name, arg) {
			return h, nil
		}
	}
	return gen.Host{}, err
}

// labelsText is the labels as k=v, comma separated, each with where it
// comes from.
func labelsText(ls []gen.HostLabel) string {
	if len(ls) == 0 {
		return "none"
	}
	parts := make([]string, len(ls))
	for i, l := range ls {
		parts[i] = l.Key + "=" + l.Value + " (" + string(l.Source) + ")"
	}
	return strings.Join(parts, ", ")
}

// parseLabels parses k=v flags.
func parseLabels(flagName string, kvs []string) (map[string]string, error) {
	if len(kvs) == 0 {
		return nil, nil
	}
	out := make(map[string]string, len(kvs))
	for _, kv := range kvs {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || k == "" {
			return nil, command.NewUsageError("--%s takes key=value, not %q", flagName, kv)
		}
		out[k] = v
	}
	return out, nil
}

// hostWhere is where an agentless host listens, or "agent".
func hostWhere(h gen.Host) string {
	if h.Mode == gen.HostModeAgentless && h.Address != nil && h.Port != nil {
		return "agentless " + *h.Address + ":" + strconv.Itoa(*h.Port)
	}
	return string(h.Mode)
}

// Name returns the command's name.
func (c *HostsListCommand) Name() string { return "hosts list" }

// Synopsis returns a one-line description of the command.
func (c *HostsListCommand) Synopsis() string { return "List the registered hosts you can see" }

// Help returns the command's help text.
func (c *HostsListCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *HostsListCommand) Examples() []command.Example {
	return []command.Example{{Description: "List the hosts your permission sets reach, or every host for an admin",
		Command: fmt.Sprintf("%s %s", c.AppName(), c.Name())}}
}

// Arguments returns the command's positional arguments: none.
func (c *HostsListCommand) Arguments() []command.Argument { return []command.Argument{} }

// FlagSet returns the command's flags.
func (c *HostsListCommand) FlagSet() *flag.FlagSet { return c.flagSet(c.Name(), true) }

// Run runs the command.
func (c *HostsListCommand) Run(args []string) int {
	return command.Execute(c, args, func(map[string]command.Argument) error {
		var list gen.HostList
		if err := c.call(http.MethodGet, "/api/hosts", nil, &list); err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(list.Items)
		}
		rows := make([][]string, 0, len(list.Items))
		for _, h := range list.Items {
			rows = append(rows, []string{h.Id, h.Name, hostWhere(h), healthWord(h), h.ProfileName, loginsText(h), labelsText(h.Labels)})
		}
		return c.OutputTable([]string{"ID", "Name", "Mode", "Health", "Profile", "Logins", "Labels"}, rows)
	})
}

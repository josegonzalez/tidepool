package commands

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// HostKeysListCommand lists a server's SSH host keys (§7.11.7).
type HostKeysListCommand struct {
	apiCommand
}

// Name returns the command's name.
func (c *HostKeysListCommand) Name() string { return "host-keys list" }

// Synopsis returns a one-line description of the command.
func (c *HostKeysListCommand) Synopsis() string {
	return "List a server's pinned SSH host keys and those waiting for an admin"
}

// Help returns the command's help text.
func (c *HostKeysListCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *HostKeysListCommand) Examples() []command.Example {
	return []command.Example{{Description: "List brave-otter's host keys", Command: fmt.Sprintf("%s %s brave-otter", c.AppName(), c.Name())}}
}

// Arguments returns the command's positional arguments.
func (c *HostKeysListCommand) Arguments() []command.Argument {
	return []command.Argument{serverArgument}
}

// FlagSet returns the command's flags.
func (c *HostKeysListCommand) FlagSet() *flag.FlagSet { return c.flagSet(c.Name(), true) }

// Run runs the command.
func (c *HostKeysListCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		v, err := c.resolveVM(arguments["server"].StringValue())
		if err != nil {
			return err
		}
		var list gen.HostKeyList
		if err := c.call(http.MethodGet, "/api/vms/"+url.PathEscape(v.Id)+"/host-keys", nil, &list); err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(list.Items)
		}
		rows := make([][]string, 0, len(list.Items))
		for _, k := range list.Items {
			rows = append(rows, []string{k.Id, string(k.State), k.Algorithm, k.Fingerprint, string(k.Source),
				k.SeenAt.UTC().Format(time.RFC3339)})
		}
		return c.OutputTable([]string{"Id", "State", "Algorithm", "Fingerprint", "Source", "Seen"}, rows)
	})
}

// HostKeysAcceptCommand pins a host key a server presented (§7.11.7).
type HostKeysAcceptCommand struct {
	apiCommand
}

// Name returns the command's name.
func (c *HostKeysAcceptCommand) Name() string { return "host-keys accept" }

// Synopsis returns a one-line description of the command.
func (c *HostKeysAcceptCommand) Synopsis() string {
	return "Pin a host key a server presented, in place of its pinned keys (admins)"
}

// Help returns the command's help text.
func (c *HostKeysAcceptCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *HostKeysAcceptCommand) Examples() []command.Example {
	return []command.Example{{Description: "Accept a key brave-otter presented",
		Command: fmt.Sprintf("%s %s brave-otter 5uhuqndxbwq3beoladv5rgvml4", c.AppName(), c.Name())}}
}

// Arguments returns the command's positional arguments.
func (c *HostKeysAcceptCommand) Arguments() []command.Argument { return hostKeyArguments() }

// FlagSet returns the command's flags.
func (c *HostKeysAcceptCommand) FlagSet() *flag.FlagSet { return c.flagSet(c.Name(), false) }

// Run runs the command.
func (c *HostKeysAcceptCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		return c.decideHostKey(arguments, "accept", "Pinned")
	})
}

// HostKeysDismissCommand drops a host key a server presented without
// pinning it (§7.11.7).
type HostKeysDismissCommand struct {
	apiCommand
}

// Name returns the command's name.
func (c *HostKeysDismissCommand) Name() string { return "host-keys dismiss" }

// Synopsis returns a one-line description of the command.
func (c *HostKeysDismissCommand) Synopsis() string {
	return "Drop a host key a server presented without pinning it (admins)"
}

// Help returns the command's help text.
func (c *HostKeysDismissCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *HostKeysDismissCommand) Examples() []command.Example {
	return []command.Example{{Description: "Dismiss a key brave-otter presented",
		Command: fmt.Sprintf("%s %s brave-otter 5uhuqndxbwq3beoladv5rgvml4", c.AppName(), c.Name())}}
}

// Arguments returns the command's positional arguments.
func (c *HostKeysDismissCommand) Arguments() []command.Argument { return hostKeyArguments() }

// FlagSet returns the command's flags.
func (c *HostKeysDismissCommand) FlagSet() *flag.FlagSet { return c.flagSet(c.Name(), false) }

// Run runs the command.
func (c *HostKeysDismissCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		return c.decideHostKey(arguments, "dismiss", "Dismissed")
	})
}

// hostKeyArguments are the decision commands' arguments.
func hostKeyArguments() []command.Argument {
	return []command.Argument{serverArgument,
		{Name: "key", Description: "the key's id, as host-keys list shows it", Type: command.ArgumentString}}
}

// decideHostKey accepts or dismisses the named server's key.
func (c *apiCommand) decideHostKey(arguments map[string]command.Argument, action, verb string) error {
	v, err := c.resolveVM(arguments["server"].StringValue())
	if err != nil {
		return err
	}
	var k gen.HostKey
	key := strings.TrimSpace(arguments["key"].StringValue())
	if err := c.call(http.MethodPost, "/api/admin/vms/"+url.PathEscape(v.Id)+"/host-keys/"+url.PathEscape(key)+"/"+action,
		nil, &k); err != nil {
		return err
	}
	if c.IsJSON() {
		return c.OutputJSON(k)
	}
	c.Success(fmt.Sprintf("%s %s host key %s of server %s", verb, k.Algorithm, k.Fingerprint, v.Name))
	return nil
}

package commands

import (
	"fmt"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// GroupsLinkProxyCommand links a group to an auth proxy group, or unlinks it.
type GroupsLinkProxyCommand struct {
	apiCommand
	unlink bool
}

// Name returns the command's name.
func (c *GroupsLinkProxyCommand) Name() string { return "groups link-proxy" }

// Synopsis returns a one-line description of the command.
func (c *GroupsLinkProxyCommand) Synopsis() string {
	return "Link a group to an auth proxy group (admins)"
}

// Help returns the command's help text.
func (c *GroupsLinkProxyCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *GroupsLinkProxyCommand) Examples() []command.Example {
	app := c.AppName()
	return []command.Example{
		{Description: "Link a group to the proxy's cn=platform group", Command: fmt.Sprintf("%s %s platform cn=platform", app, c.Name())},
		{Description: "Unlink a group", Command: fmt.Sprintf("%s %s platform --unlink", app, c.Name())},
	}
}

// Arguments returns the command's positional arguments.
func (c *GroupsLinkProxyCommand) Arguments() []command.Argument {
	return []command.Argument{groupArgument,
		{Name: "proxy-group", Description: "the group's name in the auth proxy's groups header", Type: command.ArgumentString, Optional: true}}
}

// FlagSet returns the command's flags.
func (c *GroupsLinkProxyCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), false)
	f.BoolVar(&c.unlink, "unlink", false, "unlink the group, dropping the members the proxy added")
	return f
}

// Run runs the command.
func (c *GroupsLinkProxyCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		proxy := arguments["proxy-group"]
		if proxy.HasValue == c.unlink {
			return command.NewUsageError("pass a proxy group or --unlink")
		}
		value, verb := "", "Unlinked"
		if proxy.HasValue {
			value, verb = proxy.StringValue(), "Linked"
		}
		return c.updateGroup(arguments["group"].StringValue(), gen.GroupUpdate{ProxyGroup: &value}, verb)
	})
}

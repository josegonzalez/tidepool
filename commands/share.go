package commands

import (
	"fmt"
	"net/http"
	"net/url"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/visible"
)

// The sharing commands (PRD §7.17.1): `sharing add`, `sharing remove`
// and `sharing list`.

// ShareCommand shares a server with a user or a group.
type ShareCommand struct {
	apiCommand
	user, group, set string
}

// Name returns the command's name.
func (c *ShareCommand) Name() string { return "sharing add" }

// Synopsis returns a one-line description of the command.
func (c *ShareCommand) Synopsis() string { return "Share a server with a user or a group" }

// Help returns the command's help text.
func (c *ShareCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *ShareCommand) Examples() []command.Example {
	return []command.Example{
		{Description: "Let grace connect to brave-otter, with the pairing permission set",
			Command: fmt.Sprintf("%s %s brave-otter --user grace --set pairing", c.AppName(), c.Name())},
		{Description: "Share it with a group", Command: fmt.Sprintf("%s %s brave-otter --group backend --set pairing", c.AppName(), c.Name())},
	}
}

// Arguments returns the command's positional arguments.
func (c *ShareCommand) Arguments() []command.Argument { return []command.Argument{serverArgument} }

// FlagSet returns the command's flags.
func (c *ShareCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), false)
	f.StringVar(&c.user, "user", "", "the user to share with, by username or id")
	f.StringVar(&c.group, "group", "", "the group to share with, by name or id")
	f.StringVar(&c.set, "set", "", "the permission set they get on the server, by name or id; one your own sets list as grantable")
	return f
}

// grantSubject returns the kind and subject --user and --group name:
// one of them.
func grantSubject(user, group string) (kind, subject string, err error) {
	switch {
	case (user == "") == (group == ""):
		return "", "", command.NewUserError("give --user or --group, one of them", "")
	case user != "":
		return "user", user, nil
	}
	return "group", group, nil
}

// grantPath is a grant's path under the server.
func grantPath(v gen.VM, kind, subject string) string {
	return "/api/vms/" + url.PathEscape(v.Id) + "/grants/" + kind + "/" + url.PathEscape(subject)
}

// Run runs the command.
func (c *ShareCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		kind, subject, err := grantSubject(c.user, c.group)
		if err != nil {
			return err
		}
		if c.set == "" {
			return command.NewUserError("give the permission set with --set", "List them with `tidepool permission-sets list`.")
		}
		v, err := c.resolveVM(arguments["server"].StringValue())
		if err != nil {
			return err
		}
		var out gen.VMGrant
		if err := c.call(http.MethodPut, grantPath(v, kind, subject), gen.VMGrantInput{PermissionSet: c.set}, &out); err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(out)
		}
		c.Success(fmt.Sprintf("Shared server %s with %s %s as %s: %s", v.Name, out.Kind, visible.Line(out.Subject), visible.Line(out.PermissionSet), actionsText(out.Actions)))
		return nil
	})
}

// UnshareCommand stops sharing a server with a user or a group.
type UnshareCommand struct {
	apiCommand
	user, group string
}

// Name returns the command's name.
func (c *UnshareCommand) Name() string { return "sharing remove" }

// Synopsis returns a one-line description of the command.
func (c *UnshareCommand) Synopsis() string { return "Stop sharing a server with a user or a group" }

// Help returns the command's help text.
func (c *UnshareCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *UnshareCommand) Examples() []command.Example {
	return []command.Example{
		{Description: "Stop sharing brave-otter with grace, ending her sessions there",
			Command: fmt.Sprintf("%s %s brave-otter --user grace", c.AppName(), c.Name())},
		{Description: "Leave a server ada shared with you", Command: fmt.Sprintf("%s %s ada+brave-otter --user grace", c.AppName(), c.Name())},
	}
}

// Arguments returns the command's positional arguments.
func (c *UnshareCommand) Arguments() []command.Argument { return []command.Argument{serverArgument} }

// FlagSet returns the command's flags.
func (c *UnshareCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), false)
	f.StringVar(&c.user, "user", "", "the user to stop sharing with, by username or id")
	f.StringVar(&c.group, "group", "", "the group to stop sharing with, by name or id")
	return f
}

// Run runs the command.
func (c *UnshareCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		kind, subject, err := grantSubject(c.user, c.group)
		if err != nil {
			return err
		}
		v, err := c.resolveVM(arguments["server"].StringValue())
		if err != nil {
			return err
		}
		if err := c.call(http.MethodDelete, grantPath(v, kind, subject), nil, nil); err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(map[string]string{"server": v.Id, "kind": kind, "subject": subject})
		}
		c.Success(fmt.Sprintf("Stopped sharing server %s with %s %s", v.Name, kind, visible.Line(subject)))
		return nil
	})
}

// SharingListCommand lists whom a server is shared with.
type SharingListCommand struct {
	apiCommand
}

// Name returns the command's name.
func (c *SharingListCommand) Name() string { return "sharing list" }

// Synopsis returns a one-line description of the command.
func (c *SharingListCommand) Synopsis() string { return "List whom a server is shared with" }

// Help returns the command's help text.
func (c *SharingListCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *SharingListCommand) Examples() []command.Example {
	return []command.Example{{Description: "List whom brave-otter is shared with", Command: fmt.Sprintf("%s %s brave-otter", c.AppName(), c.Name())}}
}

// Arguments returns the command's positional arguments.
func (c *SharingListCommand) Arguments() []command.Argument {
	return []command.Argument{serverArgument}
}

// FlagSet returns the command's flags.
func (c *SharingListCommand) FlagSet() *flag.FlagSet { return c.flagSet(c.Name(), true) }

// Run runs the command.
func (c *SharingListCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		v, err := c.resolveVM(arguments["server"].StringValue())
		if err != nil {
			return err
		}
		var out gen.VMGrantList
		if err := c.call(http.MethodGet, "/api/vms/"+url.PathEscape(v.Id)+"/grants", nil, &out); err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(out.Items)
		}
		rows := make([][]string, 0, len(out.Items))
		for _, g := range out.Items {
			rows = append(rows, []string{string(g.Kind), orDash(g.Subject), orDash(g.PermissionSet), actionsText(g.Actions), orDash(g.GrantedBy),
				timeValue(&g.CreatedAt)})
		}
		return c.OutputTable([]string{"Kind", "Subject", "Permission set", "Actions", "Granted by", "Granted"}, rows)
	})
}

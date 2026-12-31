package commands

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/visible"
)

// PermissionSetsGrantCommand assigns a permission set to a user or a
// group.
type PermissionSetsGrantCommand struct {
	apiCommand
	subject assignSubject
}

// Name returns the command's name.
func (c *PermissionSetsGrantCommand) Name() string { return "permission-sets grant" }

// Synopsis returns a one-line description of the command.
func (c *PermissionSetsGrantCommand) Synopsis() string {
	return "Assign a permission set to a user or group (admins)"
}

// Help returns the command's help text.
func (c *PermissionSetsGrantCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *PermissionSetsGrantCommand) Examples() []command.Example {
	app := c.AppName()
	return []command.Example{
		{Description: "Give vera the user set", Command: fmt.Sprintf("%s %s user --user vera", app, c.Name())},
		{Description: "Give the platform group the co-owner set", Command: fmt.Sprintf("%s %s co-owner --group platform", app, c.Name())},
	}
}

// Arguments returns the command's positional arguments.
func (c *PermissionSetsGrantCommand) Arguments() []command.Argument {
	return []command.Argument{setArgument}
}

// FlagSet returns the command's flags.
func (c *PermissionSetsGrantCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), false)
	c.subject.addFlags(f)
	return f
}

// Run runs the command.
func (c *PermissionSetsGrantCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		return c.assign(arguments["set"].StringValue(), c.subject, true)
	})
}

// assignSubject is who a set is assigned to: --user or --group.
type assignSubject struct {
	user  string
	group string
}

func (s *assignSubject) addFlags(f *flag.FlagSet) {
	f.StringVar(&s.user, "user", "", "the user's username or id")
	f.StringVar(&s.group, "group", "", "the group's name or id")
}

// assign assigns the set to the subject, or unassigns it.
func (c *apiCommand) assign(setArg string, subject assignSubject, assigned bool) error {
	if (subject.user == "") == (subject.group == "") {
		return command.NewUsageError("pass one of --user or --group")
	}
	set, err := c.resolveSet(setArg)
	if err != nil {
		if assigned || !strings.HasPrefix(setArg, "config:") {
			return err
		}
		// A set the configuration file no longer declares isn't listed,
		// but its assignments can still be removed by id.
		set = gen.PermissionSet{Id: setArg, Name: setArg}
	}
	var base, name string
	if subject.user != "" {
		id, err := c.resolveUser(subject.user)
		if err != nil {
			return err
		}
		base, name = "/api/users/"+url.PathEscape(id), subject.user
	} else {
		id, err := c.resolveGroup(subject.group)
		if err != nil {
			return err
		}
		base, name = "/api/admin/groups/"+url.PathEscape(id), "group "+visible.Line(subject.group)
	}
	method, msg := http.MethodPut, fmt.Sprintf("Assigned %s to %s", visible.Line(set.Name), name)
	if !assigned {
		method, msg = http.MethodDelete, fmt.Sprintf("Unassigned %s from %s", visible.Line(set.Name), name)
	}
	if err := c.call(method, base+"/permission-sets/"+url.PathEscape(set.Id), nil, nil); err != nil {
		return err
	}
	c.Success(msg)
	return nil
}

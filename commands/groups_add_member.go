package commands

import (
	"fmt"
	"net/http"
	"net/url"

	"github.com/josegonzalez/cli-skeleton/command"
	"github.com/josegonzalez/tidepool/internal/visible"
	flag "github.com/spf13/pflag"
)

// GroupsAddMemberCommand adds a user to a group.
type GroupsAddMemberCommand struct {
	apiCommand
}

// Name returns the command's name.
func (c *GroupsAddMemberCommand) Name() string { return "groups add-member" }

// Synopsis returns a one-line description of the command.
func (c *GroupsAddMemberCommand) Synopsis() string { return "Add a user to a group (admins)" }

// Help returns the command's help text.
func (c *GroupsAddMemberCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *GroupsAddMemberCommand) Examples() []command.Example {
	return []command.Example{{Description: "Add vera to the platform group", Command: fmt.Sprintf("%s %s platform vera", c.AppName(), c.Name())}}
}

// Arguments returns the command's positional arguments.
func (c *GroupsAddMemberCommand) Arguments() []command.Argument {
	return []command.Argument{groupArgument, userArgument}
}

// FlagSet returns the command's flags.
func (c *GroupsAddMemberCommand) FlagSet() *flag.FlagSet { return c.flagSet(c.Name(), false) }

// Run runs the command.
func (c *GroupsAddMemberCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		return c.setMember(arguments, true)
	})
}

// userArgument is a user named by username or id.
var userArgument = command.Argument{Name: "user", Description: "the user's username or id", Type: command.ArgumentString}

// setMember adds the user to the group, or removes them.
func (c *apiCommand) setMember(arguments map[string]command.Argument, member bool) error {
	group, user := arguments["group"].StringValue(), arguments["user"].StringValue()
	groupID, err := c.resolveGroup(group)
	if err != nil {
		return err
	}
	userID, err := c.resolveUser(user)
	if err != nil {
		return err
	}
	method, msg := http.MethodPut, fmt.Sprintf("Added %s to %s", user, visible.Line(group))
	if !member {
		method, msg = http.MethodDelete, fmt.Sprintf("Removed %s from %s", user, visible.Line(group))
	}
	if err := c.call(method, "/api/admin/groups/"+url.PathEscape(groupID)+"/members/"+url.PathEscape(userID), nil, nil); err != nil {
		return err
	}
	c.Success(msg)
	return nil
}

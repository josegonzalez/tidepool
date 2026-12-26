package commands

import (
	"fmt"
	"net/http"
	"net/url"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// AccessApproveCommand approves an access request.
type AccessApproveCommand struct {
	apiCommand
	reason string
}

// Name returns the command's name.
func (c *AccessApproveCommand) Name() string { return "access approve" }

// Synopsis returns a one-line description of the command.
func (c *AccessApproveCommand) Synopsis() string { return "Approve an access request" }

// Help returns the command's help text.
func (c *AccessApproveCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *AccessApproveCommand) Examples() []command.Example {
	return []command.Example{
		{Description: "Approve a request", Command: fmt.Sprintf("%s %s <request>", c.AppName(), c.Name())},
	}
}

// Arguments returns the command's positional arguments.
func (c *AccessApproveCommand) Arguments() []command.Argument {
	return []command.Argument{accessRequestArgument}
}

// FlagSet returns the command's flags.
func (c *AccessApproveCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), false)
	f.StringVar(&c.reason, "reason", "", "a note for the requester")
	return f
}

// Run runs the command.
func (c *AccessApproveCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		return c.decideAccess(arguments["request"].StringValue(), "approve", c.reason)
	})
}

// decideAccess approves or denies the request and says what came of it.
func (c *apiCommand) decideAccess(id, decision, reason string) error {
	body := gen.AccessDecision{}
	if reason != "" {
		body.Reason = &reason
	}
	var r gen.AccessRequest
	if err := c.call(http.MethodPost, "/api/access-requests/"+url.PathEscape(id)+"/"+decision, body, &r); err != nil {
		return err
	}
	if c.IsJSON() {
		return c.OutputJSON(r)
	}
	what := accessLogin(r.Login, r.Sudo) + " for " + r.Username
	switch r.State {
	case gen.AccessRequestStateApproved:
		c.Success(fmt.Sprintf("Approved %s; the grant %s runs for %s", what, *r.GrantId, requestDuration(r)))
	case gen.AccessRequestStateDenied:
		c.Success("Denied " + what)
	default:
		c.Success("Approved " + what + "; it needs more approvals")
	}
	return nil
}

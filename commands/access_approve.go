package commands

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// AccessApproveCommand approves an access request.
type AccessApproveCommand struct {
	apiCommand
	reason string
	yes    bool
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
		{Description: "Show a request and approve it once you confirm", Command: fmt.Sprintf("%s %s <request>", c.AppName(), c.Name())},
	}
}

// Arguments returns the command's positional arguments.
func (c *AccessApproveCommand) Arguments() []command.Argument {
	return []command.Argument{accessRequestArgument}
}

// FlagSet returns the command's flags.
func (c *AccessApproveCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), false)
	f.StringVar(&c.reason, "reason", "", "a note for the requester and the audit log")
	f.BoolVarP(&c.yes, "yes", "y", false, "approve what is shown without asking")
	return f
}

// Run runs the command.
func (c *AccessApproveCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		return c.approve(arguments["request"].StringValue())
	})
}

// approve shows the request, as its requester may have described another
// to the approver, and approves it for the hosts that were shown.
func (c *AccessApproveCommand) approve(id string) error {
	for again := false; ; again = true {
		r, err := c.accessRequest(id)
		if err != nil {
			return err
		}
		// With --json, standard output is for the answer alone.
		show := c.Ui.Output
		if c.IsJSON() {
			show = c.Ui.Error
		}
		show(requestText(r))
		// It is for the hosts they are shown, may approve for and that the
		// request still covers.
		r.HiddenHosts = 0
		r.Hosts = slices.DeleteFunc(r.Hosts, func(h gen.AccessRequestHost) bool { return h.Lapsed != nil || !h.CanDecide })
		switch {
		case !r.CanDecide:
			return command.NewUserError("you can't approve this request: it is your own, it is no longer pending, or you may not decide on its hosts", "")
		case len(r.Hosts) == 0:
			return command.NewUserError("nothing was approved: the request covers none of the hosts you may approve for now", "")
		case c.yes && again:
			return command.NewUserError("the request's hosts changed, so nothing was approved", "Look at it again as it is above, and approve it again if it's right.")
		case !c.yes:
			yes, err := c.Confirm(printable(fmt.Sprintf("Approve %s on %s for %s, for %s?", accessLogin(r.Login, r.Sudo), requestHosts(r), r.Username, requestDuration(r))))
			if _, ok := errors.AsType[*command.UserError](err); ok {
				return command.NewUsageError("there is no terminal to ask on. Give --yes to approve what is shown")
			}
			if err != nil {
				return err
			}
			if !yes {
				return command.NewUserError("nothing was approved", "")
			}
		}
		// Hosts that turned up since aren't approved unseen.
		ids := make([]string, len(r.Hosts))
		for i, h := range r.Hosts {
			ids[i] = h.Id
		}
		err = c.decideAccess(id, "approve", c.reason, ids)
		if s, ok := errors.AsType[*apiStatus](err); !ok || s.Code != "request_changed" {
			return err
		}
		c.Ui.Warn("The request's hosts changed meanwhile, so nothing was approved. It is now:")
	}
}

// decideAccess approves the request for the hosts with the ids, or denies
// it, and says what came of it.
func (c *apiCommand) decideAccess(id, decision, reason string, on []string) error {
	body := gen.AccessDecision{}
	if on != nil {
		body.HostIds = &on
	}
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
	if on != nil {
		// Those the approval was for and that are still to be had.
		r.HiddenHosts = 0
		r.Hosts = slices.DeleteFunc(r.Hosts, func(h gen.AccessRequestHost) bool { return h.Lapsed != nil || !slices.Contains(on, h.Id) })
	}
	what := accessLogin(r.Login, r.Sudo) + " on " + requestHosts(r) + " for " + r.Username
	switch r.State {
	case gen.AccessRequestStateApproved:
		what = fmt.Sprintf("Approved %s; the grant %s runs for %s", what, *r.GrantId, requestDuration(r))
	case gen.AccessRequestStateDenied:
		what = "Denied " + what
	default:
		what = "Approved " + what + "; the request needs more approvals"
	}
	c.Success(printable(what))
	return nil
}

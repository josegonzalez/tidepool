package commands

import (
	"cmp"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

var accessRequestArgument = command.Argument{Name: "request", Description: "the access request's id", Type: command.ArgumentString}

// AccessShowCommand shows an access request.
type AccessShowCommand struct {
	apiCommand
}

// Name returns the command's name.
func (c *AccessShowCommand) Name() string { return "access show" }

// Synopsis returns a one-line description of the command.
func (c *AccessShowCommand) Synopsis() string { return "Show an access request" }

// Help returns the command's help text.
func (c *AccessShowCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *AccessShowCommand) Examples() []command.Example {
	return []command.Example{
		{Description: "Show a request before you decide on it", Command: fmt.Sprintf("%s %s <request>", c.AppName(), c.Name())},
	}
}

// Arguments returns the command's positional arguments.
func (c *AccessShowCommand) Arguments() []command.Argument {
	return []command.Argument{accessRequestArgument}
}

// FlagSet returns the command's flags.
func (c *AccessShowCommand) FlagSet() *flag.FlagSet { return c.flagSet(c.Name(), false) }

// Run runs the command.
func (c *AccessShowCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		var r gen.AccessRequest
		if err := c.call(http.MethodGet, "/api/access-requests/"+url.PathEscape(arguments["request"].StringValue()), nil, &r); err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(r)
		}
		c.Ui.Output(requestText(r))
		return nil
	})
}

// requestText is a request for people.
func requestText(r gen.AccessRequest) string {
	const at = "2006-01-02T15:04:05Z"
	out := fmt.Sprintf("ID:        %s\nUser:      %s\nLogin:     %s\nFor:       %s\nReason:    %s\nState:     %s\nAsked:     %s",
		r.Id, r.Username, accessLogin(r.Login, r.Sudo), requestDuration(r), r.Reason, r.State, r.CreatedAt.UTC().Format(at))
	if r.State == gen.AccessRequestStatePending {
		out += "\nExpires:   " + r.ExpiresAt.UTC().Format(at)
	}
	if r.GrantId != nil {
		out += "\nGrant:     " + *r.GrantId
	}
	for _, h := range r.Hosts {
		labels := make([]string, 0, len(h.Labels))
		for _, k := range slices.Sorted(maps.Keys(h.Labels)) {
			labels = append(labels, k+"="+h.Labels[k])
		}
		out += fmt.Sprintf("\nHost:      %s, profile %s, labels %s: %d of %d approvals", h.Name, h.ProfileName,
			cmp.Or(strings.Join(labels, " "), "none"), h.Approvals, h.ApprovalsRequired)
		if h.Lapsed != nil {
			out += "; not covered, as " + *h.Lapsed
		}
	}
	if r.HiddenHosts > 0 {
		out += fmt.Sprintf("\nHosts:     %d more you can't approve for", r.HiddenHosts)
	}
	for _, d := range r.Decisions {
		did := "approved"
		if d.Decision == gen.Deny {
			did = "denied"
		} else if !d.Counts {
			did = "approved, which no longer counts"
		}
		out += "\nDecision:  " + d.Username + " " + did + " at " + d.At.UTC().Format(at)
		if d.Reason != nil {
			out += ": " + *d.Reason
		}
	}
	return printable(out)
}

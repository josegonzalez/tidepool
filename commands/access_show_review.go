package commands

import (
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

var glassGrantArgument = command.Argument{Name: "grant", Description: "the break-glass grant's id", Type: command.ArgumentString}

// AccessShowReviewCommand shows the review of a break-glass grant.
type AccessShowReviewCommand struct {
	apiCommand
}

// Name returns the command's name.
func (c *AccessShowReviewCommand) Name() string { return "access show-review" }

// Synopsis returns a one-line description of the command.
func (c *AccessShowReviewCommand) Synopsis() string {
	return "Show a use of break-glass with its sessions (admins)"
}

// Help returns the command's help text.
func (c *AccessShowReviewCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *AccessShowReviewCommand) Examples() []command.Example {
	return []command.Example{
		{Description: "Show who broke the glass, why, and their sessions", Command: fmt.Sprintf("%s %s <grant>", c.AppName(), c.Name())},
	}
}

// Arguments returns the command's positional arguments.
func (c *AccessShowReviewCommand) Arguments() []command.Argument {
	return []command.Argument{glassGrantArgument}
}

// FlagSet returns the command's flags.
func (c *AccessShowReviewCommand) FlagSet() *flag.FlagSet { return c.flagSet(c.Name(), false) }

// Run runs the command.
func (c *AccessShowReviewCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		var r gen.BreakGlassReview
		if err := c.call(http.MethodGet, reviewPath(arguments), nil, &r); err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(r)
		}
		c.Ui.Output(reviewText(r, time.Now()))
		return nil
	})
}

func reviewPath(arguments map[string]command.Argument) string {
	return "/api/admin/breakglass-reviews/" + url.PathEscape(arguments["grant"].StringValue())
}

// reviewText is a review for people at now. What its user wrote is in
// quotes, so that it can't pass for lines of Tidepool's.
func reviewText(r gen.BreakGlassReview, now time.Time) string {
	out := fmt.Sprintf("Grant:     %s\nUser:      %s\nLogin:     %s\nHosts:     %s\nFrom:      %s\nUntil:     %s", r.Id, r.Username,
		accessLogin(r.Login, r.Sudo), glassNames(r.Hosts), utc(r.StartsAt), utc(r.ExpiresAt))
	if r.EndedAt != nil && r.EndedAt.Before(r.ExpiresAt) {
		out += ", ended early at " + utc(*r.EndedAt)
	}
	if r.Labels != nil {
		out += "\nAsked for: hosts with the labels " + labelList(*r.Labels) + " then"
	}
	if r.TokenName != nil {
		out += "\nAPI token: " + reasonText(*r.TokenName)
	}
	out += "\nReason:    " + reasonText(r.Reason) + "\nState:     " + reviewState(r, now)
	if r.ReviewerName != nil && r.CompletedAt != nil {
		out += ", said " + *r.ReviewerName + " at " + utc(*r.CompletedAt)
		if r.OwnReview != nil && *r.OwnReview {
			out += ", who broke the glass themselves, as the only admin"
		}
	}
	if r.Notes != nil {
		out += "\nNotes:     " + reasonText(*r.Notes)
	}
	names := map[string]string{}
	for _, h := range r.Hosts {
		names[h.Id] = h.Name
	}
	var sessions []gen.BreakGlassSession
	if r.Sessions != nil {
		sessions = *r.Sessions
	}
	for _, s := range sessions {
		until := "still open"
		if s.EndedAt != nil {
			until = "to " + utc(*s.EndedAt)
		}
		out += fmt.Sprintf("\nSession:   %s on %s as %s (%s), %s %s", s.Id, names[s.HostId], s.Login, s.Kind, utc(s.StartedAt), until)
		if s.Transfer != nil && s.RecordingId == nil {
			out += ", file transfer (" + *s.Transfer + ")"
		}
		if s.RecordingId == nil {
			out += ", not recorded"
		}
		if s.Transfer != nil && s.BytesIn != nil && s.BytesOut != nil {
			out += fmt.Sprintf(", %d bytes to the host and %d from it", *s.BytesIn, *s.BytesOut)
		}
		if s.EnvVars != nil && s.RecordingId == nil {
			out += fmt.Sprintf(", with %d environment variables", *s.EnvVars)
		}
		if s.Command != nil {
			out += ": " + reasonText(*s.Command)
		}
		if s.CommandBytes != nil {
			out += fmt.Sprintf(" (cut, %d bytes in all", *s.CommandBytes)
			if s.RecordingId != nil {
				out += "; see the recording"
			}
			out += ")"
		}
	}
	count, open := len(sessions), 0
	if r.SessionCount != nil && r.OpenSessions != nil {
		count, open = *r.SessionCount, *r.OpenSessions
	}
	switch more := count - len(sessions); {
	case count == 0:
		out += "\nSessions:  none"
	case more > 0:
		out += fmt.Sprintf("\nSessions:  %d more", more)
	}
	if open > 0 {
		out += fmt.Sprintf("\nWarning:   %d of the sessions still run", open)
	}
	if r.AdminsLost != nil {
		for _, a := range *r.AdminsLost {
			out += fmt.Sprintf("\nWarning:   the admin %s was %s by %s at %s", a.Username, a.How, a.ByName, utc(a.At))
		}
	}
	return printable(out)
}

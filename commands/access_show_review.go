package commands

import (
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/recording"
	"github.com/josegonzalez/tidepool/internal/visible"
)

var glassGrantArgument = command.Argument{Name: "grant", Description: "the break-glass grant's id", Type: command.ArgumentString}

// AccessShowReviewCommand shows the review of a break-glass grant.
type AccessShowReviewCommand struct {
	apiCommand
	all bool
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
		{Description: "Show every forward too, however many there are", Command: fmt.Sprintf("%s %s <grant> --all", c.AppName(), c.Name())},
	}
}

// Arguments returns the command's positional arguments.
func (c *AccessShowReviewCommand) Arguments() []command.Argument {
	return []command.Argument{glassGrantArgument}
}

// FlagSet returns the command's flags.
func (c *AccessShowReviewCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), false)
	f.BoolVar(&c.all, "all", false, "show every forward too, not only those among the first 100 sessions; all other sessions are always shown")
	return f
}

// Run runs the command.
func (c *AccessShowReviewCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		r, err := c.review(reviewPath(arguments), c.all)
		if err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(r)
		}
		c.Ui.Output(reviewText(r, time.Now(), c.all))
		return nil
	})
}

func reviewPath(arguments map[string]command.Argument) string {
	return "/api/admin/breakglass-reviews/" + url.PathEscape(arguments["grant"].StringValue())
}

// review reads the review at the path with all its sessions but the
// forwards, which come last, or with those too.
func (c *apiCommand) review(path string, forwards bool) (gen.BreakGlassReview, error) {
	r, paged, err := c.readReview(path, forwards)
	if err != nil || !paged || r.OpenSessions == nil || *r.OpenSessions == 0 {
		return r, err
	}
	// A transfer that got a recording between two pages moved to those
	// already read. It is among them now, and stays there.
	first := *r.Sessions
	if r, _, err = c.readReview(path, forwards); err != nil || r.Sessions == nil {
		return r, err
	}
	seen := map[string]bool{}
	for _, s := range *r.Sessions {
		seen[s.Id] = true
	}
	// Another can have moved this time.
	missed := slices.DeleteFunc(first, func(s gen.BreakGlassSession) bool { return seen[s.Id] })
	if len(missed) > 0 {
		list := slices.Concat(*r.Sessions, missed)
		slices.SortStableFunc(list, func(a, b gen.BreakGlassSession) int { return sessionKind(a) - sessionKind(b) })
		r.Sessions = &list
		countShown(&r, missed)
	}
	return r, nil
}

// readReview reads the review and its pages once, and reports whether it
// took more than one read.
func (c *apiCommand) readReview(path string, forwards bool) (r gen.BreakGlassReview, paged bool, err error) {
	if err := c.call(http.MethodGet, path, nil, &r); err != nil {
		return r, false, err
	}
	if r.Sessions == nil || r.SessionsNotShown == nil {
		return r, false, nil
	}
	list := *r.Sessions
	for r.SessionsNextCursor != nil && (forwards || len(list) == 0 || !isForward(list[len(list)-1])) {
		var page gen.BreakGlassSessionPage
		q := url.Values{"limit": {"200"}, "cursor": {*r.SessionsNextCursor}}
		if err := c.call(http.MethodGet, path+"/sessions?"+q.Encode(), nil, &page); err != nil {
			return r, true, err
		}
		list, r.SessionsNextCursor, paged = append(list, page.Items...), page.NextCursor, true
		r.Sessions = &list
		countShown(&r, page.Items)
	}
	return r, paged, nil
}

// countShown takes the sessions, which the review lists now, off those it
// says aren't shown.
func countShown(r *gen.BreakGlassReview, shown []gen.BreakGlassSession) {
	left := r.SessionsNotShown
	if left == nil {
		return
	}
	for _, s := range shown {
		n := []*int{&left.Sessions, &left.FileTransfers, &left.Forwards}[sessionKind(s)]
		// More can have started since they were counted.
		*n = max(*n-1, 0)
	}
	// No more are missing than aren't listed: one counted as a transfer can
	// be listed with a recording.
	if r.SessionCount != nil {
		most := max(*r.SessionCount-len(*r.Sessions), 0)
		for _, n := range []*int{&left.Sessions, &left.Forwards, &left.FileTransfers} {
			*n = min(*n, most)
			most -= *n
		}
	}
}

// isForward says whether the session is a forward of a port or of the
// user's SSH agent.
func isForward(s gen.BreakGlassSession) bool { return s.Kind == "forward" || s.Kind == "agent" }

// sessionKind is the session's place in the order of a review's kinds: 0
// for a shell, a command and all else with a recording, 1 for a file
// transfer without one, 2 for a forward.
func sessionKind(s gen.BreakGlassSession) int {
	switch {
	case isForward(s):
		return 2
	case s.Transfer != nil && s.RecordingId == nil:
		return 1
	}
	return 0
}

// notShown says how many sessions of each kind a review's text leaves out,
// "" for none.
func notShown(n gen.BreakGlassSessionCounts) string {
	var out []string
	for _, k := range []struct {
		n         int
		one, many string
	}{{n.Sessions, "shell or command", "shells and commands"}, {n.FileTransfers, "file transfer", "file transfers"}, {n.Forwards, "forward", "forwards"}} {
		switch {
		case k.n == 1:
			out = append(out, "1 "+k.one)
		case k.n > 1:
			out = append(out, fmt.Sprintf("%d %s", k.n, k.many))
		}
	}
	return strings.Join(out, ", ")
}

// orZero is what p points to, the zero value for none.
func orZero[T any](p *T) T {
	if p == nil {
		return *new(T)
	}
	return *p
}

// reviewText is a review for people at now, with its forwards when all is set. What its user wrote is in
// quotes, so that it can't pass for lines of Tidepool's.
func reviewText(r gen.BreakGlassReview, now time.Time, all bool) string {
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
		out += "\nNotes:     " + reasonText(visible.Lines(*r.Notes))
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
		if f := s.RemoteForward; f != nil {
			says := recording.ForwardSays(orZero(s.Command), string(f.Answer), orZero(f.Port))
			if s.EndedAt == nil {
				until += ", " + says
			} else {
				// Its end is the request's, not the forward's.
				until = "- " + says
			}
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
	if count == 0 {
		out += "\nSessions:  none"
	}
	if r.SessionsNotShown != nil {
		left := notShown(*r.SessionsNotShown)
		if left == "" && r.SessionsNextCursor != nil {
			// More have started since they were counted.
			left = "some forwards"
		}
		switch {
		case left != "" && all:
			out += "\nNot shown: " + left + "; run it again"
		case left != "":
			out += "\nNot shown: " + left + "; access show-review --all shows them"
		}
	} else if more := count - len(sessions); more > 0 {
		// A server from before it counted them by kind.
		out += fmt.Sprintf("\nSessions:  %d more", more)
	}
	if r.EndedAt == nil || open > 0 {
		out += "\nNote:      sessions that started or changed while this was read may be missing; run it again"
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

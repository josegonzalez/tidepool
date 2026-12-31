package commands

import (
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/visible"
)

// Legal hold (PRD §7.30.4): an admin places recordings under hold, one
// by id or every recording a search finds, and lifts it again.

// holdArgument is the recording to hold or release, left out with
// --query, --from or --to.
var holdArgument = command.Argument{Name: "recording", Description: "the recording's id; leave out to use --query, --from or --to",
	Optional: true, Type: command.ArgumentString}

// holdFlags are the hold and release commands' flags.
type holdFlags struct {
	reason, query, from, to string
}

func (h *holdFlags) add(f *flag.FlagSet, reason string) {
	f.StringVar(&h.reason, "reason", "", reason)
	f.StringVar(&h.query, "query", "", "every recording of the sessions this search finds, in the session search language")
	f.StringVar(&h.from, "from", "", "with --query, sessions that started at or after this RFC 3339 time")
	f.StringVar(&h.to, "to", "", "with --query, sessions that started before this RFC 3339 time")
}

// bySearch reports whether the flags select recordings by search.
func (h *holdFlags) bySearch() bool { return h.query != "" || h.from != "" || h.to != "" }

// holdPath is a recording's hold route.
func holdPath(id string) string { return "/api/recordings/" + url.PathEscape(id) + "/hold" }

// holdText says whether a recording is held, and why.
func holdText(r gen.Recording) string {
	if r.LegalHold == nil {
		return "Recording " + r.Id + " isn't under legal hold"
	}
	return "Recording " + r.Id + " is under legal hold: " + visible.Quote(r.LegalHold.Reason)
}

// changeHold places (hold) or lifts the hold of the recording named in
// arguments, or of every recording the flags' search finds, asking
// first unless forced.
func (c *apiCommand) changeHold(arguments map[string]command.Argument, h holdFlags, hold bool) error {
	if h.reason == "" {
		why := "lifted"
		if hold {
			why = "held"
		}
		return command.NewUserError("no reason given", "Pass --reason saying why the recordings are "+why+".")
	}
	id := arguments["recording"].StringValue()
	if (id == "") == !h.bySearch() {
		return command.NewUserError("give a recording's id, or --query, --from or --to, but not both", "")
	}
	if !h.bySearch() {
		var rec gen.Recording
		var err error
		if hold {
			err = c.call(http.MethodPut, holdPath(id), gen.RecordingHoldRequest{Reason: h.reason}, &rec)
		} else {
			err = c.call(http.MethodDelete, holdPath(id), gen.RecordingReleaseRequest{Reason: h.reason}, &rec)
		}
		if err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(rec)
		}
		c.Success(holdText(rec))
		return nil
	}
	req := gen.RecordingHoldsRequest{Hold: hold}
	if h.query != "" {
		req.Q = &h.query
	}
	req.Reason = &h.reason
	for _, t := range []struct {
		flag, value string
		dst         **time.Time
	}{{"from", h.from, &req.From}, {"to", h.to, &req.To}} {
		if t.value == "" {
			continue
		}
		v, err := time.Parse(time.RFC3339, t.value)
		if err != nil {
			return command.NewUserError(fmt.Sprintf("--%s %q is not an RFC 3339 time", t.flag, t.value), "Write it like 2026-12-01T00:00:00Z.")
		}
		*t.dst = &v
	}
	dry := true
	req.DryRun = &dry
	var count gen.RecordingHoldsResult
	if err := c.call(http.MethodPost, "/api/recordings/holds", req, &count); err != nil {
		return err
	}
	verb := "Lift the legal hold of"
	if hold {
		verb = "Place under legal hold"
	}
	if count.Matched == 0 {
		if c.IsJSON() {
			return c.OutputJSON(count)
		}
		c.Success("No recordings to change")
		return nil
	}
	yes, err := c.Confirm(fmt.Sprintf("%s %d recordings?", verb, count.Matched))
	if err != nil {
		return err
	}
	if !yes {
		return command.NewUserError("nothing was changed", "")
	}
	req.DryRun, req.ExpectedCount = nil, &count.Matched
	var res gen.RecordingHoldsResult
	if err := c.call(http.MethodPost, "/api/recordings/holds", req, &res); err != nil {
		return err
	}
	if c.IsJSON() {
		return c.OutputJSON(res)
	}
	if hold {
		c.Success(fmt.Sprintf("Placed %d recordings under legal hold", res.Changed))
	} else {
		c.Success(fmt.Sprintf("Lifted the legal hold of %d recordings", res.Changed))
	}
	return nil
}

// RecordingsHoldCommand places recordings under legal hold.
type RecordingsHoldCommand struct {
	apiCommand
	flags holdFlags
}

// Name returns the command's name.
func (c *RecordingsHoldCommand) Name() string { return "recordings hold" }

// Synopsis returns a one-line description of the command.
func (c *RecordingsHoldCommand) Synopsis() string {
	return "Place recordings under legal hold, so retention never deletes them (admins)"
}

// Help returns the command's help text.
func (c *RecordingsHoldCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *RecordingsHoldCommand) Examples() []command.Example {
	return []command.Example{
		{Description: "Hold one recording",
			Command: fmt.Sprintf("%s %s r5kq2m3n4p --reason \"case 4411\"", c.AppName(), c.Name())},
		{Description: "Hold every recording of vera's sessions in December, asking first",
			Command: fmt.Sprintf("%s %s --query user:vera --from 2026-12-01T00:00:00Z --to 2027-01-01T00:00:00Z --reason \"case 4411\"",
				c.AppName(), c.Name())},
	}
}

// Arguments returns the command's positional arguments.
func (c *RecordingsHoldCommand) Arguments() []command.Argument {
	return []command.Argument{holdArgument}
}

// FlagSet returns the command's flags.
func (c *RecordingsHoldCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), false, command.FlagSetForce)
	c.flags.add(f, "why the recordings are held (required, at most 500 characters)")
	return f
}

// Run runs the command.
func (c *RecordingsHoldCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		return c.changeHold(arguments, c.flags, true)
	})
}

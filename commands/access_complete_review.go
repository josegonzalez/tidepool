package commands

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// AccessCompleteReviewCommand completes the review of a break-glass grant.
type AccessCompleteReviewCommand struct {
	apiCommand
	outcome, notes string
	yes            bool
}

// Name returns the command's name.
func (c *AccessCompleteReviewCommand) Name() string { return "access complete-review" }

// Synopsis returns a one-line description of the command.
func (c *AccessCompleteReviewCommand) Synopsis() string {
	return "Say whether a use of break-glass was justified (admins)"
}

// Help returns the command's help text.
func (c *AccessCompleteReviewCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *AccessCompleteReviewCommand) Examples() []command.Example {
	return []command.Example{
		{Description: "Show a review and complete it once you confirm", Command: fmt.Sprintf("%s %s <grant> --outcome not_justified --notes \"use the runbook\"", c.AppName(), c.Name())},
	}
}

// Arguments returns the command's positional arguments.
func (c *AccessCompleteReviewCommand) Arguments() []command.Argument {
	return []command.Argument{glassGrantArgument}
}

// FlagSet returns the command's flags.
func (c *AccessCompleteReviewCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), false)
	f.StringVar(&c.outcome, "outcome", "", "justified or not_justified, for good (required)")
	f.StringVar(&c.notes, "notes", "", "notes for the other admins and the audit log (required with not_justified)")
	f.BoolVarP(&c.yes, "yes", "y", false, "complete it without asking")
	return f
}

// Run runs the command.
func (c *AccessCompleteReviewCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		outcome := gen.BreakGlassReviewCompleteOutcome(c.outcome)
		switch {
		case !outcome.Valid():
			return command.NewUsageError("--outcome must be justified or not_justified")
		case c.outcome == string(gen.BreakGlassReviewCompleteOutcomeNotJustified) && strings.TrimSpace(c.notes) == "":
			return command.NewUsageError("--notes is required with not_justified")
		}
		path := reviewPath(arguments)
		r, err := c.review(path, false)
		if err != nil {
			return err
		}
		// With --json, standard output is for the answer alone.
		show := c.Ui.Output
		if c.IsJSON() {
			show = c.Ui.Error
		}
		show(reviewText(r, time.Now(), false))
		what := strings.ReplaceAll(c.outcome, "_", " ")
		if !c.yes {
			yes, err := c.Confirm(printable(fmt.Sprintf("Complete the review for good: was what %s did %s?", r.Username, what)))
			if _, ok := errors.AsType[*command.UserError](err); ok {
				return command.NewUsageError("there is no terminal to ask on. Give --yes to complete the review")
			}
			if err != nil {
				return err
			}
			if !yes {
				return command.NewUserError("the review is still open", "")
			}
		}
		var done gen.BreakGlassReview
		if err := c.call(http.MethodPost, path, gen.BreakGlassReviewComplete{Outcome: outcome, Notes: &c.notes}, &done); err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(done)
		}
		c.Success(printable(fmt.Sprintf("Completed the review: what %s did was %s", r.Username, what)))
		return nil
	})
}

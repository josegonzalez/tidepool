package commands

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/config"
)

// AccessReviewsCommand lists the reviews of break-glass grants.
type AccessReviewsCommand struct {
	apiCommand
	completed bool
}

// Name returns the command's name.
func (c *AccessReviewsCommand) Name() string { return "access reviews" }

// Synopsis returns a one-line description of the command.
func (c *AccessReviewsCommand) Synopsis() string {
	return "List the uses of break-glass that wait for a review (admins)"
}

// Help returns the command's help text.
func (c *AccessReviewsCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *AccessReviewsCommand) Examples() []command.Example {
	return []command.Example{
		{Description: "List the open reviews, the oldest first", Command: fmt.Sprintf("%s %s", c.AppName(), c.Name())},
		{Description: "List those completed, the newest first", Command: fmt.Sprintf("%s %s --completed", c.AppName(), c.Name())},
	}
}

// Arguments returns the command's positional arguments.
func (c *AccessReviewsCommand) Arguments() []command.Argument { return []command.Argument{} }

// FlagSet returns the command's flags.
func (c *AccessReviewsCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), true)
	f.BoolVar(&c.completed, "completed", false, "list the completed reviews instead")
	return f
}

// Run runs the command.
func (c *AccessReviewsCommand) Run(args []string) int {
	return command.Execute(c, args, func(map[string]command.Argument) error {
		state := "open"
		if c.completed {
			state = "completed"
		}
		var list gen.BreakGlassReviewList
		if err := c.call(http.MethodGet, "/api/admin/breakglass-reviews?state="+state, nil, &list); err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(list.Items)
		}
		rows := make([][]string, 0, len(list.Items))
		for _, r := range list.Items {
			rows = append(rows, []string{r.Id, r.Username, accessLogin(r.Login, r.Sudo), printable(glassNames(r.Hosts)), utc(r.StartsAt),
				reviewState(r, time.Now()), reasonText(r.Reason)})
		}
		if err := c.OutputTable([]string{"Grant", "User", "Login", "Hosts", "Since", "State", "Reason"}, rows); err != nil {
			return err
		}
		if more := list.Total - len(list.Items); more > 0 {
			c.Ui.Warn(fmt.Sprintf("%d more aren't listed.", more))
		}
		return nil
	})
}

func utc(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05Z") }

// reviewState is what became of a review, and at now how long one has been
// waiting.
func reviewState(r gen.BreakGlassReview, now time.Time) string {
	switch {
	case r.Outcome != nil:
		return strings.ReplaceAll(string(*r.Outcome), "_", " ")
	case r.EndedAt == nil:
		return "the grant still runs"
	}
	waits := now.Sub(*r.EndedAt)
	for _, unit := range []time.Duration{config.Day, time.Hour, time.Minute} {
		if waits >= unit {
			return "open for " + config.FormatDuration(waits.Truncate(unit))
		}
	}
	return "open"
}

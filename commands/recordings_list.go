package commands

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// RecordingsListCommand lists and searches sessions and their
// recordings (PRD §7.30.1).
type RecordingsListCommand struct {
	apiCommand
	from, to string
	limit    int
}

// Name returns the command's name.
func (c *RecordingsListCommand) Name() string { return "recordings list" }

// Synopsis returns a one-line description of the command.
func (c *RecordingsListCommand) Synopsis() string {
	return "List and search sessions and their recordings"
}

// Help returns the command's help text.
func (c *RecordingsListCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *RecordingsListCommand) Examples() []command.Example {
	return []command.Example{
		{Description: "List the latest sessions you can see", Command: fmt.Sprintf("%s %s", c.AppName(), c.Name())},
		{Description: "Find sessions whose output or typed commands mention kubectl", Command: fmt.Sprintf("%s %s kubectl", c.AppName(), c.Name())},
		{Description: "Find a phrase in bob's sessions on one server", Command: fmt.Sprintf(`%s %s '"rm -rf" user:bob server:brave-otter'`, c.AppName(), c.Name())},
		{Description: "Find commands typed in long sessions since a date", Command: fmt.Sprintf("%s %s 'cmd:terraform duration:>600' --from 2026-12-01T00:00:00Z", c.AppName(), c.Name())},
	}
}

// Arguments returns the command's positional arguments.
func (c *RecordingsListCommand) Arguments() []command.Argument {
	return []command.Argument{{Name: "query", Description: "a search: words and phrases in the recorded output or typed commands, " +
		"output: or cmd: for one of them, and fields such as user:, server:, template:, kind: and duration:", Optional: true, Type: command.ArgumentString}}
}

// FlagSet returns the command's flags.
func (c *RecordingsListCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), true)
	f.StringVar(&c.from, "from", "", "only sessions that started at or after this RFC 3339 time")
	f.StringVar(&c.to, "to", "", "only sessions that started before this RFC 3339 time")
	f.IntVar(&c.limit, "limit", 50, "the most sessions listed, newest first, up to 200")
	return f
}

// Run runs the command.
func (c *RecordingsListCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		if c.limit < 1 || c.limit > 200 {
			return command.NewUserError("--limit must be from 1 to 200", "")
		}
		q := url.Values{"limit": {strconv.Itoa(c.limit)}}
		for k, v := range map[string]string{"q": arguments["query"].StringValue(), "from": c.from, "to": c.to} {
			if v != "" {
				q.Set(k, v)
			}
		}
		var page gen.SessionPage
		if err := c.call(http.MethodGet, "/api/sessions?"+q.Encode(), nil, &page); err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(page.Items)
		}
		rows := make([][]string, 0, len(page.Items))
		for _, s := range page.Items {
			row := []string{s.Id, s.User, s.Target, string(s.Kind), s.StartedAt.UTC().Format("2006-01-02 15:04"),
				sessionLength(s), firstMatch(s.Search)}
			for i := range row {
				row[i] = cell(row[i])
			}
			rows = append(rows, row)
		}
		if err := c.OutputTable([]string{"ID", "User", "Server", "Kind", "Started", "Length", "Match"}, rows); err != nil {
			return err
		}
		if page.NextCursor != nil {
			c.Ui.Warn("More sessions match; narrow the search or raise --limit (up to 200).")
		}
		return nil
	})
}

// sessionLength is how long a session lasted, or "running".
func sessionLength(s gen.Session) string {
	if s.EndedAt == nil {
		return "running"
	}
	return s.EndedAt.Sub(s.StartedAt).Round(time.Second).String()
}

// matchWidth is how much of a match the table shows.
const matchWidth = 60

// firstMatch is a session's first search match, its hits in brackets and
// cut to matchWidth runes, with its time in the recording.
func firstMatch(s *gen.SessionSearch) string {
	switch {
	case s == nil:
		return ""
	case !s.Indexed:
		return "(not indexed yet)"
	case len(s.Matches) == 0:
		return ""
	}
	m := s.Matches[0]
	var sb strings.Builder
	for _, p := range m.Parts {
		t := cell(p.Text)
		if p.Hit != nil && *p.Hit {
			t = "[" + t + "]"
		}
		sb.WriteString(t)
	}
	text := []rune(strings.TrimSpace(sb.String()))
	if len(text) > matchWidth {
		text = append(text[:matchWidth-1], '…')
	}
	return fmt.Sprintf("%s %s", (time.Duration(m.At) * time.Second).String(), string(text))
}

// cell is text about to be printed in a table cell: its control
// characters dropped, so recorded text can't move the cursor or rewrite
// what the terminal shows, and its line ends and tabs made spaces.
func cell(s string) string {
	return printable(strings.NewReplacer("\n", " ", "\t", " ").Replace(s))
}

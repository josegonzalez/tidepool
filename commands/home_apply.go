package commands

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/josegonzalez/cli-skeleton/command"
	"github.com/posener/complete"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/visible"
)

// HomeApplyCommand re-applies the caller's home files and archives to
// one of their servers (PRD §7.9.2.1): it shows which files would be
// overwritten and asks before writing.
type HomeApplyCommand struct {
	apiCommand

	yes bool
}

// Name returns the command's name.
func (c *HomeApplyCommand) Name() string { return "home apply" }

// Synopsis returns a one-line description of the command.
func (c *HomeApplyCommand) Synopsis() string {
	return "Write your home files and archives into a server's home again"
}

// Help returns the command's help text.
func (c *HomeApplyCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *HomeApplyCommand) Examples() []command.Example {
	return []command.Example{
		{Description: "Re-apply your home files to brave-otter, asking before overwriting",
			Command: fmt.Sprintf("%s %s brave-otter", c.AppName(), c.Name())},
		{Description: "Re-apply them without asking", Command: fmt.Sprintf("%s %s brave-otter --yes", c.AppName(), c.Name())},
	}
}

// Arguments returns the command's positional arguments.
func (c *HomeApplyCommand) Arguments() []command.Argument { return []command.Argument{serverArgument} }

// FlagSet returns the command's flags.
func (c *HomeApplyCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), false)
	f.BoolVarP(&c.yes, "yes", "y", false, "overwrite files without asking")
	return f
}

// AutocompleteFlags completes the command's flags.
func (c *HomeApplyCommand) AutocompleteFlags() complete.Flags {
	return command.MergeAutocompleteFlags(c.apiCommand.AutocompleteFlags(), complete.Flags{"--yes": complete.PredictNothing})
}

// errNotApplied is the answer "no" to overwriting.
var errNotApplied = errors.New("nothing was written")

// Run runs the command.
func (c *HomeApplyCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		v, err := c.resolveVM(arguments["server"].StringValue())
		if err != nil {
			return err
		}
		path := "/api/vms/" + url.PathEscape(v.Id) + "/home/apply"
		// The confirmation holds to the preview, with --yes too, so it
		// overwrites only what the preview showed.
		var preview gen.HomeApplyResult
		if err := c.call(http.MethodPost, path, gen.HomeApplyRequest{}, &preview); err != nil {
			return err
		}
		if !c.yes && preview.OverwrittenCount > 0 {
			if err := c.ask(v.Name, preview); err != nil {
				return err
			}
		}
		confirm := true
		overwritten := preview.Overwritten
		if overwritten == nil {
			overwritten = []string{}
		}
		var out gen.HomeApplyResult
		req := gen.HomeApplyRequest{Confirm: &confirm, OverwriteDigest: &preview.OverwriteDigest, Overwritten: &overwritten}
		if err := c.call(http.MethodPost, path, req, &out); err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(out)
		}
		for _, s := range out.Skipped {
			c.Ui.Warn(fmt.Sprintf("skipped %s: %s", visible.Line(s.Path), visible.Line(s.Reason)))
		}
		if more := out.SkippedCount - len(out.Skipped); more > 0 {
			c.Ui.Warn(fmt.Sprintf("skipped %d more", more))
		}
		c.Success(fmt.Sprintf("Wrote %d files into your home on %s (%d replaced, %d skipped)", out.WrittenCount, v.Name,
			out.OverwrittenCount, out.SkippedCount))
		return nil
	})
}

// ask lists the files that would be overwritten and asks whether to go
// on; without input it refuses unless --yes was given.
func (c *HomeApplyCommand) ask(server string, preview gen.HomeApplyResult) error {
	var b strings.Builder
	fmt.Fprintf(&b, "These %d files in your home on %s would be overwritten:", preview.OverwrittenCount, server)
	for _, p := range preview.Overwritten {
		b.WriteString("\n  " + visible.Line(p))
	}
	if more := preview.OverwrittenCount - len(preview.Overwritten); more > 0 {
		fmt.Fprintf(&b, "\n  and %d more", more)
	}
	c.Ui.Warn(b.String())
	if c.IsNoInput() {
		return fmt.Errorf("%w; pass --yes to overwrite them", errNotApplied)
	}
	// The answer is a line of stdin, which may be a pipe.
	fmt.Fprint(os.Stderr, "Overwrite them? [y/N] ")
	answer, err := bufio.NewReader(io.LimitReader(os.Stdin, 64)).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	if a := strings.ToLower(strings.TrimSpace(answer)); a != "y" && a != "yes" {
		return errNotApplied
	}
	return nil
}

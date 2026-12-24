package commands

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/clock"
)

// RecordingsDownloadCommand downloads a recording as its .cast file,
// fetching it back from the archive first when it isn't on the control
// server's disk (PRD §7.16, §7.30.3).
type RecordingsDownloadCommand struct {
	apiCommand
	output string
	retry  bool
	clock  clock.Clock
}

// Name returns the command's name.
func (c *RecordingsDownloadCommand) Name() string { return "recordings download" }

// Synopsis returns a one-line description of the command.
func (c *RecordingsDownloadCommand) Synopsis() string {
	return "Download a recording as a .cast file"
}

// Help returns the command's help text.
func (c *RecordingsDownloadCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *RecordingsDownloadCommand) Examples() []command.Example {
	return []command.Example{
		{Description: "Download a recording to <id>.cast, fetching it from the archive if needed",
			Command: fmt.Sprintf("%s %s r5kq2m3n4p", c.AppName(), c.Name())},
		{Description: "Play a recording with asciinema",
			Command: fmt.Sprintf("%s %s r5kq2m3n4p -o - | asciinema play -", c.AppName(), c.Name())},
	}
}

// Arguments returns the command's positional arguments.
func (c *RecordingsDownloadCommand) Arguments() []command.Argument {
	return []command.Argument{recordingArgument}
}

// FlagSet returns the command's flags.
func (c *RecordingsDownloadCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), false)
	f.StringVarP(&c.output, "output", "o", "", "the file to write, or - for stdout; <recording id>.cast when left out")
	f.BoolVar(&c.retry, "retry", false, "start a new fetch from the archive even when the last one failed in the past 10 minutes")
	return f
}

// Run runs the command.
func (c *RecordingsDownloadCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		id := arguments["recording"].StringValue()
		ctx := c.commandContext()
		resp, err := c.send(ctx, http.MethodGet, "/api/recordings/"+url.PathEscape(id)+".cast", nil, "application/x-asciicast")
		if s, ok := errors.AsType[*apiStatus](err); ok && s.Code == "recording_archived" {
			if _, err := rehydrate(ctx, &c.apiCommand, c.clock, id, true, c.retry, func(r gen.Recording) {
				if c.output != "-" && !c.IsQuiet() {
					c.Ui.Info(progressLine(r))
				}
			}); err != nil {
				return err
			}
			resp, err = c.send(ctx, http.MethodGet, "/api/recordings/"+url.PathEscape(id)+".cast", nil, "application/x-asciicast")
		}
		if err != nil {
			return err
		}
		defer func() { _ = resp.Body.Close() }()
		if c.output == "-" {
			if _, err := io.Copy(os.Stdout, resp.Body); err != nil {
				return unreadable(err)
			}
			return nil
		}
		path := c.output
		if path == "" {
			path = filepath.Base(id) + ".cast"
		}
		f, err := os.OpenFile(filepath.Clean(path), os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
		if err != nil {
			return command.NewUserError("can't write the recording: "+err.Error(), "")
		}
		n, err := io.Copy(f, resp.Body)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return unreadable(err)
		}
		c.Success(fmt.Sprintf("Wrote recording %s to %s (%d bytes)", id, path, n))
		return nil
	})
}

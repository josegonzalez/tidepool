package commands

import (
	"context"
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
	// terminal reports whether a file is one.
	terminal func(*os.File) bool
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
		{Description: "Write a recording to another program; `recordings play` plays one safely in a terminal",
			Command: fmt.Sprintf("%s %s r5kq2m3n4p -o - | gzip > r5kq2m3n4p.cast.gz", c.AppName(), c.Name())},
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
		if c.terminal == nil {
			c.terminal = command.IsTerminal
		}
		if c.output == "-" && c.terminal(os.Stdout) {
			return onTerminal(id)
		}
		resp, err := openCast(c.commandContext(), &c.apiCommand, c.clock, id, c.retry, c.output != "-" && !c.IsQuiet())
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
			return unwritten(err)
		}
		if c.terminal(f) {
			_ = f.Close()
			return onTerminal(id)
		}
		n, err := save(f, resp.Body, unwritten)
		if cerr := f.Close(); err == nil && cerr != nil {
			err = unwritten(cerr)
		}
		if err != nil {
			return err
		}
		c.Success(fmt.Sprintf("Wrote recording %s to %s (%d bytes)", id, path, n))
		return nil
	})
}

// onTerminal is the error for writing a recording to a terminal, which would
// act on whatever it holds.
func onTerminal(id string) error {
	return command.NewUserError("a recording can hold sequences that act on your terminal, so it isn't written to one",
		"Play it safely with `tidepool recordings play "+id+"`, or write it to a file.")
}

// unwritten is the error for a file the recording can't be written to.
func unwritten(err error) error {
	return command.NewUserError("can't write the recording: "+err.Error(), "")
}

// save copies a recording from the server to a file. An error of the file,
// such as a full disk, is what failed makes of it.
func save(file io.Writer, body io.Reader, failed func(error) error) (int64, error) {
	w := &fileWriter{w: file}
	n, err := io.Copy(w, body)
	switch {
	case w.err != nil:
		return n, failed(w.err)
	case err != nil:
		return n, unreadable(err)
	}
	return n, nil
}

// fileWriter keeps the error of a write.
type fileWriter struct {
	w   io.Writer
	err error
}

func (f *fileWriter) Write(p []byte) (int, error) {
	n, err := f.w.Write(p)
	f.err = err
	return n, err
}

// castType is the media type of a recording's file.
const castType = "application/x-asciicast"

// openCast asks for a recording's file, fetching it back from the archive
// first when it isn't on the control server's disk, and saying how that goes
// with progress. The caller closes the response.
func openCast(ctx context.Context, c *apiCommand, clk clock.Clock, id string, retry, progress bool) (*http.Response, error) {
	path := "/api/recordings/" + url.PathEscape(id) + ".cast"
	resp, err := c.send(ctx, http.MethodGet, path, nil, castType)
	if s, ok := errors.AsType[*apiStatus](err); !ok || s.Code != "recording_archived" {
		return resp, err
	}
	if _, err := rehydrate(ctx, c, clk, id, true, retry, func(r gen.Recording) {
		if progress {
			c.Ui.Info(progressLine(r))
		}
	}); err != nil {
		return nil, err
	}
	return c.send(ctx, http.MethodGet, path, nil, castType)
}

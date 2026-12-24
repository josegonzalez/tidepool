package commands

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/clock"
)

// recordingArgument is a recording's id.
var recordingArgument = command.Argument{Name: "recording", Description: "the recording's id", Optional: false,
	Type: command.ArgumentString}

// rehydratePoll is how long the CLI waits between asks of how a
// rehydrate is going, unless the server's Retry-After says otherwise.
const rehydratePoll = 2 * time.Second

// RecordingsRehydrateCommand fetches an archived recording back to the
// control server's disk for playback (PRD §7.16).
type RecordingsRehydrateCommand struct {
	apiCommand
	wait  bool
	retry bool
	clock clock.Clock
}

// Name returns the command's name.
func (c *RecordingsRehydrateCommand) Name() string { return "recordings rehydrate" }

// Synopsis returns a one-line description of the command.
func (c *RecordingsRehydrateCommand) Synopsis() string {
	return "Fetch an archived recording back to the control server for playback"
}

// Help returns the command's help text.
func (c *RecordingsRehydrateCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *RecordingsRehydrateCommand) Examples() []command.Example {
	return []command.Example{
		{Description: "Start fetching a recording back from the archive",
			Command: fmt.Sprintf("%s %s r5kq2m3n4p", c.AppName(), c.Name())},
		{Description: "Fetch it back and wait until it can be played",
			Command: fmt.Sprintf("%s %s r5kq2m3n4p --wait", c.AppName(), c.Name())},
	}
}

// Arguments returns the command's positional arguments.
func (c *RecordingsRehydrateCommand) Arguments() []command.Argument {
	return []command.Argument{recordingArgument}
}

// FlagSet returns the command's flags.
func (c *RecordingsRehydrateCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), false)
	f.BoolVar(&c.wait, "wait", false, "wait until the recording is back on the control server's disk")
	f.BoolVar(&c.retry, "retry", false, "start a new fetch even when the last one failed in the past 10 minutes")
	return f
}

// Run runs the command.
func (c *RecordingsRehydrateCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		id := arguments["recording"].StringValue()
		rec, err := rehydrate(c.commandContext(), &c.apiCommand, c.clock, id, c.wait, c.retry, func(r gen.Recording) {
			if !c.IsJSON() && !c.IsQuiet() {
				c.Ui.Info(progressLine(r))
			}
		})
		if err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(rec)
		}
		if rec.OnDisk {
			c.Success(fmt.Sprintf("Recording %s is on the control server's disk", rec.Id))
			return nil
		}
		c.Success(fmt.Sprintf("Fetching recording %s from the archive; run again with --wait to wait for it", rec.Id))
		return nil
	})
}

// progressLine says how a rehydrate is going.
func progressLine(r gen.Recording) string {
	if r.Rehydrate == nil {
		return "Fetching from the archive"
	}
	switch r.Rehydrate.State {
	case gen.RehydrateStatusStateQueued:
		return "Waiting to fetch from the archive"
	case gen.RehydrateStatusStateRunning:
		return fmt.Sprintf("Fetching from the archive: %d of %d bytes", r.Rehydrate.FetchedBytes, r.Rehydrate.SizeBytes)
	}
	return "Fetching from the archive: " + string(r.Rehydrate.State)
}

// rehydrate asks the server to fetch the recording back, starting a new
// fetch after a recent failure with retry, and, with wait, asks how it
// is going until it is on the disk, calling progress after each answer
// that isn't. A fetch that failed is an error, as is one the server no
// longer knows about.
func rehydrate(ctx context.Context, c *apiCommand, clk clock.Clock, id string, wait, retry bool,
	progress func(gen.Recording)) (gen.Recording, error) {
	if clk == nil {
		clk = clock.New()
	}
	path := "/api/recordings/" + url.PathEscape(id) + "/rehydrate"
	method, target := http.MethodPost, path
	if retry {
		target += "?retry=1"
	}
	for {
		rec, after, err := askRehydrate(ctx, c, method, target)
		if err != nil {
			return rec, err
		}
		if rec.OnDisk {
			return rec, nil
		}
		if rec.Rehydrate == nil && method == http.MethodGet {
			return rec, command.NewUserError("the control server stopped fetching the recording from the archive",
				"Run the command again to start a new fetch.")
		}
		if rec.Rehydrate != nil && rec.Rehydrate.State == gen.RehydrateStatusStateFailed {
			return rec, command.NewUserError("fetching the recording from the archive failed: "+stringValue(rec.Rehydrate.Error),
				"Run the command again with --retry to try again.")
		}
		if !wait {
			return rec, nil
		}
		// After the first ask, only ask how it is going.
		method, target = http.MethodGet, path
		progress(rec)
		t := clk.NewTimer(after)
		select {
		case <-ctx.Done():
			t.Stop()
			return rec, command.NewUserError("stopped waiting for the recording", "")
		case <-t.C():
		}
	}
}

// askRehydrate starts the rehydrate (POST) or asks how it is going
// (GET), returning the recording and how long to wait before asking
// again.
func askRehydrate(ctx context.Context, c *apiCommand, method, target string) (gen.Recording, time.Duration, error) {
	var rec gen.Recording
	resp, err := c.send(ctx, method, target, nil, "application/json")
	if err != nil {
		return rec, 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBody))
	if err != nil {
		return rec, 0, unreadable(err)
	}
	if err := json.Unmarshal(data, &rec); err != nil {
		return rec, 0, command.NewUserError("the server's response isn't valid: "+err.Error(), "Check --server names a Tidepool server.")
	}
	retry := rehydratePoll
	if n, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && n >= 0 {
		retry = time.Duration(n) * time.Second
	}
	return rec, retry, nil
}

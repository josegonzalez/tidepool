package commands

import (
	"context"
	"fmt"
	"io"
	"math"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"
	"golang.org/x/term"

	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/recording/castfile"
	"github.com/josegonzalez/tidepool/internal/recording/play"
)

// RecordingsPlayCommand plays a recording in the terminal, letting none of
// what it holds act on the terminal beyond the screen (PRD §7.23).
type RecordingsPlayCommand struct {
	apiCommand
	speed    float64
	maxPause time.Duration
	retry    bool
	clock    clock.Clock
	// stdout is where the recording goes, and size the size of the
	// terminal it is, false when it isn't one.
	stdout io.Writer
	size   func() (width, height int, ok bool)
}

// Name returns the command's name.
func (c *RecordingsPlayCommand) Name() string { return "recordings play" }

// Synopsis returns a one-line description of the command.
func (c *RecordingsPlayCommand) Synopsis() string { return "Play a recording in the terminal" }

// Help returns the command's help text.
func (c *RecordingsPlayCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *RecordingsPlayCommand) Examples() []command.Example {
	return []command.Example{
		{Description: "Play a recording as it happened, fetching it from the archive if needed",
			Command: fmt.Sprintf("%s %s r5kq2m3n4p", c.AppName(), c.Name())},
		{Description: "Play it twice as fast, with no pause over 2 seconds of the recording",
			Command: fmt.Sprintf("%s %s r5kq2m3n4p --speed 2 --max-pause 2s", c.AppName(), c.Name())},
		{Description: "Write its output as plain text, at once, when stdout isn't a terminal",
			Command: fmt.Sprintf("%s %s r5kq2m3n4p > session.txt", c.AppName(), c.Name())},
	}
}

// Arguments returns the command's positional arguments.
func (c *RecordingsPlayCommand) Arguments() []command.Argument {
	return []command.Argument{recordingArgument}
}

// FlagSet returns the command's flags.
func (c *RecordingsPlayCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), false)
	f.Float64Var(&c.speed, "speed", 1, "how many times faster than recorded to play, such as 2 or 0.5")
	f.DurationVar(&c.maxPause, "max-pause", 0, "shorten longer pauses of the recording to this, such as 2s, before --speed; 0 keeps them")
	f.BoolVar(&c.retry, "retry", false, "start a new fetch from the archive even when the last one failed in the past 10 minutes")
	return f
}

// Run runs the command.
func (c *RecordingsPlayCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		if math.IsNaN(c.speed) || c.speed < 0.01 || c.speed > 1000 {
			return command.NewUsageError("--speed must be between 0.01 and 1000")
		}
		if c.maxPause < 0 {
			return command.NewUsageError("--max-pause can't be negative")
		}
		c.defaults()
		// Ctrl-C ends the context. The other keys that end or stop a command
		// would leave the terminal as the recording set it, so they end the
		// playing too.
		ctx, stop := signal.NotifyContext(c.commandContext(), syscall.SIGTSTP, syscall.SIGQUIT, syscall.SIGHUP)
		defer stop()
		id := arguments["recording"].StringValue()
		f, err := c.fetch(ctx, id)
		if err != nil {
			return err
		}
		defer func() { _ = f.Close() }()
		return c.play(ctx, f, id)
	})
}

func (c *RecordingsPlayCommand) defaults() {
	if c.clock == nil {
		c.clock = clock.New()
	}
	if c.stdout == nil {
		c.stdout = os.Stdout
	}
	if c.size == nil {
		fd := int(os.Stdout.Fd())
		c.size = func() (int, int, bool) {
			w, h, err := term.GetSize(fd)
			return w, h, err == nil && term.IsTerminal(fd)
		}
	}
}

// fetch downloads the recording to a file that has no name any more, so
// playing it for long holds no connection and leaves no copy behind.
func (c *RecordingsPlayCommand) fetch(ctx context.Context, id string) (*os.File, error) {
	resp, err := openCast(ctx, &c.apiCommand, c.clock, id, c.retry, !c.IsQuiet())
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	f, err := os.CreateTemp("", "tidepool-play-*")
	if err != nil {
		return nil, command.NewUserError("can't keep the recording while it plays: "+err.Error(), "Set TMPDIR to a folder that can be written.")
	}
	_ = os.Remove(f.Name())
	if _, err = io.Copy(f, resp.Body); err == nil {
		_, err = f.Seek(0, io.SeekStart)
	}
	if err != nil {
		_ = f.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, unreadable(err)
	}
	return f, nil
}

// play plays the recording on a terminal, or writes its text elsewhere.
func (c *RecordingsPlayCommand) play(ctx context.Context, f io.Reader, id string) error {
	r := castfile.NewReader(f)
	width, height, terminal := c.size()
	if !terminal {
		return play.Plain(ctx, r, c.stdout)
	}
	h, _ := r.Header()
	if (h.Width > width || h.Height > height) && !c.IsQuiet() {
		c.Ui.Warn(fmt.Sprintf("The recording's terminal was %dx%d and yours is %dx%d, so it may look wrong. Make yours larger to see all of it.",
			h.Width, h.Height, width, height))
	}
	if err := play.Terminal(ctx, r, c.stdout, play.Options{Speed: c.speed, MaxPause: c.maxPause, Clock: c.clock}); err != nil {
		return err
	}
	if !c.IsQuiet() {
		c.Ui.Info("End of recording " + id)
	}
	return nil
}

package commands

import (
	"cmp"
	"context"
	"fmt"
	"io"
	"math"
	"os"
	"os/signal"
	"strings"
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
	// quiet stops the terminal from showing what is typed until restore.
	quiet  func() (restore func())
	getenv func(string) string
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
		ctx := c.commandContext()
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
	if c.getenv == nil {
		c.getenv = os.Getenv
	}
	fd := int(os.Stdout.Fd())
	if c.quiet == nil {
		c.quiet = func() func() { return play.Quiet(fd) }
	}
	if c.size == nil {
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
		return nil, unkept(err)
	}
	_ = os.Remove(f.Name())
	if _, err := save(f, resp.Body, unkept); err != nil {
		_ = f.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	return f, nil
}

// unkept is the error for a file that can't hold the recording.
func unkept(err error) error {
	return command.NewUserError("can't keep the recording while it plays: "+err.Error(), "Set TMPDIR to a folder that can be written and has room for it.")
}

// play plays the recording on a terminal, or writes its text elsewhere.
func (c *RecordingsPlayCommand) play(ctx context.Context, f io.ReadSeeker, id string) error {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return unkept(err)
	}
	width, height, terminal := c.size()
	if !terminal {
		return play.Plain(ctx, castfile.NewReader(f), c.stdout)
	}
	if !c.IsQuiet() {
		w, h, err := play.Size(ctx, castfile.NewReader(f))
		if err != nil {
			return err
		}
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return unkept(err)
		}
		if w > width || h > height {
			c.Ui.Warn(fmt.Sprintf("The recording's terminal was up to %dx%d and yours is %dx%d, so it may look wrong. Make yours larger to see all of it.",
				w, h, width, height))
		}
		c.Ui.Info("Playing recording " + id + ". Press Ctrl-C to stop.")
	}
	if err := c.terminal(ctx, castfile.NewReader(f), width); err != nil {
		return err
	}
	if !c.IsQuiet() {
		c.Ui.Info("End of recording " + id)
	}
	return nil
}

// terminal plays the recording on the terminal. Every signal that would end
// or stop the command there ends the playing instead, however often it
// comes, so the terminal is always put back.
func (c *RecordingsPlayCommand) terminal(ctx context.Context, r *castfile.Reader, width int) error {
	// The command's own handler exits at once on a second Ctrl-C.
	signal.Reset(os.Interrupt, syscall.SIGTERM)
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM, syscall.SIGTSTP, syscall.SIGQUIT, syscall.SIGHUP)
	defer stop()
	defer c.quiet()()
	return play.Terminal(ctx, r, c.stdout, play.Options{Speed: c.speed, MaxPause: c.maxPause, Clock: c.clock, ASCII: !utf8Locale(c.getenv), Width: width})
}

// utf8Locale reports whether the environment says that the terminal reads
// UTF-8.
func utf8Locale(getenv func(string) string) bool {
	locale := strings.ToLower(cmp.Or(getenv("LC_ALL"), getenv("LC_CTYPE"), getenv("LANG")))
	return strings.Contains(locale, "utf-8") || strings.Contains(locale, "utf8")
}

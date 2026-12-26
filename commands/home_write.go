package commands

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/josegonzalez/cli-skeleton/command"
	"github.com/posener/complete"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/agent"
	"github.com/josegonzalez/tidepool/internal/homeseed"
)

// HomeWriteCommand writes a home seed into a home (PRD §7.9.2.1). The
// agent runs it as the home's owner, with the seed on its stdin; it
// prints what it wrote as JSON. With --remove it removes files Tidepool
// wrote there instead (§7.19.2). It is hidden: only the agent runs it.
type HomeWriteCommand struct {
	command.Meta

	home    string
	dryRun  bool
	remove  bool
	allowFD int
	// stdin and stdout are the process's but in tests.
	stdin  io.Reader
	stdout io.Writer
}

// Name returns the command's name.
func (c *HomeWriteCommand) Name() string { return agent.HomeWriteCommand }

// Synopsis returns a one-line description of the command.
func (c *HomeWriteCommand) Synopsis() string {
	return "Write a home seed into a home, as its owner (run by the agent)"
}

// Help returns the command's help text.
func (c *HomeWriteCommand) Help() string { return command.CommandHelp(c) }

// Hidden hides the command from the command list: only the agent runs
// it.
func (c *HomeWriteCommand) Hidden() bool { return true }

// Examples returns example invocations.
func (c *HomeWriteCommand) Examples() []command.Example {
	return []command.Example{
		{Description: "Write the seed on stdin into /home/ana", Command: fmt.Sprintf("%s %s --into /home/ana", c.AppName(), c.Name())},
		{Description: "Say what the seed would write", Command: fmt.Sprintf("%s %s --into /home/ana --dry-run", c.AppName(), c.Name())},
	}
}

// Arguments returns the command's positional arguments: none.
func (c *HomeWriteCommand) Arguments() []command.Argument { return nil }

// AutocompleteArgs completes no arguments.
func (c *HomeWriteCommand) AutocompleteArgs() complete.Predictor { return complete.PredictNothing }

// FlagSet returns the command's flags.
func (c *HomeWriteCommand) FlagSet() *flag.FlagSet {
	f := c.Meta.FlagSet(c.Name(), command.FlagSetClient)
	f.StringVar(&c.home, "into", "", "the home to write into, which the process's user must own")
	f.BoolVar(&c.dryRun, "dry-run", false, "write nothing, and say what would be written")
	f.BoolVar(&c.remove, "remove", false, "remove files instead: those the JSON request on the input names, while they hold what Tidepool wrote")
	f.IntVar(&c.allowFD, "allow-fd", 0, "a file descriptor to read, as a JSON list, the only paths it may overwrite")
	return f
}

// AutocompleteFlags completes the command's flags.
func (c *HomeWriteCommand) AutocompleteFlags() complete.Flags {
	return command.MergeAutocompleteFlags(c.Meta.AutocompleteFlags(command.FlagSetClient),
		complete.Flags{"--into": complete.PredictDirs("*"), "--dry-run": complete.PredictNothing, "--remove": complete.PredictNothing, "--allow-fd": complete.PredictAnything})
}

// Run runs the command.
func (c *HomeWriteCommand) Run(args []string) int {
	return command.Execute(c, args, func(map[string]command.Argument) error {
		if c.home == "" {
			return errors.New("--into is required")
		}
		in, out := c.stdin, c.stdout
		if in == nil {
			in = os.Stdin
		}
		if out == nil {
			out = os.Stdout
		}
		// Asked to end, as when the server stops, it ends as with a seed
		// that is cut: no half written file stays in the home.
		ctx, stop := signal.NotifyContext(c.Context, syscall.SIGTERM)
		defer stop()
		in = readUntil(ctx, in)
		if c.remove {
			return removeFiles(c.home, in, out)
		}
		o := homeseed.Options{DryRun: c.dryRun}
		if c.allowFD > 0 {
			allow, err := readAllow(os.NewFile(uintptr(c.allowFD), "allow")) // #nosec G115 -- checked above 0.
			if err != nil {
				return err
			}
			o.Allow = allow
		}
		// What was written before a failure is said too, so the agent
		// knows which files are its own.
		res, err := homeseed.ApplyDir(c.home, in, o)
		return errors.Join(err, json.NewEncoder(out).Encode(res))
	})
}

// errAsked ends a home-write that was asked to end.
var errAsked = errors.New("it was asked to end")

// readUntil reads r until ctx ends, also while a read of it waits.
func readUntil(ctx context.Context, r io.Reader) io.Reader {
	pr, pw := io.Pipe()
	go func() {
		_, err := io.Copy(pw, r)
		_ = pw.CloseWithError(err)
	}()
	context.AfterFunc(ctx, func() { _ = pw.CloseWithError(errAsked) })
	return pr
}

// removeFiles removes the files the request read from in names, and
// writes what became of each to out.
func removeFiles(home string, in io.Reader, out io.Writer) error {
	var req homeseed.RemoveRequest
	if err := json.NewDecoder(io.LimitReader(in, maxAllow)).Decode(&req); err != nil {
		return fmt.Errorf("reading the files to remove: %w", err)
	}
	res, err := homeseed.RemoveDir(home, req)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(res)
}

// maxAllow bounds the list of paths home-write may overwrite.
const maxAllow = 1 << 20

// readAllow reads the JSON list of paths home-write may overwrite from
// f, and closes it.
func readAllow(f *os.File) (map[string]bool, error) {
	defer func() { _ = f.Close() }()
	var paths []string
	if err := json.NewDecoder(io.LimitReader(f, maxAllow)).Decode(&paths); err != nil {
		return nil, fmt.Errorf("reading the paths it may overwrite: %w", err)
	}
	return homeseed.Preview{Overwritten: paths}.Allow(), nil
}

package commands

import (
	"encoding/base64"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/josegonzalez/cli-skeleton/command"
	"github.com/posener/complete"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/jobrun"
)

// JobRunCommand runs a non-interactive job's command on its server (PRD
// §7.31): the control server runs it as the job's user through the
// gateway, to start the job, follow its output and stop it. It is
// hidden.
type JobRunCommand struct {
	command.Meta

	mode       string
	id         string
	base       string
	offset     int64
	maxRuntime time.Duration
	start      bool
	// encoded and path are the job's command and its artifact path in
	// unpadded URL-safe base64, which no shell changes: the line the
	// control server sends is run by the account's login shell, whose
	// quoting rules differ (fish's aren't POSIX's).
	encoded string
	path    string
	// run runs the mode; jobrun's functions but in tests.
	run func(mode string, o jobrun.Options) int
}

// Name returns the command's name.
func (c *JobRunCommand) Name() string { return "job-run" }

// Synopsis returns a one-line description of the command.
func (c *JobRunCommand) Synopsis() string {
	return "Run, follow or stop a job's command on its server (run by the control server)"
}

// Help returns the command's help text.
func (c *JobRunCommand) Help() string { return command.CommandHelp(c) }

// Hidden hides the command from the command list: only the control
// server runs it.
func (c *JobRunCommand) Hidden() bool { return true }

// Examples returns example invocations.
func (c *JobRunCommand) Examples() []command.Example {
	return []command.Example{
		{Description: "Start a job's command and follow it",
			Command: fmt.Sprintf("%s %s --id <job> --start --max-runtime 2h --command-b64 bWFrZSB0ZXN0", c.AppName(), c.Name())},
		{Description: "Follow a job's command that started, from the output already read",
			Command: fmt.Sprintf("%s %s --id <job> --offset 4096", c.AppName(), c.Name())},
		{Description: "Stop a job's command",
			Command: fmt.Sprintf("%s %s --mode stop --id <job>", c.AppName(), c.Name())},
	}
}

// Arguments returns the command's positional arguments: the job's
// command.
func (c *JobRunCommand) Arguments() []command.Argument {
	return []command.Argument{{Name: "command", Description: "the job's command, when --command-b64 doesn't give it",
		Optional: true, Type: command.ArgumentList}}
}

// AutocompleteArgs completes no arguments.
func (c *JobRunCommand) AutocompleteArgs() complete.Predictor { return complete.PredictNothing }

// FlagSet returns the command's flags.
func (c *JobRunCommand) FlagSet() *flag.FlagSet {
	f := c.Meta.FlagSet(c.Name(), command.FlagSetClient)
	f.StringVar(&c.mode, "mode", jobrun.ModeRun, "run (start and follow), supervise, stop or tar (write a job's artifacts)")
	f.BoolVar(&c.start, "start", false, "start the job's command when it never started; without it such a job is reported lost")
	f.StringVar(&c.encoded, "command-b64", "", "the job's command, in unpadded URL-safe base64")
	f.StringVar(&c.path, "path-b64", "", "the folder --mode tar reads, in unpadded URL-safe base64")
	f.StringVar(&c.id, "id", "", "the job's id")
	f.StringVar(&c.base, "base", "", "the folder jobs are spooled in")
	f.Int64Var(&c.offset, "offset", 0, "how much of the job's output was read already")
	f.DurationVar(&c.maxRuntime, "max-runtime", 0, "how long the command may run")
	return f
}

// AutocompleteFlags completes the command's flags.
func (c *JobRunCommand) AutocompleteFlags() complete.Flags {
	return command.MergeAutocompleteFlags(c.Meta.AutocompleteFlags(command.FlagSetClient),
		complete.Flags{"--mode": complete.PredictSet(jobrun.ModeRun, jobrun.ModeSupervise, jobrun.ModeStop, jobrun.ModeTar),
			"--start": complete.PredictNothing, "--command-b64": complete.PredictNothing, "--path-b64": complete.PredictNothing,
			"--id": complete.PredictNothing, "--base": complete.PredictNothing, "--offset": complete.PredictNothing,
			"--max-runtime": complete.PredictNothing})
}

// runJob runs mode with jobrun.
func (c *JobRunCommand) runJob(mode string, o jobrun.Options) int {
	switch mode {
	case jobrun.ModeSupervise:
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
		defer signal.Stop(sig)
		o.Signals, o.LockFD = sig, 3
		return jobrun.Supervise(c.Context, o)
	case jobrun.ModeStop:
		return jobrun.Stop(o)
	case jobrun.ModeTar:
		return jobrun.Tar(c.Context, o)
	}
	return jobrun.Run(c.Context, o)
}

// Run runs the command.
func (c *JobRunCommand) Run(args []string) int {
	status := 1
	code := command.Execute(c, args, func(arguments map[string]command.Argument) error {
		switch c.mode {
		case jobrun.ModeRun, jobrun.ModeSupervise, jobrun.ModeStop, jobrun.ModeTar:
		default:
			return fmt.Errorf("--mode must be run, supervise, stop or tar")
		}
		o := jobrun.Options{ID: c.id, Offset: c.offset, MaxRuntime: c.maxRuntime, Base: c.base, Start: c.start,
			Command: strings.Join(arguments["command"].ListValue(), " "),
			Stdin:   os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr}
		for flag, into := range map[string]*string{"--command-b64": &o.Command, "--path-b64": &o.Path} {
			encoded := c.encoded
			if flag == "--path-b64" {
				encoded = c.path
			}
			if encoded == "" {
				continue
			}
			b, err := base64.RawURLEncoding.DecodeString(encoded)
			if err != nil {
				return fmt.Errorf("%s isn't unpadded URL-safe base64", flag)
			}
			*into = string(b)
		}
		run := c.run
		if run == nil {
			run = c.runJob
		}
		status = run(c.mode, o)
		return nil
	})
	if code != 0 {
		return code
	}
	return status
}

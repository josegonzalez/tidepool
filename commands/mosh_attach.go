package commands

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/josegonzalez/cli-skeleton/command"
	"github.com/posener/complete"
	flag "github.com/spf13/pflag"
	"golang.org/x/term"

	"github.com/josegonzalez/tidepool/internal/mosh"
)

// MoshAttachCommand is the program mosh-server runs in its terminal for
// a mosh session through the gateway (PRD §7.13.2): it connects back to
// the control server and relays the terminal to the session's SSH hop.
// It is hidden; the gateway starts it.
type MoshAttachCommand struct {
	command.Meta

	// Seams for tests; zero values mean the real terminal and
	// environment.
	stdin  io.Reader
	stdout io.Writer
	getenv func(string) string
	// tty is the terminal's file descriptor, or -1 when stdin isn't
	// one.
	tty int
	// winch delivers the terminal's size changes.
	winch func(chan<- os.Signal)
}

// Name returns the command's name.
func (c *MoshAttachCommand) Name() string { return "mosh-attach" }

// Synopsis returns a one-line description of the command.
func (c *MoshAttachCommand) Synopsis() string {
	return "Relay a mosh session's terminal through the gateway (run by mosh-server)"
}

// Help returns the command's help text.
func (c *MoshAttachCommand) Help() string { return command.CommandHelp(c) }

// Hidden hides the command from the command list: only the gateway runs
// it.
func (c *MoshAttachCommand) Hidden() bool { return true }

// Examples returns example invocations.
func (c *MoshAttachCommand) Examples() []command.Example {
	return []command.Example{{Description: "Relay the terminal mosh-server gave it, as the gateway starts it with " +
		mosh.EnvSocket + " and " + mosh.EnvToken + " set", Command: fmt.Sprintf("%s %s", c.AppName(), c.Name())}}
}

// Arguments returns the command's positional arguments: none.
func (c *MoshAttachCommand) Arguments() []command.Argument { return []command.Argument{} }

// AutocompleteArgs completes no arguments.
func (c *MoshAttachCommand) AutocompleteArgs() complete.Predictor { return complete.PredictNothing }

// FlagSet returns the command's flags: none of its own.
func (c *MoshAttachCommand) FlagSet() *flag.FlagSet {
	return c.Meta.FlagSet(c.Name(), command.FlagSetClient)
}

// AutocompleteFlags completes the command's flags.
func (c *MoshAttachCommand) AutocompleteFlags() complete.Flags {
	return c.Meta.AutocompleteFlags(command.FlagSetClient)
}

// Run runs the command, exiting with the session's exit status.
func (c *MoshAttachCommand) Run(args []string) int {
	status := 1
	code := command.Execute(c, args, func(map[string]command.Argument) error {
		var err error
		status, err = c.attach(c.Context)
		switch {
		case errors.Is(err, errNoMoshEnv):
			return err
		case err != nil && !errors.Is(err, mosh.ErrRefused):
			// The mosh client shows the terminal's last screen: the
			// reason goes there, as the gateway's own refusals do.
			_, _ = fmt.Fprintf(c.stdout, "tidepool: %v\r\n", err)
		}
		return nil
	})
	if code != 0 {
		return code
	}
	return status
}

// errNoMoshEnv is mosh-attach run by someone other than the gateway.
var errNoMoshEnv = errors.New("mosh-attach is run by the gateway's mosh-server, with " + mosh.EnvSocket + " and " +
	mosh.EnvToken + " set")

// attach relays the terminal until the session ends.
func (c *MoshAttachCommand) attach(ctx context.Context) (int, error) {
	c.defaults()
	socket, token := c.getenv(mosh.EnvSocket), c.getenv(mosh.EnvToken)
	if socket == "" || token == "" {
		return 1, errNoMoshEnv
	}
	o := mosh.AttachOptions{Socket: socket, Token: token, In: c.stdin, Out: c.stdout, Term: c.getenv("TERM"), Cols: 80, Rows: 24}
	if c.tty >= 0 {
		// The server's terminal does the echo and line editing; this one
		// passes every byte as it is.
		if st, err := term.MakeRaw(c.tty); err == nil {
			defer func() { _ = term.Restore(c.tty, st) }()
		}
		if w, h, err := term.GetSize(c.tty); err == nil {
			o.Cols, o.Rows = w, h
		}
		sig := make(chan os.Signal, 1)
		c.winch(sig)
		defer signal.Stop(sig)
		sizes := make(chan [2]int, 1)
		o.Resize = sizes
		ctx, cancel := context.WithCancel(ctx)
		defer cancel()
		go func() {
			for {
				select {
				case <-sig:
					if w, h, err := term.GetSize(c.tty); err == nil {
						select {
						case sizes <- [2]int{w, h}:
						case <-ctx.Done():
							return
						}
					}
				case <-ctx.Done():
					return
				}
			}
		}()
	}
	// The gateway's own messages are already on the terminal.
	return mosh.Attach(ctx, o)
}

// defaults fills in the real terminal and environment.
func (c *MoshAttachCommand) defaults() {
	if c.stdin == nil {
		c.stdin, c.stdout, c.tty = os.Stdin, os.Stdout, -1
		if fd := int(os.Stdin.Fd()); term.IsTerminal(fd) {
			c.tty = fd
		}
	}
	if c.getenv == nil {
		c.getenv = os.Getenv
	}
	if c.winch == nil {
		c.winch = func(ch chan<- os.Signal) { signal.Notify(ch, syscall.SIGWINCH) }
	}
}

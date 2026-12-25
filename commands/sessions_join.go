package commands

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"

	"github.com/josegonzalez/cli-skeleton/command"
	"github.com/posener/complete"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/config"
)

// SessionsJoinCommand watches or joins a live session through the
// gateway (PRD §7.17.2): it runs ssh with a terminal as join+<id>, or
// join+<id>+rw with --write, at the gateway's address, so the user's own
// key authenticates and the session's user is asked as for any join.
type SessionsJoinCommand struct {
	apiCommand
	write bool
}

// Name returns the command's name.
func (c *SessionsJoinCommand) Name() string { return "sessions join" }

// Synopsis returns a one-line description of the command.
func (c *SessionsJoinCommand) Synopsis() string { return "Watch or join a live session" }

// Help returns the command's help text.
func (c *SessionsJoinCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *SessionsJoinCommand) Examples() []command.Example {
	return []command.Example{
		{Description: "Watch a live session view-only", Command: fmt.Sprintf("%s %s 3vqq2x7d5s4bwyp6n2o6g7k5aa", c.AppName(), c.Name())},
		{Description: "Ask to join it read-write", Command: fmt.Sprintf("%s %s --write 3vqq2x7d5s4bwyp6n2o6g7k5aa", c.AppName(), c.Name())},
	}
}

// Arguments returns the command's positional arguments.
func (c *SessionsJoinCommand) Arguments() []command.Argument {
	return []command.Argument{{Name: "session", Description: "the live session's id", Type: command.ArgumentString}}
}

// FlagSet returns the command's flags.
func (c *SessionsJoinCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), false)
	f.BoolVar(&c.write, "write", false, "ask to join read-write; the session's user is asked either way")
	return f
}

// AutocompleteFlags completes the command's flags.
func (c *SessionsJoinCommand) AutocompleteFlags() complete.Flags {
	return command.MergeAutocompleteFlags(c.apiCommand.AutocompleteFlags(), complete.Flags{"--write": complete.PredictNothing})
}

// sessionIDShaped reports whether id is shaped like a session id: 26 of
// a-z and 2-7.
func sessionIDShaped(id string) bool {
	return len(id) == 26 && strings.Trim(id, "abcdefghijklmnopqrstuvwxyz234567") == ""
}

// joinArgs are ssh's arguments for joining session id at the gateway.
func joinArgs(gw gen.Gateway, id string, write bool) []string {
	user := "join+" + id
	if write {
		user += "+rw"
	}
	return []string{"-t", "-p", strconv.Itoa(gw.Port), "--", user + "@" + gw.Host}
}

// Run runs the command.
func (c *SessionsJoinCommand) Run(args []string) int {
	status := 0
	code := command.Execute(c, args, func(arguments map[string]command.Argument) error {
		id := arguments["session"].StringValue()
		if !sessionIDShaped(id) {
			return fmt.Errorf("%q isn't a session id", id)
		}
		var gw gen.Gateway
		if err := c.call(http.MethodGet, "/api/gateway", nil, &gw); err != nil {
			return err
		}
		if !config.ValidHost(gw.Host) || gw.Port <= 0 {
			return fmt.Errorf("the gateway's address %q port %d can't be used", gw.Host, gw.Port)
		}
		ssh, err := exec.LookPath("ssh")
		if err != nil {
			return errors.New("joining runs ssh, which isn't on your PATH")
		}
		//nolint:gosec // G204: ssh from PATH, with a checked id and gateway host after "--"
		cmd := exec.Command(ssh, joinArgs(gw, id, c.write)...)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
		err = cmd.Run()
		if ee := (&exec.ExitError{}); errors.As(err, &ee) {
			// ssh said why; its status is the command's.
			status = ee.ExitCode()
			return nil
		}
		return err
	})
	if code == 0 {
		return status
	}
	return code
}

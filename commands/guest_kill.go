package commands

import (
	"fmt"

	"github.com/josegonzalez/cli-skeleton/command"
	"github.com/posener/complete"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/agent"
)

// GuestKillCommand kills every process of an ended guest account (PRD
// §7.17.1): it takes each of the account's uids in turn as its effective
// uid, with a uid nothing else has as its real uid, so the account's
// processes can't signal it, and signals every process it may. The agent runs it as root. It is hidden: only the agent runs it.
type GuestKillCommand struct {
	command.Meta

	uids    []int
	gid, as int
	// kill is agent.KillAccount but in tests.
	kill func(uids []int, gid, as int) error
}

// Name returns the command's name.
func (c *GuestKillCommand) Name() string { return agent.GuestKillCommand }

// Synopsis returns a one-line description of the command.
func (c *GuestKillCommand) Synopsis() string {
	return "Kill every process of an ended guest account (run by the agent)"
}

// Help returns the command's help text.
func (c *GuestKillCommand) Help() string { return command.CommandHelp(c) }

// Hidden hides the command from the command list: only the agent runs
// it.
func (c *GuestKillCommand) Hidden() bool { return true }

// Examples returns example invocations.
func (c *GuestKillCommand) Examples() []command.Example {
	return []command.Example{
		{Description: "Kill the processes of the account with uid and gid 10001", Command: fmt.Sprintf("%s %s --uid 10001 --gid 10001 --as 64900", c.AppName(), c.Name())},
	}
}

// Arguments returns the command's positional arguments: none.
func (c *GuestKillCommand) Arguments() []command.Argument { return nil }

// AutocompleteArgs completes no arguments.
func (c *GuestKillCommand) AutocompleteArgs() complete.Predictor { return complete.PredictNothing }

// FlagSet returns the command's flags.
func (c *GuestKillCommand) FlagSet() *flag.FlagSet {
	f := c.Meta.FlagSet(c.Name(), command.FlagSetClient)
	f.IntSliceVar(&c.uids, "uid", nil, "the account's uids, separated by commas, which the process takes in turn as its effective uid")
	f.IntVar(&c.gid, "gid", 0, "the account's gid")
	f.IntVar(&c.as, "as", 0, "a uid nothing else has, which the process takes as its real uid")
	return f
}

// AutocompleteFlags completes the command's flags.
func (c *GuestKillCommand) AutocompleteFlags() complete.Flags {
	return command.MergeAutocompleteFlags(c.Meta.AutocompleteFlags(command.FlagSetClient),
		complete.Flags{"--uid": complete.PredictAnything, "--gid": complete.PredictAnything, "--as": complete.PredictAnything})
}

// Run runs the command.
func (c *GuestKillCommand) Run(args []string) int {
	return command.Execute(c, args, func(map[string]command.Argument) error {
		kill := c.kill
		if kill == nil {
			kill = agent.KillAccount
		}
		return kill(c.uids, c.gid, c.as)
	})
}

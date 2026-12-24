package commands

import (
	"fmt"

	"github.com/josegonzalez/cli-skeleton/command"
	"github.com/posener/complete"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/agent"
)

// HomeSyncCommand is the sync home worker (PRD §7.9.5): the agent runs
// it as the home's owner for each restore and push, and talks to it over
// its stdin and stdout. It is hidden; only the agent runs it.
type HomeSyncCommand struct {
	command.Meta

	// run runs the worker; agent.RunHomeSync but in tests.
	run func() int
}

// Name returns the command's name.
func (c *HomeSyncCommand) Name() string { return agent.HomeSyncCommand }

// Synopsis returns a one-line description of the command.
func (c *HomeSyncCommand) Synopsis() string {
	return "Restore or push a sync home as its owner (run by the agent)"
}

// Help returns the command's help text.
func (c *HomeSyncCommand) Help() string { return command.CommandHelp(c) }

// Hidden hides the command from the command list: only the agent runs
// it.
func (c *HomeSyncCommand) Hidden() bool { return true }

// Examples returns example invocations.
func (c *HomeSyncCommand) Examples() []command.Example {
	return []command.Example{
		{Description: "Run the worker the agent talks to over stdin and stdout",
			Command: fmt.Sprintf("%s %s", c.AppName(), c.Name())},
	}
}

// Arguments returns the command's positional arguments: none.
func (c *HomeSyncCommand) Arguments() []command.Argument { return []command.Argument{} }

// AutocompleteArgs completes no arguments.
func (c *HomeSyncCommand) AutocompleteArgs() complete.Predictor { return complete.PredictNothing }

// FlagSet returns the command's flags.
func (c *HomeSyncCommand) FlagSet() *flag.FlagSet {
	return c.Meta.FlagSet(c.Name(), command.FlagSetClient)
}

// AutocompleteFlags completes the command's flags.
func (c *HomeSyncCommand) AutocompleteFlags() complete.Flags {
	return command.MergeAutocompleteFlags(c.Meta.AutocompleteFlags(command.FlagSetClient), complete.Flags{})
}

// Run runs the worker, exiting 0 when its job succeeded.
func (c *HomeSyncCommand) Run(args []string) int {
	status := 1
	code := command.Execute(c, args, func(map[string]command.Argument) error {
		if c.run != nil {
			status = c.run()
			return nil
		}
		status = agent.RunHomeSync(c.Context)
		return nil
	})
	if code != 0 {
		return code
	}
	return status
}

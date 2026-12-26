package commands

import (
	"fmt"

	"github.com/josegonzalez/cli-skeleton/command"
	"github.com/posener/complete"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/agent"
)

// ContainerSocketCommand makes a socket for the owner's SSH agent in their
// devcontainer (PRD §7.20.3): it enters the container's files, gives up
// root for the remote user's ids and then makes the socket, whose listener
// it answers with, or removes one. The agent runs it as root. It is hidden: only the agent
// runs it.
type ContainerSocketCommand struct {
	command.Meta

	uid, gid int
	name     string
	remove   bool
	// serve is agent.ServeContainerSocket but in tests.
	serve func(uid, gid int, name string, remove bool) error
}

// Name returns the command's name.
func (c *ContainerSocketCommand) Name() string { return agent.ContainerSocketCommand }

// Synopsis returns a one-line description of the command.
func (c *ContainerSocketCommand) Synopsis() string {
	return "Make a socket for an SSH agent in a devcontainer (run by the agent)"
}

// Help returns the command's help text.
func (c *ContainerSocketCommand) Help() string { return command.CommandHelp(c) }

// Hidden hides the command from the command list: only the agent runs
// it.
func (c *ContainerSocketCommand) Hidden() bool { return true }

// Examples returns example invocations.
func (c *ContainerSocketCommand) Examples() []command.Example {
	return []command.Example{
		{Description: "Make a socket for the user with uid and gid 1000", Command: fmt.Sprintf("%s %s --as-uid 1000 --as-gid 1000 --name tidepool-agent-1", c.AppName(), c.Name())},
	}
}

// Arguments returns the command's positional arguments: none.
func (c *ContainerSocketCommand) Arguments() []command.Argument { return nil }

// AutocompleteArgs completes no arguments.
func (c *ContainerSocketCommand) AutocompleteArgs() complete.Predictor {
	return complete.PredictNothing
}

// FlagSet returns the command's flags.
func (c *ContainerSocketCommand) FlagSet() *flag.FlagSet {
	f := c.Meta.FlagSet(c.Name(), command.FlagSetClient)
	f.IntVar(&c.uid, "as-uid", -1, "the uid the socket is for, which the process takes")
	f.IntVar(&c.gid, "as-gid", -1, "the gid the socket is for, which the process takes")
	f.StringVar(&c.name, "name", "", "the name of the socket's folder")
	f.BoolVar(&c.remove, "remove", false, "remove the socket and its folder")
	return f
}

// AutocompleteFlags completes the command's flags.
func (c *ContainerSocketCommand) AutocompleteFlags() complete.Flags {
	return command.MergeAutocompleteFlags(c.Meta.AutocompleteFlags(command.FlagSetClient),
		complete.Flags{"--as-uid": complete.PredictAnything, "--as-gid": complete.PredictAnything, "--name": complete.PredictAnything, "--remove": complete.PredictNothing})
}

// Run runs the command.
func (c *ContainerSocketCommand) Run(args []string) int {
	return command.Execute(c, args, func(map[string]command.Argument) error {
		serve := c.serve
		if serve == nil {
			serve = agent.ServeContainerSocket
		}
		return serve(c.uid, c.gid, c.name, c.remove)
	})
}

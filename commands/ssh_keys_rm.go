package commands

import (
	"fmt"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// SSHKeysRmCommand finds one of the caller's SSH keys and has the user
// delete it on their Account page (PRD §7.23).
type SSHKeysRmCommand struct {
	sshKeysCommand
}

// Name returns the command's name.
func (c *SSHKeysRmCommand) Name() string { return "ssh-keys rm" }

// Synopsis returns a one-line description of the command.
func (c *SSHKeysRmCommand) Synopsis() string {
	return "Delete one of your SSH keys, in your browser"
}

// Help returns the command's help text.
func (c *SSHKeysRmCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *SSHKeysRmCommand) Examples() []command.Example {
	app := c.AppName()
	return []command.Example{
		{Description: "Delete a key by its name", Command: fmt.Sprintf("%s %s laptop", app, c.Name())},
		{Description: "Delete a key by its fingerprint", Command: fmt.Sprintf("%s %s SHA256:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s", app, c.Name())},
	}
}

// Arguments returns the command's positional arguments.
func (c *SSHKeysRmCommand) Arguments() []command.Argument {
	return []command.Argument{{Name: "key", Description: "the key's id, name or fingerprint, from ssh-keys list", Type: command.ArgumentString}}
}

// FlagSet returns the command's flags.
func (c *SSHKeysRmCommand) FlagSet() *flag.FlagSet { return c.flagSet(c.Name(), false) }

// Run runs the command.
func (c *SSHKeysRmCommand) Run(args []string) int {
	if c.privateKeyArgument(args) {
		return command.ExitCodeUsage
	}
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		username, err := c.account()
		if err != nil {
			return err
		}
		keys, err := c.sshKeys()
		if err != nil {
			return err
		}
		key, err := findSSHKey(keys, arguments["key"].StringValue())
		if err != nil {
			return err
		}
		base, err := c.baseURL()
		if err != nil {
			return err
		}
		c.say(fmt.Sprintf("Delete this key on the SSH keys page, signed in as %s:\n\n  %s\n\n"+
			"This closes the connections through the gateway that were opened with this key, and all your direct SSH connections to your servers, whichever key opened them.\n\n"+
			"If the page doesn't open, go to:\n\n  %s\n\nWaiting for the key to be deleted...",
			username, sshKeyLabel(key), base+sshKeysPage))
		gone := func(keys []gen.SSHKey) bool {
			for _, k := range keys {
				if k.Id == key.Id {
					return false
				}
			}
			return true
		}
		if err := c.inBrowser(gone, "the key wasn't deleted in time"); err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(key)
		}
		c.Success("Deleted the SSH key " + sshKeyLabel(key))
		return nil
	})
}

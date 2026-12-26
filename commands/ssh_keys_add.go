package commands

import (
	"fmt"
	"os"

	"github.com/josegonzalez/cli-skeleton/command"
	"github.com/posener/complete"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/auth"
)

// SSHKeysAddCommand checks an SSH public key and has the user add it on
// their Account page (PRD §7.23).
type SSHKeysAddCommand struct {
	sshKeysCommand
	// stdinTerminal replaces the check for a terminal in tests.
	stdinTerminal func() bool
}

// typed reports whether standard input is a person at a terminal.
func (c *SSHKeysAddCommand) typed() bool {
	if c.stdinTerminal != nil {
		return c.stdinTerminal()
	}
	return command.IsTerminal(os.Stdin)
}

// Name returns the command's name.
func (c *SSHKeysAddCommand) Name() string { return "ssh-keys add" }

// Synopsis returns a one-line description of the command.
func (c *SSHKeysAddCommand) Synopsis() string {
	return "Add an SSH key to your account, in your browser"
}

// Help returns the command's help text.
func (c *SSHKeysAddCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *SSHKeysAddCommand) Examples() []command.Example {
	app := c.AppName()
	return []command.Example{
		{Description: "Check a public key, then paste it on your Account page", Command: fmt.Sprintf("%s %s ~/.ssh/id_ed25519.pub", app, c.Name())},
		{Description: "Add the first key of your SSH agent", Command: fmt.Sprintf("ssh-add -L | head -n 1 | %s %s -", app, c.Name())},
	}
}

// Arguments returns the command's positional arguments.
func (c *SSHKeysAddCommand) Arguments() []command.Argument {
	return []command.Argument{{Name: "file", Description: "the public key's file, or - to read it from standard input", Type: command.ArgumentString}}
}

// AutocompleteArgs completes the key's file.
func (c *SSHKeysAddCommand) AutocompleteArgs() complete.Predictor {
	return complete.PredictFiles("*.pub")
}

// FlagSet returns the command's flags.
func (c *SSHKeysAddCommand) FlagSet() *flag.FlagSet { return c.flagSet(c.Name(), false) }

// Run runs the command.
func (c *SSHKeysAddCommand) Run(args []string) int {
	if c.privateKeyArgument(args) {
		return command.ExitCodeUsage
	}
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		path := arguments["file"].StringValue()
		if path == "-" && c.tokenFile != "-" && c.typed() {
			c.Ui.Info("Paste the public key, then press Ctrl-D")
		}
		key, err := c.readPublicKey(path)
		if err != nil {
			return err
		}
		username, err := c.account()
		if err != nil {
			return err
		}
		var added gen.SSHKey
		has := func(keys []gen.SSHKey) bool {
			for _, k := range keys {
				if k.Fingerprint == key.Fingerprint {
					added = k
					return true
				}
			}
			return false
		}
		keys, err := c.sshKeys()
		if err != nil {
			return err
		}
		if has(keys) {
			c.Success("Your account already has the SSH key " + sshKeyLabel(added))
			if c.IsJSON() {
				return c.OutputJSON(added)
			}
			return nil
		}
		base, err := c.baseURL()
		if err != nil {
			return err
		}
		line := key.Line
		if comment := auth.CleanText(key.Comment, auth.MaxKeyName); comment != "" {
			line += " " + comment
		}
		c.say(fmt.Sprintf("Paste this key on the SSH keys page, signed in as %s, and choose \"Add key\":\n\n%s\n\nIf the page doesn't open, go to:\n\n  %s\n\nIts fingerprint is %s. Waiting for the key to be added...",
			username, line, base+sshKeysPage, key.Fingerprint))
		if err := c.inBrowser(has, "the key wasn't added in time"); err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(added)
		}
		c.Success("Added the SSH key " + sshKeyLabel(added))
		return nil
	})
}

package commands

import (
	"fmt"
	"time"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"
)

// SSHKeysListCommand lists the caller's SSH keys (PRD §7.23). The keys
// commands are the admins' CA and OIDC keys.
type SSHKeysListCommand struct {
	apiCommand
}

// Name returns the command's name.
func (c *SSHKeysListCommand) Name() string { return "ssh-keys list" }

// Synopsis returns a one-line description of the command.
func (c *SSHKeysListCommand) Synopsis() string { return "List your SSH keys" }

// Help returns the command's help text.
func (c *SSHKeysListCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *SSHKeysListCommand) Examples() []command.Example {
	return []command.Example{
		{Description: "List the SSH keys you connect with", Command: fmt.Sprintf("%s %s", c.AppName(), c.Name())},
	}
}

// Arguments returns the command's positional arguments: none.
func (c *SSHKeysListCommand) Arguments() []command.Argument { return []command.Argument{} }

// FlagSet returns the command's flags.
func (c *SSHKeysListCommand) FlagSet() *flag.FlagSet { return c.flagSet(c.Name(), true) }

// Run runs the command.
func (c *SSHKeysListCommand) Run(args []string) int {
	return command.Execute(c, args, func(map[string]command.Argument) error {
		keys, err := c.sshKeys()
		if err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(keys)
		}
		rows := make([][]string, 0, len(keys))
		for _, k := range keys {
			name := stringValue(k.Name)
			if name == "" {
				name = "-"
			}
			rows = append(rows, []string{k.Id, name, k.Type, k.Fingerprint, k.CreatedAt.UTC().Format(time.RFC3339)})
		}
		return c.OutputTable([]string{"ID", "Name", "Type", "Fingerprint", "Added"}, rows)
	})
}

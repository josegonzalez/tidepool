package commands

import (
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// KeysListCommand lists the rotatable keys (§8.7.4).
type KeysListCommand struct {
	apiCommand
}

// Name returns the command's name.
func (c *KeysListCommand) Name() string { return "keys list" }

// Synopsis returns a one-line description of the command.
func (c *KeysListCommand) Synopsis() string {
	return "List the SSH CA, TLS CA and OIDC keys and their rotations (admins)"
}

// Help returns the command's help text.
func (c *KeysListCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *KeysListCommand) Examples() []command.Example {
	return []command.Example{
		{Description: "List the keys", Command: fmt.Sprintf("%s %s", c.AppName(), c.Name())},
	}
}

// Arguments returns the command's positional arguments: none.
func (c *KeysListCommand) Arguments() []command.Argument { return []command.Argument{} }

// FlagSet returns the command's flags.
func (c *KeysListCommand) FlagSet() *flag.FlagSet { return c.flagSet(c.Name(), true) }

// Run runs the command.
func (c *KeysListCommand) Run(args []string) int {
	return command.Execute(c, args, func(map[string]command.Argument) error {
		var list gen.PKIKeyList
		if err := c.call(http.MethodGet, "/api/admin/keys", nil, &list); err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(list.Keys)
		}
		rows := make([][]string, 0, len(list.Keys))
		var next string
		for _, k := range list.Keys {
			rows = append(rows, []string{string(k.Name), strconv.Itoa(k.Generation), string(k.State), k.Fingerprint, keyNext(k)})
			if k.Name == gen.PKIKeySSHCA && k.State == gen.PKIKeyNext && k.PublicKey != nil {
				next = *k.PublicKey
			}
		}
		if err := c.OutputTable([]string{"Key", "Generation", "State", "Fingerprint", "Next step"}, rows); err != nil {
			return err
		}
		if next != "" {
			// Agentless hosts trust the SSH CA from their own
			// TrustedUserCAKeys, which no agent keeps in step (§8.7.4).
			c.Ui.Output("\nAdd the next SSH CA key to agentless hosts' TrustedUserCAKeys before activating it:\n" + next)
		}
		return nil
	})
}

// keyNext says what happens to a key next, and when.
func keyNext(k gen.PKIKey) string {
	switch {
	case k.State == gen.PKIKeyNext && k.ActivateAt != nil:
		return "activate from " + k.ActivateAt.UTC().Format(time.RFC3339)
	case k.State == gen.PKIKeyRetiring && k.RetireAt != nil:
		return "retire from " + k.RetireAt.UTC().Format(time.RFC3339)
	}
	return "-"
}

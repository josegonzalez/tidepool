package commands

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// HostKeysListCommand lists the SSH host keys of a server or registered
// host (§7.11.7).
type HostKeysListCommand struct {
	apiCommand
	host bool
}

// Name returns the command's name.
func (c *HostKeysListCommand) Name() string { return "host-keys list" }

// Synopsis returns a one-line description of the command.
func (c *HostKeysListCommand) Synopsis() string {
	return "List a server's or registered host's SSH host keys and those waiting for an admin"
}

// Help returns the command's help text.
func (c *HostKeysListCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *HostKeysListCommand) Examples() []command.Example {
	return []command.Example{{Description: "List brave-otter's host keys", Command: fmt.Sprintf("%s %s brave-otter", c.AppName(), c.Name())},
		{Description: "List the keys of the registered host db-1", Command: fmt.Sprintf("%s %s --registered-host db-1", c.AppName(), c.Name())}}
}

// Arguments returns the command's positional arguments.
func (c *HostKeysListCommand) Arguments() []command.Argument {
	return []command.Argument{machineArgument}
}

// FlagSet returns the command's flags.
func (c *HostKeysListCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), true)
	hostFlag(f, &c.host)
	return f
}

// Run runs the command.
func (c *HostKeysListCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		m, err := c.keyMachine(arguments, c.host)
		if err != nil {
			return err
		}
		var list gen.HostKeyList
		if err := c.call(http.MethodGet, "/api/"+m.path+"/host-keys", nil, &list); err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(list.Items)
		}
		rows := make([][]string, 0, len(list.Items))
		for _, k := range list.Items {
			rows = append(rows, []string{k.Id, string(k.State), k.Algorithm, k.Fingerprint, string(k.Source),
				k.SeenAt.UTC().Format(time.RFC3339)})
		}
		return c.OutputTable([]string{"Id", "State", "Algorithm", "Fingerprint", "Source", "Seen"}, rows)
	})
}

// HostKeysAcceptCommand pins a host key of a server or registered host that
// waits for an admin (§7.11.7).
type HostKeysAcceptCommand struct {
	apiCommand
	host         bool
	fingerprints []string
	sharing      string
}

// Name returns the command's name.
func (c *HostKeysAcceptCommand) Name() string { return "host-keys accept" }

// Synopsis returns a one-line description of the command.
func (c *HostKeysAcceptCommand) Synopsis() string {
	return "Pin a waiting host key of a server or registered host (admins)"
}

// Help returns the command's help text.
func (c *HostKeysAcceptCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *HostKeysAcceptCommand) Examples() []command.Example {
	return []command.Example{{Description: "Accept a key brave-otter presented",
		Command: fmt.Sprintf("%s %s brave-otter 5uhuqndxbwq3beoladv5rgvml4", c.AppName(), c.Name())},
		{Description: "See the keys the registered host db-1 has and who else has them, then accept them",
			Command: fmt.Sprintf("%s %s --registered-host db-1 5uhuqndxbwq3beoladv5rgvml4", c.AppName(), c.Name())}}
}

// Arguments returns the command's positional arguments.
func (c *HostKeysAcceptCommand) Arguments() []command.Argument { return hostKeyArguments() }

// FlagSet returns the command's flags.
func (c *HostKeysAcceptCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), false)
	hostFlag(f, &c.host)
	f.StringArrayVar(&c.fingerprints, "fingerprint", nil, "a fingerprint you checked, for a registered host, to accept without being asked; repeat for each key that is accepted")
	sharingFlag(f, &c.sharing)
	return f
}

// Run runs the command.
func (c *HostKeysAcceptCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		if !c.host {
			if c.sharing != "" || len(c.fingerprints) > 0 {
				return command.NewUsageError("--fingerprint and --sharing are for a registered host's keys; add --registered-host")
			}
			return c.decideHostKey(arguments, false, "accept", nil, "Pinned")
		}
		if c.sharing != "" && len(c.fingerprints) == 0 {
			return command.NewUsageError("--sharing needs a --fingerprint for each key that is accepted")
		}
		body := gen.HostKeyAccept{Fingerprints: c.fingerprints}
		if c.sharing != "" {
			body.Sharing = &c.sharing
		}
		if len(c.fingerprints) == 0 {
			var err error
			if body, err = c.askToAccept(arguments); err != nil {
				return err
			}
		}
		return c.decideHostKey(arguments, true, "accept", body, "Pinned")
	})
}

// askToAccept shows all the keys that accepting the key pins, with the other
// machines that have them, and asks. It returns what the user saw and
// agreed to.
func (c *HostKeysAcceptCommand) askToAccept(arguments map[string]command.Argument) (gen.HostKeyAccept, error) {
	var body gen.HostKeyAccept
	m, err := c.keyMachine(arguments, true)
	if err != nil {
		return body, err
	}
	var list gen.HostKeyList
	if err := c.call(http.MethodGet, "/api/"+m.path+"/host-keys", nil, &list); err != nil {
		return body, err
	}
	if list.Decisions == nil {
		return body, command.NewUserError("only admins accept host keys", "")
	}
	id := strings.TrimSpace(arguments["key"].StringValue())
	for _, d := range *list.Decisions {
		if !slices.ContainsFunc(d.Keys, func(k gen.HostKeyDecisionKey) bool { return k.Id == id }) {
			continue
		}
		text, body := decisionText(d)
		c.Ui.Warn(printable("Accepting this pins for " + m.name + ":\n" + text))
		yes, err := c.Confirm("Accept these keys? Check them on the host first.")
		if noInput, ok := errors.AsType[*command.UserError](err); ok {
			noInput.Hint = "Pass --fingerprint for each of them"
			if d.Sharing != nil {
				noInput.Hint += ", and --sharing " + *d.Sharing + " for the machines above"
			}
			noInput.Hint += "."
		}
		if err != nil {
			return body, err
		}
		if !yes {
			return body, command.NewUserError("nothing was accepted", "")
		}
		return body, nil
	}
	return body, command.NewUserError("the key isn't waiting for a decision", "List the host's keys with `tidepool host-keys list --registered-host`.")
}

// decisionText lists the keys that a decision accepts, with the other
// machines that have them, and returns with it what accepting them sends.
func decisionText(d gen.HostKeyDecision) (string, gen.HostKeyAccept) {
	body, text := gen.HostKeyAccept{Sharing: d.Sharing}, ""
	for _, k := range d.Keys {
		body.Fingerprints = append(body.Fingerprints, k.Fingerprint)
		text += "\n  " + k.Fingerprint + " " + k.Algorithm + "\n"
		for _, o := range k.Known {
			text += "    also on " + knownText(o) + "\n"
		}
		if more := k.KnownTotal - len(k.Known); more > 0 {
			text += fmt.Sprintf("    and on %d more\n", more)
		}
	}
	if d.Sharing != nil {
		text += "\nThe machines are copies of one another, or one passes itself off as another. Whoever is root on one of the hosts " +
			"can then reach the others with the logins Tidepool grants on the first.\n"
	}
	return text, body
}

// knownText describes another machine that has a key.
func knownText(o gen.KnownHostKey) string {
	what, by := "host ", "enrolled by "
	switch {
	case o.Kind == gen.KnownHostKeyKindVm:
		what, by = "server ", "owned by "
	case o.Deregistered:
		what = "deregistered host "
	}
	return what + o.Name + ", " + by + o.By + " (" + string(o.State) + ")"
}

// sharingFlag adds --sharing.
func sharingFlag(f *flag.FlagSet, to *string) {
	f.StringVar(to, "sharing", "", "the code that a refusal gave, to pin a key other machines have too: root on one of the hosts can then reach the others with the logins granted on the first")
}

// sharedHint adds the code that confirms the other machines to a refusal.
func sharedHint(err error) error {
	ue, ok := errors.AsType[*command.UserError](err)
	s, ok2 := errors.AsType[*apiStatus](err)
	if ok && ok2 && s.Code == "key_shared" && s.Sharing != "" {
		ue.Hint = "If you want that, run the command again with --sharing " + s.Sharing + "."
	}
	return err
}

// HostKeysDismissCommand drops a host key that waits for an admin without
// pinning it (§7.11.7).
type HostKeysDismissCommand struct {
	apiCommand
	host bool
}

// Name returns the command's name.
func (c *HostKeysDismissCommand) Name() string { return "host-keys dismiss" }

// Synopsis returns a one-line description of the command.
func (c *HostKeysDismissCommand) Synopsis() string {
	return "Drop a waiting host key without pinning it (admins)"
}

// Help returns the command's help text.
func (c *HostKeysDismissCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *HostKeysDismissCommand) Examples() []command.Example {
	return []command.Example{{Description: "Dismiss a key brave-otter presented",
		Command: fmt.Sprintf("%s %s brave-otter 5uhuqndxbwq3beoladv5rgvml4", c.AppName(), c.Name())}}
}

// Arguments returns the command's positional arguments.
func (c *HostKeysDismissCommand) Arguments() []command.Argument { return hostKeyArguments() }

// FlagSet returns the command's flags.
func (c *HostKeysDismissCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), false)
	hostFlag(f, &c.host)
	return f
}

// Run runs the command.
func (c *HostKeysDismissCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		return c.decideHostKey(arguments, c.host, "dismiss", nil, "Dismissed")
	})
}

// HostKeysPinCommand pins a registered host's key an admin pastes
// (§7.11.7).
type HostKeysPinCommand struct {
	apiCommand
	keyFile string
	replace bool
	sharing string
}

// Name returns the command's name.
func (c *HostKeysPinCommand) Name() string { return "host-keys pin" }

// Synopsis returns a one-line description of the command.
func (c *HostKeysPinCommand) Synopsis() string {
	return "Pin an SSH host key of an agentless host from a file (admins)"
}

// Help returns the command's help text.
func (c *HostKeysPinCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *HostKeysPinCommand) Examples() []command.Example {
	return []command.Example{{Description: "Pin the key db-1 will have after its next change, beside the one it has",
		Command: fmt.Sprintf("%s %s db-1 --host-key-file ssh_host_ed25519_key.pub", c.AppName(), c.Name())}}
}

// Arguments returns the command's positional arguments.
func (c *HostKeysPinCommand) Arguments() []command.Argument { return []command.Argument{hostArgument} }

// FlagSet returns the command's flags.
func (c *HostKeysPinCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), false)
	f.StringVar(&c.keyFile, "host-key-file", "", "a file holding the host's SSH public key or a known_hosts line for it")
	f.BoolVar(&c.replace, "replace", false, "retire the keys pinned already")
	sharingFlag(f, &c.sharing)
	return f
}

// Run runs the command.
func (c *HostKeysPinCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		if c.keyFile == "" {
			return command.NewUsageError("--host-key-file is required")
		}
		b, err := os.ReadFile(c.keyFile)
		if err != nil {
			return err
		}
		h, err := c.findHost(arguments["host"].StringValue())
		if err != nil {
			return err
		}
		body := gen.HostKeyPin{HostKey: string(b), Replace: &c.replace}
		if c.sharing != "" {
			body.Sharing = &c.sharing
		}
		var list gen.HostKeyList
		if err := c.call(http.MethodPost, "/api/hosts/"+url.PathEscape(h.Id)+"/host-keys", body, &list); err != nil {
			return sharedHint(err)
		}
		if c.IsJSON() {
			return c.OutputJSON(list.Items)
		}
		c.Success("Pinned the host key of host " + h.Name)
		return nil
	})
}

// machineArgument names a server, or with --registered-host a registered
// host.
var machineArgument = command.Argument{Name: "server", Description: "the server's name or id, or with --registered-host the registered host's",
	Type: command.ArgumentString}

func hostFlag(f *flag.FlagSet, host *bool) {
	f.BoolVar(host, "registered-host", false, "the name or id is a registered host's")
}

// keyMachine is a server or registered host whose keys a command is about:
// where the API has it, and what messages call it.
type keyMachine struct{ path, name string }

func (c *apiCommand) keyMachine(arguments map[string]command.Argument, host bool) (keyMachine, error) {
	name := arguments["server"].StringValue()
	if host {
		h, err := c.findHost(name)
		return keyMachine{path: "hosts/" + url.PathEscape(h.Id), name: "host " + h.Name}, err
	}
	v, err := c.resolveVM(name)
	return keyMachine{path: "vms/" + url.PathEscape(v.Id), name: "server " + v.Name}, err
}

// hostKeyArguments are the decision commands' arguments.
func hostKeyArguments() []command.Argument {
	return []command.Argument{machineArgument,
		{Name: "key", Description: "the key's id, as host-keys list shows it", Type: command.ArgumentString}}
}

// decideHostKey accepts or dismisses the named machine's key.
func (c *apiCommand) decideHostKey(arguments map[string]command.Argument, host bool, action string, body any, verb string) error {
	m, err := c.keyMachine(arguments, host)
	if err != nil {
		return err
	}
	var k gen.HostKey
	key := strings.TrimSpace(arguments["key"].StringValue())
	if err := c.call(http.MethodPost, "/api/admin/"+m.path+"/host-keys/"+url.PathEscape(key)+"/"+action,
		body, &k); err != nil {
		return sharedHint(err)
	}
	if c.IsJSON() {
		return c.OutputJSON(k)
	}
	c.Success(fmt.Sprintf("%s %s host key %s of %s", verb, k.Algorithm, k.Fingerprint, m.name))
	return nil
}

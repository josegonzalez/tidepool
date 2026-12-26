package commands

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// closedWarning is what stops working on a host once the gateway is the
// only way in (PRD §7.35.4).
const closedWarning = "once the gateway is the only way in, every login to the host's sshd with a key or password stops working, also those of automation: backups, deploys, Ansible and git over SSH"

// HostsConfirmCommand confirms that a host may be closed, and accepts the
// SSH host keys its agent reported (PRD §7.11.7).
type HostsConfirmCommand struct {
	apiCommand
	yes          bool
	fingerprints []string
	sharing      string
}

// Name returns the command's name.
func (c *HostsConfirmCommand) Name() string { return "hosts confirm-gateway-only" }

// Synopsis returns a one-line description of the command.
func (c *HostsConfirmCommand) Synopsis() string {
	return "Confirm that the gateway may become the only way in to a host (admins)"
}

// Help returns the command's help text.
func (c *HostsConfirmCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *HostsConfirmCommand) Examples() []command.Example {
	return []command.Example{
		{Description: "Show what stops working on web1 and its host keys, then confirm it", Command: fmt.Sprintf("%s %s web1", c.AppName(), c.Name())},
		{Description: "Confirm it without being asked, with the host keys you checked",
			Command: fmt.Sprintf("%s %s web1 --yes --fingerprint SHA256:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s", c.AppName(), c.Name())},
	}
}

// Arguments returns the command's positional arguments.
func (c *HostsConfirmCommand) Arguments() []command.Argument {
	return []command.Argument{hostArgument}
}

// FlagSet returns the command's flags.
func (c *HostsConfirmCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), false)
	f.BoolVarP(&c.yes, "yes", "y", false, "confirm it without being asked")
	f.StringArrayVar(&c.fingerprints, "fingerprint", nil, "with --yes, a fingerprint of the host's SSH host keys that you checked; repeat for each key its agent reported")
	sharingFlag(f, &c.sharing)
	return f
}

// Run runs the command.
func (c *HostsConfirmCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		if !c.yes && (len(c.fingerprints) > 0 || c.sharing != "") {
			return command.NewUsageError("--fingerprint and --sharing need --yes")
		}
		h, err := c.findHost(arguments["host"].StringValue())
		if err != nil {
			return err
		}
		body, err := c.keys(h)
		if err != nil {
			return err
		}
		if err := c.call(http.MethodPost, "/api/admin/hosts/"+url.PathEscape(h.Id)+"/confirm-gateway-only", body, &h); err != nil {
			return sharedHint(err)
		}
		if c.IsJSON() {
			return c.OutputJSON(h)
		}
		if c.yes {
			c.Ui.Warn("Warning: " + closedWarning)
		}
		text := ""
		if h.Enforcement != nil {
			text = ". Logins now: " + enforcementText(h.Mode, *h.Enforcement)
		}
		c.Success(printable("Confirmed " + h.Name + text))
		return nil
	})
}

// noKeyYet is what an admin should know of a host whose keys the
// confirmation can't accept.
const noKeyYet = "Its agent hasn't reported an SSH host key yet. The host is closed only once it has, and another host can still put that key on hold until you accept it: run this again then."

// keys returns the host's SSH host keys that the confirmation accepts:
// those named with --yes, or those shown to the user, who agreed to them
// and to what stops working.
func (c *HostsConfirmCommand) keys(h gen.Host) (gen.HostKeyAccept, error) {
	body, text := gen.HostKeyAccept{Fingerprints: c.fingerprints}, ""
	if c.sharing != "" {
		body.Sharing = &c.sharing
	}
	if len(c.fingerprints) > 0 {
		return body, nil
	}
	body.Fingerprints = []string{}
	var list gen.HostKeyList
	if err := c.call(http.MethodGet, "/api/hosts/"+url.PathEscape(h.Id)+"/host-keys", nil, &list); err != nil {
		return body, err
	}
	if list.Decisions == nil {
		return body, command.NewUserError("only admins confirm hosts", "")
	}
	for _, d := range *list.Decisions {
		if reported(list.Items, d) {
			text, body = decisionText(d)
			text = "\n\nThis also accepts the SSH host keys its agent reported. Check them on the host first:\n" + text
		}
	}
	if len(list.Items) == 0 {
		text = "\n\n" + noKeyYet
	}
	if c.yes && len(body.Fingerprints) == 0 {
		if text != "" {
			c.Ui.Warn(noKeyYet)
		}
		return body, nil
	}
	c.Ui.Warn(printable(h.Name + ": " + closedWarning + "." + text))
	hint := "Pass --yes"
	for _, f := range body.Fingerprints {
		hint += " --fingerprint " + f
	}
	if body.Sharing != nil {
		hint += " --sharing " + *body.Sharing
	}
	hint += " if this is what you want."
	if c.yes {
		return body, command.NewUserError("--yes needs a --fingerprint for each of these keys", hint)
	}
	yes, err := c.Confirm("Confirm this?")
	if noInput, ok := errors.AsType[*command.UserError](err); ok {
		noInput.Hint = hint
	}
	if err == nil && !yes {
		err = command.NewUserError("nothing was confirmed", "")
	}
	return body, err
}

// reported reports whether the decision is about the keys a host's agent
// reported, rather than one it presented.
func reported(ks []gen.HostKey, d gen.HostKeyDecision) bool {
	return slices.ContainsFunc(ks, func(k gen.HostKey) bool { return k.Id == d.KeyId && k.Source == gen.HostKeySourceAgent })
}

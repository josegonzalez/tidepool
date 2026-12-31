package commands

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/visible"
)

const (
	// cleanupWait is how long the command waits for the host's agent to say
	// what it undid there, and cleanupPoll how often it looks.
	cleanupWait = time.Minute
	cleanupPoll = 2 * time.Second
)

// HostsDeregisterCommand deregisters a host.
type HostsDeregisterCommand struct {
	apiCommand
	force, removeHomes bool
	// clock times the wait for the host's agent; the real clock when nil.
	clock clock.Clock
	// canPrompt replaces CanPrompt, for tests.
	canPrompt func() bool
}

// Name returns the command's name.
func (c *HostsDeregisterCommand) Name() string { return "hosts deregister" }

// Synopsis returns a one-line description of the command.
func (c *HostsDeregisterCommand) Synopsis() string { return "Deregister a host" }

// Help returns the command's help text.
func (c *HostsDeregisterCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *HostsDeregisterCommand) Examples() []command.Example {
	return []command.Example{
		{Description: "Deregister web1 and have its agent remove what it set up there", Command: fmt.Sprintf("%s %s web1", c.AppName(), c.Name())},
		{Description: "Also remove the homes of the accounts its agent made", Command: fmt.Sprintf("%s %s web1 --remove-homes", c.AppName(), c.Name())},
	}
}

// Arguments returns the command's positional arguments.
func (c *HostsDeregisterCommand) Arguments() []command.Argument {
	return []command.Argument{hostArgument}
}

// FlagSet returns the command's flags.
func (c *HostsDeregisterCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), false)
	f.BoolVar(&c.force, "force", false, "deregister a host although the gateway is the only way in to it, or its machine is also registered without an agent: an agent that is still there opens the host's own ways in, but without one nobody can log in to it any more (admins only while its agent is connected)")
	f.BoolVar(&c.removeHomes, "remove-homes", false, "have the agent remove the homes of the accounts it made, which it keeps for root otherwise (admins only)")
	return f
}

// Run runs the command.
func (c *HostsDeregisterCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		h, err := c.findHost(arguments["host"].StringValue())
		if err != nil {
			return err
		}
		out, err := c.deregister(h)
		if err != nil {
			return err
		}
		if out.Host.Cleanup != nil {
			c.awaitCleanup(&out.Host)
		}
		if c.IsJSON() {
			return c.OutputJSON(out)
		}
		c.Success(fmt.Sprintf("Deregistered %s; revoked %d join token(s) and %d agent certificate(s)", out.Host.Name,
			out.JoinTokensRevoked, out.AgentCertsRevoked))
		if out.OtherHosts != nil {
			c.Ui.Warn(printable(otherHostsText(out)))
		}
		if out.ManualLines != nil {
			c.Ui.Output(printable("The host has no agent, so its sshd still trusts Tidepool's SSH CA. Take these lines out of its settings and reload it:\n  " +
				strings.Join(*out.ManualLines, "\n  ")))
		}
		if out.Host.Cleanup != nil {
			c.Ui.Output(printable(cleanupText(out.Host)))
		}
		return nil
	})
}

// deregister deregisters the host, asking first when its machine is also
// registered as another.
func (c *HostsDeregisterCommand) deregister(h gen.Host) (out gen.HostDeregistered, err error) {
	q := url.Values{}
	if c.force {
		q.Set("force", "true")
	}
	if c.removeHomes {
		q.Set("remove_homes", "true")
	}
	post := func() error {
		return c.call(http.MethodPost, "/api/hosts/"+url.PathEscape(h.Id)+"/deregister?"+q.Encode(), nil, &out)
	}
	err = post()
	s, ok := errors.AsType[*apiStatus](err)
	if !ok || s.Code != "host_shared" {
		return out, err
	}
	can := c.CanPrompt
	if c.canPrompt != nil {
		can = c.canPrompt
	}
	if !can() {
		if ue, ok := errors.AsType[*command.UserError](err); ok {
			ue.Hint = "Pass --force to deregister it all the same."
		}
		return out, err
	}
	c.Ui.Warn(printable(err.Error()))
	yes, cerr := c.Confirm(printable(fmt.Sprintf("Deregister %s all the same?", h.Name)))
	if cerr != nil {
		return out, cerr
	}
	if !yes {
		return out, command.NewUserError("nothing was changed", "")
	}
	q.Set("other_hosts", "true")
	return out, post()
}

// awaitCleanup waits a while for the host's agent to say what it undid, and
// updates h. Who can't see a deregistered host doesn't wait.
func (c *HostsDeregisterCommand) awaitCleanup(h *gen.Host) {
	clk := c.clock
	if clk == nil {
		clk = clock.New()
	}
	ctx := c.commandContext()
	for end := clk.Now().Add(cleanupWait); h.Cleanup.State == gen.HostCleanupStatePending && clk.Now().Before(end); {
		var now gen.Host
		if c.call(http.MethodGet, "/api/hosts/"+url.PathEscape(h.Id), nil, &now) != nil || now.Cleanup == nil {
			return
		}
		if *h = now; h.Cleanup.State != gen.HostCleanupStatePending {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-clk.After(cleanupPoll):
		}
	}
}

// otherHostsText says which other hosts the machine is registered as.
func otherHostsText(d gen.HostDeregistered) string {
	names := *d.OtherHosts
	if d.MoreOtherHosts != nil && *d.MoreOtherHosts {
		names = append(names, "a host you can't see")
	}
	return "The machine is also registered as " + strings.Join(names, ", ") + ", without an agent. Nobody can log in there either once this host's agent has taken the SSH CA out of sshd."
}

// cleanupText says what the agent of a deregistered host undid there.
func cleanupText(h gen.Host) string {
	c := h.Cleanup
	if c.State == gen.HostCleanupStatePending {
		out := "Its agent hasn't said yet that it removed what it set up on the host. It does that once it reaches the control server; see tidepool hosts show " + h.Id
		if c.Accounts != nil {
			out += "\nAccounts it made there: " + strings.Join(*c.Accounts, ", ")
		}
		return out
	}
	out := "Its agent removed what it set up on the host:"
	if len(c.Removed) == 0 {
		out = "Its agent found nothing to remove on the host."
		if len(c.Left) > 0 {
			out = "Its agent removed nothing on the host."
		}
	}
	for _, it := range c.Removed {
		out += "\n  " + visible.Line(it)
	}
	if len(c.Left) > 0 {
		out += "\nIt left, for you to look at:\n  " + strings.Join(shownLines(c.Left), "\n  ")
	}
	return out
}

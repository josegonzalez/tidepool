package commands

import (
	"cmp"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/visible"
)

// HostsShowCommand shows a registered host.
type HostsShowCommand struct {
	apiCommand
}

// Name returns the command's name.
func (c *HostsShowCommand) Name() string { return "hosts show" }

// Synopsis returns a one-line description of the command.
func (c *HostsShowCommand) Synopsis() string { return "Show a registered host" }

// Help returns the command's help text.
func (c *HostsShowCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *HostsShowCommand) Examples() []command.Example {
	return []command.Example{{Description: "Show the host web1", Command: fmt.Sprintf("%s %s web1", c.AppName(), c.Name())}}
}

// Arguments returns the command's positional arguments.
func (c *HostsShowCommand) Arguments() []command.Argument { return []command.Argument{hostArgument} }

// FlagSet returns the command's flags.
func (c *HostsShowCommand) FlagSet() *flag.FlagSet { return c.flagSet(c.Name(), false) }

// hostText is a host for people.
func hostText(h gen.Host) string {
	seen := "never"
	if h.AgentLastSeenAt != nil {
		seen = h.AgentLastSeenAt.UTC().Format("2006-01-02T15:04:05Z")
	}
	out := fmt.Sprintf("ID:           %s\nName:         %s\nMode:         %s\nProfile:      %s (%s)\nState:        %s\nLabels:       %s\nEnrolled:     %s",
		h.Id, h.Name, hostWhere(h), cmp.Or(h.ProfileName, "deleted"), h.ProfileId, h.State, labelsText(h.Labels), h.EnrolledAt.UTC().Format("2006-01-02T15:04:05Z"))
	if h.Health != nil {
		out += "\nHealth:       " + healthText(h)
	}
	if h.Cleanup != nil {
		out += "\nClean-up:     " + strings.ReplaceAll(cleanupText(h), "\n", "\n  ")
	}
	out += "\nHost key:     " + hostKeyText(h)
	if h.Mode == gen.HostModeAgent {
		out += "\nAgent seen:   " + seen + "\nSSH CA:       " + trustText(h)
		if h.SshdWarning != nil {
			out += "\nWarning:      " + visible.Line(*h.SshdWarning)
		}
	}
	if h.PrincipalsLines != nil {
		out += "\nCertificates: " + certNamesText(h)
	}
	if h.Enforcement != nil {
		out += "\nLogins:       " + enforcementText(h.Mode, *h.Enforcement)
		if at := h.Enforcement.ConfirmedAt; at != nil {
			out += "\nConfirmed:    " + at.UTC().Format("2006-01-02T15:04:05Z")
			if by := h.Enforcement.ConfirmedByName; by != nil {
				out += " by " + *by
			}
			direct := h.Enforcement.Policy != nil && *h.Enforcement.Policy == gen.HostEnforcementPolicyDirectAllowed
			if h.Mode == gen.HostModeAgent && !direct && !h.Enforcement.HostKeysAccepted {
				out += "; no admin has accepted its SSH host keys, so another host can put it on hold, and nobody could log in while it is closed (tidepool hosts confirm-gateway-only " + h.Name + ")"
			}
		}
	}
	if text := directText(h); text != "" {
		out += "\nDirect:       " + text
	}
	if h.Access != nil {
		out += "\nYou can use:  " + hostLoginsText(h.Access.Logins, h.Access.AnyLogin) + "\nYou can ask:  " + hostLoginsText(h.Access.CanRequest, h.Access.CanRequestAny)
		if h.Access.CanBreakGlass {
			out += "; in an emergency also without an approval (tidepool breakglass " + h.Name + ")"
		}
	}
	return printable(out)
}

// healthWord is the state of the host's health in words.
func healthWord(h gen.Host) string {
	if h.Health == nil {
		return ""
	}
	return strings.ReplaceAll(string(h.Health.State), "_", " ")
}

// healthText is the host's health, since when and why.
func healthText(h gen.Host) string {
	out := healthWord(h)
	if at := h.Health.ChangedAt; at != nil {
		out += " since " + at.UTC().Format("2006-01-02T15:04:05Z")
	}
	if h.Health.Error != nil {
		out += ": " + visible.Line(*h.Health.Error)
	}
	return out
}

// certNamesText says what certificates for the host name.
func certNamesText(h gen.Host) string {
	why := "root on another host may get in to this one"
	switch {
	case h.CertificateNames != nil && *h.CertificateNames == gen.HostCertificateNamesHost:
		if h.CertificateNamesError != nil {
			return "for this host alone, but its agent says: " + visible.Line(*h.CertificateNamesError) + "\n" + principalsText(h)
		}
		return "for this host alone. " + principalsText(h)
	case h.CertificateNamesApplied != nil && *h.CertificateNamesApplied:
		return "for this host alone"
	case h.CertificateNamesError != nil:
		return "Warning: also good for other hosts, and theirs for this one, so " + why + ": " + visible.Line(*h.CertificateNamesError)
	case h.Mode == gen.HostModeAgent:
		return "also good for other hosts, until its agent has had sshd take only its own"
	}
	return "Warning: also good for other hosts, and theirs for this one, so " + why + ". " + principalsText(h) +
		"\nThen run: tidepool hosts edit " + h.Name + " --certificate-names host"
}

// principalsText says which lines the host's sshd needs for certificates
// that name it.
func principalsText(h gen.Host) string {
	need := "Its sshd takes only its own"
	if h.CertificateNames != nil && *h.CertificateNames == gen.HostCertificateNamesHost {
		need = "It refuses every login of the gateway's until its sshd_config has"
	} else {
		need += " with"
	}
	return need + " these lines, above any Match block (check that sshd -t takes them and that you and the gateway can still get in, then reload sshd):\n  " + strings.Join(*h.PrincipalsLines, "\n  ")
}

// hostLoginsText lists logins of the caller's, or that they may ask for.
func hostLoginsText(ls []gen.HostAccessLogin, anyLogin bool) string {
	var parts []string
	for _, l := range ls {
		var notes []string
		if l.Own {
			notes = append(notes, "your own account")
		}
		if l.Sudo {
			notes = append(notes, "with sudo")
		}
		if l.EndsAt != nil {
			notes = append(notes, "until "+l.EndsAt.UTC().Format("2006-01-02T15:04:05Z"))
		}
		text := l.Login
		if len(notes) > 0 {
			text += " (" + strings.Join(notes, ", ") + ")"
		}
		parts = append(parts, text)
	}
	if anyLogin {
		parts = append(parts, "any other account of the host")
	}
	return cmp.Or(strings.Join(parts, ", "), "nothing")
}

// directLogins is what a host with direct_allowed doesn't do.
const directLogins = "its own ways in are open besides the gateway, and Tidepool doesn't record logins made with them"

// avoidable is who can avoid being recorded in a direct login.
const avoidable = "the host itself records them, and whoever logs in with a shell can avoid that"

// noDirect says why users can't log in to a host directly.
var noDirect = map[gen.HostDirectReason]string{
	gen.HostDirectReasonOff:         "this Tidepool issues no certificates for direct logins",
	gen.HostDirectReasonAgentless:   "the host has no agent",
	gen.HostDirectReasonGatewayOnly: "its profile allows logins only through the gateway",
	gen.HostDirectReasonNoAddress:   "no admin has set an address for them",
	gen.HostDirectReasonNoHostKey:   "Tidepool has no pinned host key for it",
	gen.HostDirectReasonWaiting:     "its agent hasn't said that its sshd takes them; it may not be connected, or be too old",
	gen.HostDirectReasonFailed:      "its agent couldn't have its sshd take them",
}

// directText says whether users may log in to the host past the gateway with
// Tidepool's certificates, and where (PRD §7.35.4), "" for a host nobody set
// that up for while there are none.
func directText(h gen.Host) string {
	d := h.Direct
	if d == nil {
		return ""
	}
	at := ""
	if d.Address != nil && d.Port != nil {
		at = net.JoinHostPort(*d.Address, strconv.Itoa(*d.Port))
	}
	if d.Available {
		return "with certificates from Tidepool, at " + at + "; " + avoidable
	}
	why := gen.HostDirectReason("")
	if d.Reason != nil {
		why = *d.Reason
	}
	if why == gen.HostDirectReasonOff && at == "" {
		return ""
	}
	out := "no logins with certificates from Tidepool"
	if at != "" {
		out += " at " + at
	}
	out += ": " + cmp.Or(noDirect[why], string(why))
	if d.Error != nil {
		out += ": " + visible.Line(*d.Error)
	}
	if why == gen.HostDirectReasonNoAddress {
		out += " (tidepool hosts edit " + h.Name + " --direct-address <address>)"
	}
	return out
}

// notEnforced says why the gateway isn't, or may not stay, the only way in.
var notEnforced = map[gen.HostEnforcementProblem]string{
	gen.HostEnforcementProblemAgentless:       "the host has no agent, so its sshd is yours to set up",
	gen.HostEnforcementProblemProfileProblems: "its profile has problems",
	gen.HostEnforcementProblemUnconfirmed:     "it waits for an admin to confirm it with `tidepool hosts confirm-gateway-only`, as " + closedWarning,
	gen.HostEnforcementProblemNoHostKey:       "Tidepool has no pinned host key for it",
	gen.HostEnforcementProblemCaNotTrusted:    "its sshd doesn't follow the SSH CA",
	gen.HostEnforcementProblemMatchBlock:      "a Match block of its sshd trusts another CA",
	gen.HostEnforcementProblemWaiting:         "its agent hasn't changed it yet",
	gen.HostEnforcementProblemFailed:          "its agent couldn't, or found something that undoes it",
}

// enforcementText says how users log in to the host (PRD §7.35.4), and for
// one with an agent, when that said so.
func enforcementText(mode gen.HostMode, e gen.HostEnforcement) string {
	out := loginsNow(e)
	if mode != gen.HostModeAgent {
		return out
	}
	if e.ReportedAt == nil {
		return out + " (its agent hasn't said yet)"
	}
	out += " (as its agent said at " + e.ReportedAt.UTC().Format("2006-01-02T15:04:05Z")
	if e.Stale {
		out += ", which isn't connected, so it may be otherwise now"
	}
	return out + ")"
}

func loginsNow(e gen.HostEnforcement) string {
	problem, policy := gen.HostEnforcementProblem(""), gen.HostEnforcementPolicy("")
	if e.Problem != nil {
		problem = *e.Problem
	}
	if e.Policy != nil {
		policy = *e.Policy
	}
	said := ""
	if e.Error != nil {
		said = "; its agent said: " + visible.Line(*e.Error)
	}
	why := notEnforced[problem] + said
	if e.Error != nil && problem == gen.HostEnforcementProblemFailed {
		why = visible.Line(*e.Error)
	}
	const only = "only through the gateway"
	direct := policy == gen.HostEnforcementPolicyDirectAllowed
	switch {
	case e.InForce && direct:
		return only + ", though its profile has direct_allowed: " + why
	case e.InForce && problem == "":
		return only + ", on port 22; connections made before that stay open"
	case e.InForce && problem == gen.HostEnforcementProblemUnconfirmed:
		return only + ". It was enrolled again since an admin confirmed that, so it stays closed until one confirms it or gives it a profile with direct_allowed" + said
	case e.InForce:
		return only + ", which may not get in now: " + why
	case direct && e.Closed:
		return "its own ways in aren't open again yet: " + why
	case direct && problem != "":
		return directLogins + "; " + why
	case direct:
		return directLogins
	case e.Closed:
		return "the agent's settings for gateway_only are in place, but not known to be in force: " + why
	}
	return "gateway_only isn't enforced yet, so its own ways in are open and logins made with them aren't recorded: " + why
}

// loginsText is enforcementText in a few words, for a list.
func loginsText(h gen.Host) string {
	e := h.Enforcement
	if e == nil {
		return ""
	}
	out := "direct"
	if e.InForce {
		out = "gateway only"
	}
	switch {
	case e.Problem != nil && *e.Problem == gen.HostEnforcementProblemUnconfirmed:
		out += ", waiting for confirmation"
	case e.Problem != nil:
		out += ", " + string(*e.Problem)
	}
	if e.Stale {
		out += " (stale)"
	}
	return out
}

// hostKeyText says whether Tidepool has pinned the host's SSH host key,
// without which nobody connects to it.
func hostKeyText(h gen.Host) string {
	switch {
	case h.HostKeyState != nil && *h.HostKeyState == gen.HostHostKeyStatePinned:
		return "pinned"
	case h.HostKeyState != nil && *h.HostKeyState == gen.HostHostKeyStateChanged:
		return "pinned, and another one waits for an admin"
	case h.HostKeyState != nil:
		return "waits for an admin (tidepool host-keys list --registered-host " + h.Name + ")"
	case h.Mode == gen.HostModeAgent:
		return "not reported by its agent yet"
	}
	return "not known; the first connection shows it, and an admin then accepts it"
}

// trustText says whether the host's sshd follows the SSH CA's keys.
func trustText(h gen.Host) string {
	switch {
	case h.CaTrust == nil:
		return "not reported"
	case *h.CaTrust == gen.HostCaTrustOk && h.CaTrustMatchFile != nil:
		return "trusted by sshd, except logins of a Match block that uses " + visible.Line(*h.CaTrustMatchFile)
	case *h.CaTrust == gen.HostCaTrustOk && h.CaTrustMatchBlock != nil && *h.CaTrustMatchBlock:
		return "trusted by sshd, except logins of a Match block that uses another file"
	case *h.CaTrust == gen.HostCaTrustOk:
		return "trusted by sshd"
	case h.CaTrustError == nil:
		return "not trusted by sshd"
	}
	return "not trusted by sshd: " + visible.Line(*h.CaTrustError)
}

// Run runs the command.
func (c *HostsShowCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		h, err := c.findHost(arguments["host"].StringValue())
		if err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(h)
		}
		c.Ui.Output(hostText(h))
		return nil
	})
}

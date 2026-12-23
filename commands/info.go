package commands

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// InfoCommand shows a server.
type InfoCommand struct {
	apiCommand
	events bool
}

// Name returns the command's name.
func (c *InfoCommand) Name() string { return "info" }

// Synopsis returns a one-line description of the command.
func (c *InfoCommand) Synopsis() string { return "Show a server" }

// Help returns the command's help text.
func (c *InfoCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *InfoCommand) Examples() []command.Example {
	return []command.Example{
		{Description: "Show the server brave-otter", Command: fmt.Sprintf("%s %s brave-otter", c.AppName(), c.Name())},
		{Description: "Show it with its progress log", Command: fmt.Sprintf("%s %s brave-otter --events", c.AppName(), c.Name())},
	}
}

// Arguments returns the command's positional arguments.
func (c *InfoCommand) Arguments() []command.Argument { return []command.Argument{serverArgument} }

// FlagSet returns the command's flags.
func (c *InfoCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), false)
	f.BoolVar(&c.events, "events", false, "also show the server's progress log")
	return f
}

// Run runs the command.
func (c *InfoCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		v, err := c.resolveVM(arguments["server"].StringValue())
		if err != nil {
			return err
		}
		var evs gen.VMEventList
		if c.events {
			if err := c.call(http.MethodGet, "/api/vms/"+url.PathEscape(v.Id)+"/events", nil, &evs); err != nil {
				return err
			}
		}
		if c.IsJSON() {
			if c.events {
				return c.OutputJSON(map[string]any{"server": v, "events": evs.Items})
			}
			return c.OutputJSON(v)
		}
		text := vmText(v)
		if c.events {
			text += "\nEvents:"
			for _, e := range evs.Items {
				text += "\n" + eventText(e)
			}
		}
		c.Ui.Output(printable(text))
		return nil
	})
}

// eventText is a line of the progress log as `info --events` prints it:
// a bootstrap step's line names the step and its status, and a detail of
// several lines, such as a script's output, continues indented, so it
// can't pass for lines of the log.
func eventText(e gen.VMEvent) string {
	what := e.Kind
	if e.Step != nil && e.Status != nil {
		what = string(*e.Step) + " " + string(*e.Status)
	}
	detail := strings.ReplaceAll(strings.TrimRight(e.Detail, "\n"), "\n", "\n"+strings.Repeat(" ", 36)+"| ")
	return strings.TrimRight(fmt.Sprintf("  %s  %-20s %s", e.At.UTC().Format("2006-01-02T15:04:05Z"), what, detail), " ")
}

// serverArgument is a server named by its name or id.
var serverArgument = command.Argument{Name: "server", Description: "the server's name or id", Type: command.ArgumentString}

// vmText is a server as `info` prints it.
func vmText(v gen.VM) string {
	addrs := append(append([]string{}, v.Addresses.Public...), v.Addresses.Private...)
	text := fmt.Sprintf("ID:           %s\nName:         %s\nOwner:        %s\nState:        %s\nTemplate:     %s v%d\nRegion:       %s\nArch:         %s\nInstance:     %s\nAddresses:    %s\nCreated:      %s\nRunning since: %s",
		v.Id, v.Name, v.Owner, v.State, v.Template, v.TemplateVersion, v.Region, v.Arch, orDash(stringValue(v.InstanceId)),
		orDash(strings.Join(addrs, ", ")), timeValue(&v.CreatedAt), timeValue(v.RunningSince))
	if v.TerminatedAt != nil {
		text += "\nTerminated:   " + timeValue(v.TerminatedAt)
	}
	if v.AgentLastSeenAt != nil {
		text += "\nAgent seen:   " + timeValue(v.AgentLastSeenAt) + " (" + orDash(stringValue(v.AgentVersion)) + ")"
	}
	if v.LastActivityAt != nil {
		text += "\nLast active:  " + timeValue(v.LastActivityAt)
	}
	if t := v.Timers; t != nil {
		text += "\nIdle:         " + timerText(t.IdleAt, string(t.IdleAction))
		text += "\nLifetime:     " + timerText(t.LifetimeAt, string(t.LifetimeAction))
		if t.LifetimeExtended != nil {
			text += " (extended by " + *t.LifetimeExtended + ")"
		}
	}
	if p := v.Pause; p != nil {
		text += "\nPaused until: " + timeValue(&p.ExpiresAt) + " by " + orDash(p.SetBy)
		if p.Override {
			text += " (admin override)"
		}
		if !p.HoldsLifetime {
			text += " (idle timer only)"
		}
	}
	if w := v.Warning; w != nil {
		text += "\nWarning:      " + warningText(*w) + " (warned " + timeValue(&w.WarnedAt) + ")"
	}
	if v.AgentMissing {
		text += "\nAgent:        missing; the agent stopped sending heartbeats"
	}
	if v.WaitingForProvider {
		text += "\nWaiting:      for the template's provider to recover"
	}
	if v.Error != nil {
		text += "\nError:        " + *v.Error
	}
	return text
}

// warningText is a server's pending warning (§7.22) as `info` and
// `list` print it: "stops for being idle at <time>", "terminates for
// reaching its lifetime at <time>" or "pause ends at <time>".
func warningText(w gen.VMWarning) string {
	at := timeValue(&w.At)
	if w.Reason == gen.VMWarningReasonPause {
		return "pause ends at " + at
	}
	verb := "stops"
	if w.Action != nil && *w.Action == gen.VMWarningActionTerminate {
		verb = "terminates"
	}
	if w.Reason == gen.VMWarningReasonLifetime {
		return verb + " for reaching its lifetime at " + at
	}
	return verb + " for being idle at " + at
}

// timerText is a timer as `info` prints it: when its action runs and
// what it does, or "-" when it doesn't run.
func timerText(at *time.Time, action string) string {
	if at == nil {
		return "-"
	}
	return timeValue(at) + " then " + action
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// resolveVM returns the server named by arg: an id, or the name of a
// server the caller can see. A name more than one owner uses (which an
// admin can see) must be given as an id.
func (c *apiCommand) resolveVM(arg string) (gen.VM, error) {
	var v gen.VM
	err := c.call(http.MethodGet, "/api/vms/"+url.PathEscape(arg), nil, &v)
	if err == nil || !isStatus(err, http.StatusNotFound) {
		return v, err
	}
	// Two are enough to tell the name is ambiguous.
	var page gen.VMPage
	if err := c.call(http.MethodGet, "/api/vms?limit=2&name="+url.QueryEscape(arg), nil, &page); err != nil {
		return gen.VM{}, err
	}
	switch len(page.Items) {
	case 0:
		return gen.VM{}, command.NewUserError(fmt.Sprintf("no server %q", arg), "List servers with `tidepool list`.")
	case 1:
		return page.Items[0], nil
	}
	return gen.VM{}, command.NewUserError(fmt.Sprintf("more than one server is named %q", arg), "Name it by its id; `tidepool list` shows them.")
}

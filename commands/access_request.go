package commands

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/config"
)

// AccessRequestCommand asks for a login on registered hosts.
type AccessRequestCommand struct {
	apiCommand
	labels                  []string
	login, duration, reason string
	sudo                    bool
}

// Name returns the command's name.
func (c *AccessRequestCommand) Name() string { return "access request" }

// Synopsis returns a one-line description of the command.
func (c *AccessRequestCommand) Synopsis() string {
	return "Ask for a login on registered hosts for a limited time"
}

// Help returns the command's help text.
func (c *AccessRequestCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *AccessRequestCommand) Examples() []command.Example {
	return []command.Example{
		{Description: "Ask for deploy on web1 for two hours", Command: fmt.Sprintf("%s %s web1 --login deploy --duration 2h --reason INC-412", c.AppName(), c.Name())},
		{Description: "Ask for your own account with sudo on every production host", Command: fmt.Sprintf("%s %s --label env=prod --sudo --duration 30m --reason INC-412", c.AppName(), c.Name())},
	}
}

// Arguments returns the command's positional arguments.
func (c *AccessRequestCommand) Arguments() []command.Argument {
	return []command.Argument{
		{Name: "host", Description: "the host's name or id; or pass --label", Optional: true, Type: command.ArgumentString}}
}

// FlagSet returns the command's flags.
func (c *AccessRequestCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), false)
	f.StringArrayVar(&c.labels, "label", nil, "ask for every host with the label now, as key=value (repeatable; a host must have them all)")
	f.StringVar(&c.login, "login", "@self", "the account to log in as; @self is your own on the hosts")
	f.BoolVar(&c.sudo, "sudo", false, "ask for sudo too, for your own account only")
	f.StringVar(&c.duration, "duration", "", "how long you need it once it is approved, such as 30m or 2h (required)")
	f.StringVar(&c.reason, "reason", "", "why, for the approvers and the audit log (required)")
	return f
}

// Run runs the command.
func (c *AccessRequestCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		host := arguments["host"]
		body, err := accessBody(host, c.labels, c.login, c.sudo, c.duration, c.reason)
		if err != nil {
			return err
		}
		var out gen.AccessRequest
		if err := c.call(http.MethodPost, "/api/access-requests", body, &out); err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(out)
		}
		c.Success(printable(fmt.Sprintf("Asked for %s on %s; the request is %s", accessLogin(out.Login, out.Sudo), requestHosts(out), out.Id)))
		c.Ui.Output("Tidepool doesn't tell approvers yet, so ask one to look at it with: " + c.AppName() + " access show " + out.Id)
		return nil
	})
}

// accessBody is what access request and breakglass ask for: a login on the
// host the argument names or on those with the labels.
func accessBody(host command.Argument, labels []string, login string, sudo bool, duration, reason string) (body gen.AccessRequestCreate, err error) {
	if host.HasValue == (len(labels) > 0) {
		return body, command.NewUsageError("pass a host or --label")
	}
	if duration == "" || reason == "" {
		return body, command.NewUsageError("--duration and --reason are required")
	}
	d, err := config.ParseDuration(duration)
	if err != nil {
		return body, command.NewUsageError("--duration %s", err)
	}
	if d%time.Second != 0 {
		return body, command.NewUsageError("--duration must be in whole seconds")
	}
	body = gen.AccessRequestCreate{Login: login, Sudo: &sudo, Reason: reason, DurationSeconds: int64(d / time.Second)}
	if host.HasValue {
		name := host.StringValue()
		body.Host = &name
	} else {
		set, err := parseLabels("label", labels)
		if err != nil {
			return body, err
		}
		l := gen.Labels(set)
		body.Labels = &l
	}
	return body, nil
}

// accessLogin is a login as people read it.
func accessLogin(login string, sudo bool) string {
	if sudo {
		login += " with sudo"
	}
	return login
}

// requestHosts names the hosts of a request that its reader is shown.
func requestHosts(r gen.AccessRequest) string {
	names := make([]string, len(r.Hosts), len(r.Hosts)+1)
	for i, h := range r.Hosts {
		names[i] = h.Name
	}
	if r.HiddenHosts > 0 {
		names = append(names, fmt.Sprintf("%d more that you aren't shown", r.HiddenHosts))
	}
	return strings.Join(names, ", ")
}

package commands

import (
	"fmt"
	"net/http"
	"net/url"
	"os/exec"
	"strconv"
	"strings"

	"github.com/josegonzalez/cli-skeleton/command"
	"github.com/posener/complete"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/gateway"
	"github.com/josegonzalez/tidepool/internal/hosts"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// ConnectCommand connects to a server through the gateway with the
// user's own ssh (PRD §7.23), so their client, config and keys are used, or
// with their own mosh under --mosh, which starts over that ssh while
// the gateway runs mosh-server itself (§7.13.2). The server is named to
// the gateway by its id (§7.11.2). Anything after "--" goes to ssh
// after the destination, where OpenSSH reads options and then the
// remote command; with --mosh it is the remote command. The client's
// exit status is the command's, and an interrupt ends the client and
// exits with status 130.
type ConnectCommand struct {
	apiCommand
	mosh bool
	host bool
}

// Name returns the command's name.
func (c *ConnectCommand) Name() string { return "connect" }

// Synopsis returns a one-line description of the command.
func (c *ConnectCommand) Synopsis() string {
	return "Connect to a server with ssh or mosh through the gateway"
}

// Help returns the command's help text.
func (c *ConnectCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *ConnectCommand) Examples() []command.Example {
	return []command.Example{
		{Description: "Open a shell on brave-otter", Command: fmt.Sprintf("%s %s brave-otter", c.AppName(), c.Name())},
		{Description: "Run a command, with ssh's own options before it",
			Command: fmt.Sprintf("%s %s brave-otter -- -A git pull", c.AppName(), c.Name())},
		{Description: "Connect with mosh, which survives roaming and sleep, and run tmux",
			Command: fmt.Sprintf("%s %s --mosh brave-otter -- tmux new -A", c.AppName(), c.Name())},
		{Description: "Open a shell on brave-otter itself rather than in its devcontainer",
			Command: fmt.Sprintf("%s %s --host-shell brave-otter", c.AppName(), c.Name())},
		{Description: "Connect to a server omar shared with you", Command: fmt.Sprintf("%s %s omar+calm-heron", c.AppName(), c.Name())},
	}
}

// Arguments returns the command's positional arguments.
func (c *ConnectCommand) Arguments() []command.Argument {
	return []command.Argument{
		{Name: "server", Description: "the server's name or id, <owner>+<name> for a server shared with you, or a registered host as <host> or <login>+<host>", Type: command.ArgumentString},
		{Name: "args", Description: "ssh's options and the remote command, or with --mosh the remote command; put them after --",
			Optional: true, Type: command.ArgumentList},
	}
}

// FlagSet returns the command's flags.
func (c *ConnectCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), false)
	f.BoolVar(&c.mosh, "mosh", false, "connect with mosh, which starts over ssh")
	f.BoolVar(&c.host, "host-shell", false, "connect to the server itself rather than its devcontainer (needs the host_shell permission)")
	return f
}

// AutocompleteFlags completes the command's flags.
func (c *ConnectCommand) AutocompleteFlags() complete.Flags {
	return command.MergeAutocompleteFlags(c.apiCommand.AutocompleteFlags(), complete.Flags{"--mosh": complete.PredictNothing,
		"--host-shell": complete.PredictNothing})
}

// gateway reads the gateway's address from the API and checks that it
// can go on a client's command line as it is.
func (c *apiCommand) gateway() (gen.Gateway, error) {
	var gw gen.Gateway
	if err := c.call(http.MethodGet, "/api/gateway", nil, &gw); err != nil {
		return gen.Gateway{}, err
	}
	if !config.ValidHost(gw.Host) || gw.Port <= 0 || gw.Port > 65535 {
		return gen.Gateway{}, fmt.Errorf("the gateway's address %q port %d can't be used", gw.Host, gw.Port)
	}
	return gw, nil
}

// sharedServerID is the id of the owner's server of the name when it is
// shared with the caller, and otherwise <owner>+<name> as it was given.
func (c *apiCommand) sharedServerID(owner, name string) (string, error) {
	q := url.Values{"limit": {"200"}, "name": {name}, "shared": {"true"}}
	var page gen.VMPage
	if err := c.call(http.MethodGet, "/api/vms?"+q.Encode(), nil, &page); err != nil {
		return "", err
	}
	for _, v := range page.Items {
		if v.Owner == owner && sessionIDShaped(v.Id) && v.State != gen.VMStateTerminated && v.State != gen.VMStateTerminating {
			return v.Id, nil
		}
	}
	return owner + "+" + name, nil
}

// gatewayUser is the SSH user that names the server arg names to the
// gateway (§7.11.2). <owner>+<name> of a server shared with the caller
// is named by its id, since a registered host may have the name, and
// anything else of that form is sent as it is: it may be
// <login>+<host>. Any other argument is looked up: one of the caller's
// servers, by id or by name, is named by its id, which names one server
// however it and its owner are named, and a server or registered host the
// caller can see by id is named by its id too, for the gateway to allow
// or refuse. A name that is none of the caller's servers goes to the
// gateway as it is, which looks for it among the registered hosts and the
// servers shared with the caller and then follows connect.on_missing
// (§7.1.3), as `ssh <name>@gateway` does. Whatever is sent has a shape
// ssh reads only as a user name: letters, digits and . _ @ + -, not
// starting with "-", so nothing ssh_config would expand.
func (c *apiCommand) gatewayUser(arg string) (string, error) {
	notServer := command.NewUserError(fmt.Sprintf("%q isn't a server's or host's name or id, <owner>+<name> or <login>+<host>", arg),
		"List servers with `tidepool list`, and hosts with `tidepool hosts list`.")
	if i := strings.LastIndex(arg, "+"); i >= 0 {
		owner, name := arg[:i], arg[i+1:]
		if owner == "join" && sessionIDShaped(name) {
			return "", command.NewUserError(fmt.Sprintf("%q names a live session, not a server", arg),
				fmt.Sprintf("Join it with `tidepool sessions join %s`.", name))
		}
		if !config.ValidUsername(owner) && !permissions.ValidLogin(owner) || !nameOrID(name) {
			return "", notServer
		}
		if !vms.ValidName(name) {
			// An id, or a name only a host can have.
			return arg, nil
		}
		return c.sharedServerID(owner, name)
	}
	if !nameOrID(arg) {
		return "", notServer
	}
	var v gen.VM
	if vms.ValidID(arg) {
		err := c.call(http.MethodGet, "/api/vms/"+url.PathEscape(arg), nil, &v)
		if isStatus(err, http.StatusNotFound) {
			err = c.call(http.MethodGet, "/api/hosts/"+url.PathEscape(arg), nil, &gen.Host{})
			if err == nil {
				return arg, nil
			}
			if isStatus(err, http.StatusNotFound) {
				return "", command.NewUserError(fmt.Sprintf("you have no server or host %q", arg),
					"List servers with `tidepool list`, and hosts with `tidepool hosts list`.")
			}
		}
		if err != nil {
			return "", err
		}
	} else if !vms.ValidName(arg) {
		// Only a host can have the name.
		return arg, nil
	} else {
		var me gen.User
		if err := c.call(http.MethodGet, "/api/me", nil, &me); err != nil {
			return "", err
		}
		// Two are enough to tell the name is ambiguous.
		q := url.Values{"limit": {"2"}, "name": {arg}, "owner": {me.Id}}
		var page gen.VMPage
		if err := c.call(http.MethodGet, "/api/vms?"+q.Encode(), nil, &page); err != nil {
			return "", err
		}
		switch len(page.Items) {
		case 0:
			return arg, nil
		case 1:
			v = page.Items[0]
		default:
			return "", command.NewUserError(fmt.Sprintf("more than one of your servers is named %q", arg),
				"Name it by its id; `tidepool list` shows them.")
		}
	}
	if v.State == gen.VMStateTerminated || v.State == gen.VMStateTerminating {
		return "", command.NewUserError(fmt.Sprintf("server %s is %s", v.Name, v.State), "Create another with `tidepool create`.")
	}
	// The id is the user of ssh's destination, which ssh_config can
	// pass to commands (%r), so only an id's own shape is taken.
	if !sessionIDShaped(v.Id) {
		return "", fmt.Errorf("the server's id %q can't be used", v.Id)
	}
	return v.Id, nil
}

// nameOrID reports whether s can be the name or id of a server or a
// registered host.
func nameOrID(s string) bool { return vms.ValidName(s) || vms.ValidID(s) || hosts.ValidHostName(s) }

// SSHArgs are ssh's arguments for reaching the server the gateway knows
// as user, then extra. The destination comes before extra, without a
// "--", since OpenSSH reads options after the destination too, and then
// the remote command; the destination can't be read as an option, as
// gatewayUser and the gateway's checked host never start with "-".
func SSHArgs(gw gen.Gateway, user string, extra []string) []string {
	return append([]string{"-p", strconv.Itoa(gw.Port), user + "@" + gw.Host}, extra...)
}

// MoshArgs are mosh's arguments for reaching the server the gateway
// knows as user and running command there: mosh's ssh is ssh from PATH
// at the gateway's port, which mosh splits into words, and the
// destination follows "--", so neither it nor the command is read as
// one of mosh's options.
func MoshArgs(gw gen.Gateway, user string, command []string) []string {
	return append([]string{"--ssh=ssh -p " + strconv.Itoa(gw.Port), "--", user + "@" + gw.Host}, command...)
}

// client is the program to run and its arguments: ssh, or mosh, which
// needs ssh too.
func (c *ConnectCommand) client(gw gen.Gateway, user string, extra []string) (string, []string, error) {
	ssh, err := exec.LookPath("ssh")
	if !c.mosh {
		if err != nil {
			return "", nil, command.NewUserError("tidepool connect runs ssh, which isn't on your PATH", "Install the OpenSSH client.")
		}
		return ssh, SSHArgs(gw, user, extra), nil
	}
	mosh, merr := exec.LookPath("mosh")
	if merr != nil {
		return "", nil, command.NewUserError("--mosh runs mosh, which isn't on your PATH", "Install mosh, or connect without --mosh.")
	}
	if err != nil {
		return "", nil, command.NewUserError("mosh starts over ssh, which isn't on your PATH", "Install the OpenSSH client.")
	}
	return mosh, MoshArgs(gw, user, extra), nil
}

// Run runs the command.
func (c *ConnectCommand) Run(args []string) int {
	status := 0
	code := command.Execute(c, args, func(arguments map[string]command.Argument) error {
		user, err := c.gatewayUser(arguments["server"].StringValue())
		if err != nil {
			return err
		}
		if c.host {
			// The gateway reaches the server itself for an address
			// ending in ~host (§7.20.3).
			user += gateway.HostSuffix
		}
		gw, err := c.gateway()
		if err != nil {
			return err
		}
		client, clientArgs, err := c.client(gw, user, arguments["args"].ListValue())
		if err != nil {
			return err
		}
		status, err = runSSH(c.commandContext(), client, clientArgs)
		return err
	})
	if code == 0 {
		return status
	}
	return code
}

package commands

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/josegonzalez/cli-skeleton/command"
	"github.com/posener/complete"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/config"
)

// ForwardCommand forwards a local port to a TCP port on one of the
// caller's servers (PRD §7.18.3): it runs ssh with a local forward
// (-N -L) at the gateway, so the user's own key authenticates and the
// gateway's port forwarding rules apply (§7.11.4). The port is reached
// on the loopback of the owner's devcontainer, or of the server when
// none is running (§7.20.3). An interrupt (Ctrl-C or SIGTERM) ends ssh
// and exits with status 130, as an interrupted command does.
type ForwardCommand struct {
	apiCommand
	localPort int
	bind      string
}

// Name returns the command's name.
func (c *ForwardCommand) Name() string { return "forward" }

// Synopsis returns a one-line description of the command.
func (c *ForwardCommand) Synopsis() string {
	return "Forward a local port to a TCP port on a server or in its devcontainer"
}

// Help returns the command's help text.
func (c *ForwardCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *ForwardCommand) Examples() []command.Example {
	return []command.Example{
		{Description: "Reach port 5432 of brave-otter at localhost:5432, until Ctrl-C",
			Command: fmt.Sprintf("%s %s brave-otter 5432", c.AppName(), c.Name())},
		{Description: "Listen on another local port", Command: fmt.Sprintf("%s %s brave-otter 5432 --local-port 15432", c.AppName(), c.Name())},
		{Description: "Listen on another local address", Command: fmt.Sprintf("%s %s brave-otter 5432 --bind ::1", c.AppName(), c.Name())},
	}
}

// Arguments returns the command's positional arguments.
func (c *ForwardCommand) Arguments() []command.Argument {
	return []command.Argument{serverArgument, portArgument}
}

// FlagSet returns the command's flags.
func (c *ForwardCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), false)
	f.IntVar(&c.localPort, "local-port", 0, "the local port to listen on; the server's port when 0")
	f.StringVar(&c.bind, "bind", "127.0.0.1", "the local IP address to listen on")
	return f
}

// AutocompleteFlags completes the command's flags.
func (c *ForwardCommand) AutocompleteFlags() complete.Flags {
	return command.MergeAutocompleteFlags(c.apiCommand.AutocompleteFlags(),
		complete.Flags{"--local-port": complete.PredictAnything, "--bind": complete.PredictAnything})
}

// forwardListen is the local address ssh listens on, as -L takes it
// (an IPv6 address in brackets) and as a client dials it, and whether
// it is a loopback address. Only an IP address is taken, so nothing the
// user gives is read by ssh as anything else.
func forwardListen(bind string, port int) (string, bool, error) {
	ip := net.ParseIP(bind)
	if ip == nil {
		return "", false, command.NewUserError(fmt.Sprintf("%q is not an IP address", bind), "Give --bind a local IP address, such as 127.0.0.1 or ::1.")
	}
	if port < 1 || port > 65535 {
		return "", false, command.NewUserError(fmt.Sprintf("%d is not a port", port), "Give --local-port a port from 1 to 65535.")
	}
	return net.JoinHostPort(ip.String(), strconv.Itoa(port)), ip.IsLoopback(), nil
}

// ForwardArgs are ssh's arguments for forwarding listen to port on the
// loopback of the server the gateway knows as id: no command (-N), and
// an exit when the local port can't be listened on. The server is named
// by its id, which names one server however it and its owner are named,
// and the port by 127.0.0.1, which is never a server's name, so port 22
// is a forward and not a ProxyJump (§7.11.2).
func ForwardArgs(gw gen.Gateway, id, listen string, port int) []string {
	return []string{"-N", "-o", "ExitOnForwardFailure=yes", "-L", listen + ":127.0.0.1:" + strconv.Itoa(port),
		"-p", strconv.Itoa(gw.Port), "--", id + "@" + gw.Host}
}

// ownVM finds the server arg names among those the gateway forwards
// to for the caller: by id, by name among the servers me owns, so
// another user's server of the same name, which an admin sees too, is
// never in the way, and then among those shared with me (§7.17.1), by
// name or as <owner>+<name>.
func (c *ForwardCommand) ownVM(me gen.User, arg string) (gen.VM, error) {
	var v gen.VM
	err := c.call(http.MethodGet, "/api/vms/"+url.PathEscape(arg), nil, &v)
	if err == nil || !isStatus(err, http.StatusNotFound) {
		return v, err
	}
	// Two are enough to tell the name is ambiguous.
	q := url.Values{"limit": {"2"}, "name": {arg}, "owner": {me.Id}}
	var page gen.VMPage
	if err := c.call(http.MethodGet, "/api/vms?"+q.Encode(), nil, &page); err != nil {
		return gen.VM{}, err
	}
	switch len(page.Items) {
	case 0:
	case 1:
		return page.Items[0], nil
	default:
		return gen.VM{}, command.NewUserError(fmt.Sprintf("more than one of your servers is named %q", arg), "Name it by its id; `tidepool list` shows them.")
	}
	name, owner := arg, ""
	if i := strings.LastIndex(arg, "+"); i > 0 {
		name, owner = arg[i+1:], arg[:i]
	}
	q = url.Values{"limit": {"200"}, "name": {name}, "shared": {"true"}}
	if err := c.call(http.MethodGet, "/api/vms?"+q.Encode(), nil, &page); err != nil {
		return gen.VM{}, err
	}
	shared := slices.DeleteFunc(page.Items, func(v gen.VM) bool { return owner != "" && v.Owner != owner })
	switch len(shared) {
	case 0:
		return gen.VM{}, command.NewUserError(fmt.Sprintf("you have no server %q, and none is shared with you", arg), "List servers with `tidepool list`.")
	case 1:
		return shared[0], nil
	}
	return gen.VM{}, command.NewUserError(fmt.Sprintf("more than one server shared with you is named %q", arg),
		"Name it as <owner>+<name> or by its id; `tidepool list` shows them.")
}

// target checks that the caller can forward to the server arg names and
// returns it: with no session, ssh has nowhere to show why the gateway
// refuses, so what it would refuse is said here first, by the gateway's
// own rules: only the stored admin role forwards without the
// permission, which on a server shared with the caller is their grants'
// there to give and on their own is their permission sets'.
func (c *ForwardCommand) target(arg string) (gen.VM, error) {
	var me gen.User
	if err := c.call(http.MethodGet, "/api/me", nil, &me); err != nil {
		return gen.VM{}, err
	}
	v, err := c.ownVM(me, arg)
	if err != nil {
		return gen.VM{}, err
	}
	if v.OwnerId != me.Id && (v.Access == nil || !slices.Contains(*v.Access, gen.ServerActionConnect)) {
		return gen.VM{}, command.NewUserError(fmt.Sprintf("server %s is %s's", v.Name, v.Owner),
			"The gateway forwards only to your own servers and to those shared with you to connect to.")
	}
	if v.State != gen.VMStateRunning {
		return gen.VM{}, command.NewUserError(fmt.Sprintf("server %s is %s", v.Name, v.State),
			fmt.Sprintf("A forward doesn't start a server. Start it with `tidepool start %s`.", v.Name))
	}
	if me.Role == gen.RoleAdmin {
		return v, nil
	}
	if v.OwnerId != me.Id {
		if !boolValue(v.AccessPortForwarding) {
			return gen.VM{}, command.NewUserError(fmt.Sprintf("server %s of %s is shared with you without port forwarding", v.Name, v.Owner),
				fmt.Sprintf("Ask %s to share it with a permission set that has port_forwarding.", v.Owner))
		}
		return v, nil
	}
	var access gen.Access
	if err := c.call(http.MethodGet, "/api/me/access", nil, &access); err != nil {
		return gen.VM{}, err
	}
	if !boolValue(access.Permissions.PortForwarding) {
		return gen.VM{}, command.NewUserError("forwarding a port needs the port_forwarding permission", "Ask an admin for it.")
	}
	return v, nil
}

// sshStopWait is how long ssh has to end after SIGTERM before it is
// killed.
const sshStopWait = 5 * time.Second

// interruptWait is how long an ssh that ended on its own with a signal
// or its error status is given for the interrupt that may have ended it
// to reach this process too: Ctrl-C at a terminal goes to both, and ssh
// may be first to leave.
const interruptWait = 100 * time.Millisecond

// runSSH runs ssh with args until it ends or ctx is canceled, which
// sends it SIGTERM and waits for it, so the local port and the gateway
// connection are freed before the command returns. It returns ssh's
// exit status, or ctx's error when an interrupt ended it.
func runSSH(ctx context.Context, ssh string, args []string) (int, error) {
	//nolint:gosec // G204: ssh from PATH, with a checked listen address, id and gateway host
	cmd := exec.CommandContext(ctx, ssh, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = sshStopWait
	err := cmd.Run()
	ee := &exec.ExitError{}
	if err != nil && ctx.Err() == nil && errors.As(err, &ee) && (ee.ExitCode() == -1 || ee.ExitCode() == 255) {
		t := time.NewTimer(interruptWait)
		defer t.Stop()
		select {
		case <-ctx.Done():
		case <-t.C:
		}
	}
	switch {
	case ctx.Err() != nil:
		return 0, ctx.Err()
	case errors.As(err, &ee):
		// ssh said why; its status is the command's.
		return ee.ExitCode(), nil
	}
	return 0, err
}

// Run runs the command.
func (c *ForwardCommand) Run(args []string) int {
	status := 0
	code := command.Execute(c, args, func(arguments map[string]command.Argument) error {
		port, err := parsePort(arguments["port"].StringValue())
		if err != nil {
			return err
		}
		local := c.localPort
		if local == 0 {
			local = port
		}
		listen, loopback, err := forwardListen(c.bind, local)
		if err != nil {
			return err
		}
		v, err := c.target(arguments["server"].StringValue())
		if err != nil {
			return err
		}
		var gw gen.Gateway
		if err := c.call(http.MethodGet, "/api/gateway", nil, &gw); err != nil {
			return err
		}
		if !config.ValidHost(gw.Host) || gw.Port <= 0 {
			return fmt.Errorf("the gateway's address %q port %d can't be used", gw.Host, gw.Port)
		}
		// The id is the user of ssh's destination, which ssh_config can
		// pass to commands (%r), so only an id's own shape is taken.
		if !sessionIDShaped(v.Id) {
			return fmt.Errorf("the server's id %q can't be used", v.Id)
		}
		ssh, err := exec.LookPath("ssh")
		if err != nil {
			return errors.New("forwarding runs ssh, which isn't on your PATH")
		}
		if !loopback {
			c.Ui.Warn(fmt.Sprintf("Warning: %s isn't a loopback address, so other machines that reach it can use the forward.", listen))
		}
		c.Ui.Info(fmt.Sprintf("Forwarding %s to port %d of %s. Press Ctrl-C to stop.", listen, port, v.Name))
		status, err = runSSH(c.commandContext(), ssh, ForwardArgs(gw, v.Id, listen, port))
		return err
	})
	if code == 0 {
		return status
	}
	return code
}

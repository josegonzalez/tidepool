package gateway

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/events"
	"github.com/josegonzalez/tidepool/internal/jobs"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/quotas"
	"github.com/josegonzalez/tidepool/internal/templates"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// Fleet is the servers the connect flow reads and acts on (vms.Service).
type Fleet interface {
	List(ctx context.Context, f vms.Filter) ([]vms.VM, error)
	Get(ctx context.Context, id string) (vms.VM, error)
	Events(ctx context.Context, id string) ([]vms.Event, error)
	Start(ctx context.Context, id string) (vms.VM, jobs.Job, error)
	Create(ctx context.Context, c vms.Creator, req vms.CreateRequest) (vms.VM, jobs.Job, error)
	// Hub carries the servers' progress lines and state changes
	// (vms.StreamProgress, vms.StreamState).
	Hub() *events.Hub
}

// Sharing reads what a user may do on the servers shared with them
// (auth.Service).
type Sharing interface {
	ServerAccess(ctx context.Context, userID, vmID string) (auth.ServerAccess, error)
	SharedServers(ctx context.Context, userID string) (map[string]auth.ServerAccess, error)
}

// Templates are the templates a create on connect picks from
// (templates.Service).
type Templates interface {
	Usable(ctx context.Context, perms permissions.Permissions) ([]templates.Template, error)
	Get(ctx context.Context, id string) (templates.Template, error)
}

// ConnectOptions configures Connector.
type ConnectOptions struct {
	// Fleet, Templates, Permissions and Config are required.
	Fleet     Fleet
	Templates Templates
	// Permissions returns a user's effective permissions, for the
	// templates a developer may create from (auth.Service.Permissions).
	Permissions func(ctx context.Context, userID string) (permissions.Permissions, error)
	// User, when set, reads a user again (auth.Service.GetUser): a
	// create is for the user as they are once they answered its prompts,
	// not as they signed in.
	User func(ctx context.Context, userID string) (auth.User, error)
	// Config returns the configuration in effect, for connect.on_missing
	// and connect.on_stopped (§7.1.3).
	Config func() *config.Config
	// Sharing, when set, reads the servers shared with a user
	// (§7.17.1, auth.Service); without it a user reaches only their own.
	Sharing Sharing
	// Hosts, when set, finds the registered hosts a user has logins on
	// (§7.35, hosts.Service).
	Hosts Hosts
	// WaitTimeout bounds waiting for a server to be running,
	// DefaultWaitTimeout when zero, and MaxListed how many servers the
	// menu lists, DefaultMaxListed when zero. How long the menu waits
	// for a keystroke is Limits.IdleTimeout.
	WaitTimeout time.Duration
	MaxListed   int
	Clock       clock.Clock
	Logger      *slog.Logger
}

// The defaults of ConnectOptions.
const (
	DefaultWaitTimeout = 15 * time.Minute
	DefaultMaxListed   = 100
)

// The values of connect.on_missing and connect.on_stopped.
const (
	modeCreate = "create"
	modePrompt = "prompt"
	modeRefuse = "refuse"
)

// maxErrorShown bounds a server's error repeated to the user.
const maxErrorShown = 300

type connector struct {
	o ConnectOptions
}

// Connector resolves the addresses of §7.11.2 among the user's own
// servers that aren't terminated: a server's name or id, alone or after
// the user's username or login and a plus (jose+brave-otter). An address
// that names no server, or names the user (ssh sends the local user name
// when none is given), opens the menu. A running server is reached at
// once; a stopped or missing one follows connect.on_stopped (the
// template's) and connect.on_missing (§7.1.3), and one on its way to
// running is waited for, its progress log shown in the session.
func Connector(o ConnectOptions) Resolver {
	return newConnector(o).resolve
}

// Jumper finds the user's server a ProxyJump names (§7.11.2): a host
// that is the name or id of one of the user's own servers that aren't
// terminated, or of a registered host, routed as the SSH address of it
// is. Any other host names none, so a jump never creates a server.
func Jumper(o ConnectOptions) JumpResolver {
	return newConnector(o).jump
}

func (c *connector) jump(ctx context.Context, u auth.User, host string) (Route, bool, error) {
	a := address{ref: host, id: vms.ValidID(host)}
	if i := strings.LastIndex(host, "+"); i > 0 {
		// <owner>+<server>, as `tidepool ssh-config` names a server
		// shared with the user (§7.17.1).
		a = address{ref: host[i+1:], id: vms.ValidID(host[i+1:]), owner: host[:i]}
		if a.owner == u.Username {
			a.owner = ""
		}
	}
	if !a.id && !vms.ValidName(a.ref) {
		return c.registeredHost(ctx, u, host)
	}
	v, r, err := c.named(ctx, u, a, host)
	switch {
	case r != nil:
		return *r, true, err
	case err != nil:
		// A name several shared servers have names none here: a jump
		// has nowhere to say so.
		if errors.As(err, new(*Refusal)) {
			err = nil
		}
		return Route{}, false, err
	case v.ID == "":
		return Route{}, false, nil
	}
	route, err := c.route(ctx, u, v)
	return route, true, err
}

// newConnector is a connector with o's defaults filled in.
func newConnector(o ConnectOptions) *connector {
	if o.WaitTimeout <= 0 {
		o.WaitTimeout = DefaultWaitTimeout
	}
	if o.MaxListed <= 0 {
		o.MaxListed = DefaultMaxListed
	}
	if o.Clock == nil {
		o.Clock = clock.New()
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	return &connector{o: o}
}

// address is a parsed SSH user name.
type address struct {
	// ref is a server's name or, when id is set, its id.
	ref string
	id  bool
	// self is set when the address names the user, or nothing: the menu
	// opens unless the user has a server of that name.
	self bool
	// owner, when set, is the username before the "+" of another
	// user's server shared with the caller (§7.17.1).
	owner string
}

// parseAddress parses requested for the user with the username and
// login. A username may hold a "+", so the user's own names are matched
// whole before anything is cut, and before a name shaped like an id is
// taken for one.
func parseAddress(requested, username, login string) (address, error) {
	name := requested
	if requested != username && requested != login {
		if rest, ok := strings.CutPrefix(requested, username+"+"); ok {
			name = rest
		} else if rest, ok := strings.CutPrefix(requested, login+"+"); ok {
			name = rest
		} else if i := strings.LastIndex(requested, "+"); i >= 0 {
			// <owner>+<server> names a server shared with the caller; a
			// server's name holds no "+", so the last one divides them.
			owner, ref := requested[:i], requested[i+1:]
			if owner == "" || (!vms.ValidID(ref) && !vms.ValidName(ref)) {
				return address{}, noSharedServer(requested, username)
			}
			return address{ref: ref, id: vms.ValidID(ref), owner: owner}, nil
		}
	}
	switch {
	case name == "":
		return address{self: true}, nil
	case name == username || name == login:
		a := address{self: true}
		if vms.ValidName(name) {
			// A server named for the user is theirs to reach.
			a.ref = name
		}
		return a, nil
	case vms.ValidID(name):
		return address{ref: name, id: true}, nil
	case vms.ValidName(name):
		return address{ref: name}, nil
	}
	return address{}, &Refusal{Code: CodeNoServer, Message: "you have no server named " + shown(name)}
}

// noSharedServer refuses an <owner>+<server> address that names no
// server the caller reaches, in the same words whether it exists or
// not.
func noSharedServer(requested, username string) *Refusal {
	return &Refusal{Code: CodeNoServer,
		Message: fmt.Sprintf("no server %s that you can reach; connect to your own as <server> or %s+<server>, and to one shared with you as <owner>+<server>",
			shown(requested), username)}
}

// HostSuffix ends an address that asks for the server itself rather
// than its devcontainer (§7.20.3): `tidepool connect --host-shell`, and the
// web terminal's "host shell". `~` is in no server name, username or
// login, and ssh, scp, rsync and git pass it through as part of the
// user, where a slash would make scp, rsync and git read a local path.
const HostSuffix = "~host"

func (c *connector) resolve(ctx context.Context, u auth.User, requested string) (Route, error) {
	if rest, ok := strings.CutSuffix(requested, HostSuffix); ok {
		return c.resolveHost(ctx, u, rest)
	}
	return c.resolveAddress(ctx, u, requested, false)
}

// resolveAddress routes an address without HostSuffix. One that asks
// for the server itself (host) never creates a server, as the server
// it names would have no devcontainer to stay out of yet.
func (c *connector) resolveAddress(ctx context.Context, u auth.User, requested string, host bool) (Route, error) {
	a, err := parseAddress(requested, u.Username, vms.Login(u.Username, u.UID))
	if err != nil {
		// A host's name may hold what a server's can't.
		if r, ok, herr := c.registeredHost(ctx, u, requested); !host && (ok || herr != nil) {
			return r, herr
		}
		return Route{}, err
	}
	if a.ref == "" {
		return Route{Connect: c.menu(u)}, nil
	}
	v, r, err := c.named(ctx, u, a, requested)
	switch {
	case r != nil && host:
		return Route{}, noServerNamed(a.ref)
	case r != nil && a.self && !strings.Contains(requested, "+"):
		// An address that only names the user, as ssh sends by itself,
		// opens the menu rather than a host.
		return Route{Connect: c.menu(u)}, nil
	case r != nil:
		return *r, err
	case err != nil:
		return Route{}, err
	case v.ID != "":
		return c.route(ctx, u, v)
	}
	switch {
	case a.owner != "":
		return Route{}, noSharedServer(requested, u.Username)
	case a.self:
		return Route{Connect: c.menu(u)}, nil
	case a.id:
		return Route{}, &Refusal{Code: CodeNoServer, Message: "you have no server with the id " + shown(a.ref)}
	case host:
		return Route{}, noServerNamed(a.ref)
	}
	return c.missing(u, a.ref)
}

// resolveHost routes an address that asks for the server itself
// (HostSuffix): the route of the address before it, whose hop marks the
// server itself (Target.Host). Admins and users whose permission sets
// have host_shell may ask for it on their own servers; on a server
// shared with them a user is on the server itself anyway, in their own
// account, so it changes nothing there. It needs a server named.
func (c *connector) resolveHost(ctx context.Context, u auth.User, requested string) (Route, error) {
	r, err := c.resolveAddress(ctx, u, requested, true)
	if err != nil {
		return r, err
	}
	if r.Target.Agent.ID == "" && r.Connect != nil {
		return Route{}, &Refusal{Code: CodeNoServer, Message: "name the server whose host to connect to, as <server>" + HostSuffix}
	}
	if !r.Target.Guest && r.Target.Agent.ID != "" {
		if err := c.mayHostShell(ctx, u); err != nil {
			return Route{Target: r.Target}, err
		}
	}
	mark := func(t Target) Target {
		t.Host = !t.Guest
		return t
	}
	r.Target = mark(r.Target)
	if next := r.Connect; next != nil {
		r.Connect = func(ctx context.Context, term *Term) (Target, error) {
			t, err := next(ctx, term)
			if err == nil && !t.Guest {
				err = c.mayHostShell(ctx, u)
			}
			return mark(t), err
		}
	}
	return r, nil
}

// mayHostShell refuses a user who may not reach a server of their own
// itself: anyone but an admin or a user whose permission sets have
// host_shell. Permissions that can't be read allow nothing.
func (c *connector) mayHostShell(ctx context.Context, u auth.User) error {
	if u.Role == auth.RoleAdmin {
		return nil
	}
	if p, err := c.o.Permissions(ctx, u.ID); err == nil && p.HostShell {
		return nil
	}
	return noHostShell()
}

// noHostShell refuses a connection to the server itself.
func noHostShell() *Refusal {
	return &Refusal{Code: CodeNotAllowed,
		Message: "connecting to the server itself, outside its devcontainer, needs the host_shell permission; ask an admin for it"}
}

// shared returns what the user may do on the servers shared with them.
func (c *connector) shared(ctx context.Context, u auth.User) (map[string]auth.ServerAccess, error) {
	if c.o.Sharing == nil {
		return nil, nil
	}
	return c.o.Sharing.SharedServers(ctx, u.ID)
}

// named returns what the address, requested as it was typed, names for
// the user (§7.11.2): a server, or the route to a registered host, which
// may come with the *Refusal of it, or neither. The user's own servers
// come first, and so does a server's id, then the registered hosts they
// can see, and then the servers shared with them: another user picks the
// name of a server they share, so it must not take a host's place. A host
// that a user other than an admin enrolled has a name of their choice too,
// so an address that names such a host and a shared server is refused.
func (c *connector) named(ctx context.Context, u auth.User, a address, requested string) (vms.VM, *Route, error) {
	v, found, err := c.findOwn(ctx, u, a)
	if found || err != nil {
		return v, nil, err
	}
	r, isHost, err := c.registeredHost(ctx, u, requested)
	if err != nil && !isHost {
		return vms.VM{}, nil, err
	}
	v, found, serr := c.findShared(ctx, u, a)
	if !isHost {
		if !found {
			return vms.VM{}, nil, serr
		}
		return v, nil, nil
	}
	several, _ := errors.AsType[*severalShared](serr)
	switch {
	case !r.userNamed:
	case found:
		several = &severalShared{servers: []vms.VM{v}}
	case serr != nil && several == nil:
		return vms.VM{}, nil, serr
	}
	if r.userNamed && several != nil {
		// Whoever enrolled the host picked its name, so it doesn't take
		// the place of a server someone shared, nor the other way round.
		return vms.VM{}, &Route{Target: r.Target}, bothNamed(r.Target, several.servers, requested)
	}
	if !found {
		return vms.VM{}, &r, err
	}
	hint := fmt.Sprintf("A server %s shared with you has the same name; its id reaches it: %s", shown(v.OwnerName), v.ID)
	r.Target.SharedHint = hint
	if next := r.Connect; next != nil {
		r.Connect = func(ctx context.Context, term *Term) (Target, error) {
			t, err := next(ctx, term)
			t.SharedHint = hint
			return t, err
		}
	}
	if ref, ok := errors.AsType[*Refusal](err); ok {
		err = &Refusal{Code: ref.Code, Message: withHint(hint, ref.Message)}
	}
	return vms.VM{}, &r, err
}

// bothNamed refuses an address that names both a registered host that a
// user other than an admin enrolled and the servers shared with the user,
// and says how to reach each by its id.
func bothNamed(host Target, servers []vms.VM, requested string) *Refusal {
	login := "<login>"
	if strings.Contains(requested, "+") {
		login = printable(host.Login)
	}
	ways := make([]string, len(servers))
	for i, v := range servers {
		ways[i] = fmt.Sprintf("to the server %s shared with you as %s", shown(v.OwnerName+"+"+v.Name), v.ID)
	}
	return &Refusal{Code: CodeAmbiguous, Message: fmt.Sprintf("%s names both a registered host and a server shared with you; connect %s, or to the host %q as %s+%s",
		shown(requested), strings.Join(ways, ", or "), host.Name, login, host.Agent.ID)}
}

// withHint is msg with the hint, if any, as a sentence after it.
func withHint(hint, msg string) string {
	if hint == "" {
		return msg
	}
	return msg + ". " + hint
}

// find returns the server, not terminated, the address names for the
// user, leaving out registered hosts: their own first, then the one
// shared with them (findOwn, findShared).
func (c *connector) find(ctx context.Context, u auth.User, a address) (vms.VM, bool, error) {
	v, found, err := c.findOwn(ctx, u, a)
	if found || err != nil {
		return v, found, err
	}
	return c.findShared(ctx, u, a)
}

// findOwn returns the user's own server the address names, or, by its
// id, one shared with them.
func (c *connector) findOwn(ctx context.Context, u auth.User, a address) (vms.VM, bool, error) {
	if a.id {
		v, err := c.o.Fleet.Get(ctx, a.ref)
		switch {
		case errors.Is(err, vms.ErrNotFound):
			return vms.VM{}, false, nil
		case err != nil:
			return vms.VM{}, false, err
		case v.State == vms.StateTerminated || (a.owner != "" && v.OwnerName != a.owner):
			return v, false, nil
		case v.OwnerID == u.ID:
			return v, a.owner == "", nil
		case c.o.Sharing == nil:
			return v, false, nil
		}
		acc, err := c.o.Sharing.ServerAccess(ctx, u.ID, v.ID)
		return v, acc.Shared, err
	}
	if a.owner != "" {
		return vms.VM{}, false, nil
	}
	list, err := c.o.Fleet.List(ctx, vms.Filter{OwnerID: u.ID, Name: a.ref, Limit: 1})
	return firstVM(list), len(list) > 0, err
}

// findShared returns the server shared with the user that has the
// address's name, which <owner>+<name> names when several do. A name
// several of them have is a *Refusal that lists them.
func (c *connector) findShared(ctx context.Context, u auth.User, a address) (vms.VM, bool, error) {
	if a.id {
		return vms.VM{}, false, nil
	}
	shared, err := c.shared(ctx, u)
	if err != nil || len(shared) == 0 {
		return vms.VM{}, false, err
	}
	ids := make([]string, 0, len(shared))
	for id := range shared {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	list, err := c.o.Fleet.List(ctx, vms.Filter{IDs: ids, Name: a.ref})
	if err != nil {
		return vms.VM{}, false, err
	}
	list = slices.DeleteFunc(list, func(v vms.VM) bool { return v.OwnerID == u.ID || (a.owner != "" && v.OwnerName != a.owner) })
	switch len(list) {
	case 0:
		return vms.VM{}, false, nil
	case 1:
		return list[0], true, nil
	}
	names := make([]string, len(list))
	for i, v := range list {
		names[i] = shown(v.OwnerName + "+" + v.Name)
	}
	slices.Sort(names)
	return vms.VM{}, false, &severalShared{servers: list, refusal: &Refusal{Code: CodeNoServer, Message: fmt.Sprintf(
		"several servers shared with you are named %s; connect to one as %s", shown(a.ref), strings.Join(names, " or "))}}
}

// severalShared is the refusal of a name that several servers shared with
// the user have, with those servers.
type severalShared struct {
	servers []vms.VM
	refusal *Refusal
}

func (e *severalShared) Error() string { return e.refusal.Error() }
func (e *severalShared) Unwrap() error { return e.refusal }

// firstVM is the first server of list, or none.
func firstVM(list []vms.VM) vms.VM {
	if len(list) == 0 {
		return vms.VM{}
	}
	return list[0]
}

// target is the hop's target for the user's server, or for one shared
// with them, where they log in to an account of their own (§7.17.1).
func target(u auth.User, v vms.VM, action string) Target {
	t := Target{Agent: pki.Identity{Kind: pki.KindVM, ID: v.ID}, Name: v.Name, Login: vms.Login(u.Username, u.UID), Action: action}
	if v.OwnerID != u.ID {
		t.Guest, t.Owner = true, v.OwnerName
	}
	return t
}

// route is the route to the user's server v, or to one shared with
// them, by its state. A user a server is shared with needs connect to
// reach it and stop to start it (§7.17.1).
func (c *connector) route(ctx context.Context, u auth.User, v vms.VM) (Route, error) {
	t := target(u, v, "")
	if err := c.guestMay(ctx, u, v); err != nil {
		return Route{Target: t}, err
	}
	switch v.State {
	case vms.StateRunning:
		return Route{Target: t}, nil
	case vms.StateStopped:
		mode := c.onStopped(ctx, v)
		if mode == modeRefuse {
			return Route{Target: t}, stoppedRefusal(v, CodeNotRunning, "")
		}
		return Route{Target: t, Connect: func(ctx context.Context, term *Term) (Target, error) {
			return c.start(ctx, term, u, v, mode == modePrompt)
		}}, nil
	case vms.StatePending, vms.StateProvisioning, vms.StateBootstrapping:
		return Route{Target: t, Connect: func(ctx context.Context, term *Term) (Target, error) {
			return c.follow(ctx, term, u, v, ActionWait, nil)
		}}, nil
	case vms.StateFailed:
		return Route{Target: t}, failedRefusal(v)
	}
	return Route{Target: t}, &Refusal{Code: CodeNotRunning,
		Message: fmt.Sprintf("server %q is %s; it must be running to connect; see its progress log with `tidepool info %s --events`",
			v.Name, v.State, v.ID)}
}

// onStopped is connect.on_stopped for the server: its template's, which
// is the global one unless the template overrides it.
func (c *connector) onStopped(ctx context.Context, v vms.VM) string {
	if tpl, err := c.o.Templates.Get(ctx, v.TemplateID); err == nil && tpl.Settings.Connect.OnStopped != "" {
		return tpl.Settings.Connect.OnStopped
	}
	return c.o.Config().Connect.OnStopped
}

// stoppedRefusal tells the user how to start a stopped server, with
// more said after it.
func stoppedRefusal(v vms.VM, code, more string) *Refusal {
	return &Refusal{Code: code, Message: fmt.Sprintf("server %q is stopped; start it with `tidepool start %s`%s", v.Name, v.Name, more)}
}

// failedRefusal tells the user a server failed, and where to read why.
func failedRefusal(v vms.VM) *Refusal {
	why := v.Error
	if why == "" {
		why = "no reason was recorded"
	}
	if len(why) > maxErrorShown {
		why = strings.ToValidUTF8(why[:maxErrorShown], "") + "..."
	}
	return &Refusal{Code: CodeServerFailed, Message: fmt.Sprintf("server %q failed: %s; see its progress log with `tidepool info %s --events`",
		v.Name, printable(why), v.ID)}
}

// answerRefusal is the refusal for an answer the user didn't give.
func answerRefusal(term *Term, err error) error {
	switch {
	case errors.Is(err, errIdle):
		return &Refusal{Code: CodeIdle, Message: fmt.Sprintf("no answer for %s; closing", term.idle)}
	case errors.Is(err, errQuit), errors.Is(err, errInputClosed):
		return &Refusal{Code: CodeCanceled, Message: "closed without connecting"}
	}
	return err
}

// guestMay checks, for a server shared with the user, that they may
// connect to it, and start it when it is stopped, by the grants they
// have now. Their own server needs none.
func (c *connector) guestMay(ctx context.Context, u auth.User, v vms.VM) error {
	if v.OwnerID == u.ID {
		return nil
	}
	var acc auth.ServerAccess
	if c.o.Sharing != nil {
		var err error
		if acc, err = c.o.Sharing.ServerAccess(ctx, u.ID, v.ID); err != nil {
			return err
		}
	}
	switch {
	case !acc.Can(permissions.ServerConnect):
		return &Refusal{Code: CodeNotAllowed, Message: fmt.Sprintf(
			"server %q of %s is shared with you without the connect permission", v.Name, v.OwnerName)}
	case v.State == vms.StateStopped && !acc.Can(permissions.ServerStop):
		return &Refusal{Code: CodeNotRunning, Message: fmt.Sprintf(
			"server %q of %s is stopped, and it is shared with you without the stop permission, which starting it takes; ask %s to start it",
			v.Name, v.OwnerName, v.OwnerName)}
	}
	return nil
}

// start starts the stopped server v and waits for it, asking first when
// ask is set.
func (c *connector) start(ctx context.Context, term *Term, u auth.User, v vms.VM, ask bool) (Target, error) {
	if ask {
		if !term.PTY {
			return Target{}, stoppedRefusal(v, CodeNeedsTerminal, ", or connect from a terminal to be asked")
		}
		ok, err := term.Confirm(ctx, fmt.Sprintf("Server %q is stopped. Start it?", v.Name))
		if err != nil {
			return Target{}, answerRefusal(term, err)
		}
		if !ok {
			return Target{}, &Refusal{Code: CodeCanceled, Message: fmt.Sprintf("server %q was left stopped", v.Name)}
		}
		// The grants may have changed while the user was asked.
		if err := c.guestMay(ctx, u, v); err != nil {
			return Target{}, err
		}
	}
	return c.follow(ctx, term, u, v, ActionStart, func(ctx context.Context) (vms.VM, error) {
		started, _, err := c.o.Fleet.Start(ctx, v.ID)
		if qe, ok := errors.AsType[*quotas.ExceededError](err); ok {
			return vms.VM{}, &Refusal{Code: CodeQuotaExceeded,
				Message: fmt.Sprintf("server %q can't be started: %s", v.Name, qe.Message())}
		}
		if se, ok := errors.AsType[*vms.VolumeStateError](err); ok {
			return vms.VM{}, &Refusal{Code: CodeStartFailed, Message: fmt.Sprintf("server %q can't be started: %s", v.Name, se.Problem)}
		}
		if errors.Is(err, vms.ErrState) {
			// Its state changed meanwhile: wait on it if it is on its
			// way to running anyway.
			now, gerr := c.o.Fleet.Get(ctx, v.ID)
			if gerr == nil && slices.Contains([]vms.State{vms.StatePending, vms.StateProvisioning, vms.StateBootstrapping,
				vms.StateRunning}, now.State) {
				return now, nil
			}
			return vms.VM{}, &Refusal{Code: CodeStartFailed,
				Message: fmt.Sprintf("server %q can't be started now; check on it with `tidepool info %s`", v.Name, v.ID)}
		}
		if err != nil {
			c.o.Logger.Warn("gateway: starting a server on connect", slog.String("vm", v.ID), slog.String("error", err.Error()))
			return vms.VM{}, &Refusal{Code: CodeStartFailed,
				Message: fmt.Sprintf("the gateway couldn't start server %q; try again in a moment", v.Name)}
		}
		return started, nil
	})
}

// missing is the route to a server the user doesn't have, by
// connect.on_missing.
func (c *connector) missing(u auth.User, name string) (Route, error) {
	mode := c.o.Config().Connect.OnMissing
	if mode == modeRefuse {
		return Route{}, noServerNamed(name)
	}
	return Route{Connect: func(ctx context.Context, term *Term) (Target, error) {
		return c.create(ctx, term, u, name, mode == modePrompt, mode == modePrompt)
	}}, nil
}

// noServerNamed refuses a server name the user has no server by.
func noServerNamed(name string) *Refusal {
	return &Refusal{Code: CodeNoServer, Message: fmt.Sprintf("you have no server named %q; create it with `tidepool create %s`", name, name)}
}

// creator is who a create on connect is for: an admin may use any
// template, and a developer those their permission sets allow. The user
// is read again: they may have signed in long before, and been demoted
// since.
func (c *connector) creator(ctx context.Context, u auth.User) (vms.Creator, error) {
	if c.o.User != nil {
		var err error
		if u, err = c.o.User(ctx, u.ID); err != nil {
			return vms.Creator{}, err
		}
	}
	cr := vms.Creator{UserID: u.ID, Username: u.Username, Perms: permissions.Permissions{Templates: []string{permissions.Any}}}
	if u.Role != auth.RoleAdmin {
		var err error
		if cr.Perms, err = c.o.Permissions(ctx, u.ID); err != nil {
			return vms.Creator{}, err
		}
	}
	return cr, nil
}

// create creates the server name (generated when empty) and waits for
// it. Only a PTY session creates one, so a script's typo makes no
// server. It asks to confirm when confirm is set and for the region
// when askRegion is; with several templates the user may use it asks
// which, and with one it takes it, in its first region unless asked.
func (c *connector) create(ctx context.Context, term *Term, u auth.User, name string, confirm, askRegion bool) (Target, error) {
	cr, err := c.creator(ctx, u)
	if err != nil {
		return Target{}, err
	}
	usable, err := c.o.Templates.Usable(ctx, cr.Perms)
	if err != nil {
		return Target{}, err
	}
	missing := fmt.Sprintf("you have no server named %q", name)
	cmd := "tidepool create " + name
	if name == "" {
		missing, cmd = "you can't create a server here", "tidepool create"
	}
	if len(usable) == 0 {
		return Target{}, &Refusal{Code: CodeNoTemplate,
			Message: missing + ", and there is no template you may create one from; ask an admin for access to one"}
	}
	if !term.PTY {
		if len(usable) > 1 {
			cmd += " --template <template>"
		}
		return Target{}, &Refusal{Code: CodeNeedsTerminal,
			Message: fmt.Sprintf("%s; create it with `%s`, or connect from a terminal to create it as you connect", missing, cmd)}
	}
	if confirm {
		ok, err := term.Confirm(ctx, fmt.Sprintf("You have no server named %q. Create it?", name))
		if err != nil {
			return Target{}, answerRefusal(term, err)
		}
		if !ok {
			return Target{}, &Refusal{Code: CodeCanceled, Message: fmt.Sprintf("server %q wasn't created", name)}
		}
	}
	tpl := usable[0]
	if len(usable) > 1 {
		names := make([]string, len(usable))
		for i, t := range usable {
			names[i] = t.Name
		}
		i, err := term.Choose(ctx, "Templates you may create from:", names)
		if err != nil {
			return Target{}, answerRefusal(term, err)
		}
		tpl = usable[i]
	}
	region := ""
	if regions := tpl.Settings.Regions; askRegion && len(regions) > 1 {
		i, err := term.Choose(ctx, fmt.Sprintf("Regions of %s:", tpl.Name), regions)
		if err != nil {
			return Target{}, answerRefusal(term, err)
		}
		region = regions[i]
	}
	return c.follow(ctx, term, u, vms.VM{Name: name}, ActionCreate, func(ctx context.Context) (vms.VM, error) {
		// Answering took the user a while: their templates are read again.
		cr, err := c.creator(ctx, u)
		if err != nil {
			return vms.VM{}, err
		}
		v, _, err := c.o.Fleet.Create(ctx, cr, vms.CreateRequest{Name: name, Template: tpl.ID, Region: region})
		var ie *vms.InvalidError
		var qe *quotas.ExceededError
		var ue *vms.VolumeInUseError
		var se *vms.VolumeStateError
		switch {
		case errors.As(err, &qe):
			return vms.VM{}, &Refusal{Code: CodeQuotaExceeded, Message: "the server can't be created: " + qe.Message()}
		case errors.As(err, &ue):
			// The holder is the user's own server (§7.9.3).
			return vms.VM{}, &Refusal{Code: CodeCreateFailed, Message: "the server can't be created: " + ue.Message()}
		case errors.As(err, &se):
			return vms.VM{}, &Refusal{Code: CodeCreateFailed, Message: "the server can't be created: " + se.Problem}
		case errors.As(err, &ie):
			return vms.VM{}, &Refusal{Code: CodeCreateFailed, Message: "the server can't be created: " + ie.Problem}
		case errors.Is(err, vms.ErrNameTaken):
			return vms.VM{}, &Refusal{Code: CodeCreateFailed,
				Message: fmt.Sprintf("you have a server named %q already; connect again to reach it", name)}
		case err != nil:
			c.o.Logger.Warn("gateway: creating a server on connect", slog.String("user", u.Username), slog.String("error", err.Error()))
			return vms.VM{}, &Refusal{Code: CodeCreateFailed, Message: "the gateway couldn't create the server; try again in a moment"}
		}
		return v, nil
	})
}

// follow waits for the server v to be running, showing its progress log
// as it comes, and returns its target. act, when set, starts or creates
// it first, and only the lines from then on are shown; its context
// outlives the connection, so a client that leaves as it runs doesn't
// cut it short. The client leaving, Ctrl-C on a PTY, the server failing
// or stopping, or WaitTimeout end the wait; the server's own jobs go on.
func (c *connector) follow(ctx context.Context, term *Term, u auth.User, v vms.VM, action string,
	act func(context.Context) (vms.VM, error)) (Target, error) {
	hub := c.o.Fleet.Hub()
	// The filter runs as events are published, beside this, so it reads a
	// copy of the ID: v is assigned again below.
	var id atomic.Value
	id.Store(v.ID)
	opts := events.SubscribeOptions{Filter: func(ev events.Event) bool {
		vm, ok := vms.StreamVM(ev)
		return ok && vm == id.Load()
	}}
	sub, err := hub.Subscribe(opts)
	if err != nil {
		return Target{}, err
	}
	defer func() { sub.Close() }()

	var after int64
	if act != nil {
		if v.ID != "" {
			// The log so far is an earlier life's: show what comes now.
			evs, err := c.o.Fleet.Events(ctx, v.ID)
			if err != nil {
				return Target{}, err
			}
			for _, e := range evs {
				after = max(after, e.ID)
			}
		}
		if err := ctx.Err(); err != nil {
			return Target{}, err
		}
		if v, err = act(context.WithoutCancel(ctx)); err != nil {
			return Target{}, err
		}
		id.Store(v.ID)
		for _, w := range v.Warnings {
			term.Line("tidepool: quota warning: %s.", w)
		}
	}
	verb := map[string]string{ActionStart: "Starting", ActionCreate: "Creating", ActionWait: "Waiting for"}[action]
	term.Line("tidepool: %s server %q; its progress log follows.", verb, v.Name)

	printed := map[int64]bool{}
	show := func(e vms.Event) {
		if e.ID <= after || printed[e.ID] {
			return
		}
		printed[e.ID] = true
		term.Line("  %s  %s", e.At.UTC().Format("15:04:05"), progressText(e.For(u.Role == auth.RoleAdmin || v.OwnerID == u.ID)))
	}
	cur := v
	catchUp := func() error {
		now, err := c.o.Fleet.Get(ctx, v.ID)
		if err != nil {
			return err
		}
		cur = now
		evs, err := c.o.Fleet.Events(ctx, v.ID)
		for _, e := range evs {
			show(e)
		}
		return err
	}
	if err := catchUp(); err != nil {
		return Target{}, err
	}
	deadline := c.o.Clock.NewTimer(c.o.WaitTimeout)
	defer deadline.Stop()
	keys := term.keys()
	canceled := func() error {
		return &Refusal{Code: CodeCanceled,
			Message: fmt.Sprintf("stopped waiting; server %q goes on, so connect again once it is running", cur.Name)}
	}
	// What was typed after the last answer counts as typed now.
	if slices.Contains(term.unread(), 0x03) {
		return Target{}, canceled()
	}
	for {
		if t, done, err := settled(term, u, cur, action); done {
			return t, err
		}
		select {
		case ev := <-sub.C():
			switch d := ev.Data.(type) {
			case vms.Line:
				show(d.Event)
			case vms.VM:
				// The server is read again, so a change that came after
				// what catchUp read can't take it back.
				now, err := c.o.Fleet.Get(ctx, d.ID)
				if err != nil {
					return Target{}, err
				}
				cur = now
			}
		case <-sub.Done():
			// Dropped for falling behind, or the hub closing as the
			// server stops: read the server again from where it is.
			if err := ctx.Err(); err != nil {
				return Target{}, err
			}
			next, err := hub.Subscribe(opts)
			if err != nil {
				return Target{}, err
			}
			sub.Close()
			sub = next
			if err := catchUp(); err != nil {
				return Target{}, err
			}
		case <-deadline.C():
			return Target{}, &Refusal{Code: CodeWaitTimeout, Message: fmt.Sprintf("server %q is still %s after %s; check on it with `tidepool info %s`",
				cur.Name, cur.State, c.o.WaitTimeout, cur.ID)}
		case k, ok := <-keys:
			if !ok {
				keys = nil
				continue
			}
			// Ctrl-C stops waiting; anything else typed is dropped,
			// so it doesn't run in the shell later.
			if slices.Contains(k.b, 0x03) {
				return Target{}, canceled()
			}
		case <-ctx.Done():
			return Target{}, ctx.Err()
		}
	}
}

// settled reports whether the wait for v is over: with its target once
// it is running, or a refusal once it can't get there by itself.
func settled(term *Term, u auth.User, v vms.VM, action string) (Target, bool, error) {
	hint := fmt.Sprintf("; see its progress log with `tidepool info %s --events`", v.ID)
	switch v.State {
	case vms.StateRunning:
		term.Line("tidepool: server %q is running; connecting.", v.Name)
		return target(u, v, action), true, nil
	case vms.StateFailed:
		return Target{}, true, failedRefusal(v)
	case vms.StateStopping, vms.StateStopped:
		return Target{}, true, &Refusal{Code: CodeNotRunning, Message: fmt.Sprintf("server %q was stopped before it was running%s", v.Name, hint)}
	case vms.StateTerminating, vms.StateTerminated:
		return Target{}, true, &Refusal{Code: CodeNotRunning, Message: fmt.Sprintf("server %q was terminated before it was running%s", v.Name, hint)}
	}
	return Target{}, false, nil
}

// progressText is a progress line as `tidepool create` prints it: a
// bootstrap step's name and status with its detail, or the line's
// detail, or its kind, safe for a terminal.
func progressText(e vms.Event) string {
	s := e.Kind
	switch {
	case e.Step != "" && e.Status != "":
		s = e.Step + " " + e.Status
		if e.Detail != "" {
			s += ": " + e.Detail
		}
	case e.Detail != "":
		s = e.Detail
	}
	return printable(s)
}

// printable is s with control characters, which could drive the user's
// terminal, and format characters such as bidi overrides, which could
// disguise what it shows, replaced: a server's agent writes progress
// lines and errors.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || unicode.Is(unicode.Cf, r) {
			return '?'
		}
		return r
	}, strings.ToValidUTF8(s, "?"))
}

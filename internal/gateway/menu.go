package gateway

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// menuTries is how many answers the menu takes that aren't a choice
// before it closes.
const menuTries = 10

// menu is the interactive menu of §7.11.2, for a connection that named
// no server: it lists the user's servers with their states and offers
// to connect to one (starting it when stopped) or create one. It needs
// a PTY; it reads one line at a time, so it works in any terminal.
func (c *connector) menu(u auth.User) func(ctx context.Context, term *Term) (Target, error) {
	return func(ctx context.Context, term *Term) (Target, error) {
		if !term.PTY {
			return Target{}, &Refusal{Code: CodeNoServerNamed,
				Message: "name a server to connect to, as in ssh <server>@<gateway>, or connect from a terminal for a menu of your servers"}
		}
		for range menuTries {
			f := vms.Filter{OwnerID: u.ID, Limit: c.o.MaxListed + 1}
			// The servers shared with the user are listed with theirs.
			shared, err := c.shared(ctx, u)
			if err != nil {
				return Target{}, err
			}
			for id := range shared {
				f.SharedIDs = append(f.SharedIDs, id)
			}
			slices.Sort(f.SharedIDs)
			list, err := c.o.Fleet.List(ctx, f)
			if err != nil {
				return Target{}, err
			}
			more := len(list) > c.o.MaxListed
			list = list[:min(len(list), c.o.MaxListed)]
			hs, moreHosts, err := c.menuHosts(ctx, u)
			if err != nil {
				return Target{}, err
			}
			taken, err := c.hostNamed(ctx, u, list)
			if err != nil {
				return Target{}, err
			}
			c.drawMenu(term, u, list, more)
			for _, v := range taken {
				term.Line("  %s+%s: a registered host is named %s too; ssh %s@<gateway> reaches the server", printable(v.OwnerName), v.Name,
					v.Name, v.ID)
			}
			drawHosts(term, hs, moreHosts, len(list)+1)
			term.Line("")
			term.Line("Type a number or a name to connect (a stopped server is started), n to create a server, or q to quit.")
			a, err := term.ReadLine(ctx, "> ")
			if err != nil {
				return Target{}, answerRefusal(term, err)
			}
			a = strings.TrimSpace(a)
			switch strings.ToLower(a) {
			case "":
				continue
			case "q", "quit", "exit":
				return Target{}, answerRefusal(term, errQuit)
			case "n", "new", "create":
				return c.menuCreate(ctx, term, u)
			}
			if n, ok := number(a); ok && n >= 1 && n <= len(list) {
				return c.menuPick(ctx, term, u, list[n-1].ID)
			} else if ok && n > len(list) && n <= len(list)+len(hs) {
				// Its access is read again: the menu may have been shown a
				// while.
				a = hs[n-1-len(list)].Host.ID
			}
			var v vms.VM
			var r *Route
			if p, perr := parseAddress(a, u.Username, vms.Login(u.Username, u.UID)); perr == nil && p.ref != "" {
				v, r, err = c.named(ctx, u, p, a)
			} else {
				// A host's name may hold what a server's can't.
				var host Route
				var ok bool
				if host, ok, err = c.registeredHost(ctx, u, a); ok {
					r = &host
				}
			}
			ref, refused := errors.AsType[*Refusal](err)
			switch {
			case refused:
				term.Line("%s.", strings.ToUpper(ref.Message[:1])+ref.Message[1:])
				continue
			case err != nil:
				return Target{}, err
			case r != nil:
				return c.menuHost(ctx, term, *r)
			case v.ID != "":
				return c.menuPick(ctx, term, u, v.ID)
			}
			term.Line("%s is not a choice.", shown(a))
		}
		return Target{}, answerRefusal(term, errQuit)
	}
}

// hostNamed returns the servers of list shared with the user whose names
// reach a registered host instead (named).
func (c *connector) hostNamed(ctx context.Context, u auth.User, list []vms.VM) ([]vms.VM, error) {
	var out []vms.VM
	for _, v := range list {
		if v.OwnerID == u.ID {
			continue
		}
		_, taken, err := c.registeredHost(ctx, u, v.Name)
		if err != nil && !taken {
			return nil, err
		}
		if taken {
			out = append(out, v)
		}
	}
	return out, nil
}

// drawMenu writes the menu: the user's servers, numbered, with their
// states and templates, and the choices.
func (c *connector) drawMenu(term *Term, u auth.User, list []vms.VM, more bool) {
	term.Line("")
	if len(list) == 0 {
		term.Line("tidepool: %s has no servers yet.", u.Username)
	} else {
		term.Line("tidepool: servers of %s", u.Username)
		// A server shared with the user is listed as <owner>+<name>,
		// the name that connects to it, here and as the SSH user.
		names := make([]string, len(list))
		width := len("NAME")
		for i, v := range list {
			names[i] = v.Name
			if v.OwnerID != u.ID {
				names[i] = printable(v.OwnerName) + "+" + v.Name
			}
			width = max(width, len(names[i]))
		}
		term.Line("  %3s  %-*s  %-13s  %s", "#", width, "NAME", "STATE", "TEMPLATE")
		for i, v := range list {
			term.Line("  %3d  %-*s  %s  %s", i+1, width, names[i], term.State(string(v.State), 13), v.TemplateName)
		}
		if more {
			term.Line("  and more, not listed; connect to one with ssh <server>@<gateway>")
		}
	}
}

// menuPick connects to the server picked in the menu: picking it is the
// confirmation connect.on_stopped's prompt asks for, while refuse still
// refuses.
func (c *connector) menuPick(ctx context.Context, term *Term, u auth.User, id string) (Target, error) {
	// The menu may have been shown a while: read the server again.
	v, err := c.o.Fleet.Get(ctx, id)
	if err != nil {
		return Target{}, err
	}
	r, err := c.route(ctx, u, v)
	if v.State == vms.StateStopped && c.onStopped(ctx, v) != modeRefuse && (err == nil || v.OwnerID == u.ID) {
		return c.start(ctx, term, u, v, false)
	}
	switch {
	case err != nil:
		return r.Target, err
	case r.Connect != nil:
		return r.Connect(ctx, term)
	}
	r.Target.Action = ActionMenu
	return r.Target, nil
}

// menuCreate is the menu's create, by connect.on_missing: prompt asks
// for a name, the template and the region, create only for the template
// when the user may use several, and refuse names the command.
func (c *connector) menuCreate(ctx context.Context, term *Term, u auth.User) (Target, error) {
	mode := c.o.Config().Connect.OnMissing
	if mode == modeRefuse {
		return Target{}, &Refusal{Code: CodeNotAllowed, Message: "servers aren't created through the gateway here; create one with `tidepool create`"}
	}
	name := ""
	if mode == modePrompt {
		for tries := 0; ; tries++ {
			a, err := term.ReadLine(ctx, "Name (Enter for a generated one): ")
			if err != nil {
				return Target{}, answerRefusal(term, err)
			}
			a = strings.TrimSpace(a)
			if a == "" || vms.ValidName(a) {
				name = a
				break
			}
			if tries == 2 {
				return Target{}, answerRefusal(term, errQuit)
			}
			term.Line("A name is at most %d lowercase letters, digits and hyphens, starting with a letter or digit and not ending with a hyphen.",
				vms.MaxName)
		}
		if name != "" {
			if _, found, err := c.find(ctx, u, address{ref: name, owner: ""}); errors.As(err, new(*Refusal)) {
				// A name several shared servers have is free for the
				// user's own.
			} else if err != nil {
				return Target{}, err
			} else if found {
				return Target{}, &Refusal{Code: CodeCreateFailed,
					Message: fmt.Sprintf("you have a server named %q already; connect to it with ssh %s@<gateway>", name, name)}
			}
		}
	}
	return c.create(ctx, term, u, name, false, mode == modePrompt)
}

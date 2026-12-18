package gateway

import (
	"context"
	"fmt"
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
			list, err := c.o.Fleet.List(ctx, vms.Filter{OwnerID: u.ID, Limit: c.o.MaxListed + 1})
			if err != nil {
				return Target{}, err
			}
			more := len(list) > c.o.MaxListed
			list = list[:min(len(list), c.o.MaxListed)]
			c.drawMenu(term, u, list, more)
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
			}
			if p, err := parseAddress(a, u.Username, vms.Login(u.Username, u.UID)); err == nil && p.ref != "" {
				v, found, err := c.find(ctx, u, p.ref, p.id)
				if err != nil {
					return Target{}, err
				}
				if found {
					return c.menuPick(ctx, term, u, v.ID)
				}
			}
			term.Line("%s is not a choice.", shown(a))
		}
		return Target{}, answerRefusal(term, errQuit)
	}
}

// drawMenu writes the menu: the user's servers, numbered, with their
// states and templates, and the choices.
func (c *connector) drawMenu(term *Term, u auth.User, list []vms.VM, more bool) {
	term.Line("")
	if len(list) == 0 {
		term.Line("tidepool: %s has no servers yet.", u.Username)
	} else {
		term.Line("tidepool: servers of %s", u.Username)
		width := len("NAME")
		for _, v := range list {
			width = max(width, len(v.Name))
		}
		term.Line("  %3s  %-*s  %-13s  %s", "#", width, "NAME", "STATE", "TEMPLATE")
		for i, v := range list {
			term.Line("  %3d  %-*s  %s  %s", i+1, width, v.Name, term.State(string(v.State), 13), v.TemplateName)
		}
		if more {
			term.Line("  and more, not listed; connect to one with ssh <server>@<gateway>")
		}
	}
	term.Line("")
	term.Line("Type a number or a server's name to connect (a stopped server is started), n to create a server, or q to quit.")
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
	if v.State == vms.StateStopped && c.onStopped(ctx, v) != modeRefuse {
		return c.start(ctx, term, u, v, false)
	}
	r, err := c.route(ctx, u, v)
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
			if _, found, err := c.find(ctx, u, name, false); err != nil {
				return Target{}, err
			} else if found {
				return Target{}, &Refusal{Code: CodeCreateFailed,
					Message: fmt.Sprintf("you have a server named %q already; connect to it with ssh %s@<gateway>", name, name)}
			}
		}
	}
	return c.create(ctx, term, u, name, false, mode == modePrompt)
}

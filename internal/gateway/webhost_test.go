package gateway

import (
	"context"
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/hosts"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/pki"
)

// openHostWeb opens a web terminal on db-1 as login.
func (h *hostEnv) openHostWeb(u auth.User, login string) (*WebSession, *webOutput) {
	h.t.Helper()
	w, err := h.gw.OpenWeb(h.ctx, WebRequest{User: u, ClientIP: "127.0.0.1", HostID: h.host.ID, Login: login, Cols: 100, Rows: 30})
	if err != nil {
		h.t.Fatal(err)
	}
	h.t.Cleanup(func() { _ = w.Close() })
	return w, readWeb(w)
}

// webShell is openHostWeb, once the shell answers.
func (h *hostEnv) webShell(u auth.User, login string) (*WebSession, *webOutput) {
	h.t.Helper()
	w, out := h.openHostWeb(u, login)
	if _, err := w.Write([]byte("hello")); err != nil {
		h.t.Fatal(err)
	}
	out.waitFor(h.t, "hello")
	return w, out
}

// webRefused opens a web terminal that is refused, and returns why.
func (h *hostEnv) webRefused(u auth.User, login string) string {
	h.t.Helper()
	w, out := h.openHostWeb(u, login)
	msg := out.waitEnd(h.t)
	if status, ok := w.Exit(); !ok || status != 1 || !strings.HasPrefix(msg, "tidepool: ") {
		h.t.Errorf("%s wasn't refused: %q, exit %d, %v", login, msg, status, ok)
	}
	return msg
}

// TestWebTerminalOnAHost checks that a web terminal reaches a registered
// host as an SSH connection does: as the logins the user has there, by
// certificate, audited as the web's, and refused with the same words.
func TestWebTerminalOnAHost(t *testing.T) {
	t.Parallel()
	h := newHostEnv(t)
	w, out := h.webShell(h.ivy, "deploy")
	certs, _, _ := h.sshd.recorded()
	if got := certs[len(certs)-1].ValidPrincipals; !slices.Equal(got, []string{"tidepool:host:" + h.host.ID + ":deploy"}) {
		t.Errorf("principals %q", got)
	}
	_ = w.Close()
	out.waitEnd(t)
	d := h.webAudits()
	if got := d[len(d)-1]; got["via"] != "web" || got["login"] != "deploy" || got["cert_serial"] == nil || got["key_id"] != nil {
		t.Errorf("audited %v", got)
	}

	if msg := h.webRefused(h.ivy, "root"); !strings.Contains(msg, `you don't have the login "root" on host "db-1"; yours there: deploy`) {
		t.Errorf("another login: %q", msg)
	}
	d = h.webAudits()
	if got := d[len(d)-1]; got["via"] != "web" || got["requested"] != "root+"+h.host.ID {
		t.Errorf("audited %v", got)
	}
	// What no host has as a login goes nowhere.
	for _, login := range []string{"", "@self", "a+b", "Deploy", "x\x1b[2J", "root~host"} {
		_, err := h.gw.OpenWeb(h.ctx, WebRequest{User: h.ivy, HostID: h.host.ID, Login: login})
		if r, ok := errors.AsType[*Refusal](err); !ok || r.Code != CodeNotAllowed || strings.Contains(r.Message, "\x1b") {
			t.Errorf("the login %q: %v", login, err)
		}
	}

	// An admin uses any they name.
	h.webShell(h.admin, "root")
	// Without standing access nobody gets in, and nobody the host isn't
	// shown to.
	eve := h.user("eve", auth.RoleDeveloper)
	if msg := h.webRefused(eve, "deploy"); !strings.Contains(msg, "you can no longer reach that host") {
		t.Errorf("a host eve can't see: %q", msg)
	}
	h.publish(`{"standing_access": false}`)
	if msg := h.webRefused(h.ivy, "deploy"); !strings.Contains(msg, "allows no standing access") {
		t.Errorf("no standing access: %q", msg)
	}
}

// TestWebTerminalOnlyOnTheHost checks that a web terminal for a host goes
// nowhere else when the host is gone, as the same address over SSH may.
func TestWebTerminalOnlyOnTheHost(t *testing.T) {
	t.Parallel()
	h := newHostEnv(t)
	h.setConnect("create", "start")
	if _, err := h.st.DB().Exec(`UPDATE hosts SET state = 'deregistered', deregistered_at = ? WHERE id = ?`, h.clock.Now(), h.host.ID); err != nil {
		t.Fatal(err)
	}
	if msg := h.webRefused(h.ivy, "deploy"); !strings.Contains(msg, "you can no longer reach that host") {
		t.Errorf("a host that is gone: %q", msg)
	}

	host := Target{Agent: pki.Identity{Kind: pki.KindHost, ID: "h1"}, Login: "deploy"}
	flow := func(context.Context, *Term) (Target, error) { return host, nil }
	refusal := &Refusal{Code: CodeNotAllowed, Message: "no"}
	broken := errors.New("broken")
	for name, tc := range map[string]struct {
		r    Route
		err  error
		want string
	}{
		"the host":             {Route{Target: host}, nil, ""},
		"its refusal":          {Route{Target: host}, refusal, "no"},
		"a failure":            {Route{}, broken, "broken"},
		"another host":         {Route{Target: Target{Agent: pki.Identity{Kind: pki.KindHost, ID: "h2"}}}, nil, "you can no longer reach that host"},
		"a server with its id": {Route{Target: Target{Agent: pki.Identity{Kind: pki.KindVM, ID: "h1"}}}, nil, "you can no longer reach that host"},
		"a connect flow":       {Route{Target: host, Connect: flow}, nil, "you can no longer reach that host"},
		"another refusal":      {Route{}, refusal, "you can no longer reach that host"},
	} {
		got := ""
		r, err := onlyHost("h1", tc.r, tc.err)
		if ref, ok := errors.AsType[*Refusal](err); ok {
			got = ref.Message
		} else if err != nil {
			got = err.Error()
		}
		if got != tc.want || got == "you can no longer reach that host" && r.Target != (Target{}) {
			t.Errorf("%s: %q, %+v; want %q", name, got, r, tc.want)
		}
	}
}

// TestWebTerminalOwnHostAccount checks that several tabs opened at once
// have one account, made by one request to the agent at a time, that
// nobody gets into an account made for someone else, and that losing sudo
// closes them and says why.
func TestWebTerminalOwnHostAccount(t *testing.T) {
	t.Parallel()
	h := newAccountEnv(t, true)
	var now, most atomic.Int32
	h.agent.hold(func(context.Context, string) error {
		for n := now.Add(1); ; {
			m := most.Load()
			if n <= m || most.CompareAndSwap(m, n) {
				break
			}
		}
		defer now.Add(-1)
		time.Sleep(time.Millisecond)
		return nil
	})
	var tabs []*webOutput
	var all []*WebSession
	for range 3 {
		w, out := h.openHostWeb(h.ivy, "ivy")
		all, tabs = append(all, w), append(tabs, out)
	}
	for i, w := range all {
		if _, err := w.Write([]byte("hello")); err != nil {
			t.Fatal(err)
		}
		tabs[i].waitFor(t, "hello")
	}
	if most.Load() != 1 {
		t.Errorf("the agent had %d requests at once", most.Load())
	}
	for _, r := range h.agent.asked() {
		if r != "make ivy on "+h.host.ID+" with sudo" {
			t.Errorf("asked the agent to %q", r)
		}
	}
	h.agent.hold(nil)
	var accounts int
	if err := h.st.DB().QueryRow(`SELECT COUNT(*) FROM host_accounts WHERE host_id = ?`, h.host.ID).Scan(&accounts); err != nil || accounts != 1 {
		t.Errorf("%d accounts, %v", accounts, err)
	}
	d := h.webAudits()
	if got := d[len(d)-1]; got["own_account"] != true || got["sudo"] != true {
		t.Errorf("audited %v", got)
	}

	if msg := h.webRefused(h.admin, "ivy"); !strings.Contains(msg, `you don't have the login "ivy" on host "db-1"`) {
		t.Errorf("an admin as ivy: %q", msg)
	}
	h.allow(ownLogins(false, permissions.Self))
	for _, out := range tabs {
		if msg := out.waitEnd(t); !strings.Contains(msg, `you no longer have sudo on host "db-1", so this connection closed`) {
			t.Errorf("losing sudo: %q", msg)
		}
	}
}

// TestWebTerminalHostGrants checks that a web terminal is warned of and
// ends with the grant that let it in, or goes on where the profile says
// so, and ends when the grant is revoked.
func TestWebTerminalHostGrants(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		expiry string
		warned string
		after  func(h *hostEnv, w *WebSession, out *webOutput)
	}{
		"ends": {"end", "ends in 1m, and this connection closes then", func(h *hostEnv, _ *WebSession, out *webOutput) {
			h.clock.Advance(time.Minute)
			if msg := out.waitEnd(h.t); !strings.Contains(msg, `your grant for "deploy" on host "db-1" ended, so this connection closed`) {
				h.t.Errorf("ended with %q", msg)
			}
		}},
		"continues": {"continue", "ends in 1m", func(h *hostEnv, w *WebSession, out *webOutput) {
			h.clock.Advance(time.Minute)
			out.waitFor(h.t, "what is open goes on")
			if _, err := w.Write([]byte("still here")); err != nil {
				h.t.Error(err)
			}
			out.waitFor(h.t, "still here")
			if msg := h.webRefused(h.ivy, "deploy"); !strings.Contains(msg, "allows no standing access") {
				h.t.Errorf("a new one: %q", msg)
			}
		}},
		"revoked": {"continue", "ends in 1m", func(h *hostEnv, _ *WebSession, out *webOutput) {
			if _, err := h.svc.RevokeGrant(h.ctx, hosts.Caller{UserID: h.ivy.ID}, "g1"); err != nil {
				h.t.Fatal(err)
			}
			if msg := out.waitEnd(h.t); !strings.Contains(msg, `you no longer have the login "deploy" on host "db-1", so this connection closed`) {
				h.t.Errorf("revoked with %q", msg)
			}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newHostEnv(t)
			h.publish(`{"standing_access": false, "grant_expiry": "` + tc.expiry + `"}`)
			h.grant("g1", "deploy", false, time.Hour)
			w, out := h.webShell(h.ivy, "deploy")
			d := h.webAudits()
			if got := d[len(d)-1]; got["grant_id"] != "g1" || got["via"] != "web" {
				t.Errorf("audited %v", got)
			}
			h.clock.Advance(59 * time.Minute)
			out.waitFor(t, tc.warned)
			tc.after(h, w, out)
		})
	}
}

// TestWebTerminalBreakGlass checks that a login by break-glass is recorded
// in full in a web terminal too.
func TestWebTerminalBreakGlass(t *testing.T) {
	t.Parallel()
	h := newHostEnv(t)
	h.publish(`{"breakglass": true, "recording": "off"}`)
	p := prodLogins("deploy")
	p.BreakGlass = true
	p.RequestAccess = []permissions.HostLogin{{Labels: permissions.Labels{"env": "prod"}, Logins: []string{"root"}}}
	h.allow(p)
	h.webShell(h.ivy, "deploy")
	h.noted("off")
	if _, err := h.svc.BreakGlass(h.ctx, hosts.Caller{UserID: h.ivy.ID}, hosts.NewRequest{Host: "db-1", Login: "root", Duration: time.Hour,
		Reason: "the disk is full"}, ""); err != nil {
		t.Fatal(err)
	}
	h.webShell(h.ivy, "root")
	h.noted("off", PolicyEverything)
}

// TestWebTerminalHostLimits checks that a web terminal on a host counts
// toward the user's sessions and isn't opened with a host key that isn't
// the pinned one.
func TestWebTerminalHostLimits(t *testing.T) {
	t.Parallel()
	h := newHostEnv(t)
	h.gw.o.Policy = func(context.Context, Target) (SessionPolicy, error) { return SessionPolicy{MaxPerUser: 1}, nil }
	h.webShell(h.ivy, "deploy")
	_, err := h.gw.OpenWeb(h.ctx, WebRequest{User: h.ivy, HostID: h.host.ID, Login: "deploy"})
	if r, ok := errors.AsType[*Refusal](err); !ok || !strings.Contains(r.Message, "you have 1 sessions open") {
		t.Errorf("a second session: %v", err)
	}

	if _, err := h.st.DB().Exec(`UPDATE host_keys SET state = 'revoked' WHERE target_id = ?`, h.host.ID); err != nil {
		t.Fatal(err)
	}
	if msg := h.webRefused(h.ivy, "deploy"); !strings.Contains(msg, "host key") {
		t.Errorf("a key that isn't pinned: %q", msg)
	}
}

// TestMemPipeCloseWrite checks that what was written before one end ended
// its side is read, and that the other can still write.
func TestMemPipeCloseWrite(t *testing.T) {
	t.Parallel()
	a, b := memPipe()
	_, _ = a.Write([]byte("why"))
	if err := a.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Write([]byte("more")); !errors.Is(err, net.ErrClosed) {
		t.Errorf("a write after it = %v", err)
	}
	if _, err := b.Write([]byte("ok")); err != nil {
		t.Errorf("the other end's write = %v", err)
	}
	if got, err := io.ReadAll(b); string(got) != "why" || err != nil {
		t.Errorf("read %q, %v", got, err)
	}
	p := make([]byte, 2)
	if n, err := a.Read(p); string(p[:n]) != "ok" || err != nil {
		t.Errorf("read %q, %v", p[:n], err)
	}
	_ = b.Close()
}

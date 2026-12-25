package ui

import (
	"context"
	"net/http"
	"net/url"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmsapi"
)

// The web terminal's page (PRD §7.14, §12, the key bar in
// docs/internals/ui-layout.md): xterm.js, loaded only there, over the
// WebSocket internal/terminal serves at /api/vms/{id}/terminal, filling
// the screen on phones with the two-row key bar. Its script and styles
// (static/terminal/) are left out of the main bundles and their budget
// (PRD §11), as xterm.js is. Only the caller's own servers that aren't
// terminating or terminated offer it, admins included, as the gateway
// reaches only those.

// TerminalContentSecurityPolicy is the terminal page's policy: the UI's
// own, plus the inline styles xterm.js adds, as <style> elements for its
// theme and its rows' sizes (PRD §11). Scripts stay the server's only,
// with no eval, and connections (the WebSocket) go only to the server.
const TerminalContentSecurityPolicy = "default-src 'self'; " +
	"script-src 'self'; " +
	"style-src 'self' 'unsafe-inline'; " +
	"img-src 'self' data:; " +
	"font-src 'self'; " +
	"connect-src 'self'; " +
	"object-src 'none'; " +
	"base-uri 'none'; " +
	"form-action 'self'; " +
	"frame-ancestors 'none'"

// terminalView is the terminal page.
type terminalView struct {
	Name, ServerHref string
	// SocketPath is the WebSocket's path, which the page opens on its own
	// origin.
	SocketPath string
	// Forbidden is set for a server the caller sees and doesn't own.
	Forbidden bool
	// Host is set for a shell on the server itself rather than its
	// devcontainer (§7.20.3), which the WebSocket asks for.
	Host bool
}

// terminalHref is the terminal page of the server v for the principal,
// or "" when it doesn't offer one: only the caller's own servers that
// aren't terminating or terminated do.
func (u *UI) terminalHref(ctx context.Context, p *auth.Principal, v vms.VM) (string, error) {
	if !u.terminal || p == nil || v.State == vms.StateTerminating || v.State == vms.StateTerminated {
		return "", nil
	}
	// Its owner, and a user it is shared with to connect to (§7.17.1).
	if ok, err := vmsapi.CanConnect(ctx, p, v); err != nil || !ok {
		return "", err
	}
	return serversPage + "/" + url.PathEscape(v.ID) + "/terminal", nil
}

// hostShellHref is the terminal page for a shell on the server v
// itself rather than in its devcontainer (§7.20.3), or "" when it
// doesn't offer one: for its owner when they may open a terminal
// (terminal, terminalHref's), the server was made with a repository on
// a template with devcontainers, and they are an admin or their
// permission sets have host_shell. The gateway checks again.
func (u *UI) hostShellHref(ctx context.Context, p *auth.Principal, v vms.VM, terminal string) string {
	if terminal == "" || v.Repo == "" || v.OwnerID != p.User.ID || u.templates == nil {
		return ""
	}
	ver, err := u.templates.Version(ctx, v.TemplateID, v.TemplateVersion)
	if err != nil || !ver.Settings.Devcontainers {
		return ""
	}
	if p.User.Role != auth.RoleAdmin {
		if u.perms == nil {
			return ""
		}
		if perms, err := u.perms(ctx, p.User.ID); err != nil || !perms.HostShell {
			return ""
		}
	}
	return terminal + "?" + url.Values{"host": {"true"}}.Encode()
}

func (u *UI) terminalPage(w http.ResponseWriter, r *http.Request) {
	p := auth.FromContext(r.Context())
	v, _, err := vmsapi.Allowed(r.Context(), u.vms, p, chi.URLParam(r, "id"), "")
	can := false
	if err == nil {
		can, err = vmsapi.CanConnect(r.Context(), p, v)
	}
	if err != nil {
		u.serversFailed(w, r, err)
		return
	}
	d := &terminalView{Name: v.Name, ServerHref: serversPage + "/" + url.PathEscape(v.ID),
		SocketPath: "/api/vms/" + url.PathEscape(v.ID) + "/terminal", Host: r.URL.Query().Get("host") == "true"}
	status := http.StatusOK
	if !can {
		d.Forbidden, status = true, http.StatusForbidden
	}
	w.Header().Set("Content-Security-Policy", TerminalContentSecurityPolicy)
	title := v.Name + " terminal"
	if d.Host {
		title = v.Name + " host shell"
	}
	u.renderStatus(w, r, status, "terminal", pageData{Title: title, Nav: nav("Servers"), Page: d})
}

package auth

import (
	"log/slog"
	"net/http"

	"github.com/josegonzalez/tidepool/internal/server"
)

// Rule is what a route needs (PRD §7.26.4). Every route of the main
// router has one, keyed "METHOD /pattern" by its chi pattern; a route
// without a rule is refused for everyone, so a feature that forgets its
// rule fails closed.
type Rule struct {
	// Public routes need no principal, and nothing else is checked.
	Public bool
	// Admin routes are for admins only; an API token also needs the
	// admin scope.
	Admin bool
	// Session routes need a browser sign-in (a session or the proxy):
	// API tokens get 403 session_required.
	Session bool
	// Scope is the least API token scope the route takes. Empty means
	// read for GET and HEAD and admin for anything else.
	Scope string
	// Permission is a flag of internal/permissions that a developer's
	// permission sets must hold; admins have every permission.
	Permission string
	// MustChangeOK routes stay open to a session whose temporary
	// password must be changed first.
	MustChangeOK bool
	// ProxyLink routes (the invite pages) are public routes whose
	// handler reads, with ProxyIdentity, a trusted proxy user name that
	// signs into no account. Public routes never create the proxy
	// account or refuse the name, so an invite can link it to a
	// built-in account or create the proxy account when accepted.
	ProxyLink bool
	// JoinToken routes are the agent listener's routes an agent calls
	// before it has a certificate: the handler checks a join token, and
	// nothing else is checked here.
	JoinToken bool
	// Agent routes are the agent listener's routes for enrolled agents:
	// the request must carry a client certificate the listener verified
	// against the TLS CA, which AgentGate's authenticator then checks.
	Agent bool
}

// agentRule reports whether the rule is for the agent listener.
func (r Rule) agentRule() bool { return r.JoinToken || r.Agent }

// scope is the least token scope the rule takes for method.
func (r Rule) scope(method string) string {
	switch {
	case r.Admin:
		return ScopeAdmin
	case r.Scope != "":
		return r.Scope
	case safeMethod(method):
		return ScopeRead
	}
	return ScopeAdmin
}

var (
	rulePublic  = Rule{Public: true}
	ruleRead    = Rule{}
	ruleBrowser = Rule{Session: true}
	ruleAdmin   = Rule{Admin: true}
	// ruleAdminBrowser is user management and creating tokens for others:
	// a person at a browser, as in Logpond.
	ruleAdminBrowser = Rule{Admin: true, Session: true}
	// ruleInvite is the invite pages: open, and a proxy name without an
	// account is kept for accepting the invite.
	ruleInvite = Rule{Public: true, ProxyLink: true}
)

// DefaultRules are the rules of Tidepool's routes. Options.Rules adds
// to them.
var DefaultRules = map[string]Rule{
	// Open: the health check, static files, and signing in and out and
	// accepting invites.
	"GET /healthz":             rulePublic,
	"GET /static/*":            rulePublic,
	"POST /api/session":        rulePublic,
	"DELETE /api/session":      rulePublic,
	"POST /api/invites/accept": ruleInvite,
	"GET " + LoginPage:         rulePublic,
	"POST " + LoginPage:        rulePublic,
	"POST /logout":             rulePublic,
	"GET /invite":              ruleInvite,
	"POST /invite":             ruleInvite,
	"GET " + PasswordPage:      {MustChangeOK: true},
	"POST " + PasswordPage:     {Session: true, MustChangeOK: true},
	"GET /":                    ruleRead,
	"GET /ui/activity":         ruleRead,
	"GET /ui/activity/stream":  ruleRead,
	"GET /api/events":          ruleRead,
	"GET /api/me":              {MustChangeOK: true},
	"PATCH /api/me":            ruleBrowser,
	"POST /api/me/password":    {Session: true, MustChangeOK: true},
	"GET /api/me/keys":         ruleRead,
	"POST /api/me/keys":        ruleBrowser,
	"DELETE /api/me/keys/{id}": ruleBrowser,
	"GET /api/me/access":       ruleRead,
	// Secret refs (§7.19.2, #68): where a user's secrets are, never a
	// value; written from a browser, as home files are.
	"GET /api/secret-stores":            ruleRead,
	"GET /api/me/secret-refs":           ruleRead,
	"POST /api/me/secret-refs":          ruleBrowser,
	"PUT /api/me/secret-refs/{id}":      ruleBrowser,
	"DELETE /api/me/secret-refs/{id}":   ruleBrowser,
	"GET /account/secrets":              ruleBrowser,
	"POST /account/secrets":             ruleBrowser,
	"POST /account/secrets/{id}":        ruleBrowser,
	"POST /account/secrets/{id}/delete": ruleBrowser,
	"GET /account/dotfiles":             ruleBrowser,
	"POST /account/dotfiles":            ruleBrowser,
	// Home files and archives (§7.9.2.1, #59): written from a browser,
	// as the account's other settings are.
	// Dotfiles settings (§7.20.1, #69): what they name runs as the user
	// on their servers, so only a browser session changes them.
	"GET /api/me/dotfiles":                    ruleRead,
	"PUT /api/me/dotfiles":                    ruleBrowser,
	"GET /api/me/home-files":                  ruleRead,
	"GET /api/me/home-files/{id}":             ruleRead,
	"POST /api/me/home-files":                 ruleBrowser,
	"PATCH /api/me/home-files/{id}":           ruleBrowser,
	"DELETE /api/me/home-files/{id}":          ruleBrowser,
	"GET /api/me/home-archives":               ruleRead,
	"POST /api/me/home-archives":              ruleBrowser,
	"DELETE /api/me/home-archives/{id}":       ruleBrowser,
	"GET /account/home":                       ruleRead,
	"POST /account/home/files":                ruleBrowser,
	"POST /account/home/files/{id}":           ruleBrowser,
	"POST /account/home/files/{id}/delete":    ruleBrowser,
	"POST /account/home/archives":             ruleBrowser,
	"POST /account/home/archives/{id}/delete": ruleBrowser,
	"GET /api/me/tokens":                      ruleRead,
	"POST /api/me/tokens":                     ruleBrowser,
	"DELETE /api/me/tokens/{id}": {
		// Revoking only takes access away, so any token of the user may
		// do it, such as a CLI signing out.
		Scope: ScopeRead,
	},

	"GET /api/users":                                         ruleAdmin,
	"GET /api/users/{id}":                                    ruleAdmin,
	"GET /api/users/{id}/keys":                               ruleAdmin,
	"GET /api/users/{id}/home-credentials":                   ruleAdmin,
	"PUT /api/users/{id}/home-credentials/{name}":            ruleAdmin,
	"DELETE /api/users/{id}/home-credentials/{name}":         ruleAdmin,
	"PUT /api/users/{id}/offboarding":                        ruleAdmin,
	"PUT /api/users/{id}/offboarding/hold":                   ruleAdmin,
	"DELETE /api/users/{id}/offboarding/hold":                ruleAdmin,
	"POST /api/users/{id}/volumes/transfer":                  ruleAdmin,
	"GET /api/invites":                                       ruleAdmin,
	"POST /api/users":                                        ruleAdminBrowser,
	"PATCH /api/users/{id}":                                  ruleAdminBrowser,
	"POST /api/users/{id}/disable":                           ruleAdminBrowser,
	"POST /api/users/{id}/enable":                            ruleAdminBrowser,
	"POST /api/invites":                                      ruleAdminBrowser,
	"DELETE /api/invites/{id}":                               ruleAdminBrowser,
	"GET /api/users/{id}/access":                             ruleAdmin,
	"GET /api/users/{id}/tokens":                             ruleAdmin,
	"POST /api/users/{id}/tokens":                            ruleAdminBrowser,
	"DELETE /api/users/{id}/tokens/{token_id}":               ruleAdmin,
	"PUT /api/users/{id}/permission-sets/{set_id}":           ruleAdmin,
	"DELETE /api/users/{id}/permission-sets/{set_id}":        ruleAdmin,
	"GET /api/admin/keys":                                    ruleAdmin,
	"POST /api/admin/keys/{name}/rotate":                     ruleAdmin,
	"POST /api/admin/keys/{name}/activate":                   ruleAdmin,
	"POST /api/admin/keys/{name}/retire":                     ruleAdmin,
	"DELETE /api/admin/keys/{name}/next":                     ruleAdmin,
	"GET /api/admin/groups":                                  ruleAdmin,
	"POST /api/admin/groups":                                 ruleAdmin,
	"GET /api/admin/groups/{id}":                             ruleAdmin,
	"PATCH /api/admin/groups/{id}":                           ruleAdmin,
	"DELETE /api/admin/groups/{id}":                          ruleAdmin,
	"PUT /api/admin/groups/{id}/members/{user_id}":           ruleAdmin,
	"DELETE /api/admin/groups/{id}/members/{user_id}":        ruleAdmin,
	"PUT /api/admin/groups/{id}/permission-sets/{set_id}":    ruleAdmin,
	"DELETE /api/admin/groups/{id}/permission-sets/{set_id}": ruleAdmin,
	"GET /api/admin/permission-sets":                         ruleAdmin,
	"POST /api/admin/permission-sets":                        ruleAdmin,
	"GET /api/admin/permission-sets/{id}":                    ruleAdmin,
	"PATCH /api/admin/permission-sets/{id}":                  ruleAdmin,
	"DELETE /api/admin/permission-sets/{id}":                 ruleAdmin,
	"GET /api/admin/audit":                                   ruleAdmin,
	"GET /api/admin/audit/export":                            ruleAdmin,
	"POST /api/admin/audit/purge":                            ruleAdmin,

	// The account pages (#27): reading them is like reading the API's,
	// and changing anything takes a browser session, as the API does.
	"GET /account":                     ruleRead,
	"POST /account":                    ruleBrowser,
	"GET /account/keys":                ruleRead,
	"POST /account/keys":               ruleBrowser,
	"POST /account/keys/{id}/delete":   ruleBrowser,
	"GET /account/tokens":              ruleRead,
	"POST /account/tokens":             ruleBrowser,
	"POST /account/tokens/{id}/revoke": ruleBrowser,

	// Host profiles (§7.35.2), which admins manage.
	"GET /api/admin/host-profiles":                         ruleAdmin,
	"POST /api/admin/host-profiles":                        ruleAdmin,
	"GET /api/admin/host-profiles/{id}":                    ruleAdmin,
	"PATCH /api/admin/host-profiles/{id}":                  ruleAdmin,
	"DELETE /api/admin/host-profiles/{id}":                 ruleAdmin,
	"GET /api/admin/host-profiles/{id}/versions":           ruleAdmin,
	"POST /api/admin/host-profiles/{id}/versions":          ruleAdmin,
	"GET /api/admin/host-profiles/{id}/versions/{version}": ruleAdmin,

	// Registered hosts (§7.35). Enrollers, usually developers, act with
	// vm_control tokens; the service checks what each caller may do.
	"GET /api/hosts":                                        ruleRead,
	"POST /api/hosts":                                       ruleAdmin,
	"GET /api/hosts/{id}":                                   ruleRead,
	"PATCH /api/hosts/{id}/labels":                          {Scope: ScopeVMControl},
	"POST /api/hosts/{id}/deregister":                       {Scope: ScopeVMControl},
	"PATCH /api/admin/hosts/{id}":                           ruleAdmin,
	"POST /api/admin/hosts/{id}/confirm-gateway-only":       ruleAdmin,
	"POST /api/hosts/{id}/direct-certificates":              {Scope: ScopeVMControl},
	"GET /api/hosts/{id}/host-keys":                         ruleRead,
	"POST /api/hosts/{id}/host-keys":                        ruleAdmin,
	"POST /api/admin/hosts/{id}/host-keys/{key_id}/accept":  ruleAdmin,
	"POST /api/admin/hosts/{id}/host-keys/{key_id}/dismiss": ruleAdmin,
	"POST /api/host-join-tokens":                            {Scope: ScopeVMControl},
	"DELETE /api/host-join-tokens/{id}":                     {Scope: ScopeVMControl},
	"GET /api/admin/host-join-tokens":                       ruleAdmin,
	"GET /api/host-profiles":                                ruleRead,
	"GET /api/access-requests":                              ruleRead,
	"POST /api/access-requests":                             {Scope: ScopeVMControl},
	"GET /api/access-requests/{id}":                         ruleRead,
	"POST /api/access-requests/{id}/approve":                {Scope: ScopeVMControl},
	"POST /api/access-requests/{id}/deny":                   {Scope: ScopeVMControl},
	"POST /api/access-requests/{id}/cancel":                 {Scope: ScopeVMControl},
	"GET /api/access-grants":                                ruleRead,
	"DELETE /api/access-grants/{id}":                        {Scope: ScopeVMControl},
	"GET /api/breakglass":                                   ruleRead,
	"POST /api/breakglass":                                  {Scope: ScopeVMControl},
	"POST /api/breakglass/check":                            {Scope: ScopeVMControl},
	"GET /api/admin/breakglass-reviews":                     ruleAdmin,
	"GET /api/admin/breakglass-reviews/{id}":                ruleAdmin,
	"GET /api/admin/breakglass-reviews/{id}/sessions":       ruleAdmin,
	"POST /api/admin/breakglass-reviews/{id}":               ruleAdmin,

	// Templates (PRD §7.2, §7.28): developers read the ones their
	// permission sets allow; admins manage them, in the API and the
	// editor pages.
	"GET /api/templates":                               ruleRead,
	"GET /api/templates/{id}":                          ruleRead,
	"GET /api/admin/templates":                         ruleAdmin,
	"POST /api/admin/templates":                        ruleAdmin,
	"GET /api/admin/templates/{id}":                    ruleAdmin,
	"PATCH /api/admin/templates/{id}":                  ruleAdmin,
	"DELETE /api/admin/templates/{id}":                 ruleAdmin,
	"GET /api/admin/templates/{id}/versions":           ruleAdmin,
	"GET /api/admin/templates/{id}/home-files":         ruleAdmin,
	"PUT /api/admin/templates/{id}/home-files":         ruleAdmin,
	"POST /api/admin/templates/{id}/versions":          ruleAdmin,
	"GET /api/admin/templates/{id}/versions/{version}": ruleAdmin,
	"GET /admin/templates":                             ruleAdmin,
	"GET /admin/templates/new":                         ruleAdmin,
	"POST /admin/templates":                            ruleAdminBrowser,
	"GET /admin/templates/{id}":                        ruleAdmin,
	"POST /admin/templates/{id}":                       ruleAdminBrowser,
	"POST /admin/templates/{id}/delete":                ruleAdminBrowser,
	"GET /admin/templates/{id}/home-files":             ruleAdmin,
	"POST /admin/templates/{id}/home-files":            ruleAdminBrowser,

	// Non-interactive jobs (§7.31, §13.9): starting and canceling one
	// change servers.
	"GET /api/jobs":                {},
	"POST /api/jobs":               {Scope: ScopeVMControl},
	"GET /api/jobs/{id}":           {},
	"POST /api/jobs/{id}/cancel":   {Scope: ScopeVMControl},
	"GET /api/jobs/{id}/output":    {},
	"GET /api/jobs/{id}/artifacts": {},

	// Servers (PRD §7.1, §13.2): reading takes any token, and the
	// actions vm_control; the handlers check whose servers they are.
	"GET /api/vms":               {},
	"POST /api/vms":              {Scope: ScopeVMControl},
	"GET /api/vms/{id}":          {},
	"DELETE /api/vms/{id}":       {Scope: ScopeVMControl},
	"POST /api/vms/{id}/start":   {Scope: ScopeVMControl},
	"POST /api/vms/{id}/stop":    {Scope: ScopeVMControl},
	"PUT /api/vms/{id}/pause":    {Scope: ScopeVMControl},
	"DELETE /api/vms/{id}/pause": {Scope: ScopeVMControl},
	"POST /api/vms/{id}/extend":  {Scope: ScopeVMControl},
	// Sharing (§7.17.1): the handlers check who may share the server.
	"GET /api/vms/{id}/grants":                     {},
	"PUT /api/vms/{id}/grants/{kind}/{subject}":    {Scope: ScopeVMControl},
	"DELETE /api/vms/{id}/grants/{kind}/{subject}": {Scope: ScopeVMControl},
	// Re-applying home files (§7.9.2.1, #59): the handler checks the
	// caller owns the server.
	"POST /api/vms/{id}/home/apply": {Scope: ScopeVMControl},
	// Running the owner's dotfiles again (§7.20.1, #69): the handler
	// checks the caller owns the server.
	"POST /api/vms/{id}/dotfiles/run": {Scope: ScopeVMControl},
	// Refreshing the server's secrets (§7.19.2, #241): the handler
	// checks the caller owns the server.
	"POST /api/vms/{id}/secrets/refresh": {Scope: ScopeVMControl},
	// Previews (PRD §7.18, §13.5): the handlers check whose servers
	// they are. Opening a private preview needs a browser's sign-in,
	// which its host's cookie is made from.
	"GET /api/vms/{id}/previews":  {},
	"POST /api/vms/{id}/previews": {Scope: ScopeVMControl},
	"PATCH /api/previews/{id}":    {Scope: ScopeVMControl},
	"DELETE /api/previews/{id}":   {Scope: ScopeVMControl},
	"GET /previews/authorize":     ruleBrowser,
	"GET /api/vms/{id}/events":    {},
	"GET /api/vms/{id}/stream":    {},

	// Volumes (PRD §7.9, §13.3): reading takes any token, and changes
	// vm_control; the handlers check whose volumes they are.
	"GET /api/volumes":              {},
	"GET /api/volumes/{id}":         {},
	"PATCH /api/volumes/{id}":       {Scope: ScopeVMControl},
	"POST /api/volumes/{id}/attach": {Scope: ScopeVMControl},
	"POST /api/volumes/{id}/detach": {Scope: ScopeVMControl},
	// Snapshots and volume deletion (§7.29), alike.
	"DELETE /api/volumes/{id}":         {Scope: ScopeVMControl},
	"GET /api/volumes/{id}/snapshots":  {},
	"POST /api/volumes/{id}/snapshots": {Scope: ScopeVMControl},
	"GET /api/snapshots":               {},
	"GET /api/snapshots/{id}":          {},
	"DELETE /api/snapshots/{id}":       {Scope: ScopeVMControl},
	"POST /api/snapshots/{id}/restore": {Scope: ScopeVMControl},
	// Sync home snapshots (§7.29): a user's own, and an admin's of
	// anyone's; restoring the home from one is like restoring a volume.
	"POST /api/snapshots/{id}/restore-home": {Scope: ScopeVMControl},
	"POST /api/me/home/snapshots":           {Scope: ScopeVMControl},
	"POST /api/users/{id}/home/snapshots":   ruleAdmin,
	// Host keys (§7.11.7): the owner and admins read them; only admins
	// decide on one.
	"GET /api/vms/{id}/host-keys":                         {},
	"POST /api/admin/vms/{id}/host-keys/{key_id}/accept":  ruleAdmin,
	"POST /api/admin/vms/{id}/host-keys/{key_id}/dismiss": ruleAdmin,
	// Where the SSH gateway listens (§7.11.2), for tidepool ssh-config:
	// any signed-in caller.
	"GET /api/gateway": {},
	// The web terminal (§7.14, §13.6) is for a person at a browser: a
	// token's WebSocket would come with no origin to check.
	"GET /api/vms/{id}/terminal":   ruleBrowser,
	"GET /api/hosts/{id}/terminal": ruleBrowser,
	// The servers pages (#135): reading them is like reading the API's,
	// and acting takes a browser session, as the account pages do; the
	// handlers check whose servers they are with the API's rules.
	"GET /vms":                          ruleRead,
	"GET /vms/new":                      ruleRead,
	"GET /volumes":                      ruleRead,
	"POST /volumes/{id}/snapshot":       ruleBrowser,
	"POST /volumes/{id}/delete":         ruleBrowser,
	"POST /snapshots/{id}/delete":       ruleBrowser,
	"POST /snapshots/{id}/restore":      ruleBrowser,
	"POST /snapshots/{id}/restore-home": ruleBrowser,
	"POST /home/snapshot":               ruleBrowser,
	"POST /vms":                         ruleBrowser,
	"GET /vms/{id}":                     ruleRead,
	"GET /vms/{id}/terminal":            ruleBrowser,
	// The registered hosts' pages (§14.7). The handlers and the service
	// check what the user may do there.
	"GET /hosts":                               ruleRead,
	"GET /hosts/enroll":                        ruleRead,
	"POST /hosts/enroll":                       ruleBrowser,
	"GET /admin/host-profiles":                 ruleAdmin,
	"GET /admin/host-profiles/new":             ruleAdmin,
	"POST /admin/host-profiles":                ruleAdminBrowser,
	"GET /admin/host-profiles/{id}":            ruleAdmin,
	"POST /admin/host-profiles/{id}":           ruleAdminBrowser,
	"POST /admin/host-profiles/{id}/delete":    ruleAdminBrowser,
	"GET /hosts/register":                      ruleAdmin,
	"POST /hosts/register":                     ruleAdminBrowser,
	"GET /hosts/{id}":                          ruleRead,
	"GET /hosts/{id}/edit":                     ruleRead,
	"GET /hosts/{id}/deregister":               ruleRead,
	"POST /hosts/{id}/deregister":              ruleBrowser,
	"POST /hosts/{id}/labels":                  ruleBrowser,
	"POST /hosts/{id}/settings":                ruleAdminBrowser,
	"POST /hosts/{id}/confirm-gateway-only":    ruleAdminBrowser,
	"POST /hosts/{id}/host-keys/{key}/accept":  ruleAdminBrowser,
	"POST /hosts/{id}/host-keys/{key}/dismiss": ruleAdminBrowser,
	"GET /hosts/{id}/terminal":                 ruleBrowser,
	// The access pages (§14.8): requests, grants and break-glass, which the
	// service checks, and break-glass reviews, for admins.
	"GET /access":                        ruleRead,
	"GET /access/request":                ruleRead,
	"POST /access/request":               ruleBrowser,
	"GET /access/break-glass":            ruleRead,
	"POST /access/break-glass":           ruleBrowser,
	"GET /access/requests/{id}":          ruleRead,
	"POST /access/requests/{id}/approve": ruleBrowser,
	"POST /access/requests/{id}/deny":    ruleBrowser,
	"POST /access/requests/{id}/cancel":  ruleBrowser,
	"POST /access/grants/{id}/end":       ruleBrowser,
	"GET /access/reviews/{id}":           ruleAdmin,
	"POST /access/reviews/{id}":          ruleAdminBrowser,
	"POST /vms/{id}/start":               ruleBrowser,
	"POST /vms/{id}/stop":                ruleBrowser,
	"POST /vms/{id}/terminate":           ruleBrowser,
	"POST /vms/{id}/pause":               ruleBrowser,
	"POST /vms/{id}/resume":              ruleBrowser,
	"POST /vms/{id}/extend":              ruleBrowser,
	"POST /vms/{id}/home/apply":          ruleBrowser,
	"POST /vms/{id}/dotfiles/run":        ruleBrowser,
	"POST /vms/{id}/secrets/refresh":     ruleBrowser,
	"POST /vms/{id}/previews":            ruleBrowser,
	"POST /previews/{id}":                ruleBrowser,
	"POST /previews/{id}/remove":         ruleBrowser,
	"POST /vms/{id}/grants":              ruleBrowser,
	"POST /vms/{id}/grants/remove":       ruleBrowser,
	"GET /ui/vms/stream":                 ruleRead,
	// The jobs pages (§7.31), as the servers pages.
	"GET /jobs":              ruleRead,
	"GET /jobs/new":          ruleRead,
	"POST /jobs":             ruleBrowser,
	"GET /jobs/{id}":         ruleRead,
	"POST /jobs/{id}/cancel": ruleBrowser,

	// Sessions and recordings (PRD §7.15, §13.4): reading takes any
	// token; the handlers check whose sessions they are with the
	// servers' rules. The session player page reads the same way.
	"GET /api/sessions":              {},
	"GET /api/sessions/{id}":         {},
	"GET /api/sessions/{id}/matches": {},
	"GET /api/recordings/{id}.cast":  {},
	// Export bundles (§7.30.3): the handler checks who may export.
	"GET /api/recordings/{id}/export": {},
	"GET /api/recordings/export-key":  {},
	"GET /sessions":                   ruleRead,
	"GET /sessions/{id}":              ruleRead,
	// Fetching an archived recording back (§7.16) is part of reading
	// it: a POST that a read token may make, one of the exceptions to
	// write methods needing a wider scope (§7.26.3). The page's button
	// takes a browser session.
	"POST /api/recordings/{id}/rehydrate": {Scope: ScopeRead},
	"GET /api/recordings/{id}/rehydrate":  {},
	"GET /sessions/{id}/rehydrate":        ruleRead,
	"POST /sessions/{id}/rehydrate":       ruleBrowser,
	// Live view and joins (§7.17.2) are for a person at a browser, as
	// the web terminal is; answering a join request takes one too.
	"GET /api/sessions/{id}/live":      ruleBrowser,
	"GET /sessions/{id}/live":          ruleBrowser,
	"POST /sessions/{id}/joins/{join}": ruleBrowser,
	"POST /sessions/{id}/hold":         ruleAdminBrowser,
	"POST /sessions/holds":             ruleAdminBrowser,
	// Legal hold (§7.30.4) is for admins.
	"PUT /api/recordings/{id}/hold":    ruleAdmin,
	"DELETE /api/recordings/{id}/hold": ruleAdmin,
	"POST /api/recordings/holds":       ruleAdmin,

	// Quotas (PRD §7.21): any token reads its user's own; admins read
	// everyone's and set them, through the API with an admin-scope token
	// and from a browser session on the fleet page.
	"GET /api/me/quotas":                           ruleRead,
	"GET /api/admin/quotas":                        ruleAdmin,
	"GET /api/admin/pools":                         ruleAdmin,
	"GET /api/admin/pools/{template}/servers":      ruleAdmin,
	"PUT /api/admin/quotas/{kind}/{id}/{quota}":    ruleAdmin,
	"DELETE /api/admin/quotas/{kind}/{id}/{quota}": ruleAdmin,
	"GET /admin/fleet":                             ruleAdmin,
	"GET /admin/pools":                             ruleAdmin,
	"POST /admin/fleet/quotas":                     ruleAdminBrowser,
	"POST /admin/fleet/quotas/delete":              ruleAdminBrowser,

	// Providers (PRD §7.3, #31): admins manage them, with an admin-scope
	// token through the API, and from a browser session on the admin
	// pages.
	"GET /api/admin/secret-stores":                     ruleAdmin,
	"POST /api/admin/secret-stores":                    ruleAdmin,
	"GET /api/admin/secret-stores/{id}":                ruleAdmin,
	"PATCH /api/admin/secret-stores/{id}":              ruleAdmin,
	"DELETE /api/admin/secret-stores/{id}":             ruleAdmin,
	"GET /admin/secret-stores":                         ruleAdmin,
	"POST /admin/secret-stores":                        ruleAdminBrowser,
	"GET /admin/secret-stores/{id}":                    ruleAdmin,
	"POST /admin/secret-stores/{id}":                   ruleAdminBrowser,
	"POST /admin/secret-stores/{id}/delete":            ruleAdminBrowser,
	"POST /admin/secret-stores/{id}/credential":        ruleAdminBrowser,
	"POST /admin/secret-stores/{id}/credential/delete": ruleAdminBrowser,
	"GET /api/admin/providers":                         ruleAdmin,
	"POST /api/admin/providers":                        ruleAdmin,
	"GET /api/admin/providers/scripts":                 ruleAdmin,
	"GET /api/admin/providers/modules":                 ruleAdmin,
	"GET /api/admin/providers/{id}":                    ruleAdmin,
	"PATCH /api/admin/providers/{id}":                  ruleAdmin,
	"DELETE /api/admin/providers/{id}":                 ruleAdmin,
	"GET /admin/providers":                             ruleAdmin,
	"POST /admin/providers":                            ruleAdminBrowser,
	"GET /admin/providers/{id}":                        ruleAdmin,
	"POST /admin/providers/{id}":                       ruleAdminBrowser,
	"POST /admin/providers/{id}/delete":                ruleAdminBrowser,

	// Needs attention (PRD §7.1.4, §7.34.3, #33): admins resolve drift,
	// with an admin-scope token through the API, and from a browser
	// session on the admin page.
	"GET /api/admin/needs-attention":                                   ruleAdmin,
	"POST /api/admin/needs-attention/check":                            ruleAdmin,
	"POST /api/admin/needs-attention/{id}/adopt":                       ruleAdmin,
	"POST /api/admin/needs-attention/{id}/destroy":                     ruleAdmin,
	"POST /api/admin/needs-attention/{id}/remove":                      ruleAdmin,
	"POST /api/admin/needs-attention/{id}/relink":                      ruleAdmin,
	"POST /api/admin/needs-attention/jobs/{id}/retry":                  ruleAdmin,
	"GET /admin/needs-attention":                                       ruleAdmin,
	"POST /admin/needs-attention/check":                                ruleAdminBrowser,
	"POST /admin/needs-attention/{id}/adopt":                           ruleAdminBrowser,
	"POST /admin/needs-attention/{id}/destroy":                         ruleAdminBrowser,
	"POST /admin/needs-attention/{id}/remove":                          ruleAdminBrowser,
	"POST /admin/needs-attention/{id}/relink":                          ruleAdminBrowser,
	"POST /admin/needs-attention/jobs/{id}/retry":                      ruleAdminBrowser,
	"POST /admin/needs-attention/servers/{id}/start":                   ruleAdminBrowser,
	"POST /admin/needs-attention/servers/{id}/terminate":               ruleAdminBrowser,
	"POST /admin/needs-attention/host-keys/{vm}/{key}/accept":          ruleAdminBrowser,
	"POST /admin/needs-attention/host-keys/{vm}/{key}/dismiss":         ruleAdminBrowser,
	"POST /admin/needs-attention/hosts/{host}/host-keys/{key}/accept":  ruleAdminBrowser,
	"POST /admin/needs-attention/hosts/{host}/host-keys/{key}/dismiss": ruleAdminBrowser,
	"POST /admin/needs-attention/hosts/{host}/deregister":              ruleAdminBrowser,

	// The keys page (§8.7.4, #127).
	"GET /admin/keys":                  ruleAdmin,
	"POST /admin/keys/{name}/rotate":   ruleAdminBrowser,
	"POST /admin/keys/{name}/activate": ruleAdminBrowser,
	"POST /admin/keys/{name}/retire":   ruleAdminBrowser,
	"POST /admin/keys/{name}/cancel":   ruleAdminBrowser,

	// The admin pages (#28): admins only, and changing anything also
	// takes a browser session.
	"GET /admin":                                                              ruleAdmin,
	"GET /admin/users":                                                        ruleAdmin,
	"GET /admin/users/{id}":                                                   ruleAdmin,
	"POST /admin/users/{id}/role":                                             ruleAdminBrowser,
	"POST /admin/users/{id}/disable":                                          ruleAdminBrowser,
	"POST /admin/users/{id}/enable":                                           ruleAdminBrowser,
	"POST /admin/users/{id}/tokens":                                           ruleAdminBrowser,
	"POST /admin/users/{id}/tokens/{token_id}/revoke":                         ruleAdminBrowser,
	"POST /admin/users/{id}/permission-sets":                                  ruleAdminBrowser,
	"POST /admin/users/{id}/permission-sets/{set_id}/remove":                  ruleAdminBrowser,
	"GET /admin/invites":                                                      ruleAdmin,
	"POST /admin/invites":                                                     ruleAdminBrowser,
	"POST /admin/invites/{id}/revoke":                                         ruleAdminBrowser,
	"GET /admin/groups":                                                       ruleAdmin,
	"POST /admin/groups":                                                      ruleAdminBrowser,
	"GET /admin/groups/{id}":                                                  ruleAdmin,
	"POST /admin/groups/{id}":                                                 ruleAdminBrowser,
	"POST /admin/groups/{id}/delete":                                          ruleAdminBrowser,
	"POST /admin/groups/{id}/members":                                         ruleAdminBrowser,
	"POST /admin/groups/{id}/members/{user_id}/remove":                        ruleAdminBrowser,
	"POST /admin/groups/{id}/permission-sets":                                 ruleAdminBrowser,
	"POST /admin/groups/{id}/permission-sets/{set_id}/remove":                 ruleAdminBrowser,
	"GET /admin/permission-sets":                                              ruleAdmin,
	"POST /admin/permission-sets":                                             ruleAdminBrowser,
	"GET /admin/permission-sets/{id}":                                         ruleAdmin,
	"POST /admin/permission-sets/{id}":                                        ruleAdminBrowser,
	"POST /admin/permission-sets/{id}/delete":                                 ruleAdminBrowser,
	"POST /admin/permission-sets/{id}/assignments":                            ruleAdminBrowser,
	"POST /admin/permission-sets/{id}/assignments/{kind}/{subject_id}/remove": ruleAdminBrowser,
	"GET /admin/audit":                                                        ruleAdmin,
	"POST /admin/audit/purge":                                                 ruleAdminBrowser,

	// Linking built-in accounts to proxy identities (#99): a link invite
	// is made on the invites or the user's admin page, and admins unlink
	// from a browser session.
	"DELETE /api/users/{id}/proxy-link":                    ruleAdminBrowser,
	"DELETE /api/users/{id}/keys/{key_id}":                 ruleAdminBrowser,
	"POST /admin/users/{id}/keys/{key_id}/remove":          ruleAdminBrowser,
	"POST /admin/users/{id}/home-credentials":              ruleAdminBrowser,
	"POST /admin/users/{id}/home-credentials/{name}/unset": ruleAdminBrowser,
	"POST /admin/users/{id}/link-invite":                   ruleAdminBrowser,
	"POST /admin/users/{id}/proxy-link/remove":             ruleAdminBrowser,

	// Offboarding (#61): a disabled user's deletion date, hold and
	// volume transfer.
	"POST /admin/users/{id}/offboarding": ruleAdminBrowser,
	"POST /admin/users/{id}/hold":        ruleAdminBrowser,
	"POST /admin/users/{id}/release":     ruleAdminBrowser,
	"POST /admin/users/{id}/transfer":    ruleAdminBrowser,

	// The agent listener (§13.12, #36): joining takes a join token, and
	// everything else the agent's certificate.
	"POST /agent/join":   {JoinToken: true},
	"POST /agent/enroll": {JoinToken: true},
	// The handler checks what the agent signed.
	"POST /agent/deregistered": {JoinToken: true},
	"POST /agent/renew":        {Agent: true},

	// The OIDC issuer (§7.19.3, #41): secret stores fetch the discovery
	// document and the keys without credentials, and agents get their
	// identity tokens with their certificates.
	"GET /.well-known/openid-configuration": rulePublic,
	"GET /oidc/jwks":                        rulePublic,
	"POST /agent/identity-token":            {Agent: true},
	"POST /agent/store-session":             {Agent: true},
	"POST /agent/host-names":                {Agent: true},
	"POST /agent/host-direct":               {Agent: true},
	// The tunnel (§7.6.2, #37).
	"GET /agent/tunnel": {Agent: true},
	// Agent binaries (§7.6.4, #40): cloud-init downloads one without
	// credentials, and agents upgrade with their certificates.
	"GET /agent/download": rulePublic,
	"GET /agent/binary":   {Agent: true},
	// Bootstrap (§7.4.1, #38): an agent reads its steps with its
	// certificate.
	"GET /agent/bootstrap": {Agent: true},
	// Home seeding (§7.9.2.1, #59): an agent reads its owner's home
	// seed with its certificate.
	"GET /agent/home-seed":               {Agent: true},
	"GET /agent/dotfiles":                {Agent: true},
	"GET /agent/home-seed/archives/{id}": {Agent: true},
	// Direct sessions (§7.12, #48): an agent reports the direct sessions
	// it recorded, and sends their recordings, with its certificate.
	"POST /agent/sessions":             {Agent: true},
	"POST /agent/sessions/{id}/end":    {Agent: true},
	"POST /agent/recordings/{session}": {Agent: true},
	// Sync homes (§7.9.5, #57): an agent takes its home's write lease,
	// asks for presigned object storage URLs and reports its restores
	// and pushes, and reads what a final push needs when it has no plan,
	// with its certificate.
	"GET /agent/sync":          {Agent: true},
	"POST /agent/sync/lease":   {Agent: true},
	"POST /agent/sync/presign": {Agent: true},
	"POST /agent/sync/report":  {Agent: true},

	// tidepool login (§7.26.3, #270): the CLI has no sign-in yet, and
	// what it asks for takes a person at a browser to approve.
	"POST /api/cli-login":             rulePublic,
	"POST /api/cli-login/{id}/token":  rulePublic,
	"POST /api/cli-login/{id}/cancel": rulePublic,
	"GET " + CLILoginPage:             ruleBrowser,
	"POST " + CLILoginPage:            ruleBrowser,
	"GET " + CLILoginPage + "/{id}":   ruleBrowser,
	"POST " + CLILoginPage + "/{id}":  ruleBrowser,
}

// RuleFor returns the rule of a route, keyed "METHOD /pattern", and
// whether it has one.
func (s *Service) RuleFor(route string) (Rule, bool) {
	r, ok := s.rules[route]
	return r, ok
}

// noRule refuses a route without a rule, and logs it: it is a bug.
func (s *Service) noRule(w http.ResponseWriter, r *http.Request, route string) {
	s.logger.Error("auth: refused a route with no access rule", slog.String("route", route),
		slog.String("request_id", server.RequestID(r.Context())))
	server.WriteError(w, http.StatusForbidden, "forbidden", "No access rule covers this route.")
}

// allowed checks a principal against a rule, answering the refusal
// itself; it reports whether the request may go on.
func (s *Service) allowed(w http.ResponseWriter, r *http.Request, p *Principal, rule Rule) bool {
	switch {
	case rule.Session && p.Method == MethodToken:
		server.WriteError(w, http.StatusForbidden, "session_required", "Do this from a browser session, not with an API token.")
	case rule.Admin && !p.IsAdmin():
		server.WriteError(w, http.StatusForbidden, "forbidden", "Only admins can do this.")
	case !p.ScopeAllows(rule.scope(r.Method)):
		server.WriteError(w, http.StatusForbidden, "insufficient_scope",
			"The API token's scope doesn't allow this; it needs the "+rule.scope(r.Method)+" scope.")
	case rule.Permission != "" && !p.IsAdmin():
		perms, err := s.Permissions(r.Context(), p.User.ID)
		if err != nil {
			s.logger.Error("auth: reading permissions failed", slog.String("error", err.Error()),
				slog.String("request_id", server.RequestID(r.Context())))
			server.WriteError(w, http.StatusInternalServerError, "internal_error", "The server failed; the request ID names it in the server log.")
			return false
		}
		if perms.Has(rule.Permission) {
			return true
		}
		server.WriteError(w, http.StatusForbidden, "forbidden", "Your permission sets don't allow this.")
	default:
		return true
	}
	return false
}

// Package ui is the web UI (PRD §7.24, §11, §12): server-rendered pages
// from embedded html/template files in the Tide look, with HTMX and
// Alpine.js (its CSP build) for interaction, and no build step or CDN.
//
// Templates live in templates/: layout.html holds the page shell (the top
// bar of §14.1, the slide-in menu for narrow screens and the theme
// switch), and each file in templates/pages/ is one page that defines
// "content" and, when it needs more styles or scripts than every page
// has, "head".
//
// Static files live in static/ and are served under /static/. The files
// in static/css/ and static/js/ are joined in name order into one
// minified bundle each (css/app.css and js/app.js), which every page
// links; static/pages/ holds what only some pages use, minified, which
// those pages link in their "head"; static/vendor/ holds the third-party
// files scripts/uideps.sh vendors at pinned versions.
// Every file is also served at a URL with a hash of its content in the
// name, which templates get from the asset function and which is cached
// for a year; see static.go.
//
// Every response from the UI's routes carries the security headers in
// headers.go.
package ui

import (
	"embed"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"sync"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/activity"
	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/dotfiles"
	"github.com/josegonzalez/tidepool/internal/homecreds"
	"github.com/josegonzalez/tidepool/internal/homefiles"
	"github.com/josegonzalez/tidepool/internal/hostkeys"
	"github.com/josegonzalez/tidepool/internal/hosts"
	"github.com/josegonzalez/tidepool/internal/offboard"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/previews"
	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/quotas"
	"github.com/josegonzalez/tidepool/internal/reconcile"
	"github.com/josegonzalez/tidepool/internal/recording"
	"github.com/josegonzalez/tidepool/internal/recording/search"
	"github.com/josegonzalez/tidepool/internal/runs"
	"github.com/josegonzalez/tidepool/internal/secretstores"
	"github.com/josegonzalez/tidepool/internal/templates"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmsapi"
)

//go:embed templates static
var embedded embed.FS

// Options configures the UI.
type Options struct {
	// Logger receives rendering errors. The default is slog.Default().
	Logger *slog.Logger
	// Feed is the activity feed the home page shows. Nil shows its empty
	// state.
	Feed *activity.Feed
	// Viewer returns who is signed in, for the feed, or
	// activity.ErrUnauthenticated when nobody is: the home page then
	// shows a sign-in prompt in place of the feed, and the feed's
	// fragments and stream answer 401. Nil refuses everyone
	// (activity.Nobody); the server passes the signed-in user.
	Viewer activity.ViewerFunc
	// ClientIP returns the client's address, which keys the open-stream
	// cap of a request nobody is signed in for. Nil uses the TCP peer.
	ClientIP func(*http.Request) string
	// Clock decides which feed entries are from today; the system clock
	// by default.
	Clock clock.Clock
	// Auth signs people in. Without it the sign-in, sign-out, invite,
	// account and admin pages aren't mounted.
	Auth *auth.Service
	// Templates are the templates the editor pages manage. Without them
	// the pages aren't mounted.
	Templates *templates.Service
	// Providers are the providers the admin pages manage. Without them
	// the pages aren't mounted.
	Providers *providers.Service
	// Audit is the audit log the admin pages search and purge. Without
	// it the audit page isn't mounted.
	Audit *audit.Recorder
	// Config returns the configuration in effect, for invite links on
	// server.public_url. Nil uses the defaults.
	Config func() *config.Config
	// VMs are the servers the servers pages and the home page's cards
	// show. Without them, or without Feed, Templates, Providers or
	// Permissions, the pages aren't mounted and the cards show their
	// empty state.
	VMs *vms.Service
	// Permissions returns a developer's effective permissions, for the
	// templates the new-server form offers.
	Permissions vmsapi.PermsFunc
	// Reconcile is the needs attention list the admin page shows.
	// Without it, or without Templates or Providers, the page isn't
	// mounted.
	Reconcile *reconcile.Service
	// Quotas are the users' quotas and the cost estimates (§7.21): the
	// fleet page, the home page's quota line, and why a create or start
	// was refused or warned. Without them, or without VMs, the fleet
	// page isn't mounted.
	Quotas *quotas.Service
	// HostKeys is the SSH host keys that wait for a decision, which the
	// needs attention page lists with Accept and Dismiss (§7.11.7);
	// without it the page lists none.
	HostKeys *hostkeys.Service
	// Hosts are the registered hosts: the hosts pages (§14.7), which also
	// need HostKeys, Permissions, Gateway, AgentURL and CAPEM, and the needs
	// attention page, which can deregister them.
	Hosts *hosts.Service
	// Gateway returns where users reach the SSH gateway, for a request to
	// the host (gatewayapi.Address), and false when that isn't known.
	Gateway func(requestHost string) (host string, port int, ok bool)
	// AgentURL is the URL hosts' agents enroll at, and CAPEM the TLS CA's
	// certificates they trust, which a new join token is shown with.
	AgentURL func() string
	CAPEM    func() []byte
	// Keys is the key rotation the keys page shows (§8.7.4). Without it,
	// the page isn't mounted.
	Keys Keys
	// Sessions are the sessions a server's page lists and the session
	// player plays (§7.15, §14.4). Without them, or without VMs, the
	// player isn't mounted and server pages list no sessions.
	Sessions *recording.Service
	// Search is the recordings' search index, for where a search on the
	// sessions page and in the player matched (§7.30.1); without it
	// searches show no snippets.
	Search *search.Index
	// HomeCredentials keeps users' home credentials, which a user's admin
	// page sets and unsets (§7.9.6.1). Without it, or without Templates,
	// the page has no home credentials.
	HomeCredentials *homecreds.Service
	// Homes are the users' home files and archives, which the account's
	// Home files tab manages (§7.9.2.1). Without them the tab isn't
	// mounted.
	Homes *homefiles.Service
	// Secrets are the secret stores and the users' secret refs (§7.19).
	// Without them the admins' Secret stores pages and the account's
	// Secrets tab aren't mounted.
	Secrets *secretstores.Service
	// Dotfiles are the users' dotfiles settings (§7.20.1). Without them
	// the account's Dotfiles tab isn't mounted, and a server's page
	// doesn't offer to run them.
	Dotfiles *dotfiles.Service
	// Offboard lists the disabled users whose data is deleted soon, or
	// held, on the needs attention page (§7.26.2).
	Offboard *offboard.Service
	// Jobs are the non-interactive jobs the jobs pages list, start and
	// cancel (§7.31). Without them, or without VMs, the pages aren't
	// mounted.
	Jobs *runs.Service
	// Terminal, when set, serves the web terminal (§7.14): its page, and
	// the Open web terminal button on the user's own servers' pages. The
	// WebSocket it opens is internal/terminal's. Needs VMs.
	Terminal bool
	// Live, when set, is the gateway's live sessions (§7.17.2): live
	// sessions' Watch and Join buttons, the live page, and the join
	// requests on a server's page. Needs Sessions.
	Live Live
	// Previews, when set, are servers' HTTP previews (§7.18): the
	// previews card on a server's page. Needs VMs.
	Previews *previews.Service
}

// UI serves the web UI's pages and static files.
type UI struct {
	logger   *slog.Logger
	feed     *activity.Feed
	viewerFn activity.ViewerFunc
	clientIP func(*http.Request) string
	clock    clock.Clock
	auth     *auth.Service
	// formKey is the key of the codes that forms confirm with, nil without
	// auth.
	formKey   func() []byte
	templates *templates.Service
	providers *providers.Service
	audit     *audit.Recorder
	cfg       func() *config.Config
	vms       *vms.Service
	perms     vmsapi.PermsFunc
	reconcile *reconcile.Service
	quotas    *quotas.Service
	hostKeys  *hostkeys.Service
	hosts     *hosts.Service
	gateway   func(requestHost string) (string, int, bool)
	agentURL  func() string
	caPEM     func() []byte
	keys      Keys
	sessions  *recording.Service
	search    *search.Index
	homeCreds *homecreds.Service
	homes     *homefiles.Service
	secrets   *secretstores.Service
	dotfiles  *dotfiles.Service
	offboard  *offboard.Service
	jobs      *runs.Service
	terminal  bool
	live      Live
	previews  *previews.Service
	assets    *assets
	pages     *pages
	// sent holds the token forms already sent (settings.go).
	sent sentForms
}

// New returns the UI built from the embedded templates and static files.
func New(o Options) (*UI, error) {
	return newUI(o, embeddedFiles)
}

// build returns the UI built from fsys, which holds templates/ and
// static/ like the embedded files.
func build(fsys fs.FS, o Options) (*UI, error) {
	return newUI(o, func() (*builtFiles, error) { return loadFiles(fsys) })
}

// newUI returns the UI with o's options, serving the files load returns.
func newUI(o Options, load func() (*builtFiles, error)) (*UI, error) {
	u := &UI{logger: o.Logger, feed: o.Feed, viewerFn: o.Viewer, clientIP: o.ClientIP, clock: o.Clock, auth: o.Auth,
		templates: o.Templates, providers: o.Providers, audit: o.Audit, cfg: o.Config, vms: o.VMs, perms: o.Permissions,
		reconcile: o.Reconcile, quotas: o.Quotas, keys: o.Keys, sessions: o.Sessions, search: o.Search, hostKeys: o.HostKeys, hosts: o.Hosts,
		terminal: o.Terminal, homes: o.Homes, secrets: o.Secrets, dotfiles: o.Dotfiles, offboard: o.Offboard, live: o.Live, previews: o.Previews,
		jobs: o.Jobs, gateway: o.Gateway, agentURL: o.AgentURL, caPEM: o.CAPEM}
	if o.Templates != nil {
		u.homeCreds = o.HomeCredentials
	}
	if u.logger == nil {
		u.logger = slog.Default()
	}
	if u.viewerFn == nil {
		u.viewerFn = activity.Nobody
	}
	if u.clientIP == nil {
		u.clientIP = peerIP
	}
	if u.clock == nil {
		u.clock = clock.New()
	}
	if u.vms != nil && (u.feed == nil || u.templates == nil || u.providers == nil || u.perms == nil) {
		u.vms = nil
	}
	if u.vms == nil {
		u.sessions, u.terminal, u.jobs = nil, false, nil
	}
	if u.sessions == nil {
		u.live = nil
	}
	if u.reconcile != nil && (u.templates == nil || u.providers == nil) {
		u.reconcile = nil
	}
	u.formKey = func() []byte { return nil }
	if u.auth != nil {
		u.formKey = u.auth.FormKey
	}
	if u.cfg == nil {
		defaults := config.Default()
		u.cfg = func() *config.Config { return defaults }
	}
	files, err := load()
	if err != nil {
		return nil, err
	}
	u.assets, u.pages = files.assets, files.pages
	return u, nil
}

// embeddedFiles are the static files and pages built from the embedded
// files. They depend on nothing else and never change once built, so
// they are built once per process and every UI shares them: gzipping the
// static files is most of the cost of building a UI.
var embeddedFiles = sync.OnceValues(func() (*builtFiles, error) { return loadFiles(embedded) })

// builtFiles are the static files and parsed pages a UI serves.
type builtFiles struct {
	assets *assets
	pages  *pages
}

// loadFiles builds the static files and pages from fsys, which holds
// templates/ and static/ like the embedded files.
func loadFiles(fsys fs.FS) (*builtFiles, error) {
	static, err := fs.Sub(fsys, "static")
	if err != nil {
		return nil, err
	}
	templates, err := fs.Sub(fsys, "templates")
	if err != nil {
		return nil, err
	}
	f := &builtFiles{}
	if f.assets, err = loadAssets(static, templates); err != nil {
		return nil, fmt.Errorf("ui: static files: %w", err)
	}
	if f.pages, err = loadPages(templates, f.assets.url); err != nil {
		return nil, fmt.Errorf("ui: templates: %w", err)
	}
	return f, nil
}

// Mount adds the UI's routes to r, all behind SecurityHeaders. Use it as
// server.Options.Mount, or call it from one.
func (u *UI) Mount(r chi.Router) {
	r.Group(func(r chi.Router) {
		r.Use(SecurityHeaders)
		r.Get("/", u.home)
		r.Get("/ui/activity", u.moreActivity)
		r.Get("/static/*", u.serveStatic)
		if u.auth != nil {
			r.Get(auth.LoginPage, u.loginPage)
			r.Post(auth.LoginPage, u.login)
			r.Post("/logout", u.logout)
			r.Get(auth.PasswordPage, u.passwordPage)
			r.Post(auth.PasswordPage, u.changePassword)
			r.Get(invitePage, u.invitePage)
			r.Post(invitePage, u.acceptInvite)
			r.Get(auth.CLILoginPage, u.cliCodePage)
			r.Post(auth.CLILoginPage, u.cliLoginForm)
			r.Get(auth.CLILoginPage+"/{id}", u.cliLoginPage)
			r.Post(auth.CLILoginPage+"/{id}", u.cliLoginForm)
			r.Get(accountPage, u.profilePage)
			r.Post(accountPage, u.saveProfile)
			r.Get(keysPage, u.keysPage)
			r.Post(keysPage, u.addKey)
			r.Post(keysPage+"/{id}/delete", u.deleteKey)
			r.Get(tokensPage, u.tokensPage)
			r.Post(tokensPage, u.createToken)
			r.Post(tokensPage+"/{id}/revoke", u.revokeToken)
			if u.homes != nil {
				r.Get(homeFilesPath, u.homeFilesPage)
				r.Post(homeFilesPath+"/files", u.addHomeFile)
				r.Post(homeFilesPath+"/files/{id}", u.saveHomeFile)
				r.Post(homeFilesPath+"/files/{id}/delete", u.deleteHomeFile)
				r.Post(homeFilesPath+"/archives", u.uploadArchive)
				r.Post(homeFilesPath+"/archives/{id}/delete", u.deleteArchive)
			}
			if u.secrets != nil {
				u.mountSecrets(r)
			}
			if u.dotfiles != nil {
				u.mountDotfiles(r)
			}
			u.mountAdmin(r)
		}
		if u.templates != nil {
			r.Get(templatesPage, u.templatesList)
			r.Get(templatesPage+"/new", u.newTemplatePage)
			r.Post(templatesPage, u.createTemplate)
			r.Get(templatesPage+"/{id}", u.templatePage)
			r.Post(templatesPage+"/{id}", u.saveTemplate)
			r.Post(templatesPage+"/{id}/delete", u.deleteTemplate)
			r.Get(templatesPage+"/{id}/home-files", u.templateHomePage)
			r.Post(templatesPage+"/{id}/home-files", u.saveTemplateHome)
		}
		if u.hosts != nil {
			r.Get(profilesPage, u.profilesList)
			r.Get(profilesPage+"/new", u.newProfilePage)
			r.Post(profilesPage, u.createHostProfile)
			r.Get(profilesPage+"/{id}", u.hostProfilePage)
			r.Post(profilesPage+"/{id}", u.saveHostProfile)
			r.Post(profilesPage+"/{id}/delete", u.deleteHostProfile)
		}
		if u.hosts != nil && u.terminal {
			r.Get(hostsPage+"/{id}/terminal", u.hostTerminalPage)
		}
		if u.hostPages() {
			u.mountHosts(r)
			u.mountAccess(r)
		}
		if u.vms != nil {
			r.Get(serversPage, u.serversList)
			r.Get(serversPage+"/new", u.newServerPage)
			r.Post(serversPage, u.createServer)
			r.Get(serversPage+"/{id}", u.serverPage)
			r.Get(volumesPage, u.volumesList)
			r.Post(volumesPage+"/{id}/snapshot", u.volumeAction("snapshot", u.takeSnapshot))
			r.Post(volumesPage+"/{id}/delete", u.volumeAction("delete", u.deleteVolume))
			r.Post(snapshotsPage+"/{id}/delete", u.volumeAction("snapshot-delete", u.deleteSnapshot))
			r.Post(snapshotsPage+"/{id}/restore", u.volumeAction("snapshot-restore", u.restoreSnapshot))
			r.Post(snapshotsPage+"/{id}/restore-home", u.volumeAction("home-restore", u.restoreHome))
			r.Post(homeSnapshotPath, u.volumeAction("home-snapshot", u.takeHomeSnapshot))
			if u.terminal {
				r.Get(serversPage+"/{id}/terminal", u.terminalPage)
			}
			r.Post(serversPage+"/{id}/start", u.serverAction("start", permissions.ServerStop, (*vms.Service).Start))
			r.Post(serversPage+"/{id}/stop", u.serverAction("stop", permissions.ServerStop, (*vms.Service).Stop))
			r.Post(serversPage+"/{id}/terminate", u.serverAction("terminate", permissions.ServerTerminate, (*vms.Service).Terminate))
			r.Post(serversPage+"/{id}/pause", u.pauseServer)
			r.Post(serversPage+"/{id}/resume", u.resumeServer)
			r.Post(serversPage+"/{id}/extend", u.extendServer)
			r.Post(serversPage+"/{id}/home/apply", u.applyHome)
			r.Post(serversPage+"/{id}/dotfiles/run", u.runDotfiles)
			r.Post(serversPage+"/{id}/secrets/refresh", u.refreshSecrets)
			if u.auth != nil {
				r.Post(serversPage+"/{id}/grants", u.shareServer)
				r.Post(serversPage+"/{id}/grants/remove", u.unshareServer)
			}
			if u.previews != nil {
				r.Post(serversPage+"/{id}/previews", u.addPreview)
				r.Post("/previews/{id}", u.changePreview)
				r.Post("/previews/{id}/remove", u.removePreview)
			}
		}
		if u.jobs != nil {
			r.Get(jobsPage, u.jobsList)
			r.Get(jobsPage+"/new", u.newJobPage)
			r.Post(jobsPage, u.startJob)
			r.Get(jobsPage+"/{id}", u.jobPage)
			r.Post(jobsPage+"/{id}/cancel", u.cancelJob)
		}
		if u.sessions != nil {
			r.Get(sessionsPage, u.sessionsList)
			r.Get(sessionsPage+"/{id}", u.sessionPage)
			r.Get(sessionsPage+"/{id}/rehydrate", u.sessionArchive)
			r.Post(sessionsPage+"/{id}/rehydrate", u.sessionArchive)
			r.Post(sessionsPage+"/{id}/hold", u.sessionHold)
			r.Post(sessionsPage+"/holds", u.sessionsHold)
		}
		if u.live != nil {
			r.Get(sessionsPage+"/{id}/live", u.livePage)
			r.Post(sessionsPage+"/{id}/joins/{join}", u.answerJoin)
		}
	})
}

// MountStreams adds the UI's long-lived routes to r, behind
// SecurityHeaders: the activity feed's and the servers' live streams. Use it as
// server.Options.MountStreams, or call it from one.
func (u *UI) MountStreams(r chi.Router) {
	r.Group(func(r chi.Router) {
		r.Use(SecurityHeaders)
		r.Get("/ui/activity/stream", u.activityStream)
		if u.vms != nil {
			r.Get("/ui/vms/stream", u.serversStream)
		}
		u.mountAdminStreams(r)
	})
}

// peerIP returns the address of the TCP peer that sent r.
func peerIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// serveStatic serves the file named by the rest of the path after
// /static/.
func (u *UI) serveStatic(w http.ResponseWriter, r *http.Request) {
	u.assets.serve(w, r, chi.URLParam(r, "*"))
}

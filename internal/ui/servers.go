package ui

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/activity"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/events"
	"github.com/josegonzalez/tidepool/internal/jobs"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/quotas"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmsapi"
)

// The servers pages (PRD §7.1, §14.2, §14.3, ui-layout.md): the list,
// the new-server form, a server's detail page with its actions and
// progress log, and the home page's server cards. Every page reads and
// acts through vms.Service with vmsapi's access rules, the API's own, so
// a server the caller can't see is missing here as it is there. The
// list and the cards reload their servers when a lifecycle entry about
// one arrives on the activity hub (/ui/vms/stream); the detail page
// follows the server's own stream (GET /api/vms/{id}/stream), appending
// its progress lines and reloading on a state change.

// serversPage is the servers list.
const serversPage = "/vms"

// cardsTarget is the id of the home page's cards; an htmx request for
// "/" that targets it gets the cards alone.
const cardsTarget = "server-cards"

// Page sizes: the list's, as the API's default (§13.1), and the most
// cards the home page shows.
const (
	serversPageSize = 50
	maxCards        = 12
)

// serverView is a server as the pages show it.
type serverView struct {
	ID, Name, Href   string
	State            string
	Owner            string
	Template         string
	TemplateVersion  int
	TemplateHref     string
	Provider, Region string
	// Repo and Branch are the repository the server was created with
	// (§7.20).
	Repo, Branch       string
	Arch               string
	Error              string
	InstanceID         string
	Public, Private    string
	Created            dateText
	CreatedAt          string
	Since              string
	CanStart, CanStop  bool
	CanTerminate       bool
	Transitional, Gone bool
	// AgentMissing says a running server's agent stopped sending
	// heartbeats (§7.6.5); WaitingForProvider that a job of the server
	// waits for its provider to recover (§7.3.4).
	AgentMissing, WaitingForProvider bool
	// TerminalHref is the web terminal's page, when the server offers one
	// to the caller (terminal.go).
	TerminalHref string
	// HostShellHref is the terminal page for a shell on the server
	// itself rather than its devcontainer, when the caller may open one
	// (§7.20.3).
	HostShellHref string
	// SharedBy is the owner's username on a server shared with the
	// viewer (§7.17.1), "" on their own.
	SharedBy string
	// Timers are the server's timers and pause, when read (timers.go).
	Timers *timersView
}

// transitional are the states a server passes through on its own.
var transitional = []vms.State{vms.StatePending, vms.StateProvisioning, vms.StateBootstrapping, vms.StateStopping,
	vms.StateTerminating}

// viewServer returns v as the pages show it at now; admin links its
// template to the editor.
func viewServer(v vms.VM, now time.Time, admin bool) serverView {
	s := serverView{ID: v.ID, Name: v.Name, Href: serversPage + "/" + v.ID, State: string(v.State), Owner: v.OwnerName,
		Template: v.TemplateName, TemplateVersion: v.TemplateVersion, Region: v.Region, Repo: v.Repo, Branch: v.Branch, Arch: v.Arch, Error: v.Error,
		InstanceID: v.InstanceID, Public: strings.Join(v.Addresses.Public, ", "), Private: strings.Join(v.Addresses.Private, ", "),
		Created: dateOf(v.CreatedAt), CreatedAt: v.CreatedAt.UTC().Format("Jan 2, 2006 15:04 UTC"),
		CanStart:     v.State == vms.StateStopped,
		CanStop:      v.State == vms.StateRunning || v.State == vms.StateBootstrapping,
		CanTerminate: v.State != vms.StateTerminating && v.State != vms.StateTerminated,
		Transitional: slices.Contains(transitional, v.State),
		Gone:         v.State == vms.StateTerminated,
		AgentMissing: v.AgentMissing, WaitingForProvider: v.WaitingForProvider,
	}
	if admin {
		s.TemplateHref = templatesPage + "/" + v.TemplateID
	}
	if v.State == vms.StateStopped {
		s.Since = "stopped " + ago(v.UpdatedAt, now)
	}
	return s
}

// actsAsAdmin reports whether the request's principal reaches every
// server.
func actsAsAdmin(r *http.Request) bool { return auth.FromContext(r.Context()).ActsAsAdmin() }

// streamURL returns the live stream that tells a page its servers
// changed: one server's, or with mine the caller's own, from cursor. The
// cursor is read before the servers are, so a change recorded meanwhile
// is replayed and reloads the page.
func streamURL(query url.Values, cursor string) string {
	query.Set(events.AfterParam, cursor)
	return "/ui/vms/stream?" + query.Encode()
}

// --- the list -------------------------------------------------------------

// serversListView is the servers list page.
type serversListView struct {
	Servers []serverView
	// Admin shows the whose-servers filter, and All the owner column.
	Admin     bool
	WhoOpts   []option
	StateOpts []option
	All       bool
	// Filtered is a list narrowed to one state.
	Filtered bool
	// MoreURL loads the next page, or is "" on the last one.
	MoreURL string
	// Columns is the table's column count.
	Columns   int
	StreamURL string
	ReloadURL string
}

// maxServersShown is the most servers a reload of the list shows, to
// keep the rows "Load more" added.
const maxServersShown = 500

func (u *UI) serversList(w http.ResponseWriter, r *http.Request) {
	cursor := u.feed.Hub().Cursor()
	p := auth.FromContext(r.Context())
	q := r.URL.Query()
	size := serversPageSize
	if shown, err := strconv.Atoi(q.Get("shown")); err == nil && shown > size {
		size = min(shown, maxServersShown)
	}
	f := vms.Filter{State: vms.State(q.Get("state")), Limit: size + 1}
	if f.State != "" && !f.State.Valid() {
		f.State = ""
	}
	if before, err := strconv.ParseInt(q.Get("before"), 10, 64); err == nil && before > 0 {
		f.Before = before
	}
	v := &serversListView{Admin: p.ActsAsAdmin(), Filtered: f.State != ""}
	vmsapi.Narrow(p, &f)
	v.All = v.Admin && q.Get("who") == activity.WhoAll
	if v.Admin && !v.All {
		f.OwnerID = p.User.ID
	}
	if !v.All {
		// The servers shared with the viewer are listed with their own
		// (§7.17.1), marked with their owner.
		shared, err := p.SharedServers(r.Context())
		if err != nil {
			u.serversFailed(w, r, err)
			return
		}
		for id := range shared {
			f.SharedIDs = append(f.SharedIDs, id)
		}
		slices.Sort(f.SharedIDs)
	}
	list, err := u.vms.List(r.Context(), f)
	if err != nil {
		u.serversFailed(w, r, err)
		return
	}
	// filters selects the list's filters, for the next page and a
	// reload.
	filters := url.Values{}
	if f.State != "" {
		filters.Set("state", string(f.State))
	}
	if v.All {
		filters.Set("who", activity.WhoAll)
	}
	now := u.clock.Now()
	for i, s := range list {
		if i == size {
			next := url.Values{"before": {strconv.FormatInt(list[i-1].Seq, 10)}}
			for k, vs := range filters {
				next[k] = vs
			}
			v.MoreURL = serversPage + "?" + next.Encode()
			break
		}
		row := viewServer(s, now, v.Admin)
		if !v.All && s.OwnerID != p.User.ID {
			row.SharedBy = s.OwnerName
		}
		v.Servers = append(v.Servers, row)
	}
	v.WhoOpts = []option{{Value: activity.WhoMine, Label: "Mine", Selected: !v.All}, {Value: activity.WhoAll, Label: "All", Selected: v.All}}
	v.StateOpts = []option{{Value: "", Label: "All but terminated", Selected: f.State == ""}}
	for _, s := range vms.States {
		v.StateOpts = append(v.StateOpts, option{Value: string(s), Label: stateLabel(s), Selected: f.State == s})
	}
	stream := url.Values{}
	if !v.All {
		stream.Set("mine", "1")
	}
	v.StreamURL = streamURL(stream, cursor)
	v.Columns = 5
	if v.All {
		v.Columns = 6
	}
	v.ReloadURL = serversPage
	if len(filters) > 0 {
		v.ReloadURL += "?" + filters.Encode()
	}
	u.renderPage(w, r, "servers", pageData{Title: "Servers", Nav: nav("Servers"), Page: v})
}

// stateLabel names a state in the list's filter.
func stateLabel(s vms.State) string {
	return strings.ToUpper(string(s[:1])) + string(s[1:])
}

// --- the new-server form --------------------------------------------------

// newServerView is the new-server form.
type newServerView struct {
	Name  string
	Pause string
	// DataSize is the data volume size asked for, and DefaultSize the
	// picked template's.
	DataSize    string
	DefaultSize string
	// Snapshots are the caller's data volume snapshots a new data volume
	// may be restored from, DataSnapshot the one picked.
	Snapshots    []option
	DataSnapshot string
	// Repo and Branch are the repository to clone and its branch
	// (§7.20).
	Repo      string
	Branch    string
	Templates []option
	Regions   []option
	// Blocked says why the caller can't create a server here.
	Blocked string
	// Degraded names the picked template's provider when it is degraded
	// (§7.3.4): a create is refused unless Queue asks to wait for it.
	Degraded string
	Queue    bool
	Error    string
	// Field names the field the error is about.
	Field string
}

// newServerForm returns the form with the templates the caller may use
// and the regions of the one picked, or of the first.
func (u *UI) newServerForm(r *http.Request, name, template, region string) (*newServerView, error) {
	ctx := r.Context()
	v := &newServerView{Name: name}
	c, err := vmsapi.CreatorFor(ctx, auth.FromContext(ctx), u.perms)
	if errors.Is(err, vmsapi.ErrCreateLimited) {
		v.Blocked = "An API token limited to servers can't create one. Sign in through the browser to create a server."
		return v, nil
	}
	if err != nil {
		return nil, err
	}
	usable, err := u.templates.Usable(ctx, c.Perms)
	if err != nil {
		return nil, err
	}
	if len(usable) == 0 {
		v.Blocked = "You may use no templates yet. Ask an admin to give you a permission set with one."
		return v, nil
	}
	picked := usable[0]
	for _, t := range usable {
		if t.ID == template || t.Name == template {
			picked = t
		}
	}
	for _, t := range usable {
		v.Templates = append(v.Templates, option{Value: t.ID, Label: t.Name, Selected: t.ID == picked.ID})
	}
	v.DefaultSize = config.FormatSize(int64(picked.Settings.Data.Size))
	for i, reg := range picked.Settings.Regions {
		v.Regions = append(v.Regions, option{Value: reg, Label: reg, Selected: reg == region || (region == "" && i == 0)})
	}
	if u.providers.Health(picked.Settings.Provider) == providers.HealthDegraded {
		v.Degraded = picked.Settings.Provider
	}
	snaps, err := u.vms.Snapshots(ctx, c.UserID)
	if err != nil {
		return nil, err
	}
	for _, n := range snaps {
		if n.Kind == vms.VolumeData && n.State == vms.SnapshotAvailable {
			v.Snapshots = append(v.Snapshots, option{Value: n.ID, Label: n.VMName + ", " + n.Region + ", " +
				n.CreatedAt.UTC().Format("2006-01-02 15:04") + " UTC"})
		}
	}
	return v, nil
}

func (u *UI) newServerPage(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	v, err := u.newServerForm(r, q.Get("name"), q.Get("template"), q.Get("region"))
	if err != nil {
		u.serversFailed(w, r, err)
		return
	}
	u.renderPage(w, r, "server-new", pageData{Title: "New server", Nav: nav("Servers"), Page: v})
}

// createError returns a refused create as the form shows it: the
// status, the field it is about and the message, or a 0 status for a
// failure it can't explain.
func createError(err error) (status int, field, msg string) {
	if ie, ok := errors.AsType[*vms.InvalidError](err); ok {
		return http.StatusBadRequest, ie.Field, "The " + ie.Field + " is not valid: " + ie.Problem + "."
	}
	switch {
	case errors.Is(err, vms.ErrNameTaken):
		return http.StatusConflict, "name", "You already have a server with that name. Choose another, or leave it empty for a generated one."
	case errors.Is(err, vms.ErrNoTemplate):
		return http.StatusBadRequest, "template", "Choose a template."
	case errors.Is(err, vmsapi.ErrCreateLimited):
		return http.StatusForbidden, "", "An API token limited to servers can't create one."
	case errors.Is(err, vms.ErrProviderDegraded):
		return http.StatusConflict, "queue", "The template's provider is degraded. Tick the box to queue the server until it recovers, or try again later."
	}
	if qe, ok := errors.AsType[*quotas.ExceededError](err); ok {
		return http.StatusConflict, "", "Over quota: " + qe.Message() + "."
	}
	if ue, ok := errors.AsType[*vms.VolumeInUseError](err); ok {
		return http.StatusConflict, "", "Volume in use: " + ue.Message() + "."
	}
	if se, ok := errors.AsType[*vms.VolumeStateError](err); ok {
		return http.StatusConflict, "", "That isn't possible now: " + se.Problem + "."
	}
	return 0, "", ""
}

func (u *UI) createServer(w http.ResponseWriter, r *http.Request) {
	if fp := parseForm(w, r, maxFormBody); fp != nil {
		http.Error(w, fp.msg, fp.status)
		return
	}
	ctx := r.Context()
	name, template, region := strings.TrimSpace(r.PostForm.Get("name")), r.PostForm.Get("template"), r.PostForm.Get("region")
	pauseText := strings.TrimSpace(r.PostForm.Get("pause"))
	sizeText := strings.TrimSpace(r.PostForm.Get("data_size"))
	snapshot := r.PostForm.Get("data_snapshot")
	repo, branch := strings.TrimSpace(r.PostForm.Get("repo")), strings.TrimSpace(r.PostForm.Get("branch"))
	queue := r.PostForm.Get("queue") != ""
	p := auth.FromContext(ctx)
	c, err := vmsapi.CreatorFor(ctx, p, u.perms)
	var pause time.Duration
	if err == nil && pauseText != "" {
		if pause, err = config.ParseDuration(pauseText); err == nil && pause <= 0 {
			err = errors.New("not above 0")
		}
		if err != nil {
			err = &vms.InvalidError{Field: "pause", Problem: "must be a duration above 0, such as 2h"}
		}
	}
	var dataSize int64
	if err == nil && sizeText != "" {
		if dataSize, err = config.ParseSize(sizeText); err != nil || dataSize <= 0 {
			err = &vms.InvalidError{Field: "data_size", Problem: "must be a size, such as 100G"}
		}
	}
	var v vms.VM
	if err == nil {
		v, _, err = u.vms.Create(ctx, c, vms.CreateRequest{Name: name, Template: template, Region: region, Pause: pause, Admin: p.ActsAsAdmin(),
			Queue: queue, DataSize: dataSize, DataSnapshot: snapshot, Repo: repo, Branch: branch, Session: p.Method != auth.MethodToken})
	}
	if err != nil {
		status, field, msg := createError(err)
		if status == 0 {
			u.serversFailed(w, r, err)
			return
		}
		form, ferr := u.newServerForm(r, name, template, region)
		if ferr != nil {
			u.serversFailed(w, r, ferr)
			return
		}
		form.Error, form.Field, form.Pause, form.Queue, form.DataSize = msg, field, pauseText, queue, sizeText
		form.DataSnapshot, form.Repo, form.Branch = snapshot, repo, branch
		u.renderStatus(w, r, status, "server-new", pageData{Title: "New server", Nav: nav("Servers"), Page: form})
		return
	}
	target := serversPage + "/" + v.ID
	if len(v.Warnings) > 0 {
		target += "?" + url.Values{warnedParam: {"1"}}.Encode()
	}
	seeOther(w, target)
}

// --- the detail page ------------------------------------------------------

// progressLine is one line of the progress log.
type progressLine struct {
	// ID is the line's id, which tells the page's live lines it has.
	ID int64
	// Mark is done, failed or active.
	Mark string
	Text string
	// After is how long until the next line; Time is the line's time.
	After string
	Time  string
	ISO   string
}

// secretsHealthView is when a server last fetched its secrets, how often
// it does so on its own, and what the last scheduled refreshes failed with.
type secretsHealthView struct {
	// At is nil when the server never fetched them.
	At, Since *timeText
	Interval  string
	Failures  int
	Warn      bool
	Error     string
}

// secretsHealth is the server's secretsHealthView, nil without a refresh
// or an interval.
func (u *UI) secretsHealth(ctx context.Context, v vms.VM) (*secretsHealthView, error) {
	if u.secrets == nil || v.State != vms.StateRunning {
		return nil, nil
	}
	interval, err := u.vms.SecretsInterval(ctx, v)
	if err != nil {
		return nil, err
	}
	h := v.Secrets
	if h.At.IsZero() && interval == 0 {
		return nil, nil
	}
	out := &secretsHealthView{Failures: h.Failures, Warn: h.Warn(), Error: h.Error}
	if interval > 0 {
		out.Interval = config.FormatDuration(interval)
	}
	if !h.At.IsZero() {
		out.At = new(timeOf(h.At))
	}
	if !h.Since.IsZero() {
		out.Since = new(timeOf(h.Since))
	}
	return out, nil
}

// serverDetailView is a server's detail page.
type serverDetailView struct {
	VM       serverView
	Progress []progressLine
	// Announce is what the page's status region says after a reload:
	// the state and the first line of the progress log's last line.
	Announce  string
	ReadyIn   string
	StreamURL string
	// ReloadURL is what a live reload gets: the page, with the refused
	// action while its message shows, so the message stays until the
	// next action.
	ReloadURL string
	Error     string
	// Warnings are the quota warnings of the create or start that led
	// here (§7.21.1).
	Warnings []string
	// Sessions are the server's latest sessions, when sessions are
	// served; ShowSessions says they are.
	Sessions     []sessionView
	ShowSessions bool
	// Joins are the join requests waiting on the viewer's sessions to
	// the server, nil when live view isn't served (live.go).
	Joins *joinsView
	// Storage is the storage card, nil when the server has no volumes.
	Storage *storageView
	// Sync is the sync home card, nil when the server's home isn't a
	// sync home (§7.9.5).
	Sync *syncView
	// Forms are the timers card's pause and extend forms, and
	// TimerError why the last of them was refused.
	Forms      timerForms
	TimerError string
	// HomeApply offers re-applying the owner's home files (§7.9.2.1).
	HomeApply bool
	// DotfilesRun offers running the owner's dotfiles again (§7.20.1).
	DotfilesRun bool
	// SecretsRefresh offers fetching the server's secrets again
	// (§7.19.2).
	SecretsRefresh bool
	// Secrets is how the refreshes of the server's secrets go, for its
	// owner and admins; nil when there is nothing to say.
	Secrets *secretsHealthView
	// Previews is the previews card, nil when previews aren't served
	// (previews.go).
	Previews *previewsView
	// Sharing is the sharing card (sharing.go).
	Sharing *sharingView
}

// detailError is why a timers card's form was refused, and which form:
// pause or extend.
type detailError struct {
	Message, Field string
}

// maxAnnounced is the most characters of a progress line the status
// region says.
const maxAnnounced = 160

// announced returns a progress line as the status region says it: its
// first line, cut to maxAnnounced characters, so a provider's error
// doesn't read its whole stderr aloud.
func announced(text string) string {
	line, _, cut := strings.Cut(strings.TrimSpace(text), "\n")
	line = strings.TrimSpace(line)
	r := []rune(line)
	if !cut && len(r) <= maxAnnounced {
		return line
	}
	// The ellipsis takes the last of the maxAnnounced characters.
	if len(r) > maxAnnounced-1 {
		line = strings.TrimSpace(string(r[:maxAnnounced-1]))
	}
	return line + "…"
}

// span writes a duration as the progress log shows it: 38s, 2m 5s, 1h 2m.
func span(d time.Duration) string {
	d = d.Round(time.Second)
	switch {
	case d < time.Minute:
		return strconv.Itoa(int(d/time.Second)) + "s"
	case d < time.Hour:
		return strconv.Itoa(int(d/time.Minute)) + "m " + strconv.Itoa(int(d%time.Minute/time.Second)) + "s"
	}
	return strconv.Itoa(int(d/time.Hour)) + "h " + strconv.Itoa(int(d%time.Hour/time.Minute)) + "m"
}

// progress returns the log's lines for a server now in state, and how
// long its last start took to reach running when it is running: from
// its create, or from the start after its last stop.
func progress(evs []vms.Event, state vms.State) ([]progressLine, string) {
	out := make([]progressLine, len(evs))
	var runFrom time.Time
	var readyIn string
	stopped := false
	for i, e := range evs {
		at := e.At.UTC()
		l := progressLine{ID: e.ID, Mark: "done", Text: e.Detail, Time: at.Format("15:04:05"), ISO: at.Format(time.RFC3339)}
		if l.Text == "" {
			l.Text = e.Kind
		}
		if e.Kind == "error" {
			l.Mark = "failed"
		}
		// A bootstrap step's line names the step and its status before
		// its detail; an attempt that failed is marked as an error is.
		if e.Kind == vms.EventStep && e.Step != "" {
			l.Text = e.Step + " " + e.Status
			if e.Detail != "" {
				l.Text += ": " + e.Detail
			}
			if e.Status == vms.StatusFailed || e.Status == vms.StatusRetrying {
				l.Mark = "failed"
			}
		}
		if e.Kind == "state" {
			switch s := vms.State(strings.SplitN(e.Detail, ":", 2)[0]); {
			case s == vms.StateFailed:
				l.Mark = "failed"
			case s == vms.StatePending, s == vms.StateBootstrapping && stopped:
				runFrom, stopped = e.At, false
			case s == vms.StateStopped:
				stopped = true
			case s == vms.StateRunning && !runFrom.IsZero():
				readyIn = span(e.At.Sub(runFrom))
			}
		}
		if i+1 < len(evs) {
			l.After = span(evs[i+1].At.Sub(e.At))
		} else if l.Mark == "done" && slices.Contains(transitional, state) {
			l.Mark = "active"
		}
		out[i] = l
	}
	if state != vms.StateRunning {
		readyIn = ""
	}
	return out, readyIn
}

// serverDetail renders a server's detail page with status, saying that
// the refused action ("" for none) was refused.
func (u *UI) serverDetail(w http.ResponseWriter, r *http.Request, v vms.VM, cursor string, status int, refused string) {
	u.serverDetailWith(w, r, v, cursor, status, refused, detailError{})
}

// serverDetailWith is serverDetail, saying why a timers card's form was
// refused when derr has a message.
func (u *UI) serverDetailWith(w http.ResponseWriter, r *http.Request, v vms.VM, cursor string, status int, refused string,
	derr detailError) {
	evs, err := u.vms.Events(r.Context(), v.ID)
	if err != nil {
		u.serversFailed(w, r, err)
		return
	}
	// A user the server is shared with gets what their grants hold
	// (§7.17.1); its owner and admins everything.
	p := auth.FromContext(r.Context())
	reach, err := vmsapi.ReachOf(r.Context(), p, v)
	if err != nil {
		u.serversFailed(w, r, err)
		return
	}
	for i, e := range evs {
		evs[i] = e.For(reach.Owner)
	}
	// The page follows the server's own stream from where its log was
	// read, appending the lines that come after.
	d := &serverDetailView{VM: viewServer(v, u.clock.Now(), actsAsAdmin(r)), Error: refusedMessage("The server", refused),
		StreamURL: "/api/vms/" + url.PathEscape(v.ID) + "/stream?" + url.Values{events.AfterParam: {cursor}}.Encode()}
	if refused == refusedQuota {
		d.Error = u.quotaRefusal(r, "The server", v.OwnerID, v.ID)
	}
	d.ReloadURL = d.VM.Href
	if d.Error != "" {
		d.ReloadURL += "?" + url.Values{refusedParam: {refused}}.Encode()
	}
	if d.Error == "" && r.URL.Query().Get(warnedParam) != "" {
		d.Warnings = u.quotaNotes(r, v.OwnerID, v.ID)
		// The live reloads keep showing them.
		d.ReloadURL += "?" + url.Values{warnedParam: {"1"}}.Encode()
	}
	d.VM.CanStart = d.VM.CanStart && reach.Can(permissions.ServerStop)
	d.VM.CanStop = d.VM.CanStop && reach.Can(permissions.ServerStop)
	d.VM.CanTerminate = d.VM.CanTerminate && reach.Can(permissions.ServerTerminate)
	if !reach.Owner {
		d.VM.SharedBy = v.OwnerName
	}
	if d.VM.TerminalHref, err = u.terminalHref(r.Context(), p, v); err != nil {
		u.serversFailed(w, r, err)
		return
	}
	d.VM.HostShellHref = u.hostShellHref(r.Context(), p, v, d.VM.TerminalHref)
	d.HomeApply = canApplyHome(auth.FromContext(r.Context()), v)
	d.DotfilesRun = u.dotfiles != nil && d.HomeApply
	d.SecretsRefresh = u.secrets != nil && d.HomeApply
	d.VM.Provider = v.ProviderID
	if info, err := u.providers.Get(r.Context(), v.ProviderID); err == nil {
		d.VM.Provider = info.Name
	}
	if d.Sessions, err = u.recentSessions(r, pki.KindVM, v.ID); err != nil {
		u.serversFailed(w, r, err)
		return
	}
	d.ShowSessions = u.sessions != nil
	d.Joins = u.joins(r, v.ID)
	// The volumes and the sync home are the owner's.
	if reach.Owner {
		if d.Secrets, err = u.secretsHealth(r.Context(), v); err != nil {
			u.serversFailed(w, r, err)
			return
		}
		if d.Storage, err = u.storage(r.Context(), v); err != nil {
			u.serversFailed(w, r, err)
			return
		}
		if d.Sync, err = u.syncCard(r.Context(), v); err != nil {
			u.serversFailed(w, r, err)
			return
		}
	}
	t, err := u.vms.TimersOf(r.Context(), v)
	if err != nil {
		u.serversFailed(w, r, err)
		return
	}
	d.VM.Timers = viewTimers(t, u.clock.Now())
	if d.Forms, err = u.timerForms(r, v, actsAsAdmin(r)); err != nil {
		u.serversFailed(w, r, err)
		return
	}
	if !reach.Owner {
		// Pausing takes the pause permission, and extending is the
		// owner's.
		d.Forms.CanPause = d.Forms.CanPause && reach.Can(permissions.ServerPause)
		d.Forms.CanExtend, d.Forms.NoResume = false, !reach.Can(permissions.ServerPause)
	}
	warningActions(&d.VM, d.Forms, "")
	if d.Previews, err = u.previewsCard(r, v); err != nil {
		u.serversFailed(w, r, err)
		return
	}
	if d.Previews != nil && !reach.Can(permissions.ServerPreviews) {
		d.Previews.readOnly()
	}
	if d.Sharing, err = u.sharingCard(r, v, reach); err != nil {
		u.serversFailed(w, r, err)
		return
	}
	if derr.Field == previewField && d.Previews != nil {
		d.Previews.Error = derr.Message
	} else if derr.Field == sharingField && d.Sharing != nil {
		d.Sharing.Error = derr.Message
	} else {
		d.Forms.Field, d.TimerError = derr.Field, derr.Message
	}
	d.Progress, d.ReadyIn = progress(evs, v.State)
	d.Announce = v.Name + " is " + string(v.State) + "."
	if n := len(d.Progress); n > 0 {
		d.Announce += " " + announced(d.Progress[n-1].Text)
	}
	u.renderStatus(w, r, status, "server", pageData{Title: v.Name, Nav: nav("Servers"), Page: d})
}

func (u *UI) serverPage(w http.ResponseWriter, r *http.Request) {
	cursor := u.feed.Hub().Cursor()
	v, _, err := vmsapi.Allowed(r.Context(), u.vms, auth.FromContext(r.Context()), chi.URLParam(r, "id"), "")
	if err != nil {
		u.serversFailed(w, r, err)
		return
	}
	u.serverDetail(w, r, v, cursor, http.StatusOK, r.URL.Query().Get(refusedParam))
}

// refusedParam names, in a page's query, the server action that was
// refused, so the page says so: refused=start|stop|terminate.
const refusedParam = "refused"

// refusedDone are the server actions as a refusal says them.
var refusedDone = map[string]string{"start": "started", "stop": "stopped", "terminate": "terminated"}

// refusedMessage says that subject (the server, or its name) couldn't
// take the action, or is "" for an action that isn't one. It names the
// action, not the state, so a later reload of the page doesn't word it
// from a state that now allows it.
func refusedMessage(subject, action string) string {
	if action == refusedSync {
		return subject + " couldn't be terminated: " + (&vms.SyncUnpushedError{}).Message() + "."
	}
	if action == refusedHome {
		return subject + " couldn't be started: its owner's sync home is being restored, moved or deleted. Try again once that is done."
	}
	done, ok := refusedDone[action]
	if !ok {
		return ""
	}
	return subject + " couldn't be " + done + " in the state it was in."
}

// serverAction returns the handler of a server action: it acts through
// the service with the API's access rules, then goes back to the page
// the form's back field names (the home page or the server's). When the
// state doesn't allow it, an htmx form gets the server's page with why,
// and a plain one is sent back with the refused action in the query, so
// a reload doesn't post again.
func (u *UI) serverAction(action, permission string, do func(s *vms.Service, ctx context.Context, id string) (vms.VM, jobs.Job, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if fp := parseForm(w, r, maxFormBody); fp != nil {
			http.Error(w, fp.msg, fp.status)
			return
		}
		ctx := r.Context()
		v, _, err := vmsapi.Allowed(ctx, u.vms, auth.FromContext(ctx), chi.URLParam(r, "id"), permission)
		if err != nil {
			u.serversFailed(w, r, err)
			return
		}
		done, _, err := do(u.vms, ctx, v.ID)
		if err != nil {
			refused := action
			if _, ok := errors.AsType[*quotas.ExceededError](err); ok {
				refused = refusedQuota
			} else if _, ok := errors.AsType[*vms.SyncUnpushedError](err); ok {
				refused = refusedSync
			} else if errors.Is(err, vms.ErrVolumeState) {
				refused = refusedHome
			} else if !errors.Is(err, vms.ErrState) && !errors.Is(err, vms.ErrOwnerDisabled) {
				u.serversFailed(w, r, err)
				return
			}
			if r.Header.Get("HX-Request") != "true" {
				back := url.Values{refusedParam: {refused}}
				target := serversPage + "/" + v.ID
				if r.PostForm.Get("back") == "home" {
					back.Set("vm", v.ID)
					target = "/"
				}
				seeOther(w, target+"?"+back.Encode())
				return
			}
			cursor := u.feed.Hub().Cursor()
			if cur, gerr := u.vms.Get(ctx, v.ID); gerr == nil {
				v = cur
			}
			u.serverDetail(w, r, v, cursor, http.StatusConflict, refused)
			return
		}
		query := ""
		if len(done.Warnings) > 0 {
			query = "?" + url.Values{warnedParam: {"1"}}.Encode()
		}
		if r.PostForm.Get("back") == "home" {
			if query != "" {
				query = "?" + url.Values{warnedParam: {"1"}, "vm": {v.ID}}.Encode()
			}
			seeOther(w, "/"+query)
			return
		}
		seeOther(w, serversPage+"/"+v.ID+query)
	}
}

// --- the home page's cards ------------------------------------------------

// cardsView is the home page's server cards.
type cardsView struct {
	SignedIn bool
	Cards    []serverView
	Count    int
	// Quota is the line beside the heading: the servers in use of the
	// user's quota, and the month's hours and cost (§7.21).
	Quota     string
	StreamURL string
}

// serverCards returns the signed-in user's own servers, newest first,
// for the home page.
func (u *UI) serverCards(r *http.Request) (*cardsView, error) {
	p := auth.FromContext(r.Context())
	if u.vms == nil || p == nil {
		return &cardsView{}, nil
	}
	cursor := u.feed.Hub().Cursor()
	f := vms.Filter{}
	vmsapi.Narrow(p, &f)
	f.OwnerID = p.User.ID
	list, err := u.vms.List(r.Context(), f)
	if err != nil {
		return nil, err
	}
	c := &cardsView{SignedIn: true, Count: len(list), Quota: u.quotaLine(r, p.User.ID, len(list)),
		StreamURL: streamURL(url.Values{"mine": {"1"}}, cursor)}
	now := u.clock.Now()
	list = list[:min(len(list), maxCards)]
	ts, err := u.vms.TimersOfAll(r.Context(), list)
	if err != nil {
		return nil, err
	}
	for i, v := range list {
		s := viewServer(v, now, false)
		s.Timers = viewTimers(ts[i], now)
		if s.Timers != nil && s.Timers.Warning != nil {
			// The cards are the viewer's own servers; only one with a
			// warning reads its template's rules, for the banner's
			// buttons.
			f, err := u.timerForms(r, v, p.ActsAsAdmin())
			if err != nil {
				return nil, err
			}
			warningActions(&s, f, "home")
		}
		c.Cards = append(c.Cards, s)
	}
	return c, nil
}

// homeRefusal says which server's card on the home page couldn't take
// which action, from the query a refused card's form comes back with
// (refused and vm), or is "".
func (u *UI) homeRefusal(r *http.Request) string {
	q := r.URL.Query()
	p := auth.FromContext(r.Context())
	if u.vms == nil || p == nil || q.Get(refusedParam) == "" {
		return ""
	}
	v, err := vmsapi.Visible(r.Context(), u.vms, p, q.Get("vm"))
	if err != nil {
		return ""
	}
	if q.Get(refusedParam) == refusedQuota {
		return u.quotaRefusal(r, v.Name, v.OwnerID, v.ID)
	}
	return refusedMessage(v.Name, q.Get(refusedParam))
}

// homeWarnings are the quota warnings of the start a card on the home
// page made, from the query it came back with (warned and vm).
func (u *UI) homeWarnings(r *http.Request) []string {
	q := r.URL.Query()
	p := auth.FromContext(r.Context())
	if u.vms == nil || p == nil || q.Get(warnedParam) == "" {
		return nil
	}
	v, err := vmsapi.Visible(r.Context(), u.vms, p, q.Get("vm"))
	if err != nil {
		return nil
	}
	return u.quotaNotes(r, v.OwnerID, v.ID)
}

// --- the live stream ------------------------------------------------------

// serversStream serves GET /ui/vms/stream: an activity event whenever a
// lifecycle entry about a server the caller sees is recorded, and a
// warning event whenever the pending warning of one changes (§7.22), as
// when activity moves the deadline it warned of, so a page reloads its
// servers. Each event's data is the server's id. vm limits it to one
// server, and mine to the caller's own.
func (u *UI) serversStream(w http.ResponseWriter, r *http.Request) {
	p := auth.FromContext(r.Context())
	if p == nil {
		http.Error(w, "Sign in to see servers.", http.StatusUnauthorized)
		return
	}
	q := r.URL.Query()
	id, mine := q.Get("vm"), q.Get("mine") != ""
	// The servers shared with the caller, as they are now: a change to
	// them ends the stream, and the page's next one reads them again.
	shared, err := p.SharedServers(r.Context())
	if err != nil {
		u.serversFailed(w, r, err)
		return
	}
	u.feed.Hub().Serve(w, r, events.StreamOptions{
		Key: activity.StreamKey(activity.Viewer{ID: p.User.ID}, u.clientIP(r)),
		Filter: func(ev events.Event) bool {
			vmID, owner, ok := streamedServer(ev)
			if !ok || (id != "" && vmID != id) {
				return false
			}
			if _, ok := shared[vmID]; ok {
				return true
			}
			return (!mine || owner == p.User.ID) && vmsapi.Sees(p, vms.VM{ID: vmID, OwnerID: owner})
		},
		Render: func(ev events.Event) ([]byte, error) {
			vmID, _, _ := streamedServer(ev)
			return []byte(vmID), nil
		},
	})
}

// streamedServer returns the server, and its owner, of a hub event the
// servers' stream passes on: a lifecycle entry about a server, or a
// change of a server's pending warning.
func streamedServer(ev events.Event) (id, owner string, ok bool) {
	switch d := ev.Data.(type) {
	case activity.Entry:
		ok = ev.Type == activity.EventType && d.Kind == activity.KindLifecycle && d.TargetType == "vm" && d.TargetID != ""
		return d.TargetID, d.OwnerID, ok
	case vms.WarningEvent:
		return d.VMID, d.OwnerID, ev.Type == vms.StreamWarning
	}
	return "", "", false
}

// --- failures -------------------------------------------------------------

// serversFailed answers a servers page that couldn't be served: 404 for
// a server the caller can't see, and 500 otherwise.
func (u *UI) serversFailed(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, vms.ErrNotFound) {
		u.renderStatus(w, r, http.StatusNotFound, "server-missing", pageData{Title: "No such server", Nav: nav("Servers")})
		return
	}
	if errors.Is(err, vmsapi.ErrNotAllowed) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		http.Error(w, "The server is shared with you without the permission this needs.", http.StatusForbidden)
		return
	}
	u.logger.Error("ui: a servers page failed", slog.String("error", err.Error()),
		slog.String("request_id", server.RequestID(r.Context())))
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	http.Error(w, "The page could not be rendered.", http.StatusInternalServerError)
}

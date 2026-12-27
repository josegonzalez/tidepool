package ui

import (
	"cmp"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/hosts"
	"github.com/josegonzalez/tidepool/internal/server"
)

// The host profile editor (PRD §7.35.2, §14.9): admins list host profiles,
// create, rename, publish and delete them. It works as the template editor
// does (tplpages.go), but a version applies to the profile's hosts at once,
// so publishing names what changes and how many hosts it reaches.

// profilesPage lists the host profiles.
const profilesPage = "/admin/host-profiles"

// profileRows are the editor's rows, which hold every host profile field
// (hostprofiles_test.go checks).
var profileRows = []rowDef{
	{Label: "About", Fields: []fieldDef{text("description", "Description", widthLong)}},
	{Label: "Enforcement", Fields: []fieldDef{
		choice("enforcement", "ways in", "gateway_only", "direct_allowed"), check("gateway_sshd", "sshd for the gateway alone"),
	}, Note: "gateway_only closes keys and passwords on a host once an admin confirms it on the host's page. With direct_allowed they stay open, and Tidepool doesn't record logins with them; " +
		"users can also log in to the host's direct address with certificates from Tidepool, which the host itself records, and whoever logs in with a shell can avoid that"},
	{Label: "Logins", Fields: []fieldDef{
		choice("login_mode", "login mode", "mapped", "created", "both"), check("sudo", "sudo for created accounts"),
	}, Note: "sudo does nothing with mapped, which creates no accounts"},
	{Label: "Access", Fields: []fieldDef{check("standing_access", "standing access")},
		Note: "without it every session needs a grant, an admin's too"},
	{Label: "Requests", Fields: []fieldDef{
		text("jit_max_duration", "at most", widthShort),
		{Key: "approvers", Label: "approvers", Input: inputChecks, Options: []string{"admins", "label_approvers"}},
		choice("approvals_required", "approvals needed", "1", "2"), check("breakglass", "break-glass"),
		choice("grant_expiry", "when a grant ends", "end", "continue"),
	}},
	{Label: "Recording", Fields: []fieldDef{choice("recording", "record", "output", "output_input", "off")},
		Note: "output_input also captures typed secrets"},
	{Label: retentionRow, Fields: []fieldDef{
		text("recording_retention.archive_after", "archive after", widthShort),
		text("recording_retention.local", "local copy", widthShort), text("recording_retention.archive", "archived copy", widthShort),
	}, Note: "from the session's end"},
	{Label: "Sessions", Fields: []fieldDef{
		text("sessions.max_duration", "longest", widthShort), text("sessions.idle_disconnect", "idle disconnect", widthShort),
	}, Note: "an idle disconnect of off never ends idle sessions"},
	{Label: "Jobs", Fields: []fieldDef{check("jobs.allowed", "allowed"), text("jobs.max_runtime", "longest job", widthShort)},
		Note: "the longest job counts only while jobs are allowed"},
	{Label: "Previews", Fields: []fieldDef{
		choice("previews.access", "access", "owner_choice", "private", "public"),
		number("previews.rate_limit.rps", "rate /s"), number("previews.rate_limit.burst", "burst"),
	}},
}

// profileVersion is a version in the editor's history, with the keys it
// changed.
type profileVersion struct {
	Version int
	By, At  string
	Changed string
	Current bool
}

// profileEditor is the editor page's data.
type profileEditor struct {
	adminFrame
	// New is the page that creates a profile.
	New bool
	ID  string
	// Name is the name in the form and PublishedName the one stored.
	Name, PublishedName string
	// BaseName is the name the form was made from, which a save checks is
	// still the profile's.
	BaseName string
	// NameError says that Error is about the name.
	NameError bool
	// Unknown are the keys the current version sets that this version of
	// Tidepool doesn't know, which publishing removes.
	Unknown []string
	// Version is the current one, and BaseVersion the one the form was made
	// from.
	Version, BaseVersion int
	Conflict             bool
	Rows                 []editorRow
	Versions             []profileVersion
	Problems             []string
	// Broken is that the profile as it is has values that can't be used, so
	// that publishing repairs it, also with no change to what is shown.
	Broken bool
	Hosts  int
}

// Action is where the editor's form posts.
func (e *profileEditor) Action() string {
	if e.New {
		return profilesPage
	}
	return profileHref(e.ID)
}

// NextVersion is the version publishing makes.
func (e *profileEditor) NextVersion() int { return e.Version + 1 }

// HostCount is how many hosts use the profile, in words.
func (e *profileEditor) HostCount() string { return hostCount(e.Hosts) }

func hostCount(n int) string { return itoa(n) + " " + plural(n, "host") }

func profileHref(id string) string { return profilesPage + "/" + url.PathEscape(id) }

type profileRow struct {
	Name, Href, Description, Updated string
	Version, Problems                int
	Hosts                            string
}

type profileList struct {
	adminFrame
	Rows []profileRow
}

func (u *UI) profileBase() map[string]string { return u.cfg().HostProfileBase().FlatValues() }

// profileFields are the editor's rows with what is shown.
func (u *UI) profileFields(shown, published fieldState, problems []string) []editorRow {
	return u.withFloor(fillRows(profileRows, config.HostProfileFieldKinds(), "host", shown, published, u.profileBase(), problems))
}

func publishedProfile(p hosts.Profile) fieldState {
	return fieldState{values: p.Settings.FlatValues(), set: keySet(p.Spec.Keys())}
}

// profileEditorFor is the editor showing p at its current version.
func (u *UI) profileEditorFor(r *http.Request, p hosts.Profile) (*profileEditor, error) {
	vs, err := u.hosts.Versions(r.Context(), p.ID)
	if err != nil {
		return nil, err
	}
	e := &profileEditor{ID: p.ID, Name: p.Name, PublishedName: p.Name, BaseName: p.Name, Unknown: p.Spec.UnknownKeys(), Version: p.Version, BaseVersion: p.Version,
		Problems: p.Problems, Broken: len(p.Problems) > 0 || p.Spec == "", Hosts: p.Hosts}
	e.Rows = u.profileFields(publishedProfile(p), publishedProfile(p), p.Problems)
	for i, v := range vs {
		before, spec := u.cfg().HostProfileBase(), config.EmptyHostProfileSpec
		if i+1 < len(vs) {
			before, spec = vs[i+1].Settings, vs[i+1].Spec
		}
		e.Versions = append(e.Versions, profileVersion{Version: v.Version, By: cmp.Or(v.PublishedByName, v.PublishedBy),
			At:      v.PublishedAt.UTC().Format("2006-01-02 15:04 UTC"),
			Changed: strings.Join(config.ChangedHostProfileKeys(before, v.Settings, spec, v.Spec), ", "), Current: v.Version == p.Version})
	}
	return e, nil
}

func (u *UI) renderProfile(w http.ResponseWriter, r *http.Request, status int, e *profileEditor) {
	title := "New host profile"
	if !e.New {
		title = "Host profile " + e.PublishedName
	}
	notice, problem := e.Notice, e.Error
	e.adminFrame = u.newFrame(profilesPage, "")
	e.Back, e.Notice, e.Error = &link{Label: "Host profiles", Href: profilesPage}, notice, problem
	u.renderStatus(w, r, status, "host-profile", pageData{Title: title, Nav: nav("Admin"), Page: e})
}

func (u *UI) profilesList(w http.ResponseWriter, r *http.Request) {
	ps, err := u.hosts.Profiles(r.Context())
	if err != nil {
		u.failProfiles(w, r, err)
		return
	}
	d := &profileList{adminFrame: u.newFrame(profilesPage, "Host profiles")}
	for _, p := range ps {
		d.Rows = append(d.Rows, profileRow{Name: p.Name, Href: profileHref(p.ID), Description: p.Settings.Description, Version: p.Version,
			Problems: len(p.Problems), Hosts: hostCount(p.Hosts), Updated: p.UpdatedAt.UTC().Format("2006-01-02 15:04 UTC")})
	}
	if r.URL.Query().Get("deleted") != "" {
		d.Notice = "Deleted the host profile."
	}
	u.renderPage(w, r, "host-profiles", pageData{Title: "Host profiles", Nav: nav("Admin"), Page: d})
}

func (u *UI) newProfilePage(w http.ResponseWriter, r *http.Request) {
	defaults := fieldState{values: u.profileBase()}
	u.renderProfile(w, r, http.StatusOK, &profileEditor{New: true, Rows: u.profileFields(defaults, defaults, nil)})
}

func (u *UI) hostProfilePage(w http.ResponseWriter, r *http.Request) {
	p, err := u.hosts.Profile(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		u.failProfiles(w, r, err)
		return
	}
	e, err := u.profileEditorFor(r, p)
	if err != nil {
		u.failProfiles(w, r, err)
		return
	}
	// Fixed text, with only a number checked against the profile: the query
	// string is anyone's to write.
	q := r.URL.Query()
	n, err := strconv.Atoi(q.Get("published"))
	switch {
	case err == nil && n >= 1 && n <= p.Version:
		e.Notice = "Published version " + itoa(n) + "."
	case q.Get("renamed") != "":
		e.Notice = "Renamed the host profile."
	case q.Get("saved") != "":
		e.Notice = "Nothing changed, so no version was published."
	case q.Get("created") != "":
		e.Notice = "Created the host profile."
	}
	u.renderProfile(w, r, http.StatusOK, e)
}

// errNoScript is a form that the page's script didn't fill in. Which fields
// inherit could then only be guessed from the defaults, and where those
// changed since the page was made, a guess would fix the old ones in the
// profile.
var errNoScript = errors.New("ui: the host profile editor's script didn't run")

func (u *UI) createHostProfile(w http.ResponseWriter, r *http.Request) {
	if !readTemplateForm(w, r) {
		return
	}
	base, name := u.profileBase(), r.PostForm.Get("name")
	values, shown := submittedRows(r, profileRows, config.HostProfileFieldKinds(), base, nil)
	var p hosts.Profile
	err := errNoScript
	if scripted(r) {
		p, err = u.hosts.CreateProfile(r.Context(), auth.FromContext(r.Context()).User.ID, name, config.HostProfileSpecFromValues(values))
	}
	if err != nil {
		u.failProfile(w, r, &profileEditor{New: true, Name: name}, shown, fieldState{values: base}, err)
		return
	}
	seeOther(w, profileHref(p.ID)+"?created=1")
}

func (u *UI) saveHostProfile(w http.ResponseWriter, r *http.Request) {
	if !readTemplateForm(w, r) {
		return
	}
	p, err := u.hosts.Profile(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		u.failProfiles(w, r, err)
		return
	}
	// Publishing over another version or name than the form was made from is
	// refused.
	from, err := strconv.Atoi(r.PostForm.Get("base_version"))
	baseName := r.PostForm.Get("base_name")
	if err != nil || baseName == "" {
		http.Error(w, "The form could not be read.", http.StatusBadRequest)
		return
	}
	values, shown := submittedRows(r, profileRows, config.HostProfileFieldKinds(), u.profileBase(), keySet(p.Spec.Keys()))
	spec := config.HostProfileSpecFromValues(values)
	c := hosts.ProfileChange{Spec: &spec, BaseVersion: &from, BaseName: &baseName}
	if name := r.PostForm.Get("name"); name != baseName {
		c.Name = &name
	}
	var out hosts.Published
	err = errNoScript
	if scripted(r) {
		out, err = u.hosts.UpdateProfile(r.Context(), auth.FromContext(r.Context()).User.ID, p.ID, c)
	}
	if err != nil {
		e, verr := u.profileEditorFor(r, p)
		if verr != nil {
			u.failProfiles(w, r, verr)
			return
		}
		e.BaseVersion, e.BaseName, e.Name = from, baseName, r.PostForm.Get("name")
		u.failProfile(w, r, e, shown, publishedProfile(p), err)
		return
	}
	to := profileHref(p.ID)
	switch {
	case out.NewVersion:
		to += "?published=" + itoa(out.Profile.Version)
	case c.Name != nil:
		to += "?renamed=1"
	default:
		to += "?saved=1"
	}
	seeOther(w, to)
}

func (u *UI) deleteHostProfile(w http.ResponseWriter, r *http.Request) {
	p, err := u.hosts.Profile(r.Context(), chi.URLParam(r, "id"))
	if err == nil {
		err = u.hosts.DeleteProfile(r.Context(), p.ID)
	}
	if errors.Is(err, hosts.ErrProfileInUse) {
		e, verr := u.profileEditorFor(r, p)
		if verr == nil {
			e.Error = "Nothing was deleted: a host, a join token that can still be used, or a permission set uses this profile."
			u.renderProfile(w, r, http.StatusConflict, e)
			return
		}
		err = verr
	}
	if err != nil {
		u.failProfiles(w, r, err)
		return
	}
	seeOther(w, profilesPage+"?deleted=1")
}

// failProfile shows the editor again with what was submitted (shown) and
// why nothing was saved; the page counts its changes from published.
func (u *UI) failProfile(w http.ResponseWriter, r *http.Request, e *profileEditor, shown, published fieldState, err error) {
	status := http.StatusConflict
	var problems []string
	ie, invalid := errors.AsType[*hosts.InvalidError](err)
	switch {
	case invalid:
		status, problems = http.StatusBadRequest, ie.Problems
		e.Error = "Nothing was published. Fix the fields below."
		if at := slices.IndexFunc(problems, func(p string) bool { return strings.HasPrefix(p, "name: ") }); at >= 0 {
			e.NameError = true
			e.Error = "Nothing was published. The name " + strings.TrimPrefix(problems[at], "name: ") + "."
		}
	case errors.Is(err, hosts.ErrNameTaken):
		e.NameError = true
		e.Error = "Nothing was published. Another host profile has that name."
	case errors.Is(err, errNoScript):
		status = http.StatusBadRequest
		e.Error = "Nothing was published: this page needs JavaScript, which didn't run. Reload the page and try again."
	case errors.Is(err, hosts.ErrRenamed):
		e.Conflict = true
		e.Error = "Nothing was published: someone renamed the host profile since you opened this page. Your changes are kept below."
	case errors.Is(err, hosts.ErrVersionConflict):
		e.Conflict = true
		e.Error = "Nothing was published: someone published v" + itoa(e.Version) + " since you opened this page. Your changes are kept below."
	default:
		u.failProfiles(w, r, err)
		return
	}
	e.Problems = problems
	e.Rows = u.profileFields(shown, published, problems)
	u.renderProfile(w, r, status, e)
}

// failProfiles answers an error the host profile pages can't show in a
// form.
func (u *UI) failProfiles(w http.ResponseWriter, r *http.Request, err error) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	if errors.Is(err, hosts.ErrNotFound) {
		http.Error(w, "There is no such host profile.", http.StatusNotFound)
		return
	}
	u.logger.Error("ui: the host profile pages failed", slog.String("error", err.Error()), slog.String("request_id", server.RequestID(r.Context())))
	http.Error(w, "Something went wrong. Try again; the request ID names the problem in the server log.", http.StatusInternalServerError)
}

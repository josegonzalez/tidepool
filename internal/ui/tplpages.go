package ui

import (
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
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/templates"
)

// The template editor (PRD §7.2, §7.28, ui-layout.md): admins list
// templates, create them, rename them, publish new versions and delete
// them. Every field shows the value in effect; one the current version
// doesn't set inherits from the defaults block and is marked ↺. Editing
// a field sets it, and resetting it inherits again. Drafts live only in
// the page, which warns before leaving it with unpublished changes.

// templatesPage lists the templates.
const templatesPage = "/admin/templates"

// maxTemplateForm caps the editor's form, which holds a setup script of
// up to 64 KiB.
const maxTemplateForm = 512 << 10

// Field widths and kinds of the editor's inputs.
const (
	widthShort = "short"
	widthMid   = "mid"
	widthLong  = "long"

	inputText     = "text"
	inputNumber   = "number"
	inputCheck    = "check"
	inputSelect   = "select"
	inputChecks   = "checks"
	inputTextarea = "textarea"
	// inputHomeFiles is the home files' count and a link to their page,
	// which edits them (tplhome.go): they aren't the form's.
	inputHomeFiles = "homefiles"
	// inputSecretRefs is the secret refs' count and a link to the same
	// page, which edits them too.
	inputSecretRefs = "secretrefs"
)

// fieldDef is one field of the editor.
type fieldDef struct {
	Key     string
	Label   string
	Input   string
	Width   string
	Options []string
}

// rowDef is one row of the editor, a group of fields.
type rowDef struct {
	Label  string
	Fields []fieldDef
	// Note is shown after the fields, such as the recording warning.
	Note string
}

func text(key, label, width string) fieldDef {
	return fieldDef{Key: key, Label: label, Input: inputText, Width: width}
}
func number(key, label string) fieldDef {
	return fieldDef{Key: key, Label: label, Input: inputNumber, Width: widthShort}
}
func check(key, label string) fieldDef { return fieldDef{Key: key, Label: label, Input: inputCheck} }
func choice(key, label string, options ...string) fieldDef {
	return fieldDef{Key: key, Label: label, Input: inputSelect, Options: options}
}

// editorRows are the editor's rows, in the order of the chosen design;
// they hold every template field (tplpages_test.go checks).
var editorRows = []rowDef{
	{Label: "About", Fields: []fieldDef{text("description", "Description", widthLong)}},
	{Label: "Infra", Fields: []fieldDef{
		text("provider", "Provider", widthMid), text("image", "Image", widthMid), text("size", "Size", widthMid),
		choice("arch", "Arch", "amd64", "arm64"), text("regions", "Regions", widthMid),
		choice("agent_install", "Agent", "cloud_init", "prebaked"), check("devcontainers", "devcontainers"),
		check("sudo", "owner sudo"), check("sharing", "sharing"),
	}},
	{Label: "Provider options", Fields: []fieldDef{{Key: "provider_options", Label: "One name=value per line, as the provider documents",
		Input: inputTextarea}}},
	{Label: "Lifecycle", Fields: []fieldDef{
		text("idle_timeout", "Idle", widthShort), choice("idle_action", "then", "stop", "terminate"),
		text("max_lifetime", "Lifetime", widthShort), choice("lifetime_action", "then", "stop", "terminate"),
		text("warnings", "Warnings", widthMid),
		{Key: "activity_signals", Label: "Signals", Input: inputChecks, Options: config.ActivitySignals},
	}},
	{Label: "Agent load", Fields: []fieldDef{
		number("agent_load.cpu_percent", "CPU %"), text("agent_load.window", "over", widthShort),
		text("agent_load.processes", "Processes", widthMid),
	}},
	{Label: "Pause", Fields: []fieldDef{
		check("pause.allowed", "allowed"), text("pause.max", "longest", widthShort), text("pause.max_total", "most in all", widthShort),
		check("pause.holds_lifetime", "holds lifetime"),
	}},
	{Label: "Extend", Fields: []fieldDef{
		check("extend.allowed", "allowed"), text("extend.max_total", "most in all", widthShort),
	}},
	{Label: "Sessions", Fields: []fieldDef{
		number("sessions.max_per_user", "Per user"), text("sessions.max_duration", "longest", widthShort),
		text("sessions.idle_disconnect", "idle disconnect", widthShort),
	}},
	{Label: "Storage", Fields: []fieldDef{
		choice("home.mode", "Home", "block", "sync", "network"), text("home.size", "size", widthShort),
		choice("home.second_server", "second server", "refuse", "fresh", "snapshot_copy", "require_network"),
		text("home.excludes", "sync excludes", widthMid), text("data.size", "Data", widthShort),
		text("data.mount_path", "at", widthMid), text("data.expiry", "kept for", widthShort),
		text("snapshots.schedule", "Snapshots", widthMid), number("snapshots.keep", "keep"),
		text("data_seed.snapshot", "data seed snapshot", widthMid), text("sync.push_interval", "sync every", widthShort),
	}},
	{Label: "Network home", Fields: []fieldDef{
		choice("home_network.unreachable", "When unreachable", "fail", "local"),
		text("home_network.credentials", "credentials", widthMid),
		{Key: "home_network.mount_script", Label: "Mount script, run as root at every boot", Input: inputTextarea},
		{Key: "home_network.unmount_script", Label: "Unmount script, run as root at stop and terminate", Input: inputTextarea},
	}, Note: "for home mode network; local gives a temporary home on the server's disk, with a warning in every session"},
	{Label: "Home seed", Fields: []fieldDef{
		choice("home_seed.mode", "Seed", "files", "volume"), {Key: "home_files", Label: "Home files", Input: inputHomeFiles},
		text("home_seed.snapshot", "snapshot", widthMid), check("home_seed.user_snapshots", "users may seed from snapshots"),
	}},
	{Label: "Secrets", Fields: []fieldDef{{Key: "secret_refs", Label: "Secret refs", Input: inputSecretRefs},
		text("secrets.refresh_interval", "refresh every", widthShort)},
		Note: "fetched by each server from a secret store, and given to the owner's sessions as variables or files; each server keeps the interval of the version it was made with, also when a later version turns it off"},
	{Label: "Network", Fields: []fieldDef{
		choice("network.mode", "Mode", "private", "public"), check("network.direct_access", "direct access"),
		choice("network.reachability", "reachability", "tunnel", "private_network"),
	}},
	{Label: "Recording", Fields: []fieldDef{choice("recording", "Record", "output", "output_input", "off")},
		Note: "output_input also captures typed secrets"},
	{Label: retentionRow, Fields: []fieldDef{
		text("recording_retention.archive_after", "archive after", widthShort),
		text("recording_retention.local", "local copy", widthShort), text("recording_retention.archive", "archived copy", widthShort),
	}, Note: "from the session's end"},
	{Label: "Previews", Fields: []fieldDef{
		choice("previews.access", "Access", "owner_choice", "private", "public"),
		number("previews.rate_limit.rps", "rate /s"), number("previews.rate_limit.burst", "burst"),
	}},
	{Label: "Agent offline", Fields: []fieldDef{
		text("agent.offline_grace", "After", widthShort), choice("agent.offline_action", "then", "stop", "none"),
	}},
	{Label: "Connect", Fields: []fieldDef{choice("connect.on_stopped", "When stopped", "create", "prompt", "refuse")}},
	{Label: "Pool", Fields: []fieldDef{
		choice("pool.mode", "Mode", "off", "fixed", "schedule"), number("pool.size", "size"),
		text("pool.schedule", "schedule", widthLong), text("pool.time_zone", "time zone", widthMid),
		text("pool.region", "region", widthShort), text("pool.max_age", "max age", widthShort),
	}, Note: "a schedule is windows separated by commas, such as weekdays 08:00-18:00 3"},
	{Label: "Jobs", Fields: []fieldDef{
		text("jobs.max_runtime", "Longest", widthShort), check("jobs.use_pool", "use the pool"),
		check("jobs.attach_volumes", "attach volumes"), number("retries.attempts", "Attempts"),
		text("retries.initial_backoff", "backoff", widthShort),
	}},
	{Label: "Setup script", Fields: []fieldDef{{Key: "setup_script", Label: "Runs as root on every new server", Input: inputTextarea}}},
}

// editorField is a field as the editor shows it.
type editorField struct {
	fieldDef
	// Name is the field with its row, as the list of changes names it.
	Name string
	// From names the defaults it inherits from: "global", or "host".
	From string
	// Value is the value shown, and Default what the field inherits,
	// both as text; lists are comma-separated.
	Value   string
	Default string
	// Set is a field the form sets; the others inherit.
	Set bool
	// Published and PublishedSet are the field as the current version
	// has it (the defaults, on a new template), which the page counts
	// unpublished changes from: after a failed save, Value and Set are
	// what was submitted.
	Published    string
	PublishedSet bool
	// Error is the problem with the field, after a failed save.
	Error string
}

// fieldState is the editor's fields: their values and which are set.
type fieldState struct {
	values map[string]string
	set    map[string]bool
}

// Checked reports whether a checkbox, or the option of a checkbox group,
// is on.
func (f editorField) Checked(option string) bool {
	if f.Input == inputCheck {
		return f.Value == "true"
	}
	return slices.Contains(splitList(f.Value), option)
}

// privilegedOption is the provider option line the editor warns about:
// the Docker provider's privileged runtime is root on its host (PRD
// §7.3.5). pages/templates.js reads the lines the same way as they are
// typed.
const privilegedOption = "runtime=privileged"

// Privileged reports whether the provider options field sets
// runtime=privileged, as the editor reads its lines.
func (f editorField) Privileged() bool {
	if f.Key != "provider_options" {
		return false
	}
	return slices.Contains(strings.Split(config.NormalizeOptionLines(f.Value), "\n"), privilegedOption)
}

type editorRow struct {
	Label  string
	Fields []editorField
	Note   string
}

// DockerRoot reports whether the form turns devcontainers on and owner
// sudo off, which the editor warns about: building devcontainers puts
// the owner in the docker group, and the docker group makes them root
// on the server whatever sudo says (PRD §7.20.3). pages/templates.js
// reads the two boxes the same way as they are ticked.
func (e *templateEditor) DockerRoot() bool {
	on := map[string]bool{}
	for _, row := range e.Rows {
		for _, f := range row.Fields {
			if f.Key == "devcontainers" || f.Key == "sudo" {
				on[f.Key] = f.Checked("")
			}
		}
	}
	return on["devcontainers"] && !on["sudo"]
}

// versionView is one published version in the editor's history.
type versionView struct {
	Version     int
	By          string
	At          string
	ApplyPolicy bool
	Current     bool
}

// templateEditor is the editor page's data.
type templateEditor struct {
	// adminFrame is the admin sidebar; its Notice and Error are the
	// editor's own fields below.
	adminFrame
	// New is the page that creates a template.
	New  bool
	ID   string
	Name string
	// PublishedName is the name as stored, and BaseName the one the form was
	// made from, which a save checks is still the template's.
	PublishedName, BaseName string
	// Unknown are the keys the current version sets that this version of
	// Tidepool doesn't know, which publishing removes.
	Unknown []string
	Source  string
	Version int
	// ApplyPolicy is the publish dialog's choice, after a failed save.
	ApplyPolicy bool
	// BaseVersion is the version the form was made from, which a publish
	// checks is still current.
	BaseVersion int
	// Conflict is a publish refused because someone published since the
	// page was loaded.
	Conflict bool
	ReadOnly bool
	Hidden   bool
	Rows     []editorRow
	Versions []versionView
	// HomeFiles is how many home files the current version has, and
	// SecretRefs how many secret refs.
	HomeFiles  int
	SecretRefs int
	// LimitedStores are the stores whose secret id each scheduled refresh
	// uses once (limitedStores).
	LimitedStores []string
	// Error explains a failed save, and Problems lists what makes the
	// template invalid.
	Error    string
	Problems []string
	// NameError says that the name can't be used.
	NameError bool
	// Notice confirms what the last save did.
	Notice string
}

// Action is where the editor's form posts.
func (e *templateEditor) Action() string {
	if e.New {
		return templatesPage
	}
	return templatesPage + "/" + url.PathEscape(e.ID)
}

// NextVersion is the version publishing makes.
func (e *templateEditor) NextVersion() int { return e.Version + 1 }

// templateRow is one template in the list.
type templateRow struct {
	ID, Name, Source, Provider, Updated string
	Version                             int
	Usable, Hidden                      bool
	Problems                            int
}

// templateList is the list page's data.
type templateList struct {
	adminFrame
	Rows   []templateRow
	Notice string
}

func splitList(s string) []string {
	var out []string
	for part := range strings.SplitSeq(s, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

// normalize writes a field's value as FlatValues does, so a value can be
// compared with what a field inherits; a list whose order means nothing
// is sorted.
func normalize(key, kind, v string) string {
	switch kind {
	case config.FieldList:
		list := splitList(v)
		if slices.Contains(config.SetKeys, key) {
			slices.Sort(list)
		}
		return strings.Join(list, ", ")
	case config.FieldInt:
		return strings.TrimSpace(v)
	case config.FieldMap:
		return config.NormalizeOptionLines(v)
	}
	return v
}

// editorRowsFor fills in the rows from shown (the fields the form
// shows), published (the current version's) and base (what the template
// inherits).
func editorRowsFor(shown, published fieldState, base map[string]string, problems []string) []editorRow {
	return fillRows(editorRows, config.TemplateFieldKinds(), "global", shown, published, base, problems)
}

// fillRows is editorRowsFor for the rows of any editor, whose fields have
// the kinds and inherit from the from defaults.
func fillRows(defs []rowDef, kinds map[string]string, from string, shown, published fieldState, base map[string]string, problems []string) []editorRow {
	errs := map[string]string{}
	for _, p := range problems {
		key, msg, _ := strings.Cut(p, ": ")
		key, _, _ = strings.Cut(key, "[")
		// A problem with one of a map's entries is shown on the map,
		// naming the entry.
		if top, entry, ok := strings.Cut(key, "."); ok && kinds[top] == config.FieldMap {
			key, msg = top, entry+": "+msg
		}
		if _, ok := errs[key]; !ok {
			errs[key] = msg
		}
	}
	rows := make([]editorRow, len(defs))
	for i, r := range defs {
		rows[i] = editorRow{Label: r.Label, Note: r.Note, Fields: make([]editorField, len(r.Fields))}
		for j, f := range r.Fields {
			rows[i].Fields[j] = editorField{fieldDef: f, Name: r.Label + ": " + f.Label, From: from, Value: shown.values[f.Key], Default: base[f.Key], Set: shown.set[f.Key],
				Published: published.values[f.Key], PublishedSet: published.set[f.Key], Error: errs[f.Key]}
		}
	}
	return rows
}

// retentionRow is the label of the editor's recording retention row.
const retentionRow = "Retention"

// withFloor adds retention.recordings.floor, when it sets one, to the
// recording retention row's note, as the least its local and archived
// copy may be set to (§7.16).
func (u *UI) withFloor(rows []editorRow) []editorRow {
	f := u.cfg().Retention.Recordings.Floor
	var parts []string
	if f.Local > 0 {
		parts = append(parts, "local copy "+config.FormatDuration(f.Local.Std()))
	}
	if f.Archive > 0 {
		parts = append(parts, "archived copy "+config.FormatDuration(f.Archive.Std()))
	}
	if len(parts) == 0 {
		return rows
	}
	for i := range rows {
		if rows[i].Label == retentionRow {
			rows[i].Note += "; at least the floor: " + strings.Join(parts, ", ")
		}
	}
	return rows
}

func keySet(keys []string) map[string]bool {
	out := map[string]bool{}
	for _, k := range keys {
		out[k] = true
	}
	return out
}

// published is t's fields as its current version has them.
func published(t templates.Template) fieldState {
	return fieldState{values: t.Settings.FlatValues(), set: keySet(t.Spec.Keys())}
}

// editorFor is the editor showing t at its current version.
func (u *UI) editorFor(t templates.Template, vs []templates.Version) *templateEditor {
	e := &templateEditor{ID: t.ID, Name: t.Name, PublishedName: t.Name, BaseName: t.Name, Source: t.Source, Version: t.Version, BaseVersion: t.Version,
		ReadOnly: t.ReadOnly(), Hidden: t.HiddenByConfig, Problems: t.Problems, HomeFiles: len(t.Settings.HomeFiles),
		SecretRefs: len(t.Settings.SecretRefs)}
	if !t.ReadOnly() {
		e.Unknown = t.Spec.UnknownKeys()
	}
	e.Rows = u.withFloor(editorRowsFor(published(t), published(t), u.templates.Base().FlatValues(), t.Problems))
	for _, v := range vs {
		by := v.PublishedByName
		if by == "" {
			by = v.PublishedBy
		}
		e.Versions = append(e.Versions, versionView{Version: v.Version, By: by, At: v.PublishedAt.UTC().Format("2006-01-02 15:04 UTC"),
			ApplyPolicy: v.ApplyPolicy, Current: v.Version == t.Version})
	}
	return e
}

// submitted reads the editor's posted fields: the spec they make and
// the fields shown. A field is set when the version set it or its value
// differs from what it inherits, unless the form resets it; lists whose
// order means nothing, such as a group of checkboxes, are compared as
// sets, so a page sent without JavaScript doesn't set untouched fields.
func submitted(r *http.Request, base map[string]string, current map[string]bool) (config.TemplateSpec, fieldState) {
	spec, shown := submittedRows(r, editorRows, config.TemplateFieldKinds(), base, current)
	return config.SpecFromValues(spec), shown
}

// submittedRows is submitted for the rows of any editor, whose fields have
// the kinds; it returns the values of the fields that are set. A form that
// the page's script filled in lists the fields it has and those that
// inherit, so the others are set, also to what they would inherit. One it
// doesn't have, as this version of Tidepool is newer than the page,
// inherits.
func submittedRows(r *http.Request, defs []rowDef, kinds, base map[string]string, current map[string]bool) (map[string]string, fieldState) {
	inherit, sent := keySet(strings.Fields(r.PostForm.Get("inherit"))), keySet(strings.Fields(r.PostForm.Get("fields")))
	byScript := scripted(r)
	shown := map[string]string{}
	set := map[string]bool{}
	spec := map[string]string{}
	for _, row := range defs {
		for _, f := range row.Fields {
			if f.Input == inputHomeFiles || f.Input == inputSecretRefs {
				continue
			}
			var v string
			switch f.Input {
			case inputCheck:
				v = strconv.FormatBool(r.PostForm.Get("f."+f.Key) == "true")
			case inputChecks:
				v = strings.Join(r.PostForm["f."+f.Key], ", ")
			default:
				v = r.PostForm.Get("f." + f.Key)
			}
			if f.Input == inputTextarea {
				// Browsers send a textarea's lines with CRLF.
				v = strings.ReplaceAll(v, "\r\n", "\n")
			}
			kind := kinds[f.Key]
			if inherit[f.Key] || byScript && !sent[f.Key] || (!byScript && !current[f.Key] && normalize(f.Key, kind, v) == normalize(f.Key, kind, base[f.Key])) {
				shown[f.Key] = base[f.Key]
				continue
			}
			shown[f.Key] = v
			set[f.Key] = true
			spec[f.Key] = v
		}
	}
	return spec, fieldState{values: shown, set: set}
}

// scripted reports whether the editor's script filled in the form.
func scripted(r *http.Request) bool { return r.PostForm.Get("fields") != "" }

func (u *UI) templatesList(w http.ResponseWriter, r *http.Request) {
	ts, err := u.templates.List(r.Context())
	if err != nil {
		u.failTemplates(w, r, err)
		return
	}
	data := &templateList{}
	for _, t := range ts {
		data.Rows = append(data.Rows, templateRow{ID: t.ID, Name: t.Name, Source: t.Source, Provider: t.Settings.Provider,
			Version: t.Version, Usable: t.Usable(), Hidden: t.HiddenByConfig, Problems: len(t.Problems),
			Updated: t.UpdatedAt.UTC().Format("2006-01-02 15:04 UTC")})
	}
	if r.URL.Query().Get("deleted") != "" {
		// Fixed text: the query string is anyone's to write.
		data.Notice = "Deleted the template."
	}
	data.adminFrame = u.newFrame(templatesPage, "Templates")
	u.renderPage(w, r, "templates", pageData{Title: "Templates", Nav: nav("Admin"), Page: data})
}

func (u *UI) newTemplatePage(w http.ResponseWriter, r *http.Request) {
	base := u.templates.Base().FlatValues()
	defaults := fieldState{values: base}
	e := &templateEditor{New: true, Rows: u.withFloor(editorRowsFor(defaults, defaults, base, nil))}
	e.adminFrame = u.editorFrame()
	u.renderPage(w, r, "template", pageData{Title: "New template", Nav: nav("Admin"), Page: e})
}

func (u *UI) templatePage(w http.ResponseWriter, r *http.Request) {
	t, err := u.templates.Get(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		u.failTemplates(w, r, err)
		return
	}
	vs, err := u.templates.Versions(r.Context(), t.ID)
	if err != nil {
		u.failTemplates(w, r, err)
		return
	}
	e := u.editorFor(t, vs)
	e.LimitedStores = u.limitedStores(r.Context(), t.Settings)
	// The notices are fixed text, with only a version number checked
	// against the template: the query string is anyone's to write.
	q := r.URL.Query()
	n, err := strconv.Atoi(q.Get("published"))
	switch {
	case err == nil && n >= 1 && n <= t.Version:
		e.Notice = "Published version " + strconv.Itoa(n) + "."
	case q.Get("renamed") != "":
		e.Notice = "Renamed the template."
	case q.Get("saved") != "":
		e.Notice = "Nothing changed, so no version was published."
	case q.Get("created") != "":
		e.Notice = "Created the template."
	}
	e.adminFrame = u.editorFrame()
	u.renderPage(w, r, "template", pageData{Title: "Template " + t.Name, Nav: nav("Admin"), Page: e})
}

func readTemplateForm(w http.ResponseWriter, r *http.Request) bool {
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
		http.Error(w, "The form must be sent as application/x-www-form-urlencoded.", http.StatusUnsupportedMediaType)
		return false
	}
	server.LimitBody(w, r, maxTemplateForm)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "The form could not be read.", http.StatusBadRequest)
		return false
	}
	return true
}

func (u *UI) createTemplate(w http.ResponseWriter, r *http.Request) {
	if !readTemplateForm(w, r) {
		return
	}
	base := u.templates.Base().FlatValues()
	spec, shown := submitted(r, base, nil)
	name := r.PostForm.Get("name")
	t, err := u.templates.Create(r.Context(), auth.FromContext(r.Context()).User.ID, name, spec)
	if err != nil {
		e := &templateEditor{New: true, Name: name}
		u.failEditor(w, r, e, shown, fieldState{values: base}, base, spec, err)
		return
	}
	seeOther(w, templatesPage+"/"+url.PathEscape(t.ID)+"?created=1")
}

// errUnnamed is a publish from a page that couldn't say that it removes
// fields, as it is from before the editor did.
var errUnnamed = errors.New("ui: the page didn't name the fields that publishing removes")

// errIncomplete is a form with some of the editor's fields: neither a page that
// publishes nor one that can only rename sends it.
var errIncomplete = errors.New("ui: the form lacks some of the template's fields")

func (u *UI) saveTemplate(w http.ResponseWriter, r *http.Request) {
	if !readTemplateForm(w, r) {
		return
	}
	t, err := u.templates.Get(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		u.failTemplates(w, r, err)
		return
	}
	base := u.templates.Base().FlatValues()
	spec, shown := submitted(r, base, keySet(t.Spec.Keys()))
	// Saving over another name than the form was made from is refused. A page
	// from before it sent that name can't ask for a rename: its name is then
	// the one it was made from.
	name, baseName := r.PostForm.Get("name"), r.PostForm.Get("base_name")
	older := baseName == ""
	if older {
		baseName = name
	}
	change := templates.Change{ApplyPolicy: r.PostForm.Get("apply_policy") == "true"}
	if baseName != "" {
		change.BaseName = &baseName
	}
	if name != "" && name != baseName {
		change.Name = &name
	}
	baseVersion := t.Version
	if n, err := strconv.Atoi(r.PostForm.Get("base_version")); err == nil {
		baseVersion = n
	}
	// The fields of a page that can only rename are disabled, so it sends
	// none, whatever the template allows by now.
	fields := false
	for key := range r.PostForm {
		fields = fields || strings.HasPrefix(key, "f.")
	}
	complete := r.PostForm.Has("f.provider")
	if complete && t.Source == templates.SourceDatabase {
		// The home files and secret refs are edited on their own page,
		// and kept.
		spec = spec.WithHomeFiles(t.Settings.HomeFiles).WithSecretRefs(t.Settings.SecretRefs)
		change.Spec = &spec
		change.BaseVersion = &baseVersion
	}
	var out templates.Published
	switch {
	case fields && !complete:
		err = errIncomplete
	case fields && older && len(t.Spec.UnknownKeys()) > 0:
		// Whatever the template's name, version or visibility: those may be
		// others by the time of the write, which checks them.
		err = errUnnamed
	default:
		out, err = u.templates.Update(r.Context(), auth.FromContext(r.Context()).User.ID, t.ID, change)
	}
	if err != nil {
		// Read again, as another save may have been why.
		var gerr error
		if t, gerr = u.templates.Get(r.Context(), t.ID); gerr != nil {
			u.failTemplates(w, r, gerr)
			return
		}
		vs, _ := u.templates.Versions(r.Context(), t.ID)
		e := u.editorFor(t, vs)
		if fields && t.Source == templates.SourceDatabase {
			// What was typed stays in fields that can be copied from, and can be
			// sent again, so the page says what that removes.
			e.ReadOnly, e.Unknown = false, t.Spec.UnknownKeys()
		}
		if !complete {
			// The fields that weren't sent are as they were. Unchecked boxes
			// aren't sent either, but the page's script lists them. It also lists
			// the disabled ones of a page that can only rename.
			spec = t.Spec
			stored, listed := published(t), keySet(strings.Fields(r.PostForm.Get("fields")))
			for _, row := range editorRows {
				for _, f := range row.Fields {
					unchecked := fields && listed[f.Key] && (f.Input == inputCheck || f.Input == inputChecks)
					if !r.PostForm.Has("f."+f.Key) && !unchecked {
						shown.values[f.Key], shown.set[f.Key] = stored.values[f.Key], stored.set[f.Key]
					}
				}
			}
		}
		e.ApplyPolicy = change.ApplyPolicy
		e.LimitedStores = u.limitedStores(r.Context(), t.Settings)
		e.BaseVersion = baseVersion
		if baseName != "" {
			e.BaseName = baseName
		}
		if name != "" {
			e.Name = name
		}
		u.failEditor(w, r, e, shown, published(t), base, spec, err)
		return
	}
	target := templatesPage + "/" + url.PathEscape(t.ID)
	switch {
	case out.NewVersion:
		target += "?published=" + strconv.Itoa(out.Template.Version)
	case change.Name != nil:
		target += "?renamed=1"
	default:
		target += "?saved=1"
	}
	seeOther(w, target)
}

func (u *UI) deleteTemplate(w http.ResponseWriter, r *http.Request) {
	t, err := u.templates.Get(r.Context(), chi.URLParam(r, "id"))
	if err == nil {
		err = u.templates.Delete(r.Context(), t.ID)
	}
	if err != nil {
		u.failTemplates(w, r, err)
		return
	}
	seeOther(w, templatesPage+"?deleted=1")
}

// failEditor shows the editor again with what was submitted (shown) and
// why it couldn't be saved; the page counts its changes from published.
func (u *UI) failEditor(w http.ResponseWriter, r *http.Request, e *templateEditor, shown, published fieldState, base map[string]string,
	spec config.TemplateSpec, err error) {
	status := http.StatusBadRequest
	var problems []string
	ie, invalid := errors.AsType[*templates.InvalidError](err)
	switch {
	case invalid:
		problems = ie.Problems
		e.NameError = slices.ContainsFunc(problems, func(p string) bool { return strings.HasPrefix(p, "name: ") })
		e.Error = "The template can't be saved: fix the fields below."
	case errors.Is(err, templates.ErrNameTaken):
		e.NameError = true
		status, e.Error = http.StatusConflict, "Another template has that name. Choose another."
	case errors.Is(err, templates.ErrConfigManaged):
		status, e.Error = http.StatusConflict, "This template is managed in the configuration file; change it there."
		if e.Source == templates.SourceDatabase {
			e.Conflict = true
			e.Error = "Nothing was published: the configuration file declares a template with this name since you opened this page. Your changes are kept below."
		}
	case errors.Is(err, errIncomplete):
		e.Error = "Nothing was published: some of the fields weren't sent, and show what is stored. Your changes are kept below."
	case errors.Is(err, errUnnamed):
		status = http.StatusConflict
		e.Error = "Nothing was published: your page was opened before an upgrade and didn't say that publishing removes the fields named below. Publish again to remove them. Your changes are kept below."
	case errors.Is(err, templates.ErrRenamed):
		status, e.Conflict = http.StatusConflict, true
		e.Error = "Nothing was published: someone renamed the template since you opened this page. Your changes are kept below."
	case errors.Is(err, templates.ErrVersionConflict):
		status, e.Conflict = http.StatusConflict, true
		e.Error = "Someone published a new version since you opened this page, so yours wasn't published. Your changes are kept below."
	default:
		u.failTemplates(w, r, err)
		return
	}
	if !invalid {
		var rerr error
		if _, problems, rerr = u.templates.Resolve(r.Context(), spec); rerr != nil {
			u.failTemplates(w, r, rerr)
			return
		}
	}
	e.Problems = problems
	e.Rows = u.withFloor(editorRowsFor(shown, published, base, problems))
	title := "New template"
	if !e.New {
		title = "Template " + e.PublishedName
	}
	e.adminFrame = u.editorFrame()
	u.renderStatus(w, r, status, "template", pageData{Title: title, Nav: nav("Admin"), Page: e})
}

// failTemplates answers an error the templates pages can't show in
// their forms.
func (u *UI) failTemplates(w http.ResponseWriter, r *http.Request, err error) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	switch {
	case errors.Is(err, templates.ErrNotFound):
		http.Error(w, "There is no such template.", http.StatusNotFound)
	case errors.Is(err, templates.ErrConfigManaged):
		http.Error(w, "This template is managed in the configuration file; change it there.", http.StatusConflict)
	case errors.Is(err, templates.ErrInUse):
		http.Error(w, "A server uses this template; terminate its servers first.", http.StatusConflict)
	default:
		u.logger.Error("ui: the templates pages failed", slog.String("error", err.Error()),
			slog.String("request_id", server.RequestID(r.Context())))
		http.Error(w, "Something went wrong. Try again; the request ID names the problem in the server log.", http.StatusInternalServerError)
	}
}

// editorFrame is the admin sidebar of a template's page, with Templates
// current.
func (u *UI) editorFrame() adminFrame {
	f := u.newFrame(templatesPage, "")
	f.Back = &link{Label: "Templates", Href: templatesPage}
	return f
}

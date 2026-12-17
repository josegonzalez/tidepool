package ui

import (
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/providers"
)

// The providers pages (PRD §7.3, §7.25.1): every provider with its
// health, and an editor for database providers. A database provider's
// script is chosen from the executable files in the scripts folder,
// which whoever runs the server fills; the pages never write one. Its
// variables are chosen from those the configuration file allows
// (providers_allowed_env). The environment's values are secret: the
// editor shows whether each is set and takes a new value to replace it,
// never showing the old one.
const adminProvidersPage = "/admin/providers"

// providersView is the providers page: every provider, the
// configuration file's first, and the form that makes one.
type providersView struct {
	adminFrame
	Providers []providerRow
	// Scripts are the scripts folder's executables and Folder the
	// folder, for the create form's picker.
	Scripts []string
	Folder  string
	// The create form's values after an error.
	Name, Script, Timeout string
}

// providerRow is a provider in the list.
type providerRow struct {
	ID, Name, Type, Script string
	Config, Hidden         bool
	Degraded               bool
	LastError              string
}

// providerView is a provider's page: its editor, or its settings read
// only for one the configuration file declares or hides, and its health.
type providerView struct {
	adminFrame
	ID, Name, Type  string
	Config, Hidden  bool
	ReadOnly        bool
	Updated         dateText
	Script, Timeout string
	Scripts         []scriptOption
	Folder          string
	Env             []providers.EnvInfo
	// PassEnv is a declared provider's passed variables.
	PassEnv string
	// NewEnvNames are the allowed variables the provider doesn't set yet,
	// for the new variable's picker.
	NewEnvNames []string
	Degraded    bool
	HealthSince dateText
	LastError   string
	Unsupported string
	NewEnvName  string
	// ScriptProblem says why the provider's script can't be run now.
	ScriptProblem string
}

// scriptOption is a choice of the script picker.
type scriptOption struct {
	Name     string
	Selected bool
	// Missing marks the provider's script when it is no longer in the
	// folder, so the page can say so.
	Missing bool
}

// timeoutText is a timeout as the forms show it: empty for the default.
func timeoutText(d time.Duration) string {
	if d == 0 || d == config.DefaultProviderTimeout.Std() {
		return ""
	}
	return config.FormatDuration(d)
}

func (u *UI) loadProviders(r *http.Request) (*providersView, error) {
	list, err := u.providers.List(r.Context())
	if err != nil {
		return nil, err
	}
	scripts, err := u.providers.Scripts()
	if err != nil {
		return nil, err
	}
	v := &providersView{adminFrame: u.newFrame(adminProvidersPage, "Providers"), Scripts: scripts, Folder: u.providers.ScriptDir()}
	for _, p := range list {
		v.Providers = append(v.Providers, providerRow{ID: p.ID, Name: p.Name, Type: p.Type, Script: p.Script.Path,
			Config: p.Source == providers.SourceConfig, Hidden: p.HiddenByConfig,
			Degraded: p.Health == providers.HealthDegraded, LastError: p.LastError})
	}
	return v, nil
}

func (u *UI) showProviders(w http.ResponseWriter, r *http.Request, notice string, err error, form func(*providersView)) {
	v, lerr := u.loadProviders(r)
	if lerr != nil {
		u.failed(w, r, "admin-providers", "Providers", adminProvidersPage, lerr)
		return
	}
	v.Notice = notice
	if form != nil {
		form(v)
	}
	u.renderAdmin(w, r, http.StatusOK, "admin-providers", "Providers", v, err)
}

func (u *UI) providersPage(w http.ResponseWriter, r *http.Request) {
	notice := ""
	if r.URL.Query().Get("deleted") != "" {
		notice = "The provider is deleted."
	}
	u.showProviders(w, r, notice, nil, nil)
}

// parseTimeout reads a timeout field; empty is the default.
func parseTimeout(s string) (*time.Duration, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		var d time.Duration
		return &d, nil
	}
	d, err := config.ParseDuration(s)
	if err != nil {
		return nil, &providers.InputError{Field: "timeout", Msg: "must be a duration such as 10m or 1h"}
	}
	return &d, nil
}

func (u *UI) createProvider(w http.ResponseWriter, r *http.Request) {
	if fp := parseForm(w, r, maxFormBody); fp != nil {
		u.showProviders(w, r, "", fp, nil)
		return
	}
	f := r.PostForm
	name, scriptName, timeout := strings.TrimSpace(f.Get("name")), f.Get("script"), f.Get("timeout")
	keep := func(v *providersView) { v.Name, v.Script, v.Timeout = name, scriptName, timeout }
	d, err := parseTimeout(timeout)
	var p providers.Info
	if err == nil {
		if scriptName == "" {
			err = errNoChoice
		} else {
			p, err = u.providers.Create(r.Context(), providers.Input{Name: &name, Script: &scriptName, Timeout: d})
		}
	}
	if err != nil {
		u.showProviders(w, r, "", err, keep)
		return
	}
	seeOther(w, adminProvidersPage+"/"+url.PathEscape(p.ID)+"?saved=created")
}

// providerNotices are the notices of the changes that redirect to a
// provider's page.
var providerNotices = map[string]string{
	"created":    "The provider is made. Add the variables its script needs below; templates can name it now.",
	"saved":      "The provider is saved.",
	"rescripted": "The provider is saved. Its script changed, so its variables' values were cleared: give them again for the new script.",
}

// scriptOptions are the picker's choices: the folder's scripts, and the
// provider's own when it is no longer there.
func scriptOptions(scripts []string, current string) []scriptOption {
	out := make([]scriptOption, 0, len(scripts)+1)
	for _, s := range scripts {
		out = append(out, scriptOption{Name: s, Selected: s == current})
	}
	if current != "" && !slices.Contains(scripts, current) {
		out = append([]scriptOption{{Name: current, Selected: true, Missing: true}}, out...)
	}
	return out
}

func (u *UI) loadProvider(r *http.Request, id string) (*providerView, error) {
	p, err := u.providers.Get(r.Context(), id)
	if err != nil {
		return nil, err
	}
	v := &providerView{adminFrame: u.newFrame(adminProvidersPage, p.Name), ID: p.ID, Name: p.Name, Type: p.Type,
		Config: p.Source == providers.SourceConfig, Hidden: p.HiddenByConfig, ReadOnly: p.ReadOnly(),
		Script: p.Script.Path, Timeout: timeoutText(p.Script.Timeout.Std()), Folder: u.providers.ScriptDir(),
		Env: p.Env, PassEnv: strings.Join(p.PassEnv, ", "), Degraded: p.Health == providers.HealthDegraded,
		LastError: p.LastError}
	v.Back = &link{Label: "Providers", Href: adminProvidersPage}
	if !p.UpdatedAt.IsZero() {
		v.Updated = dateOf(p.UpdatedAt)
	}
	if !p.HealthSince.IsZero() {
		v.HealthSince = dateOf(p.HealthSince)
	}
	modes := make([]string, len(p.Unsupported))
	for i, m := range p.Unsupported {
		modes[i] = string(m)
	}
	v.Unsupported = strings.Join(modes, ", ")
	if p.Source == providers.SourceDatabase {
		scripts, err := u.providers.Scripts()
		if err != nil {
			return nil, err
		}
		v.Scripts = scriptOptions(scripts, p.Script.Path)
		for _, name := range u.providers.AllowedEnv() {
			if !slices.ContainsFunc(p.Env, func(e providers.EnvInfo) bool { return e.Name == name }) {
				v.NewEnvNames = append(v.NewEnvNames, name)
			}
		}
		if _, err := providers.ResolveScript(v.Folder, p.Script.Path); err != nil {
			se, _ := errors.AsType[*providers.ScriptError](err)
			v.ScriptProblem = se.Msg
		}
	}
	return v, nil
}

// showProvider renders a provider's page after a change; form, when set,
// puts the form's values back.
func (u *UI) showProvider(w http.ResponseWriter, r *http.Request, notice string, err error, form func(*providerView)) {
	v, lerr := u.loadProvider(r, chi.URLParam(r, "id"))
	if lerr != nil {
		u.failed(w, r, "admin-provider", "Provider", adminProvidersPage, lerr)
		return
	}
	v.Notice = notice
	if err != nil && form != nil {
		form(v)
	}
	u.renderAdmin(w, r, http.StatusOK, "admin-provider", v.Name, v, err)
}

func (u *UI) providerPage(w http.ResponseWriter, r *http.Request) {
	u.showProvider(w, r, providerNotices[r.URL.Query().Get("saved")], nil, nil)
}

// providerForm reads the editor into a change to a provider whose script
// is current: the script, only when another is chosen, as a new one
// clears the variables' values; the timeout; a new value for each
// variable given one (env.NAME), the variables to remove (env_remove),
// and a new variable.
func providerForm(f url.Values, current string) (providers.Input, error) {
	in := providers.Input{Env: map[string]*string{}}
	if script := f.Get("script"); script != current {
		in.Script = &script
	}
	d, err := parseTimeout(f.Get("timeout"))
	if err != nil {
		return in, err
	}
	in.Timeout = d
	for k, vals := range f {
		if name, ok := strings.CutPrefix(k, "env."); ok && vals[0] != "" {
			in.Env[name] = &vals[0]
		}
	}
	for _, name := range f["env_remove"] {
		in.Env[name] = nil
	}
	if name := strings.TrimSpace(f.Get("env_new_name")); name != "" {
		value := f.Get("env_new_value")
		in.Env[name] = &value
	}
	return in, nil
}

func (u *UI) saveProvider(w http.ResponseWriter, r *http.Request) {
	if fp := parseForm(w, r, maxFormBody); fp != nil {
		u.showProvider(w, r, "", fp, nil)
		return
	}
	f := r.PostForm
	keep := func(v *providerView) {
		if v.ReadOnly {
			return
		}
		// What was typed stays, but never a secret value.
		v.Script, v.Timeout, v.NewEnvName = f.Get("script"), f.Get("timeout"), f.Get("env_new_name")
		for i := range v.Scripts {
			v.Scripts[i].Selected = v.Scripts[i].Name == v.Script
		}
	}
	id := chi.URLParam(r, "id")
	p, err := u.providers.Get(r.Context(), id)
	var in providers.Input
	if err == nil {
		in, err = providerForm(f, p.Script.Path)
	}
	var saved providers.Info
	if err == nil {
		saved, err = u.providers.Update(r.Context(), id, in)
	}
	if err != nil {
		u.showProvider(w, r, "", err, keep)
		return
	}
	notice := "saved"
	if in.Script != nil && slices.ContainsFunc(p.Env, func(e providers.EnvInfo) bool { return e.Set }) &&
		saved.Script.Path != p.Script.Path {
		notice = "rescripted"
	}
	seeOther(w, adminProvidersPage+"/"+url.PathEscape(id)+"?saved="+notice)
}

func (u *UI) deleteProvider(w http.ResponseWriter, r *http.Request) {
	if err := u.providers.Delete(r.Context(), chi.URLParam(r, "id")); err != nil {
		u.showProvider(w, r, "", err, nil)
		return
	}
	seeOther(w, adminProvidersPage+"?deleted=1")
}

// providerError explains an error of the providers pages, or answers 0.
func providerError(err error) (int, string) {
	if ue, ok := errors.AsType[*providers.InUseError](err); ok {
		return http.StatusConflict, "Templates use this provider: " + strings.Join(ue.Templates, ", ") + ". Change them to use another provider first."
	}
	if ie, ok := errors.AsType[*providers.InputError](err); ok {
		msg := ie.Msg
		if ie.Field == "script.path" {
			msg = "The script " + msg + "."
		} else {
			msg = "The " + strings.ReplaceAll(ie.Field, "_", " ") + " " + msg + "."
		}
		return http.StatusBadRequest, msg
	}
	switch {
	case errors.Is(err, providers.ErrNameTaken):
		return http.StatusConflict, "That name is taken. Names are unique without regard to case, and include the providers in the configuration file."
	case errors.As(err, new(*providers.HiddenError)):
		return http.StatusConflict, "A provider of the same name in the configuration file is used instead of this one, so this one can only be deleted."
	case errors.Is(err, providers.ErrConfigManaged):
		return http.StatusConflict, "This provider is managed in the configuration file; change it there. A provider the file hides can only be deleted."
	case errors.Is(err, providers.ErrNotFound):
		return http.StatusNotFound, "That provider no longer exists. Reload the page."
	}
	return 0, ""
}

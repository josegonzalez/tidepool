package ui

import (
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/secrets"
	"github.com/josegonzalez/tidepool/internal/secretstores"
	"github.com/josegonzalez/tidepool/internal/server"
)

// The secrets pages (PRD §7.19): the admins' secret stores, and the
// account's Secrets tab, where a user keeps their own secret refs. A
// store says where secrets are and how a server's identity token is
// presented to it; a ref says which secret, and the variable or file a
// server gets it as. No page takes, holds or shows a secret's value:
// servers fetch them from the store themselves.
const (
	adminStoresPage = "/admin/secret-stores"
	secretsPath     = "/account/secrets"
)

// storesView is the secret stores page: every store, the configuration
// file's first, and the form that makes one.
type storesView struct {
	adminFrame
	Stores []storeRow
	// Problems are what an admin should fix, each naming its store.
	Problems []string
	Types    []string
	// New is the create form's values after an error.
	New secrets.Store
}

// storeRow is a store in the list.
type storeRow struct {
	ID, Name, Type, Audience string
	UserRefs, Config, Hidden bool
}

// storeView is a store's page: its editor, or its settings read only
// for one the configuration file declares or hides.
type storeView struct {
	adminFrame
	ID       string
	Store    secrets.Store
	Config   bool
	Hidden   bool
	ReadOnly bool
	Updated  dateText
	// Problems are what an admin should fix about the store.
	Problems []string
}

// Vault, AWS, GCP and Azure say which fields a store's form shows.
func (v *storeView) Vault() bool { return v.Store.Type == secrets.TypeVault }
func (v *storeView) AWS() bool   { return v.Store.Type == secrets.TypeAWS }
func (v *storeView) GCP() bool   { return v.Store.Type == secrets.TypeGCP }
func (v *storeView) Azure() bool { return v.Store.Type == secrets.TypeAzure }

func (u *UI) showStores(w http.ResponseWriter, r *http.Request, notice string, err error, form *secrets.Store) {
	list, lerr := u.secrets.List(r.Context())
	if lerr != nil {
		u.failed(w, r, "admin-secret-stores", "Secret stores", adminStoresPage, lerr)
		return
	}
	v := &storesView{adminFrame: u.newFrame(adminStoresPage, "Secret stores"), Types: secrets.Types,
		New: secrets.Store{Type: secrets.TypeVault}}
	for _, s := range list {
		v.Stores = append(v.Stores, storeRow{ID: s.ID, Name: s.Name, Type: s.Type, Audience: s.Audience, UserRefs: s.UserRefs,
			Config: s.Source == secretstores.SourceConfig, Hidden: s.HiddenByConfig})
	}
	problems, lerr := u.secrets.Problems(r.Context())
	if lerr != nil {
		u.failed(w, r, "admin-secret-stores", "Secret stores", adminStoresPage, lerr)
		return
	}
	for _, p := range problems {
		if p.Missing {
			v.Problems = append(v.Problems, p.Msg)
		} else {
			v.Problems = append(v.Problems, p.Store+": "+p.Msg)
		}
	}
	v.Notice = notice
	if form != nil {
		v.New = *form
	}
	u.renderAdmin(w, r, http.StatusOK, "admin-secret-stores", "Secret stores", v, err)
}

func (u *UI) storesPage(w http.ResponseWriter, r *http.Request) {
	notice := ""
	if r.URL.Query().Get("deleted") != "" {
		notice = "The secret store is deleted."
	}
	u.showStores(w, r, notice, nil, nil)
}

// storeForm reads a store's form.
func storeForm(f url.Values) secrets.Store {
	get := func(k string) string { return strings.TrimSpace(f.Get(k)) }
	return secrets.Store{Name: get("name"), Type: get("type"), Audience: get("audience"), Address: get("address"),
		Role: get("role"), Region: get("region"), Mount: get("mount"), Namespace: get("namespace"), Tenant: get("tenant"),
		UserRefs: f.Get("user_refs") == "true"}
}

func (u *UI) createStore(w http.ResponseWriter, r *http.Request) {
	if fp := parseForm(w, r, maxFormBody); fp != nil {
		u.showStores(w, r, "", fp, nil)
		return
	}
	in := storeForm(r.PostForm)
	s, err := u.secrets.CreateStore(r.Context(), in)
	if err != nil {
		u.showStores(w, r, "", err, &in)
		return
	}
	seeOther(w, adminStoresPage+"/"+url.PathEscape(s.ID)+"?saved=created")
}

// storeNotices are the notices of the changes that redirect to a
// store's page.
var storeNotices = map[string]string{
	"created": "The secret store is made. Secret refs can name it now.",
	"saved":   "The secret store is saved. Servers use it from their next start.",
}

// showStore renders a store's page; form, when set after an error, puts
// the form's values back.
func (u *UI) showStore(w http.ResponseWriter, r *http.Request, notice string, err error, form func(*secrets.Store)) {
	s, lerr := u.secrets.Get(r.Context(), chi.URLParam(r, "id"))
	if lerr != nil {
		u.failed(w, r, "admin-secret-store", "Secret store", adminStoresPage, lerr)
		return
	}
	v := &storeView{adminFrame: u.newFrame(adminStoresPage, s.Name), ID: s.ID, Store: s.Store,
		Config: s.Source == secretstores.SourceConfig, Hidden: s.HiddenByConfig, ReadOnly: s.ReadOnly()}
	v.Back = &link{Label: "Secret stores", Href: adminStoresPage}
	if !s.UpdatedAt.IsZero() {
		v.Updated = dateOf(s.UpdatedAt)
	}
	if !s.HiddenByConfig {
		// A list that can't be read leaves the page without them.
		problems, _ := u.secrets.Problems(r.Context())
		for _, p := range problems {
			if !p.Missing && p.Store == s.Name {
				v.Problems = append(v.Problems, p.Msg)
			}
		}
	}
	v.Notice = notice
	if err != nil && form != nil && !v.ReadOnly {
		form(&v.Store)
	}
	u.renderAdmin(w, r, http.StatusOK, "admin-secret-store", s.Name, v, err)
}

func (u *UI) storePage(w http.ResponseWriter, r *http.Request) {
	u.showStore(w, r, storeNotices[r.URL.Query().Get("saved")], nil, nil)
}

func (u *UI) saveStore(w http.ResponseWriter, r *http.Request) {
	if fp := parseForm(w, r, maxFormBody); fp != nil {
		u.showStore(w, r, "", fp, nil)
		return
	}
	id := chi.URLParam(r, "id")
	// The form shows only its type's fields, so only those are changed.
	c := secretstores.Change{UserRefs: new(r.PostForm.Get("user_refs") == "true")}
	posted := secrets.Store{}
	fields := func(st *secrets.Store, c *secretstores.Change) map[string]struct {
		value  *string
		change **string
	} {
		return map[string]struct {
			value  *string
			change **string
		}{"audience": {&st.Audience, &c.Audience}, "address": {&st.Address, &c.Address}, "role": {&st.Role, &c.Role},
			"region": {&st.Region, &c.Region}, "mount": {&st.Mount, &c.Mount}, "namespace": {&st.Namespace, &c.Namespace},
			"tenant": {&st.Tenant, &c.Tenant}}
	}
	for name, f := range fields(&posted, &c) {
		if r.PostForm.Has(name) {
			*f.value = strings.TrimSpace(r.PostForm.Get(name))
			*f.change = f.value
		}
	}
	if _, err := u.secrets.UpdateStore(r.Context(), id, c); err != nil {
		// What was typed stays.
		u.showStore(w, r, "", err, func(st *secrets.Store) {
			st.UserRefs = *c.UserRefs
			for _, f := range fields(st, &c) {
				if *f.change != nil {
					*f.value = **f.change
				}
			}
		})
		return
	}
	seeOther(w, adminStoresPage+"/"+url.PathEscape(id)+"?saved=saved")
}

func (u *UI) deleteStore(w http.ResponseWriter, r *http.Request) {
	if err := u.secrets.DeleteStore(r.Context(), chi.URLParam(r, "id")); err != nil {
		u.showStore(w, r, "", err, nil)
		return
	}
	seeOther(w, adminStoresPage+"?deleted=1")
}

// secretError explains an error of the secrets pages, or answers 0.
func secretError(err error) (int, string) {
	if ue, ok := errors.AsType[*secretstores.InUseError](err); ok {
		if len(ue.Files) > 0 {
			return http.StatusConflict, "Your home files hold this secret: " + strings.Join(ue.Files, ", ") + ". Change or delete them first."
		}
		var by []string
		if len(ue.Templates) > 0 {
			by = append(by, "the templates "+strings.Join(ue.Templates, ", "))
		}
		if ue.Users > 0 {
			users := "1 user"
			if ue.Users > 1 {
				users = strconv.Itoa(ue.Users) + " users"
			}
			by = append(by, "the secret refs of "+users)
		}
		return http.StatusConflict, "This secret store is used by " + strings.Join(by, " and ") + ". Change them to use another first."
	}
	if ie, ok := errors.AsType[*secretstores.InputError](err); ok {
		return http.StatusBadRequest, "The " + strings.ReplaceAll(ie.Field, "_", " ") + " " + ie.Msg + "."
	}
	switch {
	case errors.Is(err, secretstores.ErrNameTaken):
		return http.StatusConflict, "That name is taken. Names are unique without regard to case."
	case errors.Is(err, secretstores.ErrConfigManaged):
		return http.StatusConflict, "This secret store is managed in the configuration file; change it there. A store the file hides can only be deleted."
	case errors.Is(err, secretstores.ErrTooMany):
		return http.StatusConflict, "You have " + strconv.Itoa(secrets.MaxRefs) + " secret refs, the most allowed. Delete one first."
	case errors.Is(err, secretstores.ErrNotFound):
		return http.StatusNotFound, "That no longer exists. Reload the page."
	}
	return 0, ""
}

// secretsData is the account's Secrets tab.
type secretsData struct {
	Tabs   []link
	Notice string
	Error  string
	Refs   []refRow
	// Stores are the stores users may use, by name.
	Stores  []string
	MaxRefs int
	// New is the add form's values after an error, and EditID names the
	// ref whose edit failed.
	New    refRow
	EditID string
}

// refRow is one of the user's secret refs.
type refRow struct {
	secrets.Ref
	ID      string
	Updated dateText
	// Stores are the form's choices.
	Stores []string
}

// showSecrets renders the Secrets tab: with notice when err is nil, and
// with the error and the form's values otherwise.
func (u *UI) showSecrets(w http.ResponseWriter, r *http.Request, notice string, err error, form func(*secretsData)) {
	p := principal(r)
	v := &secretsData{Tabs: u.accountTabs(p, secretsPath), MaxRefs: secrets.MaxRefs, Notice: notice,
		New: refRow{ID: "new", Ref: secrets.Ref{Mode: secrets.DefaultFileMode}}}
	refs, lerr := u.secrets.Refs(r.Context(), p.User.ID)
	var stores []secrets.Store
	if lerr == nil {
		stores, lerr = u.secrets.UserStores(r.Context())
	}
	if lerr != nil {
		err, form = lerr, nil
	}
	for _, s := range stores {
		v.Stores = append(v.Stores, s.Name)
	}
	v.New.Stores = v.Stores
	for _, ref := range refs {
		row := refRow{Ref: ref.Ref, ID: ref.ID, Updated: dateOf(ref.UpdatedAt), Stores: v.Stores}
		row.Mode = ref.FileMode()
		v.Refs = append(v.Refs, row)
	}
	status := http.StatusOK
	if err != nil {
		var msg string
		if status, msg = secretError(err); status == 0 {
			if fp, ok := errors.AsType[*formProblem](err); ok {
				status, msg = fp.status, fp.msg
			}
		}
		if status == 0 {
			u.logger.Error("ui: a secrets form failed", slog.String("error", err.Error()),
				slog.String("request_id", server.RequestID(r.Context())))
			status, msg = http.StatusInternalServerError, "Something went wrong. Try again; the request ID names the problem in the server log."
		}
		v.Error, v.Notice = msg, ""
		if form != nil {
			form(v)
		}
	}
	u.renderStatus(w, r, status, "account-secrets", pageData{Title: "Secrets", Nav: nav(""), Page: v})
}

// secretNotices are the notices a change redirects to the tab with.
var secretNotices = map[string]string{
	"added":   "The secret ref is added. Your servers get it from their next start.",
	"saved":   "The secret ref is saved. Your servers get it from their next start.",
	"deleted": "The secret ref is deleted. Your servers stop getting it from their next start.",
}

func (u *UI) secretsPage(w http.ResponseWriter, r *http.Request) {
	u.showSecrets(w, r, secretNotices[r.URL.Query().Get("done")], nil, nil)
}

// refForm reads a secret ref's form. A ref that sets no file has no
// mode.
func refForm(f url.Values) secrets.Ref {
	get := func(k string) string { return strings.TrimSpace(f.Get(k)) }
	ref := secrets.Ref{Name: get("name"), Store: get("store"), Path: get("path"), Key: get("key"), Env: get("env"),
		File: get("file"), Mode: get("mode")}
	if ref.File == "" || ref.Mode == secrets.DefaultFileMode {
		ref.Mode = ""
	}
	return ref
}

func (u *UI) addSecretRef(w http.ResponseWriter, r *http.Request) {
	if fp := parseForm(w, r, maxFormBody); fp != nil {
		u.showSecrets(w, r, "", fp, nil)
		return
	}
	in := refForm(r.PostForm)
	if _, err := u.secrets.CreateRef(r.Context(), principal(r).User.ID, in); err != nil {
		u.showSecrets(w, r, "", err, func(v *secretsData) { v.New.Ref = in })
		return
	}
	seeOther(w, secretsPath+"?done=added")
}

func (u *UI) saveSecretRef(w http.ResponseWriter, r *http.Request) {
	if fp := parseForm(w, r, maxFormBody); fp != nil {
		u.showSecrets(w, r, "", fp, nil)
		return
	}
	in, id := refForm(r.PostForm), chi.URLParam(r, "id")
	if _, err := u.secrets.UpdateRef(r.Context(), principal(r).User.ID, id, in); err != nil {
		u.showSecrets(w, r, "", err, func(v *secretsData) {
			v.EditID = id
			for i := range v.Refs {
				if v.Refs[i].ID == id {
					in.Name = v.Refs[i].Name
					v.Refs[i].Ref = in
				}
			}
		})
		return
	}
	seeOther(w, secretsPath+"?done=saved")
}

func (u *UI) deleteSecretRef(w http.ResponseWriter, r *http.Request) {
	if err := u.secrets.DeleteRef(r.Context(), principal(r).User.ID, chi.URLParam(r, "id")); err != nil {
		u.showSecrets(w, r, "", err, nil)
		return
	}
	seeOther(w, secretsPath+"?done=deleted")
}

// mountSecrets adds the account's Secrets tab.
func (u *UI) mountSecrets(r chi.Router) {
	r.Get(secretsPath, u.secretsPage)
	r.Post(secretsPath, u.addSecretRef)
	r.Post(secretsPath+"/{id}", u.saveSecretRef)
	r.Post(secretsPath+"/{id}/delete", u.deleteSecretRef)
}

// mountStores adds the admins' secret stores pages.
func (u *UI) mountStores(r chi.Router) {
	r.Get(adminStoresPage, u.storesPage)
	r.Post(adminStoresPage, u.createStore)
	r.Get(adminStoresPage+"/{id}", u.storePage)
	r.Post(adminStoresPage+"/{id}", u.saveStore)
	r.Post(adminStoresPage+"/{id}/delete", u.deleteStore)
}

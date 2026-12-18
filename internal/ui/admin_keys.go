package ui

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/pki"
)

// The keys page (PRD §8.7.4): each rotatable key's generations, their
// states and the times of their steps, with the steps of a rotation
// behind confirmations. Each step is allowed only once the key's
// period has passed, which the page says.
const adminKeysPage = "/admin/keys"

// Keys is the key rotation the keys page shows and acts on.
type Keys interface {
	Keys(ctx context.Context) ([]pki.Key, error)
	Policy(name string) (pki.Policy, bool)
	Rotate(ctx context.Context, name string, immediate bool) (pki.Key, error)
	Activate(ctx context.Context, name string) (pki.Key, error)
	Retire(ctx context.Context, name string) (pki.Key, error)
	Cancel(ctx context.Context, name string) (pki.Key, error)
}

// keyNames are the keys in the page's order, by the name its URLs use.
var keyNames = []struct{ Slug, File, Label string }{
	{"ssh-ca", pki.SSHCAKey, "SSH CA"},
	{"tls-ca", pki.TLSCAKey, "TLS CA"},
	{"oidc", pki.OIDCKey, "OIDC signing key"},
}

// pkiView is the keys page.
type pkiView struct {
	adminFrame
	Keys []pkiCard
}

// pkiCard is one key: its generations, newest first, and the step it
// is at.
type pkiCard struct {
	Slug, Label string
	// Publish and Retire are its periods, as text.
	Publish, Retire string
	Immediate       bool
	// HostsWarning, for the SSH CA, warns that agentless hosts need a
	// new key added by hand (§8.7.4).
	HostsWarning string
	Generations  []pkiRow
	// Next and Retiring are its next and retiring generations, when it
	// has one.
	Next, Retiring *pkiRow
}

// pkiRow is a generation.
type pkiRow struct {
	Generation  int
	State       string
	Fingerprint string
	Created     timeText
	// Activated and Retired are zero when it hasn't been.
	Activated, Retired *timeText
	// ActivateAt and RetireAt are when its next step is allowed, and
	// Allowed says the time has passed.
	ActivateAt, RetireAt *timeText
	Allowed              bool
	// PublicKey is a published SSH CA generation's, in authorized_keys
	// form.
	PublicKey string
}

func optionalTime(k pki.Key, set bool, t func(pki.Key) timeText) *timeText {
	if !set {
		return nil
	}
	v := t(k)
	return &v
}

func (u *UI) loadPKI(r *http.Request) (*pkiView, error) {
	ks, err := u.keys.Keys(r.Context())
	if err != nil {
		return nil, err
	}
	now := u.clock.Now()
	v := &pkiView{adminFrame: u.newFrame(adminKeysPage, "Keys")}
	for _, n := range keyNames {
		pol, _ := u.keys.Policy(n.File)
		c := pkiCard{Slug: n.Slug, Label: n.Label, Publish: durationText(pol.Publish), Retire: durationText(pol.Retire),
			Immediate: pol.Immediate}
		if n.File == pki.SSHCAKey {
			c.HostsWarning = pki.AgentlessHostsWarning
		}
		for i := len(ks) - 1; i >= 0; i-- {
			k := ks[i]
			if k.Name != n.File {
				continue
			}
			row := pkiRow{Generation: k.Generation, State: k.State, Fingerprint: k.Fingerprint, Created: timeOf(k.CreatedAt), PublicKey: k.PublicKey,
				Activated: optionalTime(k, !k.ActivatedAt.IsZero(), func(k pki.Key) timeText { return timeOf(k.ActivatedAt) }),
				Retired:   optionalTime(k, !k.RetiredAt.IsZero(), func(k pki.Key) timeText { return timeOf(k.RetiredAt) })}
			switch k.State {
			case pki.StateNext:
				row.ActivateAt = optionalTime(k, true, func(k pki.Key) timeText { return timeOf(k.ActivateAt) })
				row.Allowed = !now.Before(k.ActivateAt)
			case pki.StateRetiring:
				row.RetireAt = optionalTime(k, true, func(k pki.Key) timeText { return timeOf(k.RetireAt) })
				row.Allowed = !now.Before(k.RetireAt)
			}
			c.Generations = append(c.Generations, row)
		}
		for i := range c.Generations {
			switch c.Generations[i].State {
			case pki.StateNext:
				c.Next = &c.Generations[i]
			case pki.StateRetiring:
				c.Retiring = &c.Generations[i]
			}
		}
		v.Keys = append(v.Keys, c)
	}
	return v, nil
}

// pkiNotices are the notices of the steps that redirect to the page.
var pkiNotices = map[string]string{
	"rotated":   "A next key is published. Activate it once its publish period has passed.",
	"immediate": "The key is replaced: the new key signs, and the old one is retired.",
	"activated": "The new key signs now. Retire the old one once its retire delay has passed.",
	"retired":   "The old key is retired and its file deleted.",
	"cancelled": "The next key is cancelled and its file deleted.",
}

func (u *UI) showPKI(w http.ResponseWriter, r *http.Request, notice string, err error) {
	v, lerr := u.loadPKI(r)
	if lerr != nil {
		u.failed(w, r, "admin-keys", "Keys", adminKeysPage, lerr)
		return
	}
	v.Notice = notice
	u.renderAdmin(w, r, http.StatusOK, "admin-keys", "Keys", v, err)
}

func (u *UI) pkiPage(w http.ResponseWriter, r *http.Request) {
	u.showPKI(w, r, pkiNotices[r.URL.Query().Get("done")], nil)
}

// pkiAction runs a step from a form, then redirects to the page with
// its notice, or renders the page with its error.
func (u *UI) pkiAction(act func(r *http.Request, name string) (string, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if fp := parseForm(w, r, maxFormBody); fp != nil {
			u.showPKI(w, r, "", fp)
			return
		}
		name := ""
		for _, n := range keyNames {
			if n.Slug == chi.URLParam(r, "name") {
				name = n.File
			}
		}
		if name == "" {
			u.showPKI(w, r, "", pki.ErrUnknownKey)
			return
		}
		done, err := act(r, name)
		if err != nil {
			u.showPKI(w, r, "", err)
			return
		}
		seeOther(w, adminKeysPage+"?done="+done)
	}
}

func (u *UI) mountKeys(r chi.Router) {
	r.Get(adminKeysPage, u.pkiPage)
	r.Post(adminKeysPage+"/{name}/rotate", u.pkiAction(func(r *http.Request, name string) (string, error) {
		immediate := r.PostForm.Get("immediate") == "1"
		_, err := u.keys.Rotate(r.Context(), name, immediate)
		if immediate {
			return "immediate", err
		}
		return "rotated", err
	}))
	r.Post(adminKeysPage+"/{name}/activate", u.pkiAction(func(r *http.Request, name string) (string, error) {
		_, err := u.keys.Activate(r.Context(), name)
		return "activated", err
	}))
	r.Post(adminKeysPage+"/{name}/retire", u.pkiAction(func(r *http.Request, name string) (string, error) {
		_, err := u.keys.Retire(r.Context(), name)
		return "retired", err
	}))
	r.Post(adminKeysPage+"/{name}/cancel", u.pkiAction(func(r *http.Request, name string) (string, error) {
		_, err := u.keys.Cancel(r.Context(), name)
		return "cancelled", err
	}))
}

// pkiError explains an error of the keys page, or answers 0.
func pkiError(err error) (int, string) {
	if te, ok := errors.AsType[*pki.TooEarlyError](err); ok {
		return http.StatusConflict, "That step isn't allowed until " + timeOf(te.At).Text + "."
	}
	switch {
	case errors.Is(err, pki.ErrUnknownKey):
		return http.StatusNotFound, "No rotatable key has that name."
	case errors.Is(err, pki.ErrRotationInProgress):
		return http.StatusConflict, "The key is being rotated already. Finish or cancel that rotation first."
	case errors.Is(err, pki.ErrNoImmediate):
		return http.StatusBadRequest, "The TLS CA can't be replaced at once: every agent holding a certificate of the old CA would be cut off."
	case errors.Is(err, pki.ErrNoNextKey):
		return http.StatusConflict, "The key has no next key. Another admin may have activated or cancelled it; reload the page."
	case errors.Is(err, pki.ErrNoRetiringKey):
		return http.StatusConflict, "The key has no retiring key. Another admin may have retired it; reload the page."
	}
	return 0, ""
}

// durationText writes a period in hours and minutes, such as "24h 5m".
func durationText(d time.Duration) string {
	h, m := int(d/time.Hour), int(d%time.Hour/time.Minute)
	switch {
	case d <= 0:
		return "none"
	case h == 0:
		return strconv.Itoa(m) + "m"
	case m == 0:
		return strconv.Itoa(h) + "h"
	}
	return strconv.Itoa(h) + "h " + strconv.Itoa(m) + "m"
}

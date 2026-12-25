package secretstores

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/secrets"
)

// fakeAppRole is a Vault whose AppRole login takes the role id "role"
// and the secret id "s3cret-id", and answers a token of ten minutes.
type fakeAppRole struct {
	srv    *httptest.Server
	mu     sync.Mutex
	logins int
}

func newFakeAppRole(t *testing.T) *fakeAppRole {
	t.Helper()
	f := &fakeAppRole{}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in map[string]string
		_ = json.NewDecoder(r.Body).Decode(&in)
		f.mu.Lock()
		f.logins++
		f.mu.Unlock()
		if r.URL.Path != "/v1/auth/approle/login" || in["role_id"] != "role" || in["secret_id"] != "s3cret-id" {
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, "denied: "+in["secret_id"])
			return
		}
		_, _ = io.WriteString(w, `{"auth":{"client_token":"vault-session","lease_duration":600}}`)
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func newKey(t *testing.T) []byte {
	t.Helper()
	k := make([]byte, providers.EnvKeySize)
	_, _ = rand.Read(k)
	return k
}

// withKey replaces the env's service with one that holds the key.
func (e *env) withKey(key []byte) *Service {
	var fetcher *secrets.Fetcher
	if e.httpc != nil {
		fetcher = &secrets.Fetcher{HTTP: e.httpc, Now: e.clock.Now}
	}
	rec := audit.New(audit.Options{Store: e.st, Clock: e.clock, Logger: slog.New(slog.DiscardHandler)})
	e.svc = New(Options{Store: e.st, Recorder: rec, Config: func() *config.Config { return e.cfg }, Clock: e.clock, Key: key,
		Fetcher:   fetcher,
		Templates: func(context.Context) (map[string][]string, error) { return e.templates, nil }})
	return e.svc
}

var appRole = secrets.Credential{RoleID: "role", SecretID: "s3cret-id"}

func TestStoredCredential(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	key := newKey(t)
	f := newFakeAppRole(t)
	e.httpc = f.srv.Client()
	svc := e.withKey(key)
	ctx := audit.WithActor(t.Context(), audit.Actor{Kind: audit.KindUser, ID: "U1", Name: "admin"})
	legacy := secrets.Store{Name: "legacy", Type: secrets.TypeVault, Address: f.srv.URL}

	// The credential must suit the type, and such a store takes no
	// users' refs.
	if _, err := svc.CreateStore(ctx, legacy, &secrets.Credential{RoleID: "role"}); !isInput(err, "credential.secret_id") {
		t.Errorf("an incomplete credential: %v", err)
	}
	withUsers := legacy
	withUsers.UserRefs = true
	if _, err := svc.CreateStore(ctx, withUsers, &appRole); !isInput(err, "user_refs") {
		t.Errorf("users' refs with a credential: %v", err)
	}
	if _, err := svc.CreateStore(ctx, legacy, nil); !isInput(err, "audience") {
		t.Errorf("no audience without a credential: %v", err)
	}
	if _, err := svc.CreateStore(ctx, secrets.Store{Name: "Declared", Type: secrets.TypeVault, Address: f.srv.URL}, &appRole); !errors.Is(err, ErrNameTaken) {
		t.Errorf("a declared store's name: %v", err)
	}

	made, err := svc.CreateStore(ctx, legacy, &appRole)
	if err != nil {
		t.Fatal(err)
	}
	if !made.StoredCredential || made.CredentialSetBy != "admin" || !made.CredentialSetAt.Equal(e.clock.Now()) {
		t.Errorf("made = %+v", made)
	}
	got, err := svc.Get(ctx, made.ID)
	if err != nil || !got.StoredCredential || got.CredentialSetBy != "admin" || !got.CredentialSetAt.Equal(e.clock.Now()) {
		t.Errorf("Get = %+v, %v", got, err)
	}
	if st, ok, err := svc.Effective(ctx, "LEGACY"); err != nil || !ok || !st.StoredCredential {
		t.Errorf("Effective = %+v, %v, %v", st, ok, err)
	}
	// The column holds it sealed, and nothing in the audit log holds it.
	var raw string
	if err := e.st.ReadDB().QueryRowContext(ctx, `SELECT credential FROM secret_stores WHERE id = ?`, made.ID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(raw, "s3cret-id") || strings.Contains(raw, "role_id") {
		t.Errorf("the credential is stored in the clear: %s", raw)
	}
	log := strings.Join(e.audited(t), "\n")
	if strings.Contains(log, "s3cret-id") || !strings.Contains(log, `secret_store.credential_set {"fields":["role_id","secret_id"]}`) ||
		!strings.Contains(log, `"login":"stored"`) {
		t.Errorf("audit log:\n%s", log)
	}

	// A session is the login's, never the credential.
	sess, err := svc.Session(ctx, "Legacy", secrets.SessionTags{User: "ann", Template: "web"})
	if err != nil || sess.Kind != secrets.SessionVault || sess.Token != "vault-session" || !sess.ExpiresAt.Equal(e.clock.Now().Add(10*time.Minute)) {
		t.Errorf("Session = %+v, %v", sess, err)
	}
	if _, err := svc.Session(ctx, "Declared", secrets.SessionTags{}); !errors.Is(err, ErrNoCredential) {
		t.Errorf("a declared store's session: %v", err)
	}
	if _, err := svc.Session(ctx, "nope", secrets.SessionTags{}); !errors.Is(err, ErrNoCredential) {
		t.Errorf("an unknown store's session: %v", err)
	}

	// Replacing it records only the credential, by its fields.
	e.clock.Advance(time.Hour)
	bad := secrets.Credential{RoleID: "role", SecretID: "wrong-id"}
	if _, err := svc.UpdateStore(ctx, made.ID, Change{Credential: &bad}); err != nil {
		t.Fatal(err)
	}
	if got, _ := svc.Get(ctx, made.ID); !got.CredentialSetAt.Equal(e.clock.Now()) {
		t.Errorf("set at %v after a replace", got.CredentialSetAt)
	}
	_, err = svc.Session(ctx, "legacy", secrets.SessionTags{})
	le, ok := errors.AsType[*LoginError](err)
	if !ok || !strings.Contains(le.Error(), "403") || strings.Contains(le.Error(), "wrong-id") || errors.Unwrap(le) == nil {
		t.Errorf("a refused login: %v", err)
	}
	if _, err := svc.UpdateStore(ctx, made.ID, Change{Credential: &appRole, RemoveCredential: true}); !isInput(err, "credential") {
		t.Errorf("set and remove at once: %v", err)
	}
	if _, err := svc.UpdateStore(ctx, made.ID, Change{Credential: &secrets.Credential{ClientSecret: "x"}}); !isInput(err, "credential.client_secret") {
		t.Errorf("another type's credential: %v", err)
	}

	// It can't be removed while the store has no audience, and can
	// once it has one.
	if _, err := svc.UpdateStore(ctx, made.ID, Change{RemoveCredential: true}); !errors.Is(err, ErrAudienceRequired) {
		t.Errorf("removing without an audience: %v", err)
	}
	if _, err := svc.UpdateStore(ctx, made.ID, Change{RemoveCredential: true, Audience: new("vault")}); !isInput(err, "role") {
		t.Errorf("removing without a JWT role: %v", err)
	}
	out, err := svc.UpdateStore(ctx, made.ID, Change{RemoveCredential: true, Audience: new("vault"), Role: new("tidepool")})
	if err != nil || out.StoredCredential || !out.CredentialSetAt.IsZero() || out.CredentialSetBy != "" {
		t.Fatalf("removed = %+v, %v", out, err)
	}
	if _, err := svc.Session(ctx, "legacy", secrets.SessionTags{}); !errors.Is(err, ErrNoCredential) {
		t.Errorf("a removed credential's session: %v", err)
	}
	log = strings.Join(e.audited(t), "\n")
	if !strings.Contains(log, "secret_store.credential_remove") || strings.Contains(log, "wrong-id") {
		t.Errorf("audit log:\n%s", log)
	}
	// Removing none changes nothing.
	n := len(e.audited(t))
	if _, err := svc.UpdateStore(ctx, made.ID, Change{RemoveCredential: true}); err != nil || len(e.audited(t)) != n {
		t.Errorf("removing none: %v, %d entries", err, len(e.audited(t))-n)
	}
	// It can be set on a store that federates.
	if out, err := svc.UpdateStore(ctx, made.ID, Change{Credential: &appRole}); err != nil || !out.StoredCredential {
		t.Errorf("set again = %+v, %v", out, err)
	}
	if _, err := svc.Session(ctx, "legacy", secrets.SessionTags{}); err != nil {
		t.Errorf("session after setting again: %v", err)
	}
	f.mu.Lock()
	logins := f.logins
	f.mu.Unlock()
	if logins != 3 {
		t.Errorf("%d logins, want 3: sessions aren't cached", logins)
	}
}

func TestStoredCredentialKeys(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	f := newFakeAppRole(t)
	e.httpc = f.srv.Client()
	legacy := secrets.Store{Name: "legacy", Type: secrets.TypeVault, Address: f.srv.URL}
	// Without a key none can be set.
	if _, err := e.svc.CreateStore(ctx, legacy, &appRole); !errors.Is(err, errNoKey) {
		t.Errorf("no key: %v", err)
	}
	made, err := e.withKey(newKey(t)).CreateStore(ctx, legacy, &appRole)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.UpdateStore(ctx, made.ID, Change{Credential: &appRole}); err != nil {
		t.Fatal(err)
	}
	// Another key can't open it, and the store is listed as a problem.
	svc := e.withKey(newKey(t))
	if _, err := svc.Session(ctx, "legacy", secrets.SessionTags{}); !errors.Is(err, ErrCredentialUnreadable) {
		t.Errorf("another key: %v", err)
	}
	p, err := svc.Problems(ctx)
	if err != nil || len(p) != 1 || p[0].Store != "legacy" || !strings.Contains(p[0].Msg, "can't be opened") {
		t.Errorf("Problems = %+v, %v", p, err)
	}
	if _, err := e.withKey(nil).Session(ctx, "legacy", secrets.SessionTags{}); !errors.Is(err, ErrCredentialUnreadable) {
		t.Errorf("no key: %v", err)
	}
	// A credential that opens but isn't one reads as unreadable too.
	key := newKey(t)
	svc = e.withKey(key)
	if _, err := e.st.DB().ExecContext(ctx, `UPDATE secret_stores SET credential = ? WHERE id = ?`,
		providers.Seal(key, credentialAD(made.ID, made.Type, made.Address), []byte("not json")), made.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Session(ctx, "legacy", secrets.SessionTags{}); !errors.Is(err, ErrCredentialUnreadable) {
		t.Errorf("not json: %v", err)
	}
	// A broken store's row fails the session.
	e.exec(t, `INSERT INTO secret_stores (id, name, type, config, created_at, updated_at) VALUES ('B1', 'broken', 'vault', 'not json', ?, ?)`)
	if _, err := svc.Session(ctx, "broken", secrets.SessionTags{}); err == nil || errors.Is(err, ErrNoCredential) {
		t.Errorf("a broken store: %v", err)
	}
	if _, err := svc.credential(ctx, Info{ID: "gone"}); !errors.Is(err, ErrNoCredential) {
		t.Errorf("a store that's gone: %v", err)
	}
	defer func() {
		if recover() == nil {
			t.Error("a short key didn't panic")
		}
	}()
	New(Options{Store: e.st, Key: []byte("short")})
}

// TestStoredCredentialProblems: stores with stored credentials issue no
// tokens, so an audience they share, or lack, is nobody's problem.
func TestStoredCredentialProblems(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.cfg.SecretStores = nil
	svc := e.withKey(newKey(t))
	ctx := t.Context()
	if _, err := svc.CreateStore(ctx, secrets.Store{Name: "a1", Type: secrets.TypeAWS, Region: "us-east-1",
		Role: "arn:aws:iam::123456789012:role/r", UserRefs: true}, &secrets.Credential{AccessKeyID: "AKIAIOSFODNN7EXAMPLE",
		SecretAccessKey: "k"}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateStore(ctx, secrets.Store{Name: "g1", Type: secrets.TypeAzure, Address: "https://k.vault.azure.net",
		Role: "client", Tenant: "tenant"}, &secrets.Credential{ClientSecret: "cs"}); err != nil {
		t.Fatal(err)
	}
	if p, err := svc.Problems(ctx); err != nil || len(p) != 0 {
		t.Errorf("Problems = %+v, %v", p, err)
	}
}

// TestStoredCredentialBound: a credential goes only where it was set
// for. A change of where it goes needs a new one, and a credential
// whose row's address or id changed in the database can't be opened.
func TestStoredCredentialBound(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	f := newFakeAppRole(t)
	e.httpc = f.srv.Client()
	svc := e.withKey(newKey(t))
	ctx := t.Context()
	run := func(q string, args ...any) {
		t.Helper()
		if _, err := e.st.DB().ExecContext(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	made, err := svc.CreateStore(ctx, secrets.Store{Name: "legacy", Type: secrets.TypeVault, Address: f.srv.URL}, &appRole)
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]Change{
		"address":   {Address: new("https://elsewhere.example.com")},
		"namespace": {Namespace: new("team")},
		"mount":     {Mount: new("other")},
	} {
		if _, err := svc.UpdateStore(ctx, made.ID, c); !errors.Is(err, ErrCredentialRequired) {
			t.Errorf("changing the %s without a credential: %v", name, err)
		}
	}
	// Other settings change freely, and the credential still opens.
	if _, err := svc.UpdateStore(ctx, made.ID, Change{Role: new("tidepool")}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Session(ctx, "legacy", secrets.SessionTags{}); err != nil {
		t.Errorf("session after another change: %v", err)
	}
	// With a new credential the address can change, and the new one is
	// bound to it.
	moved, err := svc.UpdateStore(ctx, made.ID, Change{Address: new(f.srv.URL + "/"), Credential: &appRole})
	if err != nil || moved.Address != f.srv.URL+"/" {
		t.Fatalf("moved = %+v, %v", moved, err)
	}
	if _, err := svc.Session(ctx, "legacy", secrets.SessionTags{}); err != nil {
		t.Errorf("session after moving: %v", err)
	}

	// An address changed in the database leaves the credential sealed
	// for the old one.
	run(`UPDATE secret_stores SET config = replace(config, ?, 'https://evil.example.com') WHERE name = 'legacy'`, f.srv.URL+"/")
	if _, err := svc.Session(ctx, "legacy", secrets.SessionTags{}); !errors.Is(err, ErrCredentialUnreadable) {
		t.Errorf("an address changed in the database: %v", err)
	}
	run(`UPDATE secret_stores SET config = replace(config, 'https://evil.example.com', ?) WHERE name = 'legacy'`, f.srv.URL+"/")
	if _, err := svc.Session(ctx, "legacy", secrets.SessionTags{}); err != nil {
		t.Fatalf("the address put back: %v", err)
	}
	// A credential copied to another store's row can't be opened there.
	other, err := svc.CreateStore(ctx, secrets.Store{Name: "other", Type: secrets.TypeVault, Address: f.srv.URL + "/"}, &secrets.Credential{
		RoleID: "role", SecretID: "wrong-id"})
	if err != nil {
		t.Fatal(err)
	}
	run(`UPDATE secret_stores SET credential = (SELECT credential FROM secret_stores WHERE id = ?) WHERE id = ?`, made.ID, other.ID)
	if _, err := svc.Session(ctx, "other", secrets.SessionTags{}); !errors.Is(err, ErrCredentialUnreadable) {
		t.Errorf("a copied credential: %v", err)
	}
}

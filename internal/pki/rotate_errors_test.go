package pki_test

import (
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/keys"
	"github.com/josegonzalez/tidepool/internal/logtest"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/pki/pkitest"
)

// flaky is a key directory whose Create and Remove can fail.
type flaky struct {
	keys.Dir
	create, remove error
}

func (f *flaky) Create(name string, data []byte) error {
	if f.create != nil {
		return f.create
	}
	return f.Dir.Create(name, data)
}

func (f *flaky) Remove(name string) error {
	if f.remove != nil {
		return f.remove
	}
	return f.Dir.Remove(name)
}

// loadWith loads e's keys from src, logging to logs.
func (e *rotEnv) loadWith(t *testing.T, src keys.Source, gen map[string]func() ([]byte, error), logs *logtest.Buffer) *pki.PKI {
	t.Helper()
	p, err := pki.Load(t.Context(), pki.Options{Source: src, Store: e.st, Clock: e.clock, Recorder: e.rec,
		Generate: gen, Logger: slog.New(slog.NewJSONHandler(logs, nil))})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRotateKeyFileErrors(t *testing.T) {
	t.Parallel()
	e := newRotEnv(t)
	src := &flaky{Dir: keys.Dir(e.dir)}
	logs := &logtest.Buffer{}
	failing := func() ([]byte, error) { return nil, errors.New("no entropy") }
	junk := func() ([]byte, error) { return []byte("not a key"), nil }
	gen := map[string]func() ([]byte, error){pki.SSHCAKey: failing, pki.TLSCAKey: junk}
	for k, v := range pkitest.Generate() {
		gen[k] = v
	}
	e.load(t) // makes the keys, which the failing generators can't
	p := e.loadWith(t, src, gen, logs)

	// Making the key fails.
	if _, err := p.Rotate(t.Context(), pki.SSHCAKey, false); err == nil || !strings.Contains(err.Error(), "no entropy") {
		t.Errorf("Rotate with a failing generator = %v", err)
	}
	// A key that doesn't parse is removed.
	if _, err := p.Rotate(t.Context(), pki.TLSCAKey, false); err == nil {
		t.Error("Rotate with a junk key succeeded")
	}
	if _, err := os.Stat(filepath.Join(e.dir, "tls-ca.2.key")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the junk key's file = %v", err)
	}
	// Writing the key fails.
	src.create = errors.New("disk full")
	if _, err := p.Rotate(t.Context(), pki.OIDCKey, false); err == nil || !strings.Contains(err.Error(), "disk full") {
		t.Errorf("Rotate with a full disk = %v", err)
	}
	src.create = nil

	// Removing a cancelled or retired key's file fails: logged, and the
	// rows still say so.
	src.remove = errors.New("read-only")
	if _, err := p.Rotate(t.Context(), pki.OIDCKey, true); err != nil {
		t.Fatal(err)
	}
	if got := states(t, p, pki.OIDCKey); strings.Join(got, ",") != "retired,active" {
		t.Errorf("states = %v", got)
	}
	if _, err := p.Rotate(t.Context(), pki.OIDCKey, false); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Cancel(t.Context(), pki.OIDCKey); err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(logs.String(), "read-only"); got != 2 {
		t.Errorf("logged %d file errors: %s", got, logs)
	}
	// The cancelled key's file is left; the next rotation can't replace
	// it while it can't be removed.
	if _, err := p.Rotate(t.Context(), pki.OIDCKey, false); err == nil || !strings.Contains(err.Error(), "read-only") {
		t.Errorf("Rotate over a left file = %v", err)
	}
}

func TestRotateStepErrors(t *testing.T) {
	t.Parallel()
	e := newRotEnv(t)
	p := e.load(t)
	trigger := func(name, when string) {
		t.Helper()
		if _, err := e.st.DB().ExecContext(t.Context(), `CREATE TRIGGER `+name+` BEFORE UPDATE ON pki_keys WHEN `+when+
			` BEGIN SELECT RAISE(FAIL, 'refused'); END`); err != nil {
			t.Fatal(err)
		}
	}
	drop := func(name string) {
		t.Helper()
		if _, err := e.st.DB().ExecContext(t.Context(), `DROP TRIGGER `+name); err != nil {
			t.Fatal(err)
		}
	}
	// An immediate rotation whose activation fails leaves the new key
	// next, for Run to try again.
	trigger("no_active", "NEW.state = 'active'")
	k, err := p.Rotate(t.Context(), pki.SSHCAKey, true)
	if err == nil || !strings.Contains(err.Error(), "activating") || k.Generation != 2 {
		t.Fatalf("Rotate = %+v, %v", k, err)
	}
	drop("no_active")
	if _, err := p.Cancel(t.Context(), pki.SSHCAKey); err != nil {
		t.Fatal(err)
	}
	// One whose retirement fails leaves the old key retiring.
	trigger("no_retired", "NEW.state = 'retired'")
	if _, err := p.Rotate(t.Context(), pki.SSHCAKey, true); err == nil || !strings.Contains(err.Error(), "retiring") {
		t.Fatalf("Rotate = %v", err)
	}
	if got := states(t, p, pki.SSHCAKey); strings.Join(got, ",") != "retiring,active" {
		t.Errorf("states = %v", got)
	}
	// Retire fails the same way, then retires it once it can.
	e.clock.Advance(time.Hour + time.Minute)
	if _, err := p.Retire(t.Context(), pki.SSHCAKey); err == nil {
		t.Error("Retire succeeded")
	}
	drop("no_retired")
	if _, err := p.Retire(t.Context(), pki.SSHCAKey); err != nil {
		t.Fatal(err)
	}
	if got := states(t, p, pki.SSHCAKey); strings.Join(got, ",") != "retired,active" {
		t.Errorf("states = %v", got)
	}
}

func TestRotateAudit(t *testing.T) {
	t.Parallel()
	e := newRotEnv(t)
	p := e.load(t)
	// In a write request, the request's own entry names the rotation.
	h := chi.NewRouter()
	h.Use(e.rec.Middleware(audit.MiddlewareOptions{}))
	h.Post("/api/admin/keys/{name}/rotate", func(w http.ResponseWriter, r *http.Request) {
		if _, err := p.Rotate(r.Context(), pki.OIDCKey, false); err != nil {
			t.Error(err)
		}
		w.WriteHeader(http.StatusCreated)
	})
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/api/admin/keys/oidc/rotate", nil))
	var n int
	if err := e.st.DB().QueryRowContext(t.Context(), `SELECT COUNT(*) FROM audit_events WHERE action = ?`, pki.ActionRotate).Scan(&n); err != nil || n != 1 {
		t.Errorf("rotate entries = %d, %v", n, err)
	}

	// An entry that can't be recorded is logged.
	if _, err := e.st.DB().ExecContext(t.Context(), `CREATE TRIGGER no_audit BEFORE INSERT ON audit_events BEGIN SELECT RAISE(FAIL, 'no'); END`); err != nil {
		t.Fatal(err)
	}
	logs := &logtest.Buffer{}
	q := e.loadWith(t, keys.Dir(e.dir), pkitest.Generate(), logs)
	if _, err := q.Rotate(context.Background(), pki.SSHCAKey, false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(logs.String(), "auditing a rotation step") {
		t.Errorf("logs = %s", logs)
	}

	// Without a recorder, nothing is recorded.
	f := newRotEnv(t)
	r, err := pki.Load(t.Context(), pki.Options{Source: keys.Dir(f.dir), Store: f.st, Clock: f.clock, Generate: pkitest.Generate()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Rotate(t.Context(), pki.OIDCKey, true); err != nil {
		t.Fatal(err)
	}
	if err := f.st.DB().QueryRowContext(t.Context(), `SELECT COUNT(*) FROM audit_events`).Scan(&n); err != nil || n != 0 {
		t.Errorf("entries without a recorder = %d, %v", n, err)
	}
}

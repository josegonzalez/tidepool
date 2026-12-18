package pki_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/pki"
)

// auditDetails returns the key entries' actions, outcomes and details,
// oldest first.
func (e *rotEnv) auditDetails(t *testing.T) []string {
	t.Helper()
	rows, err := e.st.ReadDB().QueryContext(t.Context(),
		`SELECT action || ' ' || outcome || ' ' || COALESCE(details, '') FROM audit_events WHERE action LIKE 'pki_key.%' OR action LIKE 'POST %' ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var a string
		if err := rows.Scan(&a); err != nil {
			t.Fatal(err)
		}
		out = append(out, a)
	}
	return out
}

// TestRotationStepsInARequest takes rotation steps in write requests
// the audit middleware records: one step is the request's entry, and
// each step of an immediate rotation is an entry of its own.
func TestRotationStepsInARequest(t *testing.T) {
	t.Parallel()
	e := newRotEnv(t)
	p := e.load(t)
	r := chi.NewRouter()
	r.Use(e.rec.Middleware(audit.MiddlewareOptions{}))
	admin := audit.Actor{Kind: audit.KindUser, ID: "u1", Name: "admin"}
	r.Post("/{name}/{step}", func(w http.ResponseWriter, req *http.Request) {
		ctx := audit.WithActor(req.Context(), admin)
		name := chi.URLParam(req, "name")
		var err error
		switch chi.URLParam(req, "step") {
		case "rotate":
			_, err = p.Rotate(ctx, name, false)
		case "immediate":
			_, err = p.Rotate(ctx, name, true)
		case "activate":
			_, err = p.Activate(ctx, name)
		}
		if err != nil {
			t.Error(err)
		}
		w.WriteHeader(http.StatusOK)
	})
	post := func(path string) {
		t.Helper()
		r.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, path, nil))
	}

	post("/oidc-signing.key/immediate")
	got := e.auditDetails(t)
	if len(got) != 3 || !strings.HasPrefix(got[0], "pki_key.rotate success ") || !strings.Contains(got[0], `"immediate":true`) ||
		!strings.HasPrefix(got[1], "pki_key.activate success ") || !strings.HasPrefix(got[2], "pki_key.retire success ") {
		t.Fatalf("an immediate rotation's audit =\n%s", strings.Join(got, "\n"))
	}

	// A compromised active key whose predecessor is still retiring: the
	// immediate rotation retires that one first.
	post("/ssh-ca.key/rotate")
	e.clock.Advance(time.Hour)
	post("/ssh-ca.key/activate")
	post("/ssh-ca.key/immediate")
	if got := states(t, p, pki.SSHCAKey); strings.Join(got, ",") != "retired,retired,active" {
		t.Fatalf("states = %v", got)
	}
	got = e.auditDetails(t)[3:]
	var actions []string
	for _, a := range got {
		actions = append(actions, strings.Fields(a)[0])
	}
	if strings.Join(actions, ",") != "pki_key.rotate,pki_key.activate,pki_key.retire,pki_key.rotate,pki_key.activate,pki_key.retire" ||
		!strings.Contains(got[0], `"immediate":false`) || !strings.Contains(got[2], `"generation":1`) || !strings.Contains(got[5], `"generation":2`) {
		t.Errorf("audit =\n%s", strings.Join(got, "\n"))
	}
	if len(p.SSHCAPublicKeys()) != 1 {
		t.Errorf("SSH CA keys = %d", len(p.SSHCAPublicKeys()))
	}
}

package enroll_test

import (
	"database/sql"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/enroll"
	"github.com/josegonzalez/tidepool/internal/pki"
)

// TestRevokeHostTx checks a deregistered host's re-enroll tokens are
// revoked with its certificates, inside the caller's transaction.
func TestRevokeHostTx(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	_, tok, err := e.svc.CreateToken(e.ctx, enroll.NewToken{Kind: pki.KindHost, ProfileID: "web", TargetID: "h1"})
	if err != nil || tok.TargetID != "h1" {
		t.Fatalf("CreateToken = %+v, %v", tok, err)
	}
	var tokens, certs int
	var notify func()
	err = e.st.Tx(e.ctx, func(tx *sql.Tx) error {
		tokens, certs, notify, err = e.svc.RevokeHostTx(e.ctx, tx, "h1")
		return err
	})
	if err != nil || tokens != 1 || certs != 0 {
		t.Fatalf("RevokeHostTx = %d %d, %v", tokens, certs, err)
	}
	notify()
	if got, _ := e.svc.GetToken(t.Context(), tok.ID); got.RevokedAt.IsZero() {
		t.Error("the token isn't revoked")
	}
	_, _, _ = e.svc.CreateToken(e.ctx, enroll.NewToken{Kind: pki.KindHost, ProfileID: "web", TargetID: "h1"})
	e.failOn(t, "UPDATE", "join_tokens")
	err = e.st.Tx(e.ctx, func(tx *sql.Tx) error {
		_, _, _, err := e.svc.RevokeHostTx(e.ctx, tx, "h1")
		return err
	})
	if !injected(err) {
		t.Errorf("RevokeHostTx with a failing update = %v", err)
	}
}

// TestRevokeServerIsOneTransaction checks a failure revoking the
// certificates leaves the tokens unrevoked too.
func TestRevokeServerIsOneTransaction(t *testing.T) {
	t.Parallel()
	for _, table := range []string{"join_tokens", "agent_certs"} {
		t.Run(table, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			e.join(t, "vm1")
			_, tok := e.vmToken(t, "vm1")
			e.failOn(t, "UPDATE", table)
			if _, _, err := e.svc.RevokeServer(e.ctx, "vm1"); !injected(err) {
				t.Fatalf("RevokeServer = %v", err)
			}
			got, err := e.svc.GetToken(t.Context(), tok.ID)
			if err != nil || !got.RevokedAt.IsZero() {
				t.Errorf("token after a failed RevokeServer = %+v, %v", got, err)
			}
		})
	}
}

// TestRefusalInRequestRecordsOnce checks a refused join inside a
// recorded write request names the request's entry rather than adding
// one of its own.
func TestRefusalInRequestRecordsOnce(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	r := chi.NewRouter()
	r.Use(e.rec.Middleware(audit.MiddlewareOptions{}))
	r.Post("/agent/join", func(w http.ResponseWriter, req *http.Request) {
		if _, err := e.svc.Join(req.Context(), "nope", newCSR(t)); err == nil {
			t.Error("Join succeeded")
		}
		w.WriteHeader(http.StatusUnauthorized)
	})
	r.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/agent/join", nil))
	got := e.actions(t)
	want := `join_token.use failure anonymous {"reason":"malformed"}`
	if len(got) != 1 || got[0] != want {
		t.Errorf("audit =\n%s\nwant one entry %s", strings.Join(got, "\n"), want)
	}
}

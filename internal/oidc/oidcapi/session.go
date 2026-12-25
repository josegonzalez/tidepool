package oidcapi

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/enroll/enrollapi"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/secrets"
	"github.com/josegonzalez/tidepool/internal/secretstores"
	"github.com/josegonzalez/tidepool/internal/server"
)

// SessionAction is the audit action of a store session handed out, or
// refused (§7.19.4).
const SessionAction = "secret_store.session"

// StoreSession logs in to the secret store with the name, which holds a
// stored credential, for the server, which Lookup returned, and returns
// the session for its agent (§7.19.4). It answers ErrUnknownStore when
// there is no such store, the server doesn't use it or it holds no
// credential, secretstores.ErrCredentialUnreadable when its credential
// can't be opened, and a *secretstores.LoginError when the store refuses
// the login.
type StoreSession func(ctx context.Context, srv Server, name string) (secrets.StoreSession, error)

// storeSession answers POST /agent/store-session: the agent of a server
// names a store with a stored credential and gets the short-lived
// session the control server's login with it gives, never the
// credential. It is checked as an identity token is, and counts against
// the same allowance.
func (a *api) storeSession(w http.ResponseWriter, r *http.Request) {
	// AgentGate's authenticator always sets the agent on this route.
	agent, _ := enrollapi.AgentFrom(r.Context())
	id := agent.Identity
	target := audit.Target{Type: id.Kind, ID: id.ID}
	audit.Annotate(r.Context(), SessionAction, target, nil)
	w.Header().Set("Cache-Control", "no-store")
	if id.Kind != pki.KindVM {
		server.WriteError(w, http.StatusForbidden, "not_a_server", "Store sessions are given to servers' agents only.")
		return
	}
	var body gen.AgentIdentityTokenRequest
	if !server.DecodeJSON(w, r, maxBody, &body) {
		return
	}
	if n := utf8.RuneCountInString(body.Store); n == 0 || n > maxStoreName {
		server.WriteError(w, http.StatusBadRequest, "bad_request", "Name a secret store, in at most "+strconv.Itoa(maxStoreName)+" characters.")
		return
	}
	audit.Annotate(r.Context(), "", audit.Target{}, map[string]any{"store": body.Store})
	// The server is found first, so every store it can't use, whether
	// or not it exists, gets the same answer.
	srv, err := a.lookup(r.Context(), id.ID)
	if errors.Is(err, ErrUnknownServer) {
		server.WriteError(w, http.StatusNotFound, "unknown_server", "No server that may get a session has this agent's id.")
		return
	}
	if err != nil {
		a.fail(w, r, err)
		return
	}
	srv.ID = id.ID
	audit.Annotate(r.Context(), "", audit.Target{}, map[string]any{"user": srv.User, "template": srv.Template})
	// A login is counted before it is tried, so an agent can't make the
	// control server hammer a store that refuses it.
	if wait := a.limit.take(id.ID, a.clock.Now()); wait > 0 {
		audit.Annotate(r.Context(), "", audit.Target{}, map[string]any{"reason": "rate_limited"})
		w.Header().Set("Retry-After", strconv.Itoa(int((wait+time.Second-1)/time.Second)))
		server.WriteError(w, http.StatusTooManyRequests, "rate_limited", "This agent got too many identity tokens and sessions; try again later.")
		return
	}
	sess, err := a.sessions(r.Context(), srv, body.Store)
	if errors.Is(err, ErrUnknownStore) {
		server.WriteError(w, http.StatusNotFound, "unknown_store", "No secret store with a stored credential that this server uses has this name.")
		return
	}
	if errors.Is(err, secretstores.ErrCredentialUnreadable) {
		server.WriteError(w, http.StatusServiceUnavailable, "credential_unreadable",
			"The store's stored credential can't be opened; an admin must set it again.")
		return
	}
	if le, ok := errors.AsType[*secretstores.LoginError](err); ok {
		// The agent gets what was asked and the HTTP status only; the
		// full error, which never holds the store's answer either, is
		// the server's log's.
		a.log.Warn("a store session's login failed", "store", body.Store, "server", srv.ID, "error", le.Error())
		audit.Annotate(r.Context(), "", audit.Target{}, map[string]any{"reason": "store_login_failed"})
		server.WriteError(w, http.StatusBadGateway, "store_login_failed", "The control server's login to the store failed: "+loginSummary(le))
		return
	}
	if err != nil {
		a.fail(w, r, err)
		return
	}
	// The session is handed out only once its entry is written.
	if a.rec != nil {
		if err := a.rec.Record(r.Context(), audit.Entry{Action: SessionAction, Target: target,
			Details: map[string]any{"store": body.Store, "user": srv.User, "template": srv.Template, "kind": sess.Kind,
				"expires_at": sess.ExpiresAt.UTC().Format(time.RFC3339)}}); err != nil {
			a.fail(w, r, err)
			return
		}
	}
	out := gen.AgentStoreSession{Kind: gen.AgentStoreSessionKind(sess.Kind), ExpiresAt: sess.ExpiresAt}
	set := func(dst **string, v string) {
		if v != "" {
			*dst = &v
		}
	}
	set(&out.Token, sess.Token)
	set(&out.AccessKeyId, sess.AccessKeyID)
	set(&out.SecretAccessKey, sess.SecretAccessKey)
	set(&out.SessionToken, sess.SessionToken)
	server.WriteJSON(w, http.StatusOK, out)
}

// loginSummary is what the agent is told of a failed login: the
// operation and the store's HTTP status, or that the store couldn't be
// reached or its answer used.
func loginSummary(le *secretstores.LoginError) string {
	if se, ok := errors.AsType[*secrets.Error](le); ok {
		return fmt.Sprintf("%s: the store answered %d", se.Op, se.Status)
	}
	return "the store was unreachable or its answer unusable; the control server's log says why"
}

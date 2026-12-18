package auth

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/logtest"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/store"
	"github.com/josegonzalez/tidepool/internal/store/storetest"
)

var start = time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)

// testParams keep hashing fast under the race detector.
var testParams = HashParams{Memory: 64, Time: 1, Threads: 1}

const testPassword = "correct horse battery"

type env struct {
	t      *testing.T
	cfg    *config.Config
	st     *store.Store
	clock  *clock.Fake
	rec    *audit.Recorder
	svc    *Service
	logs   *logtest.Buffer
	router http.Handler
}

type envOption func(*Options)

// testRules are the rules of the test router's own routes.
var testRules = map[string]Rule{
	"GET /page":       {},
	"POST /api/thing": {},
	"GET /stream":     {},
}

func newEnv(t *testing.T, mutate func(*config.Config), opts ...envOption) *env {
	t.Helper()
	e := &env{t: t, cfg: config.Default(), st: storetest.New(t), clock: clock.NewFake(start), logs: &logtest.Buffer{}}
	if mutate != nil {
		mutate(e.cfg)
	}
	logger := slog.New(slog.NewJSONHandler(e.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	e.rec = audit.New(audit.Options{Store: e.st, Clock: e.clock, Logger: logger})
	o := Options{Store: e.st, Recorder: e.rec, Config: func() *config.Config { return e.cfg }, Clock: e.clock,
		Logger: logger, HashParams: testParams, Public: []string{"GET /open", staticRoute, loginRoute}, Rules: testRules}
	for _, fn := range opts {
		fn(&o)
	}
	svc, err := New(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	e.svc = svc
	e.router = e.routes()
	return e
}

// routes is a small router with the gate and handlers over the service.
func (e *env) routes() http.Handler {
	r := chi.NewRouter()
	r.Use(e.rec.Middleware(audit.MiddlewareOptions{
		ClientIP: func(r *http.Request) string { return server.ClientIP(r, e.cfg.Auth.Proxy) },
	}), middleware.GetHead, e.svc.Middleware)
	r.Get("/healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") })
	r.Get("/open", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "open") })
	r.Get("/static/*", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "static") })
	r.Get("/oidc/jwks", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, `{"keys":[]}`) })
	r.Get(LoginPage, func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "login") })
	r.Get("/page", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "page") })
	r.Get("/api/me", func(w http.ResponseWriter, r *http.Request) {
		p := FromContext(r.Context())
		server.WriteJSON(w, http.StatusOK, map[string]any{"username": p.User.Username, "role": p.Role, "method": p.Method,
			"actor": audit.ActorFrom(r.Context()).Kind, "group_admin": p.GroupAdmin})
	})
	r.Post("/api/thing", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	r.Post("/api/session", func(w http.ResponseWriter, r *http.Request) {
		var b struct{ Username, Password string }
		if !server.DecodeJSON(w, r, 1<<14, &b) {
			return
		}
		if _, err := e.svc.SignIn(w, r, b.Username, b.Password); err != nil {
			writeTestErr(w, err)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	r.Delete("/api/session", func(w http.ResponseWriter, r *http.Request) {
		if err := e.svc.SignOut(w, r); err != nil {
			writeTestErr(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	r.Post("/api/me/password", func(w http.ResponseWriter, r *http.Request) {
		var b struct{ Current, New string }
		if !server.DecodeJSON(w, r, 1<<14, &b) {
			return
		}
		if err := e.svc.ChangePassword(w, r, b.Current, b.New); err != nil {
			writeTestErr(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	r.With(RequireAdmin).Post("/api/invites", func(w http.ResponseWriter, r *http.Request) {
		token, _, err := e.svc.CreateInvite(r, r.URL.Query().Get("role"), 0)
		if err != nil {
			writeTestErr(w, err)
			return
		}
		_, _ = io.WriteString(w, token)
	})
	r.Get("/invite", func(w http.ResponseWriter, r *http.Request) {
		name := ""
		if p := FromContext(r.Context()); p != nil {
			name = p.User.Username
		}
		problem := ""
		if token := r.URL.Query().Get("token"); token != "" {
			inv, err := e.svc.InviteInfo(r.Context(), token)
			if err != nil {
				writeTestErr(w, err)
				return
			}
			problem = inv.Problem
		}
		server.WriteJSON(w, http.StatusOK, map[string]any{"principal": name, "proxy_identity": ProxyIdentity(r.Context()),
			"builtin": ProxyIdentityBuiltin(r.Context()), "problem": problem})
	})
	r.Post("/api/invites/accept", func(w http.ResponseWriter, r *http.Request) {
		var b struct{ Token, Username, Password string }
		if !server.DecodeJSON(w, r, 1<<14, &b) {
			return
		}
		u, err := e.svc.AcceptInvite(w, r, b.Token, b.Username, b.Password)
		if err != nil {
			writeTestErr(w, err)
			return
		}
		server.WriteJSON(w, http.StatusCreated, map[string]any{"role": u.Role, "uid": u.UID, "username": u.Username,
			"proxy_name": u.ProxyName})
	})
	return r
}

func writeTestErr(w http.ResponseWriter, err error) {
	code := "internal_error"
	status := http.StatusInternalServerError
	var rl *RateLimitedError
	var ie *InputError
	switch {
	case errors.As(err, &rl):
		status, code = http.StatusTooManyRequests, "rate_limited"
	case errors.As(err, &ie):
		status, code = http.StatusBadRequest, "bad_request"
	case errors.Is(err, ErrBadCredentials):
		status, code = http.StatusUnauthorized, "bad_credentials"
	case errors.Is(err, ErrWrongCurrentPassword):
		status, code = http.StatusBadRequest, "wrong_current_password"
	case errors.Is(err, ErrNoPassword):
		status, code = http.StatusForbidden, "session_required"
	case errors.Is(err, ErrInviteInvalid):
		status, code = http.StatusNotFound, "invite_invalid"
	case errors.Is(err, ErrUsernameTaken):
		status, code = http.StatusConflict, "username_taken"
	case errors.Is(err, ErrProxyRequired):
		status, code = http.StatusForbidden, "proxy_required"
	case errors.Is(err, ErrProxyBuiltin):
		status, code = http.StatusForbidden, "forbidden"
	case errors.Is(err, ErrProxyNameTaken):
		status, code = http.StatusConflict, "proxy_name_taken"
	case errors.Is(err, ErrAlreadyLinked):
		status, code = http.StatusConflict, "proxy_linked"
	case errors.Is(err, ErrProxyNameMismatch):
		status, code = http.StatusForbidden, "proxy_name_mismatch"
	case errors.Is(err, ErrWrongPassword):
		status, code = http.StatusBadRequest, "wrong_password"
	case errors.Is(err, ErrMustChangePassword):
		status, code = http.StatusConflict, "must_change_password"
	}
	server.WriteError(w, status, code, err.Error())
}

// browser keeps the session cookie between requests, like a browser.
type browser struct {
	e       *env
	cookies map[string]*http.Cookie
	remote  string
	header  http.Header
}

func (e *env) browser() *browser {
	return &browser{e: e, cookies: map[string]*http.Cookie{}, remote: "203.0.113.7:4000", header: http.Header{}}
}

func (b *browser) do(method, path, body string) *httptest.ResponseRecorder {
	b.e.t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, rd)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	req.RemoteAddr = b.remote
	for k, v := range b.header {
		req.Header[k] = v
	}
	for _, c := range b.cookies {
		req.AddCookie(c)
	}
	w := httptest.NewRecorder()
	b.e.router.ServeHTTP(w, req)
	for _, c := range w.Result().Cookies() {
		if c.MaxAge < 0 {
			delete(b.cookies, c.Name)
		} else {
			b.cookies[c.Name] = c
		}
	}
	return w
}

func jsonBody(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func (b *browser) signIn(name, pw string) *httptest.ResponseRecorder {
	b.e.t.Helper()
	return b.do(http.MethodPost, "/api/session", jsonBody(map[string]string{"username": name, "password": pw}))
}

// me returns the /api/me body, or nil when the request isn't signed in.
func (b *browser) me() map[string]any {
	b.e.t.Helper()
	w := b.do(http.MethodGet, "/api/me", "")
	if w.Code != http.StatusOK {
		return nil
	}
	var m map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &m)
	return m
}

// addUser inserts a built-in user with testPassword.
func (e *env) addUser(name, role string, mustChange bool) User {
	e.t.Helper()
	hash, err := e.svc.hasher.Hash(context.Background(), testPassword)
	if err != nil {
		e.t.Fatal(err)
	}
	u := User{ID: newID(), Username: name, Role: role, Source: SourceBuiltin, PasswordHash: hash,
		MustChangePassword: mustChange, CreatedAt: e.clock.Now()}
	if err := e.st.Tx(context.Background(), func(tx *sql.Tx) error {
		return insertUser(context.Background(), tx, &u, e.cfg.Users.UIDBase)
	}); err != nil {
		e.t.Fatal(err)
	}
	return u
}

// signedIn returns a browser signed in as a new user.
func (e *env) signedIn(name, role string) (*browser, User) {
	e.t.Helper()
	u := e.addUser(name, role, false)
	b := e.browser()
	if w := b.signIn(name, testPassword); w.Code != http.StatusOK {
		e.t.Fatalf("sign in as %s: %d %s", name, w.Code, w.Body)
	}
	return b, u
}

// actions returns the recorded audit actions with their outcomes, oldest
// first, after flushing failures.
func (e *env) actions() []string {
	e.t.Helper()
	e.rec.Flush()
	rows, err := e.st.ReadDB().Query(`SELECT action, outcome, actor_kind FROM audit_events ORDER BY id`)
	if err != nil {
		e.t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var a, o, k string
		if err := rows.Scan(&a, &o, &k); err != nil {
			e.t.Fatal(err)
		}
		out = append(out, a+" "+o+" "+k)
	}
	return out
}

func contains(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

func (e *env) user(name string) User {
	e.t.Helper()
	u, err := getUserByName(context.Background(), e.st.ReadDB(), name)
	if err != nil {
		e.t.Fatal(err)
	}
	return u
}

func (e *env) sessions(userID string) int {
	e.t.Helper()
	var n int
	if err := e.st.ReadDB().QueryRow(`SELECT COUNT(*) FROM web_sessions WHERE user_id = ?`, userID).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

package tofu

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/store"
)

// The state backend (§7.33.1) is OpenTofu's http backend, served by
// Tidepool on a listener of its own on 127.0.0.1, never on the server's
// public listener. Other users of the control server's host can reach
// 127.0.0.1, so what protects a state is the run's credentials: each
// run gets a random user name and password, bound to its one state key
// and dropped when the run ends. They reach OpenTofu only through its
// environment (TF_HTTP_USERNAME, TF_HTTP_PASSWORD), never its arguments
// or a file, and are never logged; passwords are compared in constant
// time. A request whose path names another key than its credentials' is
// answered as if that state didn't exist, and a refused request's
// connection is closed. The listener holds at most MaxConns connections,
// each with time limits, and is closed whenever no run is open, so it
// only exists while OpenTofu runs.

// StateKindTofu is the provider_state kind of a resource's OpenTofu
// state and its lock.
const StateKindTofu = "tofu"

// StatePath starts the backend's URLs; the escaped state key follows.
const StatePath = "/tofu/state/"

// MaxState is the largest state the backend stores.
const MaxState = 64 << 20

// MaxConns is the most connections the backend serves at once; more
// wait to be accepted.
const MaxConns = 32

// The backend's time limits: a whole request (up to a MaxState body on
// loopback), its answer, and an idle keep-alive connection.
const (
	backendReadTimeout  = time.Minute
	backendWriteTimeout = time.Minute
	backendIdleTimeout  = 30 * time.Second
)

// Backend serves OpenTofu states from the database.
type Backend struct {
	st     *store.Store
	clock  clock.Clock
	logger *slog.Logger

	mu    sync.Mutex
	runs  map[string]run
	ln    net.Listener
	srv   *http.Server
	base  string
	close bool
}

// run is one run's credentials and the state they reach, and whether
// it may only write an encrypted state.
type run struct {
	password  []byte
	key       string
	encrypted bool
	// stored is set once the last state the run sent is stored.
	stored *atomic.Bool
}

// BackendOptions configures a Backend.
type BackendOptions struct {
	Store  *store.Store
	Clock  clock.Clock
	Logger *slog.Logger
}

// NewBackend returns a Backend; it listens on its first run.
func NewBackend(o BackendOptions) *Backend {
	if o.Clock == nil {
		o.Clock = clock.New()
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	return &Backend{st: o.Store, clock: o.Clock, logger: o.Logger, runs: map[string]run{}}
}

// Session is how one run reaches its state.
type Session struct {
	// URL is the state's address, for TF_HTTP_ADDRESS and the lock
	// addresses.
	URL      string
	Username string
	Password string
	// stored is whether the run sent a state, and its last one is stored.
	stored *atomic.Bool
}

// Env returns the variables that point OpenTofu at the state.
func (s Session) Env() map[string]string {
	return map[string]string{
		"TF_HTTP_ADDRESS":        s.URL,
		"TF_HTTP_LOCK_ADDRESS":   s.URL,
		"TF_HTTP_UNLOCK_ADDRESS": s.URL,
		"TF_HTTP_LOCK_METHOD":    "LOCK",
		"TF_HTTP_UNLOCK_METHOD":  "UNLOCK",
		"TF_HTTP_UPDATE_METHOD":  "POST",
		"TF_HTTP_USERNAME":       s.Username,
		"TF_HTTP_PASSWORD":       s.Password,
	}
}

var errClosed = errors.New("tofu: the state backend is closed")

// Open starts a run on the state key: it returns the run's session, and
// the function that ends it, which drops its credentials and releases
// any lock left on the state, since the run that took it has ended. A
// run that must encrypt its state can't write one without OpenTofu's
// encrypted_data, so a binary that ignores TF_ENCRYPTION (terraform)
// fails instead of storing a plain state.
func (b *Backend) Open(key string, encrypted bool) (Session, func(), error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.close {
		return Session{}, nil, errClosed
	}
	if b.ln == nil {
		if err := b.listen(); err != nil {
			return Session{}, nil, err
		}
	}
	user, password := rand.Text(), rand.Text()
	stored := new(atomic.Bool)
	b.runs[user] = run{password: []byte(password), key: key, encrypted: encrypted, stored: stored}
	end := func() {
		b.mu.Lock()
		delete(b.runs, user)
		if len(b.runs) == 0 && b.srv != nil {
			// Nothing runs, so nothing may connect.
			_ = b.srv.Close()
			b.srv, b.ln = nil, nil
		}
		b.mu.Unlock()
		if err := ReleaseLock(context.Background(), b.st, key); err != nil {
			b.logger.Error("tofu: releasing a state's lock", slog.String("state", key), slog.String("error", err.Error()))
		}
	}
	return Session{URL: b.base + StatePath + url.PathEscape(key), Username: user, Password: password, stored: stored}, end, nil
}

func (b *Backend) listen() error {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("tofu: listening for the state backend: %w", err)
	}
	b.base = "http://" + ln.Addr().String()
	limited := newLimitListener(ln, MaxConns)
	b.ln = limited
	srv := &http.Server{Handler: http.HandlerFunc(b.serve), ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout: backendReadTimeout, WriteTimeout: backendWriteTimeout, IdleTimeout: backendIdleTimeout,
		// Its own errors carry no credentials, but stay out of stderr.
		ErrorLog: log.New(io.Discard, "", 0)}
	b.srv = srv
	go func() { _ = srv.Serve(limited) }()
	return nil
}

// Close stops the listener; runs can't open after it.
func (b *Backend) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.close = true
	if b.srv == nil {
		return nil
	}
	return b.srv.Close()
}

// auth returns the run the request's credentials are for, or false.
func (b *Backend) auth(r *http.Request) (run, bool) {
	user, password, ok := r.BasicAuth()
	if !ok {
		return run{}, false
	}
	b.mu.Lock()
	rn, found := b.runs[user]
	b.mu.Unlock()
	if !found {
		// Compared anyway, so a wrong user takes as long as a wrong
		// password.
		rn.password = make([]byte, 26)
	}
	if subtle.ConstantTimeCompare(rn.password, []byte(password)) != 1 || !found {
		return run{}, false
	}
	return rn, true
}

func (b *Backend) serve(w http.ResponseWriter, r *http.Request) {
	rn, ok := b.auth(r)
	key := rn.key
	if !ok {
		w.Header().Set("Connection", "close")
		w.Header().Set("WWW-Authenticate", `Basic realm="tidepool tofu state"`)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	escaped, found := strings.CutPrefix(r.URL.EscapedPath(), StatePath)
	asked, err := url.PathUnescape(escaped)
	if !found || err != nil || asked != key {
		w.Header().Set("Connection", "close")
		http.NotFound(w, r)
		return
	}
	ctx := r.Context()
	switch r.Method {
	case http.MethodGet:
		b.get(ctx, w, key)
	case http.MethodPost:
		b.post(ctx, w, r, rn)
	case http.MethodDelete:
		b.delete(ctx, w, r, key)
	case "LOCK":
		b.lock(ctx, w, r, key)
	case "UNLOCK":
		b.unlock(ctx, w, r, key)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// row is a state's row.
type row struct {
	state    []byte
	lockID   sql.NullString
	lockInfo sql.NullString
	exists   bool
}

func readRow(ctx context.Context, q interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}, key string) (row, error) {
	var rw row
	err := q.QueryRowContext(ctx, `SELECT state, lock_id, lock_info FROM provider_state WHERE resource_key = ? AND kind = ?`,
		key, StateKindTofu).Scan(&rw.state, &rw.lockID, &rw.lockInfo)
	if errors.Is(err, sql.ErrNoRows) {
		return row{}, nil
	}
	rw.exists = err == nil
	return rw, err
}

func (b *Backend) fail(w http.ResponseWriter, key string, err error) {
	b.logger.Error("tofu: the state backend failed", slog.String("state", key), slog.String("error", err.Error()))
	http.Error(w, "the state backend failed", http.StatusInternalServerError)
}

func (b *Backend) get(ctx context.Context, w http.ResponseWriter, key string) {
	rw, err := readRow(ctx, b.st.ReadDB(), key)
	if err != nil {
		b.fail(w, key, err)
		return
	}
	if rw.state == nil {
		// No state yet.
		w.WriteHeader(http.StatusNoContent)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(rw.state)
}

// lockedByOther writes 409 with the holder when the state is locked by
// another lock than id.
func lockedByOther(w http.ResponseWriter, rw row, id string, status int) bool {
	if !rw.lockID.Valid || rw.lockID.String == id {
		return false
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, rw.lockInfo.String)
	return true
}

// errAnswered means the transaction's handler has written the answer.
var errAnswered = errors.New("answered")

func (b *Backend) post(ctx context.Context, w http.ResponseWriter, r *http.Request, rn run) {
	key := rn.key
	rn.stored.Store(false)
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxState))
	if err != nil {
		http.Error(w, "the state is too large or unreadable", http.StatusRequestEntityTooLarge)
		return
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(body, &fields) != nil || fields == nil {
		http.Error(w, "the state must be a JSON object", http.StatusBadRequest)
		return
	}
	if _, sealed := fields["encrypted_data"]; rn.encrypted && !sealed {
		http.Error(w, "the state must be encrypted: opentofu.state_encryption is on, and needs OpenTofu", http.StatusBadRequest)
		return
	}
	id := r.URL.Query().Get("ID")
	err = b.st.Tx(ctx, func(tx *sql.Tx) error {
		rw, err := readRow(ctx, tx, key)
		if err != nil {
			return err
		}
		if lockedByOther(w, rw, id, http.StatusConflict) {
			return errAnswered
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO provider_state (resource_key, kind, state, updated_at) VALUES (?, ?, ?, ?)
			ON CONFLICT (resource_key, kind) DO UPDATE SET state = excluded.state, updated_at = excluded.updated_at`,
			key, StateKindTofu, body, b.clock.Now().UTC())
		return err
	})
	rn.stored.Store(err == nil)
	b.done(w, key, err)
}

func (b *Backend) done(w http.ResponseWriter, key string, err error) {
	switch {
	case errors.Is(err, errAnswered):
	case err != nil:
		b.fail(w, key, err)
	default:
		w.WriteHeader(http.StatusOK)
	}
}

func (b *Backend) delete(ctx context.Context, w http.ResponseWriter, r *http.Request, key string) {
	id := r.URL.Query().Get("ID")
	err := b.st.Tx(ctx, func(tx *sql.Tx) error {
		rw, err := readRow(ctx, tx, key)
		if err != nil {
			return err
		}
		if lockedByOther(w, rw, id, http.StatusConflict) {
			return errAnswered
		}
		_, err = tx.ExecContext(ctx, `UPDATE provider_state SET state = NULL, updated_at = ? WHERE resource_key = ? AND kind = ?`,
			b.clock.Now().UTC(), key, StateKindTofu)
		return err
	})
	b.done(w, key, err)
}

// lockInfo is the part of OpenTofu's lock information the backend reads.
type lockInfo struct {
	ID string `json:"ID"`
}

func readLock(w http.ResponseWriter, r *http.Request) ([]byte, string, bool) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
	var info lockInfo
	if err != nil || json.Unmarshal(body, &info) != nil || info.ID == "" {
		http.Error(w, "the lock must be JSON with an ID", http.StatusBadRequest)
		return nil, "", false
	}
	return bytes.TrimSpace(body), info.ID, true
}

func (b *Backend) lock(ctx context.Context, w http.ResponseWriter, r *http.Request, key string) {
	body, id, ok := readLock(w, r)
	if !ok {
		return
	}
	err := b.st.Tx(ctx, func(tx *sql.Tx) error {
		rw, err := readRow(ctx, tx, key)
		if err != nil {
			return err
		}
		if lockedByOther(w, rw, id, http.StatusLocked) {
			return errAnswered
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO provider_state (resource_key, kind, lock_id, lock_info, updated_at) VALUES (?, ?, ?, ?, ?)
			ON CONFLICT (resource_key, kind) DO UPDATE SET lock_id = excluded.lock_id, lock_info = excluded.lock_info`,
			key, StateKindTofu, id, string(body), b.clock.Now().UTC())
		return err
	})
	b.done(w, key, err)
}

func (b *Backend) unlock(ctx context.Context, w http.ResponseWriter, r *http.Request, key string) {
	_, id, ok := readLock(w, r)
	if !ok {
		return
	}
	err := b.st.Tx(ctx, func(tx *sql.Tx) error {
		rw, err := readRow(ctx, tx, key)
		if err != nil {
			return err
		}
		if lockedByOther(w, rw, id, http.StatusConflict) {
			return errAnswered
		}
		_, err = tx.ExecContext(ctx, `UPDATE provider_state SET lock_id = NULL, lock_info = NULL WHERE resource_key = ? AND kind = ?`,
			key, StateKindTofu)
		return err
	})
	b.done(w, key, err)
}

// ReleaseLock releases the lock on a state, and deletes its row when it
// then holds nothing.
func ReleaseLock(ctx context.Context, st *store.Store, key string) error {
	return st.Tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE provider_state SET lock_id = NULL, lock_info = NULL WHERE resource_key = ? AND kind = ?`,
			key, StateKindTofu); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM provider_state WHERE resource_key = ? AND kind = ? AND state IS NULL`,
			key, StateKindTofu)
		return err
	})
}

// ClearLocks releases every state's lock: at startup no run holds one,
// since runs don't outlive the server.
func ClearLocks(ctx context.Context, st *store.Store) error {
	_, err := st.DB().ExecContext(ctx, `UPDATE provider_state SET lock_id = NULL, lock_info = NULL WHERE kind = ? AND lock_id IS NOT NULL`,
		StateKindTofu)
	return err
}

// limitListener accepts at most cap(slots) connections at once, as
// golang.org/x/net/netutil's LimitListener does: Accept waits for a
// connection to close before it takes another, or for Close.
type limitListener struct {
	net.Listener
	slots     chan struct{}
	done      chan struct{}
	closeOnce sync.Once
}

func newLimitListener(ln net.Listener, n int) *limitListener {
	return &limitListener{Listener: ln, slots: make(chan struct{}, n), done: make(chan struct{})}
}

// Close closes the listener and ends an Accept waiting for a slot.
func (l *limitListener) Close() error {
	l.closeOnce.Do(func() { close(l.done) })
	return l.Listener.Close()
}

func (l *limitListener) Accept() (net.Conn, error) {
	select {
	case l.slots <- struct{}{}:
	case <-l.done:
		return nil, net.ErrClosed
	}
	c, err := l.Listener.Accept()
	if err != nil {
		<-l.slots
		return nil, err
	}
	return &limitConn{Conn: c, release: sync.OnceFunc(func() { <-l.slots })}, nil
}

// limitConn gives its slot back when it is closed.
type limitConn struct {
	net.Conn
	release func()
}

func (c *limitConn) Close() error {
	err := c.Conn.Close()
	c.release()
	return err
}

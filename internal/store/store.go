// Package store opens Tidepool's SQLite database (PRD §7.33.1, §10.1) and
// keeps its schema current.
//
// # Connections
//
// The database runs in WAL mode with foreign keys on, through the pure-Go
// modernc.org/sqlite driver, so the binary needs no CGO. A Store holds two
// pools on the same file:
//
//   - the writer, DB, has a single connection, and its transactions begin
//     with BEGIN IMMEDIATE. Every write in the process queues for that one
//     connection, so writers in this process never meet SQLITE_BUSY. The busy
//     timeout covers other processes on the file, such as the sqlite3 shell
//     or a backup tool.
//   - the readers, ReadDB, are a small pool of read-only (query_only)
//     connections. WAL lets them read alongside the writer, so a long read
//     doesn't hold up writes.
//
// Write with Tx (or DB for a single statement), and read with ReadTx or
// ReadDB. Code inside a callback must use the *sql.Tx it is given:
//
//   - calling DB, or starting another Tx, from inside a Tx waits for the
//     connection the Tx holds, forever.
//   - ReadDB from inside a Tx doesn't see the Tx's uncommitted writes.
//   - calling ReadDB, or starting another ReadTx, from inside a ReadTx takes
//     a second read connection; enough of those at once use up the pool of
//     four and wait for each other forever.
//
// Each connection keeps the statements it runs, prepared, and runs a later
// statement with the same SQL on the one it kept (stmtcache.go), so SQLite
// doesn't parse and plan it again.
//
// Times are written in UTC in SQLite's text format (_time_format=sqlite),
// so TIMESTAMP columns sort as text and scan into time.Time.
//
// # Migrations
//
// The schema lives in one directory, internal/store/migrations, of files
// named NNNN_name.sql (four-digit version, lowercase name). They are
// embedded in the binary, and Open applies the ones the database doesn't
// have yet, in version order, each in its own transaction, recording each in
// the schema_migrations table. A package that needs a table adds the next
// numbered file there rather than registering its own migrations, so the
// whole schema has one order and later migrations can refer to any earlier
// table. A file may hold several statements.
//
// Each migration runs with foreign key enforcement off, and its transaction
// commits only when PRAGMA foreign_key_check finds no violation the
// migration added, which is SQLite's procedure for rebuilding a table. A
// released migration is never edited or renamed: Open refuses a database
// whose recorded migrations don't match the binary's (ErrSchemaMismatch),
// and a database with a migration newer than any the binary knows
// (ErrSchemaTooNew), rather than run against a schema it doesn't
// understand. The check runs inside the BEGIN IMMEDIATE transaction that
// applies each migration, so two binaries starting at once can't pass it
// on a stale read.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	// The pure-Go SQLite driver, which also registers it as "sqlite".
	"modernc.org/sqlite"

	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/store/internal/storeseam"
)

// DefaultPath is where the control server keeps its database (PRD §9).
const DefaultPath = "/data/tidepool.db"

const (
	// busyTimeout is how long a connection waits for a lock another
	// process holds before failing with SQLITE_BUSY.
	busyTimeout = 5 * time.Second
	// readers is the size of the read-only pool.
	readers = 4
	// fileMode is the mode a new database file gets: it holds token
	// hashes and provider state, so only the server's user reads it.
	// SQLite gives the -wal and -shm files the database file's mode.
	fileMode fs.FileMode = 0o600
)

// Store is an open database. It is safe for concurrent use.
type Store struct {
	path  string
	db    *sql.DB
	rdb   *sql.DB
	clock clock.Clock

	// hooks holds the functions AfterCommit registered, by the write
	// transaction they wait for; a transaction Tx runs has an entry.
	hooksMu sync.Mutex
	hooks   map[*sql.Tx][]func()
	// publishMu is held from just before a write transaction commits
	// until its hooks have run, so hooks run in commit order.
	publishMu sync.Mutex
}

// Option changes how Open opens a Store.
type Option func(*options)

type options struct {
	clock      clock.Clock
	migrations fs.FS
	writerDSN  func(abs string) string
	readerDSN  func(abs string) string
	// stmtCache is how many statements each connection keeps; zero
	// keeps none.
	stmtCache int
}

// WithClock sets the clock that stamps applied migrations. The default is
// the system clock.
func WithClock(c clock.Clock) Option {
	return func(o *options) { o.clock = c }
}

// withoutSync opens the writer with synchronous(OFF) instead of FULL, so
// commits are never synced to disk. It is for storetest, whose databases
// are temporary files, and syncing every commit made its tests wait on
// the disk. It reaches storetest only through storeseam, which no
// package outside internal/store can import, so the control server
// can't use it.
func withoutSync() Option {
	return func(o *options) {
		o.writerDSN = func(abs string) string { return writerDSN(abs) + "&_pragma=synchronous%28OFF%29" }
	}
}

func init() {
	storeseam.WithoutSync = func() any { return withoutSync() }
}

// withMigrations replaces the embedded migrations, for tests.
func withMigrations(fsys fs.FS) Option {
	return func(o *options) { o.migrations = fsys }
}

// withStmtCache sets how many prepared statements each connection keeps,
// for tests; zero keeps none.
func withStmtCache(n int) Option {
	return func(o *options) { o.stmtCache = n }
}

// withDSNs replaces the connection strings of the pools, for tests.
func withDSNs(writer, reader func(abs string) string) Option {
	return func(o *options) { o.writerDSN, o.readerDSN = writer, reader }
}

// Open opens the database at path, creating the file with mode 0600 if it
// doesn't exist (its directory must), and applies pending migrations. The
// caller closes the Store.
func Open(ctx context.Context, path string, opts ...Option) (*Store, error) {
	o := options{clock: clock.New(), migrations: embedded, writerDSN: writerDSN, readerDSN: readerDSN, stmtCache: stmtCacheSize}
	for _, opt := range opts {
		opt(&o)
	}
	ms, err := loadMigrations(o.migrations)
	if err != nil {
		return nil, err
	}
	if path == "" {
		return nil, errors.New("store: database path is empty")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("store: database path %q: %w", path, err)
	}
	// The driver reads a query string after '?', so the absolute path,
	// which can take them from the working directory, must have neither.
	if strings.ContainsAny(abs, "?#") {
		return nil, fmt.Errorf("store: database path %q must not contain '?' or '#'", abs)
	}
	f, err := os.OpenFile(abs, os.O_RDWR|os.O_CREATE, fileMode) // #nosec G304 -- the path is the operator's configured database file.
	if err != nil {
		return nil, fmt.Errorf("store: opening database: %w", err)
	}
	_ = f.Close()

	s := &Store{path: abs, clock: o.clock}
	if s.db, err = openPool(ctx, o.writerDSN(abs), 1, o.stmtCache); err != nil {
		return nil, fmt.Errorf("store: opening database %s: %w", abs, err)
	}
	if err := checkWAL(ctx, s.db); err != nil {
		_ = s.db.Close()
		return nil, fmt.Errorf("store: opening database %s: %w", abs, err)
	}
	if err := migrate(ctx, s.db, ms, s.clock); err != nil {
		_ = s.db.Close()
		return nil, err
	}
	// The readers open after the writer has put the file in WAL mode,
	// which persists in the file; a query_only connection can't set it.
	if s.rdb, err = openPool(ctx, o.readerDSN(abs), readers, o.stmtCache); err != nil {
		_ = s.db.Close()
		return nil, fmt.Errorf("store: opening read pool for %s: %w", abs, err)
	}
	return s, nil
}

// checkWAL fails unless db is in WAL mode. SQLite keeps the old mode when
// it can't switch, such as on a file system without shared memory.
func checkWAL(ctx context.Context, db *sql.DB) error {
	var mode string
	if err := db.QueryRowContext(ctx, `PRAGMA journal_mode`).Scan(&mode); err != nil {
		return fmt.Errorf("reading journal mode: %w", err)
	}
	if !strings.EqualFold(mode, "wal") {
		return fmt.Errorf("journal mode is %q, not wal; the database needs a local file system that supports WAL", mode)
	}
	return nil
}

// openPool opens a pool of at most n connections, each keeping up to
// cache prepared statements (stmtcache.go), and checks it works.
func openPool(ctx context.Context, dsn string, n, cache int) (*sql.DB, error) {
	c, err := sqlite.NewConnector(dsn)
	if err != nil {
		return nil, err
	}
	if cache > 0 {
		c = stmtCacheConnector{Connector: c, size: cache}
	}
	db := sql.OpenDB(c)
	db.SetMaxOpenConns(n)
	db.SetMaxIdleConns(n)
	db.SetConnMaxLifetime(0)
	db.SetConnMaxIdleTime(0)
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	return db, nil
}

// commonParams are the connection settings both pools share.
func commonParams() url.Values {
	q := url.Values{}
	q.Add("_pragma", fmt.Sprintf("busy_timeout(%d)", busyTimeout.Milliseconds()))
	q.Set("_time_format", "sqlite")
	q.Set("_timezone", "UTC")
	return q
}

func writerDSN(abs string) string {
	q := commonParams()
	q.Add("_pragma", "journal_mode(WAL)")
	q.Add("_pragma", "foreign_keys(1)")
	// FULL syncs the WAL on every commit, so a commit survives a power
	// loss too, not only a crash of the process as with NORMAL. A lost
	// commit could be OpenTofu state for a resource that exists, and at
	// Tidepool's write rate the extra sync costs little.
	q.Add("_pragma", "synchronous(FULL)")
	q.Set("_txlock", "immediate")
	return abs + "?" + q.Encode()
}

func readerDSN(abs string) string {
	q := commonParams()
	q.Add("_pragma", "foreign_keys(1)")
	q.Add("_pragma", "query_only(1)")
	return abs + "?" + q.Encode()
}

// Path returns the absolute path of the database file.
func (s *Store) Path() string { return s.path }

// DB returns the writer: a pool of one connection whose transactions begin
// with BEGIN IMMEDIATE. Prefer Tx for anything more than one statement.
func (s *Store) DB() *sql.DB { return s.db }

// ReadDB returns the read-only pool. Statements that write fail on it.
func (s *Store) ReadDB() *sql.DB { return s.rdb }

// Tx runs fn in a write transaction on the writer. It commits when fn
// returns nil and rolls back otherwise: when fn returns an error, panics
// (the panic continues) or exits its goroutine. fn must use tx for every
// statement; calling DB or Tx inside it hangs.
//
// Functions AfterCommit registers for tx run, in order, once it commits,
// before Tx returns; when it rolls back they don't run. Hooks of
// different transactions run in the order the transactions committed:
// Tx holds a lock from just before the commit until its hooks have run,
// so a later transaction's hooks wait for an earlier one's.
func (s *Store) Tx(ctx context.Context, fn func(tx *sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: beginning transaction: %w", err)
	}
	s.hooksMu.Lock()
	if s.hooks == nil {
		s.hooks = map[*sql.Tx][]func(){}
	}
	s.hooks[tx] = nil
	s.hooksMu.Unlock()
	// A flag rather than recover, so a panic keeps its stack and
	// runtime.Goexit (t.Fatal in a callback) rolls back too.
	committing := false
	defer func() {
		if !committing {
			s.takeHooks(tx)
			_ = tx.Rollback()
		}
	}()
	if err := fn(tx); err != nil {
		return err
	}
	committing = true
	hooks := s.takeHooks(tx)
	s.publishMu.Lock()
	defer s.publishMu.Unlock()
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: committing transaction: %w", err)
	}
	for _, h := range hooks {
		runHook(h)
	}
	return nil
}

// takeHooks removes and returns the hooks registered for tx.
func (s *Store) takeHooks(tx *sql.Tx) []func() {
	s.hooksMu.Lock()
	defer s.hooksMu.Unlock()
	hooks := s.hooks[tx]
	delete(s.hooks, tx)
	return hooks
}

// runHook runs h, logging a panic rather than letting it skip the hooks
// after it: the transaction has committed, so its caller can't undo it.
func runHook(h func()) {
	defer func() {
		if r := recover(); r != nil {
			slog.Error("store: after-commit hook panicked", "panic", r, "stack", string(debug.Stack()))
		}
	}()
	h()
}

// AfterCommit runs fn once tx, a transaction Tx runs, commits, as for
// publishing what it wrote; when tx rolls back fn never runs. fn runs on
// the goroutine that called Tx, after the commit, holding the lock that
// keeps hooks in commit order, so it must be quick and must not start
// another transaction, which would wait for that lock forever. A panic in
// fn is logged and the later hooks still run. AfterCommit panics for a
// transaction Tx isn't running, which is a programming error.
func (s *Store) AfterCommit(tx *sql.Tx, fn func()) {
	s.hooksMu.Lock()
	defer s.hooksMu.Unlock()
	hooks, ok := s.hooks[tx]
	if !ok {
		panic("store: AfterCommit outside a transaction of Tx")
	}
	s.hooks[tx] = append(hooks, fn)
}

// ReadTx runs fn in a read-only transaction on the read pool, so every
// query in fn sees the same snapshot of the database. fn should use tx
// only: ReadDB or ReadTx inside it takes another of the pool's four
// connections.
func (s *Store) ReadTx(ctx context.Context, fn func(tx *sql.Tx) error) error {
	return inTx(ctx, s.rdb, fn)
}

type beginner interface {
	BeginTx(ctx context.Context, opts *sql.TxOptions) (*sql.Tx, error)
}

func inTx(ctx context.Context, db beginner, fn func(tx *sql.Tx) error) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: beginning transaction: %w", err)
	}
	// A flag rather than recover, so a panic keeps its stack and
	// runtime.Goexit (t.Fatal in a callback) rolls back too.
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()
	if err := fn(tx); err != nil {
		return err
	}
	committed = true
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: committing transaction: %w", err)
	}
	return nil
}

// SchemaVersion returns the version of the newest migration applied to the
// database, or 0 when none has been.
func (s *Store) SchemaVersion(ctx context.Context) (int, error) {
	var v int
	if err := s.rdb.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&v); err != nil {
		return 0, fmt.Errorf("store: reading schema version: %w", err)
	}
	return v, nil
}

// Close closes both pools. The last connection to close checkpoints the
// WAL into the database file.
func (s *Store) Close() error {
	return errors.Join(s.rdb.Close(), s.db.Close())
}

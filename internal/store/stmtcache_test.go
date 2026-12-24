package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"modernc.org/sqlite"
)

// cacheSchema is the schema the cache's tests run against.
var cacheSchema = migrations(map[string]string{"0001_items.sql": `
CREATE TABLE items (
	id INTEGER PRIMARY KEY,
	name TEXT NOT NULL UNIQUE,
	n REAL,
	data BLOB,
	note TEXT,
	at TIMESTAMP NOT NULL
);`})

// cached returns the SQL of the statements conn's connection keeps, most
// recently used first.
func cached(t *testing.T, conn *sql.Conn) []string {
	t.Helper()
	var out []string
	if err := conn.Raw(func(dc any) error {
		c, ok := dc.(*cachingConn)
		if !ok {
			return fmt.Errorf("the connection is a %T", dc)
		}
		if len(c.entries) != c.lru.Len() {
			return fmt.Errorf("%d entries, %d in the list", len(c.entries), c.lru.Len())
		}
		for el := c.lru.Front(); el != nil; el = el.Next() {
			out = append(out, el.Value.(*cacheEntry).query)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

// pinned returns one connection of db, closed when the test ends.
func pinned(t *testing.T, db *sql.DB) *sql.Conn {
	t.Helper()
	conn, err := db.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// transcript runs the same work on s and returns what each step saw, as
// text, so stores with and without the cache can be compared.
func transcript(t *testing.T, s *Store) []string {
	t.Helper()
	ctx := t.Context()
	var out []string
	logf := func(format string, args ...any) { out = append(out, fmt.Sprintf(format, args...)) }
	at := time.Date(2026, 12, 24, 1, 2, 3, 4000, time.UTC)
	readAll := func(q interface {
		QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	}, label string) {
		rows, err := q.QueryContext(ctx, `SELECT id, name, n, data, note, at FROM items WHERE id > ? ORDER BY id`, 0)
		if err != nil {
			logf("%s: %v", label, err)
			return
		}
		defer func() { _ = rows.Close() }()
		types, _ := rows.ColumnTypes()
		for _, ct := range types {
			nullable, _ := ct.Nullable()
			logf("%s: column %s %s %v %v", label, ct.Name(), ct.DatabaseTypeName(), ct.ScanType(), nullable)
		}
		for rows.Next() {
			var id int64
			var name string
			var n sql.NullFloat64
			var data []byte
			var note sql.NullString
			var when time.Time
			if err := rows.Scan(&id, &name, &n, &data, &note, &when); err != nil {
				logf("%s: scan: %v", label, err)
				return
			}
			logf("%s: %d %s %v %q %v %s", label, id, name, n, data, note, when.Format(time.RFC3339Nano))
		}
		logf("%s: err %v", label, rows.Err())
	}
	// Each round runs the same SQL again, so the cache's rounds after
	// the first reuse its statements.
	for round := range 3 {
		for i := range 3 {
			name := fmt.Sprintf("item-%d-%d", round, i)
			r, err := s.DB().ExecContext(ctx, `INSERT INTO items (name, n, data, note, at) VALUES (?, ?, ?, ?, ?)`,
				name, float64(i)/2, []byte{byte(i), 0, 'x'}, sql.NullString{String: "note", Valid: i%2 == 0}, at.Add(time.Duration(i)*time.Second))
			if err != nil {
				logf("insert %s: %v", name, err)
				continue
			}
			id, _ := r.LastInsertId()
			n, _ := r.RowsAffected()
			logf("insert %s: id %d, %d row", name, id, n)
		}
		// A duplicate fails on the unique name.
		_, err := s.DB().ExecContext(ctx, `INSERT INTO items (name, n, data, note, at) VALUES (?, ?, ?, ?, ?)`,
			"item-0-0", 0, nil, nil, at)
		logf("duplicate: %v", err)
		err = s.Tx(ctx, func(tx *sql.Tx) error {
			r, err := tx.ExecContext(ctx, `UPDATE items SET note = ? WHERE id % 2 = ?`, fmt.Sprint("round ", round), round%2)
			if err != nil {
				return err
			}
			n, _ := r.RowsAffected()
			logf("update: %d rows", n)
			var name string
			if err := tx.QueryRowContext(ctx, `DELETE FROM items WHERE id = (SELECT MIN(id) FROM items) RETURNING name`).Scan(&name); err != nil {
				return err
			}
			logf("deleted %s", name)
			readAll(tx, "in tx")
			return nil
		})
		logf("tx: %v", err)
		err = s.Tx(ctx, func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, `UPDATE items SET note = 'rolled back'`); err != nil {
				return err
			}
			return errors.New("roll back")
		})
		logf("rolled back tx: %v", err)
		readAll(s.ReadDB(), "read")
		err = s.ReadTx(ctx, func(tx *sql.Tx) error {
			var count int
			var none sql.NullString
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*), NULL FROM items WHERE note IS NOT ?`, "x").Scan(&count, &none); err != nil {
				return err
			}
			logf("count %d %v", count, none)
			return tx.QueryRowContext(ctx, `SELECT name FROM items WHERE id = ?`, -1).Scan(&none)
		})
		logf("read tx: %v", err)
		// Failures: one SQLite reports when it prepares the statement, one
		// it reports when it runs it, and a write on the read pool.
		_, err = s.ReadDB().QueryContext(ctx, `SELECT nope FROM items`)
		logf("bad column: %v", err)
		var v int64
		err = s.ReadDB().QueryRowContext(ctx, `SELECT abs(?)`, int64(-1<<63)).Scan(&v)
		logf("overflow: %v", err)
		_, err = s.ReadDB().ExecContext(ctx, `DELETE FROM items`)
		logf("write on the read pool: %v", err)
		// A statement still running when the next one starts, on one
		// connection.
		err = s.ReadTx(ctx, func(tx *sql.Tx) error {
			outer, err := tx.QueryContext(ctx, `SELECT id FROM items ORDER BY id LIMIT ?`, 2)
			if err != nil {
				return err
			}
			defer func() { _ = outer.Close() }()
			for outer.Next() {
				var id int64
				if err := outer.Scan(&id); err != nil {
					return err
				}
				var inner int
				if err := tx.QueryRowContext(ctx, `SELECT id FROM items ORDER BY id LIMIT ?`, 2).Scan(&inner); err != nil {
					return err
				}
				logf("nested %d %d", id, inner)
			}
			return outer.Err()
		})
		logf("nested: %v", err)
	}
	return out
}

func TestStmtCacheSameResults(t *testing.T) {
	t.Parallel()
	with := transcript(t, mustOpen(t, tempPath(t), withMigrations(cacheSchema)))
	without := transcript(t, mustOpen(t, tempPath(t), withMigrations(cacheSchema), withStmtCache(0)))
	if !slices.Equal(with, without) {
		t.Errorf("with the cache:\n%s\nwithout:\n%s", strings.Join(with, "\n"), strings.Join(without, "\n"))
	}
	for _, want := range []string{"duplicate: constraint failed: UNIQUE constraint failed: items.name", "nested 2 2", "read tx: sql: no rows in result set"} {
		if !slices.ContainsFunc(with, func(s string) bool { return strings.Contains(s, want) }) {
			t.Errorf("the transcript has no %q", want)
		}
	}
}

func TestStmtCacheKeeps(t *testing.T) {
	t.Parallel()
	s := mustOpen(t, tempPath(t), withMigrations(cacheSchema))
	ctx := t.Context()
	conn := pinned(t, s.ReadDB())
	queries := []string{`SELECT 1`, `SELECT 2; SELECT 3`, `PRAGMA user_version`, `  select 4`, `SELECT 1`}
	for _, q := range queries {
		rows, err := conn.QueryContext(ctx, q)
		if err != nil {
			t.Fatal(err)
		}
		_ = rows.Close()
	}
	if got, want := cached(t, conn), []string{`SELECT 1`, `  select 4`}; !slices.Equal(got, want) {
		t.Errorf("kept %q, want %q", got, want)
	}
	// Without the cache, the connections are the driver's own.
	plain := mustOpen(t, tempPath(t), withMigrations(cacheSchema), withStmtCache(0))
	if err := pinned(t, plain.DB()).Raw(func(dc any) error {
		if _, ok := dc.(*cachingConn); ok {
			return errors.New("the connection keeps statements")
		}
		return nil
	}); err != nil {
		t.Error(err)
	}
}

func TestCacheable(t *testing.T) {
	t.Parallel()
	for q, want := range map[string]bool{
		`SELECT 1`:                             true,
		"\n\t select(1)":                       true,
		`insert INTO t VALUES (1)`:             true,
		`UPDATE t SET a = 1`:                   true,
		`DELETE FROM t`:                        true,
		`WITH a AS (SELECT 1) SELECT * FROM a`: true,
		`REPLACE INTO t VALUES (1)`:            true,
		`SELECT 1;`:                            false,
		`SELECT 1; SELECT 2`:                   false,
		`SELECTED`:                             false,
		`SELECT`:                               false,
		`PRAGMA foreign_keys = OFF`:            false,
		`CREATE TABLE t (a)`:                   false,
		`BEGIN IMMEDIATE`:                      false,
		`-- a comment` + "\nSELECT 1":          false,
		``:                                     false,
	} {
		if got := cacheable(q); got != want {
			t.Errorf("cacheable(%q) = %v, want %v", q, got, want)
		}
	}
}

func TestStmtCacheStaleSchema(t *testing.T) {
	t.Parallel()
	s := mustOpen(t, tempPath(t), withMigrations(cacheSchema))
	ctx := t.Context()
	if _, err := s.DB().ExecContext(ctx, `INSERT INTO items (name, at) VALUES ('a', ?)`, time.Now()); err != nil {
		t.Fatal(err)
	}
	reader := pinned(t, s.ReadDB())
	columns := func() ([]string, error) {
		rows, err := reader.QueryContext(ctx, `SELECT * FROM items`)
		if err != nil {
			return nil, err
		}
		defer func() { _ = rows.Close() }()
		cols, err := rows.Columns()
		for rows.Next() {
		}
		return cols, errors.Join(err, rows.Err(), rows.Close())
	}
	if cols, err := columns(); err != nil || len(cols) != 6 {
		t.Fatalf("columns = %q, %v", cols, err)
	}
	// Another connection changes the schema: SQLite prepares the kept
	// statement again.
	if _, err := s.DB().ExecContext(ctx, `ALTER TABLE items ADD COLUMN extra TEXT NOT NULL DEFAULT 'x'`); err != nil {
		t.Fatal(err)
	}
	if cols, err := columns(); err != nil || len(cols) != 7 || cols[6] != "extra" {
		t.Fatalf("columns after ALTER TABLE = %q, %v", cols, err)
	}
	// A statement whose table is gone fails and is dropped, so the next
	// call prepares it again.
	if _, err := s.DB().ExecContext(ctx, `DROP TABLE items`); err != nil {
		t.Fatal(err)
	}
	if _, err := columns(); err == nil || !strings.Contains(err.Error(), "no such table") {
		t.Fatalf("columns after DROP TABLE = %v", err)
	}
	if got := cached(t, reader); len(got) != 0 {
		t.Errorf("kept %q after the statement failed", got)
	}
	if _, err := s.DB().ExecContext(ctx, `CREATE TABLE items (only TEXT)`); err != nil {
		t.Fatal(err)
	}
	if cols, err := columns(); err != nil || !slices.Equal(cols, []string{"only"}) {
		t.Fatalf("columns after CREATE TABLE = %q, %v", cols, err)
	}
}

func TestStmtCacheDropsFailures(t *testing.T) {
	t.Parallel()
	s := mustOpen(t, tempPath(t), withMigrations(cacheSchema))
	ctx := t.Context()
	writer := pinned(t, s.DB())
	insert := `INSERT INTO items (name, at) VALUES (?, ?)`
	if _, err := writer.ExecContext(ctx, insert, "a", time.Now()); err != nil {
		t.Fatal(err)
	}
	// The writer also keeps the statements the migrations ran.
	if got := cached(t, writer); got[0] != insert {
		t.Fatalf("kept %q", got)
	}
	if _, err := writer.ExecContext(ctx, insert, "a", time.Now()); err == nil {
		t.Fatal("a duplicate insert succeeded")
	}
	if got := cached(t, writer); slices.Contains(got, insert) {
		t.Errorf("kept %q after the insert failed", got)
	}
	// A statement that doesn't prepare isn't kept.
	if _, err := writer.ExecContext(ctx, `UPDATE nope SET a = 1`); err == nil || !strings.Contains(err.Error(), "no such table") {
		t.Errorf("update of a missing table = %v", err)
	}
	if got := cached(t, writer); slices.Contains(got, `UPDATE nope SET a = 1`) {
		t.Errorf("kept %q", got)
	}
	// Failing on the first step drops the statement.
	if _, err := writer.QueryContext(ctx, `SELECT abs(?)`, int64(-1<<63)); err == nil {
		t.Error("the overflow succeeded")
	}
	// Failing on a later row drops it when the rows close.
	if _, err := writer.ExecContext(ctx, `INSERT INTO items (name, n, at) VALUES ('b', ?, ?)`, float64(-1<<63), time.Now()); err != nil {
		t.Fatal(err)
	}
	rows, err := writer.QueryContext(ctx, `SELECT abs(CAST(n AS INTEGER)) FROM items ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
	}
	if rows.Err() == nil {
		t.Error("the overflow on the second row succeeded")
	}
	_ = rows.Close()
	if got := cached(t, writer); got[0] != `INSERT INTO items (name, n, at) VALUES ('b', ?, ?)` ||
		slices.ContainsFunc(got, func(q string) bool { return strings.Contains(q, "abs") }) {
		t.Errorf("kept %q", got)
	}
	// A canceled query fails, and a later one with the same SQL works.
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := writer.QueryContext(canceled, `SELECT 1`); !errors.Is(err, context.Canceled) {
		t.Errorf("canceled query = %v", err)
	}
	var one int
	if err := writer.QueryRowContext(ctx, `SELECT 1`).Scan(&one); err != nil || one != 1 {
		t.Errorf("SELECT 1 = %d, %v", one, err)
	}
}

func TestStmtCacheBusyAndEviction(t *testing.T) {
	t.Parallel()
	s := mustOpen(t, tempPath(t), withMigrations(cacheSchema), withStmtCache(2))
	ctx := t.Context()
	conn := pinned(t, s.ReadDB())
	q := func(n int) string { return fmt.Sprintf("SELECT %d", n) }
	open := func(n int) *sql.Rows {
		t.Helper()
		rows, err := conn.QueryContext(ctx, q(n))
		if err != nil {
			t.Fatal(err)
		}
		return rows
	}
	// The statement of open rows is busy: the same SQL again runs on a
	// statement of its own, which isn't kept.
	busy := open(1)
	again := open(1)
	if !again.Next() || !busy.Next() {
		t.Fatal("no rows")
	}
	var a, b int
	if err := errors.Join(again.Scan(&a), busy.Scan(&b)); err != nil || a != 1 || b != 1 {
		t.Fatalf("scanned %d and %d, %v", a, b, err)
	}
	_ = again.Close()
	// Keeping more than the bound evicts the least recently used
	// statement that isn't busy.
	_ = open(2).Close()
	_ = open(3).Close()
	if got, want := cached(t, conn), []string{q(3), q(1)}; !slices.Equal(got, want) {
		t.Errorf("kept %q, want %q", got, want)
	}
	_ = busy.Close()
	_ = busy.Close()
	_ = open(4).Close()
	if got, want := cached(t, conn), []string{q(4), q(3)}; !slices.Equal(got, want) {
		t.Errorf("kept %q, want %q", got, want)
	}
	_ = open(3).Close()
	if got, want := cached(t, conn), []string{q(3), q(4)}; !slices.Equal(got, want) {
		t.Errorf("kept %q, want %q", got, want)
	}
}

func TestStmtCacheAllBusy(t *testing.T) {
	t.Parallel()
	s := mustOpen(t, tempPath(t), withMigrations(cacheSchema), withStmtCache(1))
	ctx := t.Context()
	conn := pinned(t, s.ReadDB())
	busy, err := conn.QueryContext(ctx, `SELECT 1`)
	if err != nil {
		t.Fatal(err)
	}
	// Every kept statement is busy: the new one is kept over the bound
	// rather than finalized before it runs.
	var n int
	if err := conn.QueryRowContext(ctx, `SELECT 2`).Scan(&n); err != nil || n != 2 {
		t.Fatalf("SELECT 2 = %d, %v", n, err)
	}
	if _, err := conn.ExecContext(ctx, `SELECT 3`); err != nil {
		t.Fatalf("SELECT 3 = %v", err)
	}
	if got, want := cached(t, conn), []string{`SELECT 3`, `SELECT 1`}; !slices.Equal(got, want) {
		t.Errorf("kept %q, want %q", got, want)
	}
	_ = busy.Close()
	if err := conn.QueryRowContext(ctx, `SELECT 4`).Scan(&n); err != nil || n != 4 {
		t.Fatalf("SELECT 4 = %d, %v", n, err)
	}
	if got, want := cached(t, conn), []string{`SELECT 4`}; !slices.Equal(got, want) {
		t.Errorf("kept %q, want %q", got, want)
	}
}

func TestStmtCacheClose(t *testing.T) {
	t.Parallel()
	s, err := Open(t.Context(), tempPath(t), withMigrations(cacheSchema))
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	if _, err := s.DB().ExecContext(ctx, `INSERT INTO items (name, at) VALUES (?, ?)`, "a", time.Now()); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := s.ReadDB().QueryRowContext(ctx, `SELECT COUNT(*) FROM items`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("count = %d, %v", n, err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close = %v", err)
	}
	if err := s.ReadDB().QueryRowContext(ctx, `SELECT COUNT(*) FROM items`).Scan(&n); err == nil {
		t.Error("a query after Close succeeded")
	}
}

func TestCachingConnCloseWithOpenRows(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	inner, err := sqlite.NewConnector(writerDSN(tempPath(t)))
	if err != nil {
		t.Fatal(err)
	}
	dc, err := stmtCacheConnector{Connector: inner, size: 4}.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	c := dc.(*cachingConn)
	if _, err := c.ExecContext(ctx, `SELECT 1`, nil); err != nil {
		t.Fatal(err)
	}
	rows, err := c.QueryContext(ctx, `SELECT 2`, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Close(); err != nil {
		t.Fatalf("Close = %v", err)
	}
	if c.lru.Len() != 0 || len(c.entries) != 0 {
		t.Error("the cache kept statements after Close")
	}
	// The rows of a closed connection close without touching its
	// statements.
	if err := rows.Close(); err != nil {
		t.Errorf("rows.Close after the connection closed = %v", err)
	}
	if err := rows.Close(); err != nil {
		t.Errorf("a second rows.Close = %v", err)
	}
	// Dropping a statement the closed cache no longer holds does nothing.
	c.drop(rows.(*cachedRows).entry)
}

// fakeConnector returns conn, or err.
type fakeConnector struct {
	conn driver.Conn
	err  error
}

func (f fakeConnector) Connect(context.Context) (driver.Conn, error) { return f.conn, f.err }
func (f fakeConnector) Driver() driver.Driver                        { return nil }

// bareConn is a driver connection with only driver.Conn's methods.
type bareConn struct{ closed *bool }

func (bareConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("bare") }
func (c bareConn) Close() error                      { *c.closed = true; return nil }
func (bareConn) Begin() (driver.Tx, error)           { return nil, errors.New("bare") }

// changedConn is a real connection whose statements, or their rows, are
// changed by stmt.
type changedConn struct {
	driverConn
	prepareErr error
	stmt       func(driverStmt) driver.Stmt
}

func (c changedConn) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	if c.prepareErr != nil {
		return nil, c.prepareErr
	}
	s, err := c.driverConn.PrepareContext(ctx, query)
	if err != nil {
		return nil, err
	}
	return c.stmt(s.(driverStmt)), nil
}

// bareStmt is a statement without the context methods.
type bareStmt struct{ driver.Stmt }

// changedStmt is a statement whose queries return rows, or err.
type changedStmt struct {
	driverStmt
	rows func(driver.Rows) driver.Rows
	err  error
}

func (s changedStmt) QueryContext(ctx context.Context, args []driver.NamedValue) (driver.Rows, error) {
	if s.err != nil {
		return nil, s.err
	}
	r, err := s.driverStmt.QueryContext(ctx, args)
	if err != nil {
		return nil, err
	}
	return s.rows(r), nil
}

// bareRows are rows with only driver.Rows' methods.
type bareRows struct{ driver.Rows }

func TestStmtCacheConnectFailures(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	connectErr := errors.New("connect")
	if _, err := (stmtCacheConnector{Connector: fakeConnector{err: connectErr}}).Connect(ctx); !errors.Is(err, connectErr) {
		t.Errorf("Connect = %v, want the connector's error", err)
	}
	closed := false
	if _, err := (stmtCacheConnector{Connector: fakeConnector{conn: bareConn{&closed}}}).Connect(ctx); !errors.Is(err, errIncompatibleDriver) || !closed {
		t.Errorf("Connect of a bare connection = %v, closed %v", err, closed)
	}
	driverConnOf := func(t *testing.T) driverConn {
		t.Helper()
		inner, err := sqlite.NewConnector(writerDSN(tempPath(t)))
		if err != nil {
			t.Fatal(err)
		}
		c, err := inner.Connect(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return c.(driverConn)
	}
	prepareErr, queryErr := errors.New("prepare"), errors.New("query")
	same := func(s driverStmt) driver.Stmt { return s }
	tests := []struct {
		name string
		conn func(driverConn) driverConn
		want error
	}{
		{"prepare fails", func(c driverConn) driverConn { return changedConn{driverConn: c, prepareErr: prepareErr, stmt: same} }, prepareErr},
		{"bare statement", func(c driverConn) driverConn {
			return changedConn{driverConn: c, stmt: func(s driverStmt) driver.Stmt { return bareStmt{s} }}
		}, errIncompatibleDriver},
		{"query fails", func(c driverConn) driverConn {
			return changedConn{driverConn: c, stmt: func(s driverStmt) driver.Stmt { return changedStmt{driverStmt: s, err: queryErr} }}
		}, queryErr},
		{"bare rows", func(c driverConn) driverConn {
			return changedConn{driverConn: c, stmt: func(s driverStmt) driver.Stmt {
				return changedStmt{driverStmt: s, rows: func(r driver.Rows) driver.Rows { return bareRows{r} }}
			}}
		}, errIncompatibleDriver},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := stmtCacheConnector{Connector: fakeConnector{conn: tt.conn(driverConnOf(t))}, size: 1}.Connect(ctx)
			if !errors.Is(err, tt.want) {
				t.Errorf("Connect = %v, want %v", err, tt.want)
			}
		})
	}
}

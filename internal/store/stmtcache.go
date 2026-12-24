package store

import (
	"container/list"
	"context"
	"database/sql/driver"
	"errors"
	"fmt"
	"strings"
)

// stmtCacheSize is how many prepared statements each connection keeps.
// The statements the server runs most are far fewer; the bound keeps
// the many one-off and generated statements from piling up.
const stmtCacheSize = 128

// The statement cache.
//
// modernc.org/sqlite prepares, and then finalizes, a new SQLite statement
// for every ExecContext and QueryContext call on a connection, so SQLite
// parses and plans the same SQL again each time. Only a *sql.Stmt is
// prepared once, and callers use *sql.DB and *sql.Tx directly. So each
// connection of both pools is wrapped in a cachingConn, which keeps the
// statements it ran, by their SQL, and runs a later call with the same
// SQL on the statement it kept. Callers still use database/sql as
// before.
//
// database/sql uses a connection from one goroutine at a time, and holds
// the connection's lock while it calls the driver, also when it closes
// rows, so a cachingConn needs no lock of its own.
//
// SQLite re-prepares a kept statement by itself when the schema changed
// since it was prepared (sqlite3_prepare_v3), as migrations do. A
// statement that fails, as when a table it reads was dropped, or that
// a canceled context interrupted, is finalized and dropped from the
// cache, so the next call prepares it again.

// driverConn is what the cache needs of the driver's connection: the
// interfaces database/sql uses of modernc.org/sqlite's, so wrapping it
// changes nothing database/sql sees.
type driverConn interface {
	driver.Conn
	driver.ConnBeginTx
	driver.ConnPrepareContext
	driver.ExecerContext
	driver.QueryerContext
	driver.Pinger
	driver.SessionResetter
	driver.Validator
}

// driverStmt is what the cache needs of a prepared statement.
type driverStmt interface {
	driver.Stmt
	driver.StmtExecContext
	driver.StmtQueryContext
}

// driverRows is every interface modernc.org/sqlite's rows implement, so
// the rows a cachingConn returns offer database/sql the same ones.
type driverRows interface {
	driver.Rows
	driver.RowsColumnScanner
	driver.RowsColumnTypeDatabaseTypeName
	driver.RowsColumnTypeLength
	driver.RowsColumnTypeNullable
	driver.RowsColumnTypePrecisionScale
	driver.RowsColumnTypeScanType
}

// errIncompatibleDriver is a driver whose connection, statements or rows
// lack an interface the cache needs or must pass on.
var errIncompatibleDriver = errors.New("store: the SQLite driver lacks an interface the statement cache needs")

// stmtCacheConnector wraps each connection the driver's connector opens
// in a cachingConn that keeps up to size statements.
type stmtCacheConnector struct {
	driver.Connector
	size int
}

// Connect opens a connection and checks the driver's types offer every
// interface the cache uses, so a driver upgrade that changes them fails
// Open rather than changing behavior.
func (c stmtCacheConnector) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.Connector.Connect(ctx)
	if err != nil {
		return nil, err
	}
	dc, ok := conn.(driverConn)
	if !ok {
		_ = conn.Close()
		return nil, fmt.Errorf("%w: connection %T", errIncompatibleDriver, conn)
	}
	if err := checkDriverTypes(ctx, dc); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return &cachingConn{driverConn: dc, size: c.size, entries: map[string]*list.Element{}, lru: list.New()}, nil
}

// checkDriverTypes prepares and runs a statement on conn, checking the
// statement and its rows have the interfaces the cache needs.
func checkDriverTypes(ctx context.Context, conn driverConn) error {
	s, err := conn.PrepareContext(ctx, `SELECT 1`)
	if err != nil {
		return err
	}
	defer func() { _ = s.Close() }()
	ds, ok := s.(driverStmt)
	if !ok {
		return fmt.Errorf("%w: statement %T", errIncompatibleDriver, s)
	}
	rows, err := ds.QueryContext(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	if _, ok := rows.(driverRows); !ok {
		return fmt.Errorf("%w: rows %T", errIncompatibleDriver, rows)
	}
	return nil
}

// cachingConn is a driver connection that keeps the statements it runs.
type cachingConn struct {
	driverConn
	size int
	// entries holds the kept statements by SQL, as elements of lru,
	// which has the most recently used first.
	entries map[string]*list.Element
	lru     *list.List
}

// cacheEntry is a kept statement.
type cacheEntry struct {
	query string
	stmt  driverStmt
	// busy is set while rows of the statement are open: SQLite runs a
	// statement once at a time, so another call with the same SQL then
	// prepares a statement of its own.
	busy bool
}

// cacheable reports whether query is kept. Only single statements that
// read or change rows are: not a script of several statements, whose
// statements the driver prepares one at a time as it runs them, and
// not PRAGMA, schema or transaction statements, which run rarely. The
// check is by text: a ';' inside a string literal, or a comment before
// the first keyword, only means the statement runs without the cache.
func cacheable(query string) bool {
	if strings.Contains(query, ";") {
		return false
	}
	q := strings.TrimLeft(query, " \t\r\n")
	for _, kw := range []string{"SELECT", "INSERT", "UPDATE", "DELETE", "WITH", "REPLACE"} {
		if len(q) > len(kw) && strings.EqualFold(q[:len(kw)], kw) && strings.ContainsRune(" \t\r\n(", rune(q[len(kw)])) {
			return true
		}
	}
	return false
}

// take returns the kept statement of query, preparing and keeping it
// when there is none. It returns nil when query isn't kept or its
// statement is busy, for the caller to run it without the cache.
func (c *cachingConn) take(ctx context.Context, query string) (*cacheEntry, error) {
	if !cacheable(query) {
		return nil, nil
	}
	if el, ok := c.entries[query]; ok {
		e := el.Value.(*cacheEntry)
		if e.busy {
			return nil, nil
		}
		c.lru.MoveToFront(el)
		return e, nil
	}
	s, err := c.PrepareContext(ctx, query)
	if err != nil {
		return nil, err
	}
	// Room is made before the new statement is added, so eviction never
	// finalizes the statement this call returns. When every kept
	// statement is busy, the cache goes over its bound until their rows
	// close.
	c.evict(c.size - 1)
	// Connect checked the driver's statements are driverStmts.
	e := &cacheEntry{query: query, stmt: s.(driverStmt)}
	c.entries[query] = c.lru.PushFront(e)
	return e, nil
}

// evict finalizes the least recently used statements that aren't busy
// until at most n are kept.
func (c *cachingConn) evict(n int) {
	for el := c.lru.Back(); el != nil && c.lru.Len() > n; {
		prev := el.Prev()
		if e := el.Value.(*cacheEntry); !e.busy {
			c.drop(e)
		}
		el = prev
	}
}

// drop finalizes e's statement and forgets it, unless the cache no
// longer holds it, as after Close.
func (c *cachingConn) drop(e *cacheEntry) {
	el, ok := c.entries[e.query]
	if !ok {
		return
	}
	delete(c.entries, e.query)
	c.lru.Remove(el)
	_ = e.stmt.Close()
}

// ExecContext runs query on its kept statement.
func (c *cachingConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	e, err := c.take(ctx, query)
	if err != nil {
		return nil, err
	}
	if e == nil {
		return c.driverConn.ExecContext(ctx, query, args)
	}
	r, err := e.stmt.ExecContext(ctx, args)
	if err != nil {
		c.drop(e)
	}
	return r, err
}

// QueryContext runs query on its kept statement. The statement is busy
// until the rows close.
func (c *cachingConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	e, err := c.take(ctx, query)
	if err != nil {
		return nil, err
	}
	if e == nil {
		return c.driverConn.QueryContext(ctx, query, args)
	}
	rows, err := e.stmt.QueryContext(ctx, args)
	if err != nil {
		c.drop(e)
		return nil, err
	}
	e.busy = true
	// Connect checked the driver's rows are driverRows.
	return &cachedRows{driverRows: rows.(driverRows), conn: c, entry: e}, nil
}

// Close finalizes the kept statements, then closes the connection.
func (c *cachingConn) Close() error {
	for el := c.lru.Front(); el != nil; el = el.Next() {
		_ = el.Value.(*cacheEntry).stmt.Close()
	}
	clear(c.entries)
	c.lru.Init()
	return c.driverConn.Close()
}

// cachedRows are the rows of a kept statement, which they free when
// they close.
type cachedRows struct {
	driverRows
	conn  *cachingConn
	entry *cacheEntry
	done  bool
}

// Close closes the rows, which resets the statement for its next run.
func (r *cachedRows) Close() error {
	err := r.driverRows.Close()
	if r.done {
		return err
	}
	r.done = true
	r.entry.busy = false
	if err != nil {
		r.conn.drop(r.entry)
	}
	return err
}

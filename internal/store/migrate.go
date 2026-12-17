package store

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/josegonzalez/tidepool/internal/clock"
)

// embedded holds the migrations directory. Its README.md is skipped.
//
//go:embed migrations
var embedded embed.FS

// migrationsDir is the directory of the migrations in their file system.
const migrationsDir = "migrations"

var (
	// ErrSchemaTooNew means the database has a migration newer than any
	// this binary knows, so it was used by a newer Tidepool.
	ErrSchemaTooNew = errors.New("store: database schema is newer than this binary")
	// ErrSchemaMismatch means the migrations recorded in the database
	// don't match the binary's: one was renamed, removed or skipped.
	ErrSchemaMismatch = errors.New("store: database schema doesn't match this binary's migrations")
)

// migrationName matches a migration file name: a four-digit version and a
// lowercase name.
var migrationName = regexp.MustCompile(`^([0-9]{4})_([a-z0-9]+(?:_[a-z0-9]+)*)\.sql$`)

type migration struct {
	version int
	name    string // the file name, such as 0001_users.sql
	sql     string
}

// loadMigrations reads the migrations directory of fsys, sorted by version.
func loadMigrations(fsys fs.FS) ([]migration, error) {
	entries, err := fs.ReadDir(fsys, migrationsDir)
	if err != nil {
		return nil, fmt.Errorf("store: reading migrations: %w", err)
	}
	var out []migration
	seen := map[int]string{}
	for _, e := range entries {
		// Any case of .sql reaches the name check, so 0001_a.SQL is an
		// error rather than silently left out.
		if e.IsDir() || !strings.EqualFold(path.Ext(e.Name()), ".sql") {
			continue
		}
		m := migrationName.FindStringSubmatch(e.Name())
		if m == nil {
			return nil, fmt.Errorf("store: migration %q is not named NNNN_name.sql", e.Name())
		}
		v, _ := strconv.Atoi(m[1]) // four digits always parse
		if v == 0 {
			return nil, fmt.Errorf("store: migration %q: versions start at 0001", e.Name())
		}
		if other, ok := seen[v]; ok {
			return nil, fmt.Errorf("store: migrations %q and %q have the same version", other, e.Name())
		}
		seen[v] = e.Name()
		b, err := fs.ReadFile(fsys, path.Join(migrationsDir, e.Name()))
		if err != nil {
			return nil, fmt.Errorf("store: reading migration %s: %w", e.Name(), err)
		}
		out = append(out, migration{version: v, name: e.Name(), sql: string(b)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].version < out[j].version })
	return out, nil
}

const createSchemaMigrations = `CREATE TABLE IF NOT EXISTS schema_migrations (
  version INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  applied_at TIMESTAMP NOT NULL
)`

// schemaAdvice is the next step for an operator whose database a binary
// refuses.
const schemaAdvice = "run the Tidepool release that last used this database or a newer one, or restore a backup taken before it"

// migrate applies the pending migrations of ms to db in order. Each step
// checks the recorded migrations against ms inside the BEGIN IMMEDIATE
// transaction that applies the next one, so two binaries starting at once
// can't slip past each other's checks.
func migrate(ctx context.Context, db *sql.DB, ms []migration, c clock.Clock) error {
	if _, err := db.ExecContext(ctx, createSchemaMigrations); err != nil {
		return fmt.Errorf("store: creating schema_migrations: %w", err)
	}
	for {
		done, err := migrateStep(ctx, db, ms, c)
		if err != nil || done {
			return err
		}
	}
}

// appliedMigrations returns the recorded migrations' names by version.
func appliedMigrations(ctx context.Context, tx *sql.Tx) (map[int]string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT version, name FROM schema_migrations`)
	if err != nil {
		return nil, fmt.Errorf("store: reading schema_migrations: %w", err)
	}
	defer func() { _ = rows.Close() }()
	applied := map[int]string{}
	for rows.Next() {
		var v int
		var name string
		if err := rows.Scan(&v, &name); err != nil {
			return nil, fmt.Errorf("store: reading schema_migrations: %w", err)
		}
		applied[v] = name
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: reading schema_migrations: %w", err)
	}
	return applied, nil
}

// pendingMigrations returns the migrations of ms not in applied, after
// checking that applied is a prefix of ms.
func pendingMigrations(ms []migration, applied map[int]string) ([]migration, error) {
	known := map[int]string{}
	latest := 0
	for _, m := range ms {
		known[m.version] = m.name
		latest = m.version
	}
	newest := 0
	for v := range applied {
		newest = max(newest, v)
	}
	if newest > latest {
		return nil, fmt.Errorf("%w: the database has migration %s, and this binary knows migrations up to version %d; %s", ErrSchemaTooNew, applied[newest], latest, schemaAdvice)
	}
	for v, name := range applied {
		switch k, ok := known[v]; {
		case !ok:
			return nil, fmt.Errorf("%w: the database has migration %s applied, and this binary has no migration %04d; %s", ErrSchemaMismatch, name, v, schemaAdvice)
		case k != name:
			return nil, fmt.Errorf("%w: the database has migration %s applied, and this binary's migration %04d is %s; %s", ErrSchemaMismatch, name, v, k, schemaAdvice)
		}
	}
	var pending []migration
	for _, m := range ms {
		if _, ok := applied[m.version]; ok {
			continue
		}
		if m.version < newest {
			return nil, fmt.Errorf("%w: migration %s isn't applied, and the newer %s is; %s", ErrSchemaMismatch, m.name, applied[newest], schemaAdvice)
		}
		pending = append(pending, m)
	}
	return pending, nil
}

// migrateStep checks the recorded migrations against ms and applies the
// first pending one, in one transaction with foreign key enforcement off.
// It reports done when nothing was pending.
func migrateStep(ctx context.Context, db *sql.DB, ms []migration, c clock.Clock) (done bool, err error) {
	conn, err := db.Conn(ctx)
	if err != nil {
		return false, fmt.Errorf("store: migrating: %w", err)
	}
	defer func() { _ = conn.Close() }()
	// PRAGMA foreign_keys is a no-op inside a transaction, so it is set
	// on the connection around it.
	if _, err := conn.ExecContext(ctx, `PRAGMA foreign_keys = OFF`); err != nil {
		return false, fmt.Errorf("store: migrating: %w", err)
	}
	txErr := inTx(ctx, conn, func(tx *sql.Tx) error {
		applied, err := appliedMigrations(ctx, tx)
		if err != nil {
			return err
		}
		pending, err := pendingMigrations(ms, applied)
		if err != nil {
			return err
		}
		if len(pending) == 0 {
			done = true
			return nil
		}
		return applyMigration(ctx, tx, pending[0], c)
	})
	// Migrations only run inside Open, which closes the pool when one
	// fails, so a connection left without foreign keys is never used.
	if _, err := conn.ExecContext(context.WithoutCancel(ctx), `PRAGMA foreign_keys = ON`); err != nil {
		return false, errors.Join(txErr, fmt.Errorf("store: migrating: turning foreign keys back on: %w", err))
	}
	return done, txErr
}

// applyMigration runs m in tx and records it. It fails when m leaves a row
// breaking a foreign key that wasn't broken before it ran.
func applyMigration(ctx context.Context, tx *sql.Tx, m migration, c clock.Clock) error {
	if _, err := tx.ExecContext(ctx, `CREATE TEMP TABLE store_fk_before AS SELECT "table", rowid, parent FROM pragma_foreign_key_check`); err != nil {
		return fmt.Errorf("store: migration %s: checking foreign keys: %w", m.name, err)
	}
	if _, err := tx.ExecContext(ctx, m.sql); err != nil {
		return fmt.Errorf("store: migration %s: %w", m.name, err)
	}
	if err := newForeignKeyViolation(ctx, tx); err != nil {
		return fmt.Errorf("store: migration %s: %w", m.name, err)
	}
	if _, err := tx.ExecContext(ctx, `DROP TABLE temp.store_fk_before`); err != nil {
		return fmt.Errorf("store: migration %s: checking foreign keys: %w", m.name, err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)`, m.version, m.name, c.Now().UTC()); err != nil {
		return fmt.Errorf("store: migration %s: recording it: %w", m.name, err)
	}
	return nil
}

// newForeignKeyViolation fails when a row breaks a foreign key and didn't
// before the migration, so a migration isn't blamed for an older orphan.
func newForeignKeyViolation(ctx context.Context, tx *sql.Tx) error {
	var table, parent string
	var rowid sql.NullInt64
	err := tx.QueryRowContext(ctx, `SELECT "table", rowid, parent FROM pragma_foreign_key_check
EXCEPT SELECT "table", rowid, parent FROM temp.store_fk_before LIMIT 1`).Scan(&table, &rowid, &parent)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if !rowid.Valid {
		// A WITHOUT ROWID table has no row number to report.
		return fmt.Errorf("foreign key violation: a row of %s references a missing row of %s", table, parent)
	}
	return fmt.Errorf("foreign key violation: row %d of %s references a missing row of %s", rowid.Int64, table, parent)
}

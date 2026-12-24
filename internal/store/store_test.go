package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/store/internal/storeseam"
)

// tempPath returns a database path in a new temporary directory.
func tempPath(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "tidepool.db")
}

// migrations builds a migrations file system from file names and SQL.
func migrations(files map[string]string) fstest.MapFS {
	fsys := fstest.MapFS{}
	for name, sql := range files {
		fsys["migrations/"+name] = &fstest.MapFile{Data: []byte(sql)}
	}
	return fsys
}

func mustOpen(t *testing.T, path string, opts ...Option) *Store {
	t.Helper()
	s, err := Open(context.Background(), path, opts...)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func pragma[T any](t *testing.T, db *sql.DB, name string) T {
	t.Helper()
	var v T
	if err := db.QueryRow("PRAGMA " + name).Scan(&v); err != nil {
		t.Fatalf("PRAGMA %s: %v", name, err)
	}
	return v
}

func TestOpenSettings(t *testing.T) {
	t.Parallel()
	path := tempPath(t)
	s := mustOpen(t, path, withMigrations(fstest.MapFS{"migrations": &fstest.MapFile{Mode: os.ModeDir}}))

	if s.Path() != path {
		t.Errorf("Path() = %q, want %q", s.Path(), path)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := fi.Mode().Perm(); perm&^fileMode != 0 {
		t.Errorf("database file mode = %o, want at most %o", perm, fileMode)
	}

	for _, pool := range []struct {
		name string
		db   *sql.DB
	}{{"writer", s.DB()}, {"reader", s.ReadDB()}} {
		if got := pragma[string](t, pool.db, "journal_mode"); got != "wal" {
			t.Errorf("%s journal_mode = %q, want wal", pool.name, got)
		}
		if got := pragma[int](t, pool.db, "foreign_keys"); got != 1 {
			t.Errorf("%s foreign_keys = %d, want 1", pool.name, got)
		}
		if got := pragma[int](t, pool.db, "busy_timeout"); got != int(busyTimeout.Milliseconds()) {
			t.Errorf("%s busy_timeout = %d, want %d", pool.name, got, busyTimeout.Milliseconds())
		}
	}
	if got := pragma[int](t, s.DB(), "synchronous"); got != 2 {
		t.Errorf("writer synchronous = %d, want 2 (FULL)", got)
	}
	if got := pragma[int](t, s.DB(), "query_only"); got != 0 {
		t.Errorf("writer query_only = %d, want 0", got)
	}
	if got := pragma[int](t, s.ReadDB(), "query_only"); got != 1 {
		t.Errorf("reader query_only = %d, want 1", got)
	}
	if got := s.DB().Stats().MaxOpenConnections; got != 1 {
		t.Errorf("writer MaxOpenConnections = %d, want 1", got)
	}
	if got := s.ReadDB().Stats().MaxOpenConnections; got != readers {
		t.Errorf("reader MaxOpenConnections = %d, want %d", got, readers)
	}

	v, err := s.SchemaVersion(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if v != 0 {
		t.Errorf("SchemaVersion() = %d, want 0 with no migrations", v)
	}
}

func TestOpenWithoutSync(t *testing.T) {
	t.Parallel()
	s := mustOpen(t, tempPath(t), storeseam.WithoutSync().(Option), withMigrations(fstest.MapFS{"migrations": &fstest.MapFile{Mode: os.ModeDir}}))
	if got := pragma[int](t, s.DB(), "synchronous"); got != 0 {
		t.Errorf("writer synchronous = %d, want 0 (OFF)", got)
	}
	// The rest of the writer's settings stay.
	if got := pragma[string](t, s.DB(), "journal_mode"); got != "wal" {
		t.Errorf("writer journal_mode = %q, want wal", got)
	}
	if got := pragma[int](t, s.DB(), "foreign_keys"); got != 1 {
		t.Errorf("writer foreign_keys = %d, want 1", got)
	}
	if _, err := s.DB().Exec(`CREATE TABLE t (x INTEGER)`); err != nil {
		t.Fatal(err)
	}
}

func TestOpenEmbeddedMigrations(t *testing.T) {
	t.Parallel()
	ms, err := loadMigrations(embedded)
	if err != nil {
		t.Fatalf("embedded migrations: %v", err)
	}
	s := mustOpen(t, tempPath(t))
	v, err := s.SchemaVersion(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := 0
	if len(ms) > 0 {
		want = ms[len(ms)-1].version
	}
	if v != want {
		t.Errorf("SchemaVersion() = %d, want %d", v, want)
	}
}

func TestOpenRelativePath(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	s := mustOpen(t, "rel.db")
	want := filepath.Join(dir, "rel.db")
	// The temporary directory can sit behind a symlink (macOS /var).
	if got, _ := filepath.EvalSymlinks(s.Path()); got != mustEval(t, want) {
		t.Errorf("Path() = %q, want %q", s.Path(), want)
	}
}

func TestOpenWorkingDirectoryWithQuestionMark(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "what?")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	s, err := Open(context.Background(), "rel.db")
	if err == nil {
		_ = s.Close()
		t.Fatal("Open under a directory with '?' succeeded")
	}
	if !strings.Contains(err.Error(), "must not contain") {
		t.Errorf("Open error = %q", err)
	}
}

func TestCheckWAL(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db, err := openPool(ctx, filepath.Join(t.TempDir(), "rollback.db"), 1, stmtCacheSize)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkWAL(ctx, db); err == nil || !strings.Contains(err.Error(), `journal mode is "delete", not wal`) {
		t.Errorf("checkWAL on a rollback-journal database = %v", err)
	}
	_ = db.Close()
	if err := checkWAL(ctx, db); err == nil || !strings.Contains(err.Error(), "reading journal mode") {
		t.Errorf("checkWAL on a closed database = %v", err)
	}
}

func TestOpenPoolFailures(t *testing.T) {
	t.Parallel()
	// A writer that doesn't ask for WAL stays in the rollback journal.
	noWAL := func(abs string) string { return abs + "?_pragma=foreign_keys(1)" }
	badReader := func(abs string) string { return abs + "?_txlock=bogus" }
	tests := []struct {
		name           string
		writer, reader func(string) string
		want           string
	}{
		{"writer not in WAL mode", noWAL, readerDSN, `journal mode is "delete", not wal`},
		{"read pool fails", writerDSN, badReader, "opening read pool"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			s, err := Open(context.Background(), tempPath(t), withDSNs(tt.writer, tt.reader))
			if err == nil {
				_ = s.Close()
				t.Fatal("Open succeeded")
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("Open error = %q, want it to contain %q", err, tt.want)
			}
		})
	}
}

func mustEval(t *testing.T, p string) string {
	t.Helper()
	r, err := filepath.EvalSymlinks(p)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestOpenErrors(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	notDB := filepath.Join(dir, "garbage.db")
	if err := os.WriteFile(notDB, []byte(strings.Repeat("not a database ", 100)), 0o600); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		path string
		opts []Option
		want string
	}{
		{"empty path", "", nil, "path is empty"},
		{"question mark", filepath.Join(dir, "a?b.db"), nil, "must not contain"},
		{"hash", filepath.Join(dir, "a#b.db"), nil, "must not contain"},
		{"missing directory", filepath.Join(dir, "missing", "tidepool.db"), nil, "opening database"},
		{"not a database", notDB, nil, "opening database"},
		{"no migrations directory", filepath.Join(dir, "x.db"), []Option{withMigrations(fstest.MapFS{})}, "reading migrations"},
		{"failing migration", filepath.Join(dir, "y.db"), []Option{withMigrations(migrations(map[string]string{"0001_bad.sql": "CREATE TABLE"}))}, "migration 0001_bad.sql"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			s, err := Open(context.Background(), tt.path, tt.opts...)
			if err == nil {
				_ = s.Close()
				t.Fatal("Open succeeded, want an error")
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("Open error = %q, want it to contain %q", err, tt.want)
			}
		})
	}
}

func TestOpenCancelledContext(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Open(ctx, tempPath(t)); err == nil {
		t.Fatal("Open with a cancelled context succeeded")
	}
}

func TestMigrationsApplyInOrder(t *testing.T) {
	t.Parallel()
	start := time.Date(2026, 3, 4, 5, 6, 7, 0, time.FixedZone("x", 3600))
	fake := clock.NewFake(start)
	fsys := migrations(map[string]string{
		// 0002 depends on 0001's table, and 0010 on 0002's.
		"0010_c.sql": "ALTER TABLE b ADD COLUMN extra TEXT;",
		"0002_b.sql": "CREATE TABLE b (id INTEGER PRIMARY KEY, a_id INTEGER NOT NULL REFERENCES a(id));\nINSERT INTO b (a_id) VALUES (1);",
		"0001_a.sql": "-- the first table\nCREATE TABLE a (id INTEGER PRIMARY KEY);\nINSERT INTO a (id) VALUES (1);",
	})
	fsys["migrations/README.md"] = &fstest.MapFile{Data: []byte("not a migration")}
	fsys["migrations/sub/0003_skip.sql"] = &fstest.MapFile{Data: []byte("not applied")}
	// The directory lists its files newest first, so only sorting by
	// version applies them in order.
	s := mustOpen(t, tempPath(t), withMigrations(reversedFS{fsys}), WithClock(fake))

	rows, err := s.ReadDB().Query(`SELECT version, name, applied_at FROM schema_migrations ORDER BY version`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var got []string
	for rows.Next() {
		var v int
		var name string
		var at time.Time
		if err := rows.Scan(&v, &name, &at); err != nil {
			t.Fatal(err)
		}
		if !at.Equal(start) {
			t.Errorf("migration %s applied_at = %v, want %v", name, at, start)
		}
		got = append(got, fmt.Sprintf("%d %s", v, name))
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	want := []string{"1 0001_a.sql", "2 0002_b.sql", "10 0010_c.sql"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("schema_migrations = %v, want %v", got, want)
	}
	if v, err := s.SchemaVersion(context.Background()); err != nil || v != 10 {
		t.Errorf("SchemaVersion() = %d, %v, want 10", v, err)
	}
	if _, err := s.DB().Exec(`INSERT INTO b (a_id, extra) VALUES (1, 'x')`); err != nil {
		t.Errorf("schema after migrations: %v", err)
	}
}

func TestMigrationsIdempotent(t *testing.T) {
	t.Parallel()
	path := tempPath(t)
	files := map[string]string{"0001_a.sql": "CREATE TABLE a (id INTEGER PRIMARY KEY);"}
	for i := range 2 {
		s, err := Open(context.Background(), path, withMigrations(migrations(files)))
		if err != nil {
			t.Fatalf("open %d: %v", i, err)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	}
	files["0002_b.sql"] = "CREATE TABLE b (id INTEGER PRIMARY KEY);"
	s := mustOpen(t, path, withMigrations(migrations(files)))
	var n int
	if err := s.DB().QueryRow(`SELECT COUNT(*) FROM schema_migrations`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Errorf("schema_migrations has %d rows, want 2", n)
	}
}

func TestSchemaTooNew(t *testing.T) {
	t.Parallel()
	path := tempPath(t)
	files := map[string]string{
		"0001_a.sql": "CREATE TABLE a (id INTEGER PRIMARY KEY);",
		"0002_b.sql": "CREATE TABLE b (id INTEGER PRIMARY KEY);",
	}
	s, err := Open(context.Background(), path, withMigrations(migrations(files)))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	delete(files, "0002_b.sql")
	_, err = Open(context.Background(), path, withMigrations(migrations(files)))
	if !errors.Is(err, ErrSchemaTooNew) {
		t.Fatalf("Open error = %v, want ErrSchemaTooNew", err)
	}
	for _, want := range []string{"0002_b.sql", "up to version 1", "restore a backup"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q doesn't mention %q", err, want)
		}
	}
	_, err = Open(context.Background(), path, withMigrations(fstest.MapFS{"migrations": &fstest.MapFile{Mode: os.ModeDir}}))
	if !errors.Is(err, ErrSchemaTooNew) {
		t.Fatalf("Open with no migrations: %v, want ErrSchemaTooNew", err)
	}

	// Refusing left the database as it was.
	if got, want := schemaSummary(t, path), "schema_migrations: 0001_a.sql 0002_b.sql; tables: a b schema_migrations"; got != want {
		t.Errorf("database after the refusals = %q, want %q", got, want)
	}
}

// schemaSummary lists the recorded migrations and the tables of the
// database at path, read without the store.
func schemaSummary(t *testing.T, path string) string {
	t.Helper()
	db, err := sql.Open("sqlite", path+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	list := func(query string) string {
		rows, err := db.Query(query)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rows.Close() }()
		var out []string
		for rows.Next() {
			var s string
			if err := rows.Scan(&s); err != nil {
				t.Fatal(err)
			}
			out = append(out, s)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return strings.Join(out, " ")
	}
	return "schema_migrations: " + list(`SELECT name FROM schema_migrations ORDER BY version`) +
		"; tables: " + list(`SELECT name FROM sqlite_schema WHERE type = 'table' ORDER BY name`)
}

func TestSchemaMismatch(t *testing.T) {
	t.Parallel()
	a := "CREATE TABLE a (id INTEGER PRIMARY KEY);"
	b := "CREATE TABLE b (id INTEGER PRIMARY KEY);"
	c := "CREATE TABLE c (id INTEGER PRIMARY KEY);"
	tests := []struct {
		name   string
		first  map[string]string
		second map[string]string
		want   string
	}{
		{
			"renamed",
			map[string]string{"0001_a.sql": a},
			map[string]string{"0001_renamed.sql": a},
			"this binary's migration 0001 is 0001_renamed.sql",
		},
		{
			"removed",
			map[string]string{"0001_a.sql": a, "0002_b.sql": b, "0003_c.sql": c},
			map[string]string{"0001_a.sql": a, "0003_c.sql": c},
			"this binary has no migration 0002",
		},
		{
			"skipped",
			map[string]string{"0001_a.sql": a, "0003_c.sql": c},
			map[string]string{"0001_a.sql": a, "0002_b.sql": b, "0003_c.sql": c},
			"0002_b.sql isn't applied, and the newer 0003_c.sql is",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			path := tempPath(t)
			s, err := Open(context.Background(), path, withMigrations(migrations(tt.first)))
			if err != nil {
				t.Fatal(err)
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			_, err = Open(context.Background(), path, withMigrations(migrations(tt.second)))
			if !errors.Is(err, ErrSchemaMismatch) {
				t.Fatalf("Open error = %v, want ErrSchemaMismatch", err)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error %q doesn't contain %q", err, tt.want)
			}
		})
	}
}

func TestMigrationFailureRollsBack(t *testing.T) {
	t.Parallel()
	path := tempPath(t)
	files := map[string]string{
		"0001_a.sql": "CREATE TABLE a (id INTEGER PRIMARY KEY);",
		"0002_b.sql": "CREATE TABLE b (id INTEGER PRIMARY KEY);\nINSERT INTO nope VALUES (1);",
	}
	if _, err := Open(context.Background(), path, withMigrations(migrations(files))); err == nil || !strings.Contains(err.Error(), "0002_b.sql") {
		t.Fatalf("Open error = %v, want migration 0002_b.sql to fail", err)
	}
	delete(files, "0002_b.sql")
	s := mustOpen(t, path, withMigrations(migrations(files)))
	if v, err := s.SchemaVersion(context.Background()); err != nil || v != 1 {
		t.Errorf("SchemaVersion() = %d, %v, want 1", v, err)
	}
	var n int
	if err := s.DB().QueryRow(`SELECT COUNT(*) FROM sqlite_schema WHERE name = 'b'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Error("table b from the failed migration exists")
	}
}

func TestMigrationForeignKeys(t *testing.T) {
	t.Parallel()
	t.Run("violation fails the migration", func(t *testing.T) {
		t.Parallel()
		files := map[string]string{
			"0001_a.sql": `CREATE TABLE parent (id INTEGER PRIMARY KEY);
CREATE TABLE child (id INTEGER PRIMARY KEY, parent_id INTEGER NOT NULL REFERENCES parent(id));
INSERT INTO child (id, parent_id) VALUES (7, 42);`,
		}
		_, err := Open(context.Background(), tempPath(t), withMigrations(migrations(files)))
		if err == nil || !strings.Contains(err.Error(), "row 7 of child references a missing row of parent") {
			t.Fatalf("Open error = %v, want a foreign key violation", err)
		}
	})
	t.Run("violation in a WITHOUT ROWID table", func(t *testing.T) {
		t.Parallel()
		files := map[string]string{
			"0001_a.sql": `CREATE TABLE parent (id INTEGER PRIMARY KEY);
CREATE TABLE wr (k TEXT PRIMARY KEY, parent_id INTEGER REFERENCES parent(id)) WITHOUT ROWID;
INSERT INTO wr (k, parent_id) VALUES ('x', 5);`,
		}
		_, err := Open(context.Background(), tempPath(t), withMigrations(migrations(files)))
		if err == nil || !strings.Contains(err.Error(), "foreign key violation: a row of wr references a missing row of parent") {
			t.Fatalf("Open error = %v, want a foreign key violation without a row number", err)
		}
	})
	t.Run("an older orphan doesn't block later migrations", func(t *testing.T) {
		t.Parallel()
		path := tempPath(t)
		files := map[string]string{
			"0001_a.sql": `CREATE TABLE parent (id INTEGER PRIMARY KEY);
CREATE TABLE child (id INTEGER PRIMARY KEY, parent_id INTEGER NOT NULL REFERENCES parent(id));`,
		}
		s, err := Open(context.Background(), path, withMigrations(migrations(files)))
		if err != nil {
			t.Fatal(err)
		}
		// An orphan left by something else, such as a manual edit; the
		// writer pool's one connection carries the pragma to the insert.
		for _, stmt := range []string{`PRAGMA foreign_keys = OFF`, `INSERT INTO child (id, parent_id) VALUES (1, 99)`, `PRAGMA foreign_keys = ON`} {
			if _, err := s.DB().Exec(stmt); err != nil {
				t.Fatal(err)
			}
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}

		files["0002_b.sql"] = "CREATE TABLE other (id INTEGER PRIMARY KEY);"
		s, err = Open(context.Background(), path, withMigrations(migrations(files)))
		if err != nil {
			t.Fatalf("Open with an older orphan: %v", err)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}

		files["0003_c.sql"] = "INSERT INTO child (id, parent_id) VALUES (2, 98);"
		_, err = Open(context.Background(), path, withMigrations(migrations(files)))
		if err == nil || !strings.Contains(err.Error(), "row 2 of child references a missing row of parent") {
			t.Fatalf("Open error = %v, want the new orphan reported", err)
		}
	})
	t.Run("table rebuild keeps children", func(t *testing.T) {
		t.Parallel()
		files := map[string]string{
			"0001_a.sql": `CREATE TABLE parent (id INTEGER PRIMARY KEY, name TEXT);
CREATE TABLE child (id INTEGER PRIMARY KEY, parent_id INTEGER NOT NULL REFERENCES parent(id) ON DELETE CASCADE);
INSERT INTO parent (id, name) VALUES (1, 'one');
INSERT INTO child (id, parent_id) VALUES (1, 1);`,
			// SQLite's table rebuild: without foreign keys off, dropping
			// parent would cascade into child.
			"0002_rebuild.sql": `CREATE TABLE parent_new (id INTEGER PRIMARY KEY, name TEXT NOT NULL DEFAULT '');
INSERT INTO parent_new (id, name) SELECT id, COALESCE(name, '') FROM parent;
DROP TABLE parent;
ALTER TABLE parent_new RENAME TO parent;
CREATE TRIGGER child_touch AFTER INSERT ON child BEGIN
  UPDATE parent SET name = name || '+' WHERE id = NEW.parent_id;
END;`,
		}
		s := mustOpen(t, tempPath(t), withMigrations(migrations(files)))
		var n int
		if err := s.DB().QueryRow(`SELECT COUNT(*) FROM child`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 1 {
			t.Errorf("child has %d rows after the rebuild, want 1", n)
		}
		if got := pragma[int](t, s.DB(), "foreign_keys"); got != 1 {
			t.Errorf("foreign_keys = %d after migrating, want 1", got)
		}
		if _, err := s.DB().Exec(`INSERT INTO child (id, parent_id) VALUES (2, 99)`); err == nil {
			t.Error("inserting an orphan child succeeded after migrating")
		}
		if _, err := s.DB().Exec(`INSERT INTO child (id, parent_id) VALUES (3, 1)`); err != nil {
			t.Fatal(err)
		}
		var name string
		if err := s.DB().QueryRow(`SELECT name FROM parent WHERE id = 1`).Scan(&name); err != nil {
			t.Fatal(err)
		}
		if name != "one+" {
			t.Errorf("parent name = %q, want the trigger's %q", name, "one+")
		}
	})
}

// reversedFS lists directories in reverse name order.
type reversedFS struct{ fsys fstest.MapFS }

func (f reversedFS) Open(name string) (fs.File, error) { return f.fsys.Open(name) }

func (f reversedFS) ReadDir(name string) ([]fs.DirEntry, error) {
	entries, err := f.fsys.ReadDir(name)
	slices.Reverse(entries)
	return entries, err
}

// failingFS lists a file it then fails to open.
type failingFS struct{ fsys fstest.MapFS }

func (f failingFS) Open(name string) (fs.File, error) {
	if strings.HasSuffix(name, ".sql") {
		return nil, errors.New("boom")
	}
	return f.fsys.Open(name)
}

func TestLoadMigrationsErrors(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		files map[string]string
		want  string
	}{
		{"no version", map[string]string{"users.sql": ""}, "not named NNNN_name.sql"},
		{"short version", map[string]string{"001_users.sql": ""}, "not named NNNN_name.sql"},
		{"uppercase", map[string]string{"0001_Users.sql": ""}, "not named NNNN_name.sql"},
		{"uppercase extension", map[string]string{"0001_users.SQL": ""}, `"0001_users.SQL" is not named NNNN_name.sql`},
		{"version zero", map[string]string{"0000_users.sql": ""}, "versions start at 0001"},
		{"duplicate", map[string]string{"0001_a.sql": "", "0001_b.sql": ""}, `"0001_a.sql" and "0001_b.sql" have the same version`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := loadMigrations(migrations(tt.files))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("loadMigrations error = %v, want it to contain %q", err, tt.want)
			}
		})
	}
	t.Run("unreadable", func(t *testing.T) {
		t.Parallel()
		_, err := loadMigrations(failingFS{migrations(map[string]string{"0001_a.sql": ""})})
		if err == nil || !strings.Contains(err.Error(), "reading migration 0001_a.sql") {
			t.Errorf("loadMigrations error = %v, want a read error", err)
		}
	})
}

func TestMigrateErrors(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	c := clock.NewFake(time.Unix(0, 0))
	open := func(t *testing.T) *sql.DB {
		t.Helper()
		db, err := openPool(ctx, writerDSN(tempPath(t)), 1, stmtCacheSize)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = db.Close() })
		return db
	}
	m := migration{version: 1, name: "0001_a.sql", sql: "CREATE TABLE a (id INTEGER);"}

	t.Run("closed database", func(t *testing.T) {
		t.Parallel()
		db := open(t)
		_ = db.Close()
		if err := migrate(ctx, db, nil, c); err == nil || !strings.Contains(err.Error(), "creating schema_migrations") {
			t.Errorf("migrate error = %v", err)
		}
		if _, err := migrateStep(ctx, db, []migration{m}, c); err == nil {
			t.Error("migrateStep on a closed database succeeded")
		}
	})
	t.Run("unreadable schema_migrations", func(t *testing.T) {
		t.Parallel()
		db := open(t)
		if _, err := db.Exec(`CREATE TABLE schema_migrations (version TEXT, name TEXT, applied_at TIMESTAMP);
INSERT INTO schema_migrations VALUES ('abc', NULL, NULL);`); err != nil {
			t.Fatal(err)
		}
		if err := migrate(ctx, db, nil, c); err == nil || !strings.Contains(err.Error(), "reading schema_migrations") {
			t.Errorf("migrate error = %v", err)
		}
	})
	t.Run("schema_migrations without its columns", func(t *testing.T) {
		t.Parallel()
		db := open(t)
		if _, err := db.Exec(`CREATE TABLE schema_migrations (x INTEGER)`); err != nil {
			t.Fatal(err)
		}
		if err := migrate(ctx, db, nil, c); err == nil || !strings.Contains(err.Error(), "reading schema_migrations") {
			t.Errorf("migrate error = %v", err)
		}
	})
	t.Run("no schema_migrations", func(t *testing.T) {
		t.Parallel()
		db := open(t)
		if _, err := migrateStep(ctx, db, []migration{m}, c); err == nil || !strings.Contains(err.Error(), "no such table") {
			t.Errorf("migrateStep error = %v", err)
		}
	})
	t.Run("applied by another process", func(t *testing.T) {
		t.Parallel()
		db := open(t)
		if err := migrate(ctx, db, []migration{m}, c); err != nil {
			t.Fatal(err)
		}
		// Another binary's newer migration lands after this one read
		// the schema; the check inside the step's transaction sees it.
		if done, err := migrateStep(ctx, db, []migration{m}, c); err != nil || !done {
			t.Errorf("migrateStep with nothing pending = %v, %v, want done", done, err)
		}
		if _, err := db.Exec(`INSERT INTO schema_migrations VALUES (2, '0002_new.sql', '2026-01-01 00:00:00+00:00')`); err != nil {
			t.Fatal(err)
		}
		if _, err := migrateStep(ctx, db, []migration{m}, c); !errors.Is(err, ErrSchemaTooNew) {
			t.Errorf("migrateStep error = %v, want ErrSchemaTooNew", err)
		}
	})
	t.Run("foreign key snapshot table exists", func(t *testing.T) {
		t.Parallel()
		db := open(t)
		if err := migrate(ctx, db, nil, c); err != nil {
			t.Fatal(err)
		}
		// The pool's one connection already has the temporary table.
		if _, err := db.Exec(`CREATE TEMP TABLE store_fk_before (x)`); err != nil {
			t.Fatal(err)
		}
		if _, err := migrateStep(ctx, db, []migration{m}, c); err == nil || !strings.Contains(err.Error(), "checking foreign keys") {
			t.Errorf("migrateStep error = %v", err)
		}
	})
	t.Run("foreign key snapshot can't be dropped", func(t *testing.T) {
		t.Parallel()
		db := open(t)
		view := migration{version: 1, name: "0001_view.sql", sql: `DROP TABLE temp.store_fk_before;
CREATE TEMP VIEW store_fk_before AS SELECT NULL AS "table", NULL AS rowid, NULL AS parent;`}
		if err := migrate(ctx, db, []migration{view}, c); err == nil || !strings.Contains(err.Error(), "checking foreign keys") {
			t.Errorf("migrate error = %v", err)
		}
	})
	t.Run("recording fails", func(t *testing.T) {
		t.Parallel()
		db := open(t)
		drop := migration{version: 1, name: "0001_drop.sql", sql: "DROP TABLE schema_migrations;"}
		if err := migrate(ctx, db, []migration{drop}, c); err == nil || !strings.Contains(err.Error(), "recording it") {
			t.Errorf("migrate error = %v", err)
		}
	})
	t.Run("cancelled context", func(t *testing.T) {
		t.Parallel()
		db := open(t)
		cctx, cancel := context.WithCancel(ctx)
		cancel()
		if _, err := migrateStep(cctx, db, []migration{m}, c); err == nil {
			t.Error("migrateStep with a cancelled context succeeded")
		}
	})
}

// testSchema is a table for the transaction tests.
var testSchema = migrations(map[string]string{
	"0001_kv.sql": `CREATE TABLE kv (k TEXT PRIMARY KEY, v INTEGER NOT NULL);
CREATE TABLE ref (id INTEGER PRIMARY KEY, k TEXT NOT NULL REFERENCES kv(k));`,
})

func count(t *testing.T, db *sql.DB, query string, args ...any) int {
	t.Helper()
	var n int
	if err := db.QueryRow(query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestTx(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := mustOpen(t, tempPath(t), withMigrations(testSchema))

	if err := s.Tx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO kv (k, v) VALUES ('committed', 1)`)
		return err
	}); err != nil {
		t.Fatalf("Tx: %v", err)
	}

	errStop := errors.New("stop")
	if err := s.Tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO kv (k, v) VALUES ('rolled back', 1)`); err != nil {
			return err
		}
		return errStop
	}); !errors.Is(err, errStop) {
		t.Fatalf("Tx error = %v, want the function's error", err)
	}

	func() {
		defer func() {
			if p := recover(); p != "panic in tx" {
				t.Errorf("recovered %v, want the Tx function's panic", p)
			}
		}()
		_ = s.Tx(ctx, func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, `INSERT INTO kv (k, v) VALUES ('panicked', 1)`); err != nil {
				return err
			}
			panic("panic in tx")
		})
	}()

	// runtime.Goexit, as t.Fatal in a callback calls, rolls back too.
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = s.Tx(ctx, func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, `INSERT INTO kv (k, v) VALUES ('exited', 1)`); err != nil {
				return err
			}
			runtime.Goexit()
			return nil
		})
	}()
	<-done

	if n := count(t, s.ReadDB(), `SELECT COUNT(*) FROM kv WHERE k = 'committed'`); n != 1 {
		t.Errorf("committed row count = %d, want 1", n)
	}
	if n := count(t, s.ReadDB(), `SELECT COUNT(*) FROM kv WHERE k IN ('rolled back', 'panicked', 'exited')`); n != 0 {
		t.Errorf("rolled back rows = %d, want 0", n)
	}

	// A deferred foreign key violation only fails at commit.
	err := s.Tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `PRAGMA defer_foreign_keys = ON`); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO ref (id, k) VALUES (1, 'missing')`)
		return err
	})
	if err == nil || !strings.Contains(err.Error(), "committing transaction") {
		t.Errorf("Tx error = %v, want a commit error", err)
	}
	if n := count(t, s.ReadDB(), `SELECT COUNT(*) FROM ref`); n != 0 {
		t.Errorf("ref rows after a failed commit = %d, want 0", n)
	}

	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if err := s.Tx(cctx, func(*sql.Tx) error { return nil }); err == nil || !strings.Contains(err.Error(), "beginning transaction") {
		t.Errorf("Tx with a cancelled context error = %v", err)
	}

	// The writer is still usable after all of the above.
	if _, err := s.DB().ExecContext(ctx, `INSERT INTO kv (k, v) VALUES ('after', 1)`); err != nil {
		t.Errorf("writer after failed transactions: %v", err)
	}
}

func TestAfterCommit(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := mustOpen(t, tempPath(t), withMigrations(testSchema))
	var ran []string

	// The hooks run in order once the transaction commits, and see what
	// it wrote.
	if err := s.Tx(ctx, func(tx *sql.Tx) error {
		s.AfterCommit(tx, func() {
			ran = append(ran, fmt.Sprintf("first %d", count(t, s.ReadDB(), `SELECT COUNT(*) FROM kv WHERE k = 'hooked'`)))
		})
		s.AfterCommit(tx, func() { ran = append(ran, "second") })
		if len(ran) != 0 {
			t.Error("a hook ran before the commit")
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO kv (k, v) VALUES ('hooked', 1)`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(ran, []string{"first 1", "second"}) {
		t.Errorf("hooks ran %q", ran)
	}

	// A rollback, a failed commit and a panic run none.
	ran = nil
	errStop := errors.New("stop")
	_ = s.Tx(ctx, func(tx *sql.Tx) error {
		s.AfterCommit(tx, func() { ran = append(ran, "rolled back") })
		return errStop
	})
	_ = s.Tx(ctx, func(tx *sql.Tx) error {
		s.AfterCommit(tx, func() { ran = append(ran, "failed commit") })
		if _, err := tx.ExecContext(ctx, `PRAGMA defer_foreign_keys = ON`); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO ref (id, k) VALUES (1, 'missing')`)
		return err
	})
	func() {
		defer func() { _ = recover() }()
		_ = s.Tx(ctx, func(tx *sql.Tx) error {
			s.AfterCommit(tx, func() { ran = append(ran, "panicked") })
			panic("panic in tx")
		})
	}()
	if len(ran) != 0 {
		t.Errorf("hooks of transactions that didn't commit ran: %q", ran)
	}
	s.hooksMu.Lock()
	left := len(s.hooks)
	s.hooksMu.Unlock()
	if left != 0 {
		t.Errorf("%d transactions' hooks were kept", left)
	}

	// A hook that panics doesn't skip the hooks after it, and the
	// transaction still reports its commit.
	ran = nil
	if err := s.Tx(ctx, func(tx *sql.Tx) error {
		s.AfterCommit(tx, func() { panic("hook") })
		s.AfterCommit(tx, func() { ran = append(ran, "after the panic") })
		return nil
	}); err != nil {
		t.Fatalf("Tx after a panicking hook: %v", err)
	}
	if !slices.Equal(ran, []string{"after the panic"}) {
		t.Errorf("hooks after a panic ran %q", ran)
	}

	// Hooks of transactions run in commit order: a transaction that
	// commits while an earlier one's hooks run waits for them.
	var mu sync.Mutex
	var order []string
	note := func(s string) {
		mu.Lock()
		defer mu.Unlock()
		order = append(order, s)
	}
	inFirst, release, secondDone := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go func() {
		<-inFirst
		defer close(secondDone)
		if err := s.Tx(ctx, func(tx *sql.Tx) error {
			s.AfterCommit(tx, func() { note("second") })
			close(release)
			return nil
		}); err != nil {
			t.Error(err)
		}
	}()
	if err := s.Tx(ctx, func(tx *sql.Tx) error {
		s.AfterCommit(tx, func() {
			close(inFirst)
			<-release
			note("first")
		})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	<-secondDone
	if !slices.Equal(order, []string{"first", "second"}) {
		t.Errorf("hooks ran in order %q", order)
	}

	// A transaction Tx isn't running is a programming error.
	func() {
		defer func() {
			if recover() == nil {
				t.Error("AfterCommit outside Tx didn't panic")
			}
		}()
		_ = s.ReadTx(ctx, func(tx *sql.Tx) error {
			s.AfterCommit(tx, func() {})
			return nil
		})
	}()
}

func TestReadTx(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := mustOpen(t, tempPath(t), withMigrations(testSchema))
	if _, err := s.DB().Exec(`INSERT INTO kv (k, v) VALUES ('a', 1)`); err != nil {
		t.Fatal(err)
	}

	err := s.ReadTx(ctx, func(tx *sql.Tx) error {
		var before int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM kv`).Scan(&before); err != nil {
			return err
		}
		// A write committed meanwhile isn't visible to the snapshot.
		if _, err := s.DB().ExecContext(ctx, `INSERT INTO kv (k, v) VALUES ('b', 1)`); err != nil {
			return err
		}
		var after int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM kv`).Scan(&after); err != nil {
			return err
		}
		if before != 1 || after != 1 {
			t.Errorf("snapshot counts = %d then %d, want 1 and 1", before, after)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("ReadTx: %v", err)
	}
	if n := count(t, s.ReadDB(), `SELECT COUNT(*) FROM kv`); n != 2 {
		t.Errorf("count after ReadTx = %d, want 2", n)
	}

	err = s.ReadTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO kv (k, v) VALUES ('c', 1)`)
		return err
	})
	if err == nil {
		t.Error("writing in a ReadTx succeeded")
	}
	if _, err := s.ReadDB().Exec(`INSERT INTO kv (k, v) VALUES ('d', 1)`); err == nil {
		t.Error("writing through ReadDB succeeded")
	}
}

func TestConcurrentWriters(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	path := tempPath(t)
	s := mustOpen(t, path, withMigrations(testSchema))
	// A second Store on the same file stands in for another process: its
	// writes meet this one's at the file lock, where the busy timeout and
	// BEGIN IMMEDIATE make them wait instead of failing.
	other := mustOpen(t, path, withMigrations(testSchema))
	if _, err := s.DB().Exec(`INSERT INTO kv (k, v) VALUES ('counter', 0)`); err != nil {
		t.Fatal(err)
	}

	const workers, perWorker = 16, 25
	increment := func(st *Store) error {
		return st.Tx(ctx, func(tx *sql.Tx) error {
			// Read, then write: lost updates would show in the total.
			var v int
			if err := tx.QueryRowContext(ctx, `SELECT v FROM kv WHERE k = 'counter'`).Scan(&v); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, `UPDATE kv SET v = ? WHERE k = 'counter'`, v+1)
			return err
		})
	}
	var wg sync.WaitGroup
	errs := make(chan error, workers*perWorker*2)
	for w := range workers {
		st := s
		if w%4 == 0 {
			st = other
		}
		wg.Go(func() {
			for range perWorker {
				if err := increment(st); err != nil {
					errs <- err
				}
			}
		})
		// Readers run alongside the writers.
		wg.Go(func() {
			for range perWorker {
				var v int
				if err := st.ReadDB().QueryRowContext(ctx, `SELECT v FROM kv WHERE k = 'counter'`).Scan(&v); err != nil {
					errs <- err
				}
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("concurrent use: %v", err)
	}
	if n := count(t, s.ReadDB(), `SELECT v FROM kv WHERE k = 'counter'`); n != workers*perWorker {
		t.Errorf("counter = %d, want %d", n, workers*perWorker)
	}
}

func TestTimesAreUTC(t *testing.T) {
	t.Parallel()
	s := mustOpen(t, tempPath(t), withMigrations(migrations(map[string]string{
		"0001_t.sql": "CREATE TABLE t (at TIMESTAMP NOT NULL);",
	})))
	at := time.Date(2026, 1, 2, 3, 4, 5, 600, time.FixedZone("plus5", 5*3600))
	if _, err := s.DB().Exec(`INSERT INTO t (at) VALUES (?)`, at); err != nil {
		t.Fatal(err)
	}
	var raw string
	if err := s.ReadDB().QueryRow(`SELECT CAST(at AS TEXT) FROM t`).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if want := "2026-01-01 22:04:05.0000006+00:00"; raw != want {
		t.Errorf("stored time = %q, want %q", raw, want)
	}
	var got time.Time
	if err := s.ReadDB().QueryRow(`SELECT at FROM t`).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if !got.Equal(at) || got.Location() != time.UTC {
		t.Errorf("scanned time = %v, want %v in UTC", got, at)
	}
}

func TestFTS5(t *testing.T) {
	t.Parallel()
	// Recording search (PRD §10.1 recording_text) needs FTS5.
	s := mustOpen(t, tempPath(t), withMigrations(migrations(map[string]string{
		"0001_fts.sql": "CREATE VIRTUAL TABLE docs USING fts5 (id UNINDEXED, body);",
	})))
	if _, err := s.DB().Exec(`INSERT INTO docs (id, body) VALUES ('r1', 'make deploy finished')`); err != nil {
		t.Fatal(err)
	}
	if n := count(t, s.ReadDB(), `SELECT COUNT(*) FROM docs WHERE docs MATCH 'deploy'`); n != 1 {
		t.Errorf("fts5 matches = %d, want 1", n)
	}
}

func TestClose(t *testing.T) {
	t.Parallel()
	s, err := Open(context.Background(), tempPath(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := s.SchemaVersion(context.Background()); err == nil {
		t.Error("SchemaVersion after Close succeeded")
	}
	if err := s.DB().Ping(); err == nil {
		t.Error("writer ping after Close succeeded")
	}
}

package store

import (
	"context"
	"io/fs"
	"strings"
	"testing"
	"testing/fstest"
)

// embeddedUpTo returns the embedded migrations numbered at most last.
func embeddedUpTo(t *testing.T, last string) fstest.MapFS {
	t.Helper()
	out := fstest.MapFS{}
	entries, err := fs.ReadDir(embedded, "migrations")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".sql") || e.Name()[:4] > last {
			continue
		}
		data, err := fs.ReadFile(embedded, "migrations/"+e.Name())
		if err != nil {
			t.Fatal(err)
		}
		out["migrations/"+e.Name()] = &fstest.MapFile{Data: data}
	}
	return out
}

// TestTemplateIDsMigration checks that migration 0006 takes template
// names out of stored permission sets, keeping "*", with an audit entry
// for each set it changed.
func TestTemplateIDsMigration(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	path := tempPath(t)
	old := mustOpen(t, path, withMigrations(embeddedUpTo(t, "0005")))
	_, err := old.DB().ExecContext(ctx, `INSERT INTO permission_sets (id, name, permissions, created_at, updated_at) VALUES
		('a', 'names', '{"templates":["go","rust"],"server":["connect"]}', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP),
		('b', 'any', '{"templates":["*","go"]}', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP),
		('c', 'star', '{"templates":["*"]}', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)`)
	if err != nil {
		t.Fatal(err)
	}
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	s := mustOpen(t, path)
	want := map[string]string{
		"a":         `{"server":["connect"]}`,
		"b":         `{"templates":["*"]}`,
		"c":         `{"templates":["*"]}`,
		"ps-viewer": `{"server":["view_sessions","join_read"]}`,
	}
	for id, doc := range want {
		var got string
		if err := s.DB().QueryRowContext(ctx, `SELECT permissions FROM permission_sets WHERE id = ?`, id).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != doc {
			t.Errorf("%s = %s, want %s", id, got, doc)
		}
	}
	rows, err := s.DB().QueryContext(ctx, `SELECT target_id, actor_kind, action, details FROM audit_events ORDER BY target_id`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var got []string
	for rows.Next() {
		var id, kind, action, details string
		if err := rows.Scan(&id, &kind, &action, &details); err != nil {
			t.Fatal(err)
		}
		got = append(got, id+" "+kind+" "+action+" "+details)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, "\n") != `a system permission_set.update {"reason":"template_ids","templates_removed":["go","rust"]}
b system permission_set.update {"reason":"template_ids","templates_removed":["go"]}` {
		t.Errorf("audit entries:\n%s", strings.Join(got, "\n"))
	}
}

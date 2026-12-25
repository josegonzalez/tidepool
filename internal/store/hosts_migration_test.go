package store

import (
	"context"
	"testing"
)

// TestHostProfileIDsMigration checks that migration 0048 takes host
// profile names out of stored permission sets' enroll_hosts entries:
// an entry listing "*" keeps only "*", any other entry goes, and a set
// left with none loses the key, each changed set audited.
func TestHostProfileIDsMigration(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	path := tempPath(t)
	old := mustOpen(t, path, withMigrations(embeddedUpTo(t, "0047")))
	_, err := old.DB().ExecContext(ctx, `INSERT INTO permission_sets (id, name, permissions, created_at, updated_at) VALUES
		('a', 'names', '{"enroll_hosts":[{"profiles":["web"]}],"server":["connect"]}', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP),
		('b', 'mixed', '{"enroll_hosts":[{"profiles":["*","web"],"labels":{"env":"dev"}},{"profiles":["db"]}]}', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP),
		('c', 'star', '{"enroll_hosts":[{"profiles":["*"]}]}', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)`)
	if err != nil {
		t.Fatal(err)
	}
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	s := mustOpen(t, path)
	want := map[string]string{
		"a": `{"server":["connect"]}`,
		"b": `{"enroll_hosts":[{"profiles":["*"],"labels":{"env":"dev"}}]}`,
		"c": `{"enroll_hosts":[{"profiles":["*"]}]}`,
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
	rows, err := s.DB().QueryContext(ctx, `SELECT target_id FROM audit_events WHERE action = 'permission_set.update'
		AND json_extract(details, '$.reason') = 'host_profile_ids' ORDER BY target_id`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var got []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		got = append(got, id)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Errorf("audited %v, want [a b]", got)
	}
}

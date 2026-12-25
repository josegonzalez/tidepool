package store

import (
	"context"
	"testing"
)

// TestHostKeyOwnersMigration checks that migration 0052 takes hosts that
// admins registered or enrolled before it as theirs.
func TestHostKeyOwnersMigration(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	path := tempPath(t)
	old := mustOpen(t, path, withMigrations(embeddedUpTo(t, "0049")))
	for _, q := range []string{
		`INSERT INTO users (id, username, role, source, uid, gid, created_at) VALUES
			('u1', 'ada', 'admin', 'builtin', 1, 1, CURRENT_TIMESTAMP), ('u2', 'vera', 'developer', 'builtin', 2, 2, CURRENT_TIMESTAMP)`,
		`INSERT INTO hosts (id, name, profile_id, mode, state, enrolled_by, enrolled_at, updated_at) VALUES
			('a', 'a', 'p', 'agent', 'active', 'u1', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP),
			('b', 'b', 'p', 'agent', 'active', 'u2', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP),
			('c', 'c', 'p', 'agent', 'active', 'gone', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP),
			('d', 'd', 'p', 'agentless', 'active', 'gone', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)`,
	} {
		if _, err := old.DB().ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	s := mustOpen(t, path)
	for id, want := range map[string]bool{"a": true, "b": false, "c": false, "d": true} {
		var named, enrolled bool
		if err := s.DB().QueryRowContext(ctx, `SELECT named_by_admin, enrolled_by_admin FROM hosts WHERE id = ?`, id).Scan(&named, &enrolled); err != nil ||
			named != want || enrolled != want {
			t.Errorf("%s: named %v, enrolled %v, %v; want %v", id, named, enrolled, err, want)
		}
	}
}

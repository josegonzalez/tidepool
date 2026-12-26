package store

import (
	"context"
	"testing"
)

// TestHostKeyOwnersMigration checks that migration 0052 takes hosts that
// admins registered, or enrolled last by the join tokens they used, as
// theirs, and any other as a user's.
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
			('d', 'd', 'p', 'agentless', 'active', 'gone', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP),
			('again', 'again', 'p', 'agent', 'active', 'u1', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP),
			('back', 'back', 'p', 'agent', 'active', 'u2', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP),
			('expired', 'expired', 'p', 'agent', 'active', 'u1', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)`,
		`INSERT INTO join_tokens (id, token_hash, kind, created_by, created_at, expires_at, used_at, used_by) VALUES
			('1', '1', 'host', 'u1', '2026-12-01', '2026-12-02', '2026-12-01', 'host:a'),
			('2', '2', 'host', 'u2', '2026-12-01', '2026-12-02', '2026-12-01', 'host:b'),
			('3', '3', 'host', 'u1', '2026-12-01', '2026-12-02', '2026-12-01', 'host:again'),
			('4', '4', 'host', 'u2', '2026-12-05', '2026-12-06', '2026-12-05', 'host:again'),
			('5', '5', 'host', 'u2', '2026-12-01', '2026-12-02', '2026-12-01', 'host:back'),
			('6', '6', 'host', 'u1', '2026-12-05', '2026-12-06', '2026-12-05', 'host:back')`,
	} {
		if _, err := old.DB().ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	s := mustOpen(t, path)
	for id, want := range map[string]struct {
		named, enrolled bool
		by              string
	}{
		"a":       {true, true, "u1"},
		"b":       {false, false, "u2"},
		"c":       {false, false, "gone"},
		"d":       {true, true, "gone"},
		"again":   {true, false, "u2"},
		"back":    {false, true, "u1"},
		"expired": {true, false, "u1"},
	} {
		got := want
		if err := s.DB().QueryRowContext(ctx, `SELECT named_by_admin, enrolled_by_admin, coalesce(agent_enrolled_by, enrolled_by) FROM hosts WHERE id = ?`,
			id).Scan(&got.named, &got.enrolled, &got.by); err != nil || got != want {
			t.Errorf("%s = %+v, %v; want %+v", id, got, err, want)
		}
	}
}

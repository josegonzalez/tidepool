package store

import (
	"context"
	"database/sql"
	"testing"
	"time"
)

// TestHomeSeedMigration checks that migration 0034 counts the homes of
// servers that bootstrapped with an owner as seeded, and leaves an
// unclaimed pool server's, and an ownerless one's, new.
func TestHomeSeedMigration(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	path := tempPath(t)
	old := mustOpen(t, path, withMigrations(embeddedUpTo(t, "0033")))
	made := time.Date(2026, 1, 1, 9, 0, 0, 0, time.UTC)
	for i, row := range []struct {
		id    string
		owner any
		pool  any
	}{{"owned", "u1", nil}, {"claimed", "u1", "claimed"}, {"unclaimed", "", "unclaimed"}, {"ownerless", "", nil}} {
		if _, err := old.DB().ExecContext(ctx, `INSERT INTO vms (id, seq, owner_id, name, template_id, template_version,
			provider_id, region, arch, state, bootstrapped_at, pool_state, created_at, updated_at)
			VALUES (?, ?, ?, ?, 't', 1, 'p', 'r', 'amd64', 'running', ?, ?, ?, ?)`,
			row.id, i+1, row.owner, row.id, made, row.pool, made, made); err != nil {
			t.Fatal(err)
		}
	}
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	s := mustOpen(t, path)
	for id, want := range map[string]bool{"owned": true, "claimed": true, "unclaimed": false, "ownerless": false} {
		var got sql.NullTime
		if err := s.DB().QueryRowContext(ctx, `SELECT home_seeded_at FROM vms WHERE id = ?`, id).Scan(&got); err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		if got.Valid != want {
			t.Errorf("%s: seeded %v, want %v", id, got.Valid, want)
		}
	}
}

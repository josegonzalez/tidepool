package store

import (
	"context"
	"database/sql"
	"testing"
	"time"
)

// TestLifetimeMigration checks that migration 0021 begins a fresh
// lifetime from the upgrade for servers that already ran, running or
// stopped, and none for the others.
func TestLifetimeMigration(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	path := tempPath(t)
	old := mustOpen(t, path, withMigrations(embeddedUpTo(t, "0020")))
	made := time.Date(2026, 1, 1, 9, 0, 0, 0, time.UTC)
	for i, row := range []struct {
		id, state string
		running   any
	}{{"run", "running", made.Add(time.Hour)}, {"stop", "stopped", nil}, {"pend", "pending", nil}} {
		if _, err := old.DB().ExecContext(ctx, `INSERT INTO vms (id, seq, owner_id, name, template_id, template_version,
			provider_id, region, arch, state, running_since, created_at, updated_at)
			VALUES (?, ?, 'u1', ?, 't', 1, 'p', 'r', 'amd64', ?, ?, ?, ?)`,
			row.id, i+1, row.id, row.state, row.running, made, made); err != nil {
			t.Fatal(err)
		}
	}
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	before := time.Now().UTC().Add(-time.Second)
	s := mustOpen(t, path)
	after := time.Now().UTC().Add(time.Second)
	for _, id := range []string{"run", "stop", "pend"} {
		var got sql.NullTime
		if err := s.DB().QueryRowContext(ctx, `SELECT lifetime_started_at FROM vms WHERE id = ?`, id).Scan(&got); err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		switch {
		case id == "pend" && got.Valid:
			t.Errorf("pend: lifetime from %v, want none", got.Time)
		case id != "pend" && (got.Time.Before(before) || got.Time.After(after)):
			t.Errorf("%s: lifetime from %v, want the upgrade, between %v and %v", id, got.Time, before, after)
		}
	}
	// The value reads back as the times the code writes do, and sorts
	// with them.
	var later bool
	if err := s.DB().QueryRowContext(ctx, `SELECT lifetime_started_at < ? FROM vms WHERE id = 'stop'`, after).Scan(&later); err != nil {
		t.Fatal(err)
	}
	if !later {
		t.Error("the backfilled time doesn't sort before a later time the code writes")
	}
}

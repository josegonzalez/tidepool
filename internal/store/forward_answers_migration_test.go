package store

import (
	"context"
	"testing"
	"time"
)

// TestForwardAnswersMigration checks that migration 0065 marks the requests
// for remote forwards from before it as having no recorded answer, one for a
// socket without a path too, and no other session.
func TestForwardAnswersMigration(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	path := tempPath(t)
	old := mustOpen(t, path, withMigrations(embeddedUpTo(t, "0064")))
	rows := []struct{ id, kind, command, want string }{
		{"tcp", "forward", "tcpip-forward localhost:0", "unrecorded"},
		{"no-address", "forward", "tcpip-forward :8080", "unrecorded"},
		{"socket", "forward", "streamlocal-forward@openssh.com /run/x", "unrecorded"},
		{"no-path", "forward", "streamlocal-forward@openssh.com", "unrecorded"},
		{"channel", "forward", "forwarded-tcpip localhost:4242", ""},
		{"socket-channel", "forward", "forwarded-streamlocal@openssh.com /run/x", ""},
		{"local", "forward", "direct-tcpip db:22", ""},
		{"agent", "agent", "auth-agent@openssh.com", ""},
		{"exec", "exec", "tcpip-forward x", ""},
	}
	for i, r := range rows {
		if _, err := old.DB().ExecContext(ctx, `INSERT INTO sessions (id, seq, target_kind, target_id, user_id, kind, path, command, started_at)
			VALUES (?, ?, 'host', 'h1', 'u1', ?, 'gateway', ?, ?)`, r.id, i+1, r.kind, r.command, time.Unix(0, 0).UTC()); err != nil {
			t.Fatal(err)
		}
	}
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	s := mustOpen(t, path)
	for _, r := range rows {
		var got string
		if err := s.DB().QueryRowContext(ctx, `SELECT COALESCE(forward_answer, '') FROM sessions WHERE id = ? AND forward_port IS NULL`, r.id).Scan(&got); err != nil || got != r.want {
			t.Errorf("%s: %q, %v, want %q", r.id, got, err, r.want)
		}
	}
}

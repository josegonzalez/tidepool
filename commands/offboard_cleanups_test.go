package commands

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/store/storetest"
)

// TestOffboardCleanups runs the server's offboarding cleanups on a user
// with home files, a home credential, a secret ref and dotfiles settings, then again with nothing left.
func TestOffboardCleanups(t *testing.T) {
	t.Parallel()
	st := storetest.New(t)
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO users (id, username, role, source, must_change_password, uid, gid, created_at)
			VALUES ('u1', 'vera', 'developer', 'builtin', 0, 10000, 10000, ?)`, []any{now}},
		{`INSERT INTO home_files (id, user_id, path, mode, content, created_at, updated_at)
			VALUES ('f1', 'u1', '.bashrc', 420, 'x', ?, ?)`, []any{now, now}},
		{`INSERT INTO home_credentials (user_id, name, value, set_at) VALUES ('u1', 'keytab', 'sealed', ?)`, []any{now}},
		{`INSERT INTO secret_refs (id, owner_kind, owner_id, name, store, remote_path, key, target_kind, target, mode, created_at,
			updated_at) VALUES ('r1', 'user', 'u1', 'npm', 'vault', 'p', '', 'env', 'NPM_TOKEN', '', ?, ?)`, []any{now, now}},
		{`INSERT INTO user_dotfiles (user_id, repo, command, script, updated_at) VALUES ('u1', '', '', 'true', ?)`, []any{now}},
	} {
		if _, err := st.DB().Exec(q.sql, q.args...); err != nil {
			t.Fatal(err)
		}
	}
	run := func() map[string]any {
		out := map[string]any{}
		err := st.Tx(context.Background(), func(tx *sql.Tx) error {
			for _, c := range offboardCleanups() {
				got, err := c.Run(context.Background(), tx, "u1")
				if err != nil {
					return err
				}
				if got != nil {
					out[c.Name] = got
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	got := run()
	if files, ok := got["home_files"].(map[string]int); !ok || files["files"] != 1 || files["archives"] != 0 {
		t.Errorf("home_files = %v", got["home_files"])
	}
	if names, ok := got["home_creds"].([]string); !ok || len(names) != 1 || names[0] != "keytab" {
		t.Errorf("home_creds = %v", got["home_creds"])
	}
	if names, ok := got["refs"].([]string); !ok || len(names) != 1 || names[0] != "npm" {
		t.Errorf("refs = %v", got["refs"])
	}
	if had, ok := got["dotfiles"].(bool); !ok || !had {
		t.Errorf("dotfiles = %v", got["dotfiles"])
	}
	if again := run(); len(again) != 0 {
		t.Errorf("again = %v", again)
	}
}

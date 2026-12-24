package auth

import (
	"database/sql"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/store/storetest"
)

// BenchmarkSessionLookup measures the store work of checking a request's
// session cookie, which every signed-in page and API request does. Run
// it with
//
//	go test -race -gcflags='modernc.org/sqlite/lib=-race=false' -run '^$' -bench SessionLookup ./internal/auth
//
// as CI runs the tests, or without -race for production's cost.
func BenchmarkSessionLookup(b *testing.B) {
	st := storetest.New(b)
	ctx := b.Context()
	if _, err := st.DB().ExecContext(ctx, `INSERT INTO users (id, username, role, source, must_change_password, uid, gid, created_at)
		VALUES ('u1', 'ada', 'admin', 'builtin', 0, 10000, 10000, ?)`, start); err != nil {
		b.Fatal(err)
	}
	hash := hashToken(newSessionID())
	if err := st.Tx(ctx, func(tx *sql.Tx) error {
		_, err := insertSession(ctx, tx, session{IDHash: hash, UserID: "u1", CreatedAt: start, LastSeenAt: start,
			ExpiresAt: start.Add(time.Hour), AbsoluteExpiresAt: start.Add(time.Hour)})
		return err
	}); err != nil {
		b.Fatal(err)
	}
	for b.Loop() {
		if _, u, err := lookupSession(ctx, st.ReadDB(), hash); err != nil || u.ID != "u1" {
			b.Fatalf("lookupSession = %q, %v", u.ID, err)
		}
	}
}

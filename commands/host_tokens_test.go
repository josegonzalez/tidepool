package commands

import (
	"log/slog"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/enroll"
	"github.com/josegonzalez/tidepool/internal/logtest"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/store/storetest"
)

// TestHostTokenCreator looks up who made a host join token, and revokes
// the tokens of a user who is disabled.
func TestHostTokenCreator(t *testing.T) {
	t.Parallel()
	st, cfg, logs := storetest.New(t), config.Default(), &logtest.Buffer{}
	logger := slog.New(slog.NewTextHandler(logs, nil))
	rec := audit.New(audit.Options{Store: st, Logger: logger})
	ctx := audit.WithActor(t.Context(), audit.System)
	authSvc, err := auth.New(ctx, auth.Options{Store: st, Recorder: rec, Config: func() *config.Config { return cfg }, Logger: logger,
		HashParams: auth.HashParams{Memory: 64, Time: 1, Threads: 1}})
	if err != nil {
		t.Fatal(err)
	}
	tokens := enroll.New(enroll.Options{Store: st, Recorder: rec, Logger: logger})
	authSvc.OnUserDisabled(hostTokenRevoker(ctx, tokens, "creator disabled", logger))
	user := func(name, role string) auth.User {
		t.Helper()
		u, err := authSvc.CreateUser(ctx, auth.NewUser{Username: name, Role: role, Password: "a temporary password"})
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	admin, dev := user("root2", auth.RoleAdmin), user("dev", auth.RoleDeveloper)
	for _, u := range []auth.User{admin, dev} {
		if by, ok, err := tokenCreator(ctx, authSvc, u.ID); err != nil || !ok || by.UserID != u.ID || by.Admin != (u.ID == admin.ID) {
			t.Errorf("%s = %+v, %v, %v", u.Username, by, ok, err)
		}
	}
	made := audit.WithActor(ctx, audit.Actor{Kind: audit.KindUser, ID: dev.ID})
	_, tok, err := tokens.CreateToken(made, enroll.NewToken{Kind: pki.KindHost, ProfileID: "p1"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := authSvc.SetDisabled(ctx, &auth.Principal{User: admin, Role: auth.RoleAdmin}, dev.ID, true); err != nil {
		t.Fatal(err)
	}
	if got, err := tokens.GetToken(ctx, tok.ID); err != nil || got.RevokedAt.IsZero() {
		t.Errorf("a disabled user's token = %+v, %v", got, err)
	}
	for _, id := range []string{dev.ID, "nobody"} {
		if by, ok, err := tokenCreator(ctx, authSvc, id); err != nil || ok || by.Admin {
			t.Errorf("%s = %+v, %v, %v", id, by, ok, err)
		}
	}
	if _, err := st.DB().Exec(`ALTER TABLE users RENAME TO x; ALTER TABLE join_tokens RENAME TO y`); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := tokenCreator(ctx, authSvc, admin.ID); err == nil || ok {
		t.Errorf("a broken store = %v, %v", ok, err)
	}
	hostTokenRevoker(ctx, tokens, "creator disabled", logger)(dev.ID)
	if !strings.Contains(logs.String(), "revoking a user's host join tokens") {
		t.Errorf("logs = %s", logs.String())
	}
}

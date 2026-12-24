package templates

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/config"
)

// TestSaveChecksHomeCredentials: a template whose credentials some
// user's values put over config.MaxHomeCredentialBytes isn't saved, as
// its servers' plans couldn't carry them (§7.9.6.1).
func TestSaveChecksHomeCredentials(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	ctx := context.Background()
	for _, n := range []string{"a", "b", "c", "d", "e"} {
		if _, err := e.st.DB().Exec(`INSERT INTO home_credentials (user_id, name, value, set_at, size) VALUES ('u1', ?, 'x', ?, ?)`,
			n, start, config.MaxHomeCredentialBytes/4); err != nil {
			t.Fatal(err)
		}
	}
	network := func(creds string) config.TemplateSpec {
		return spec(t, `{"provider":"docker","home":{"mode":"network"},"home_network":{"mount_script":"m","credentials":[`+creds+`]}}`)
	}
	tpl, err := e.svc.Create(ctx, "u1", "four", network(`"a","b","c","d"`))
	if err != nil {
		t.Fatal(err)
	}
	var ie *InvalidError
	if _, err := e.svc.Create(ctx, "u1", "five", network(`"a","b","c","d","e"`)); !errors.As(err, &ie) ||
		!strings.Contains(ie.Error(), "ada's values of these credentials are") {
		t.Errorf("create = %v", err)
	}
	five := network(`"a","b","c","d","e"`)
	if _, err := e.svc.Update(ctx, "u1", tpl.ID, Change{Spec: &five}); !errors.As(err, &ie) {
		t.Errorf("update = %v", err)
	}
	if _, err := e.st.DB().Exec(`ALTER TABLE home_credentials RENAME TO home_credentials_away`); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Create(ctx, "u1", "unread", network(`"a"`)); err == nil || errors.As(err, &ie) {
		t.Errorf("create without the credentials = %v", err)
	}
}

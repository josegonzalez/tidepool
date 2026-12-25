package commands

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/oidc/oidcapi"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/secrets"
	"github.com/josegonzalez/tidepool/internal/secretstores"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// TestOIDCSessions: a server's agent gets a session of a store with a
// stored credential only when its server uses the store, and the
// owner's user and template go to AWS as session tags (§7.19.4).
func TestOIDCSessions(t *testing.T) {
	t.Parallel()
	e := vmstest.New(t, nil)
	v, job, err := e.Service.Create(e.Ctx, vms.Creator{UserID: vmstest.Bob, Username: "bob",
		Perms: permissions.Permissions{Templates: []string{permissions.Any}}}, vms.CreateRequest{})
	if err != nil {
		t.Fatal(err)
	}
	e.RunOK(job)
	srv, err := oidcLookup(e.Service)(t.Context(), v.ID)
	if err != nil {
		t.Fatal(err)
	}
	var form string
	sts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		form = string(b)
		_, _ = io.WriteString(w, "<R><AssumeRoleResult><Credentials><AccessKeyId>ASIA</AccessKeyId><SecretAccessKey>sk</SecretAccessKey>"+
			"<SessionToken>st</SessionToken><Expiration>2099-01-01T00:00:00Z</Expiration></Credentials></AssumeRoleResult></R>")
	}))
	t.Cleanup(sts.Close)
	key := make([]byte, providers.EnvKeySize)
	fetcher := &secrets.Fetcher{HTTP: secrets.NewHTTPClient(5 * time.Second), AWSSTS: sts.URL + "/%s/"}
	cfg := config.Default()
	svc := secretstores.New(secretstores.Options{Store: e.Store, Recorder: e.Recorder, Config: func() *config.Config { return cfg },
		Key: key, Fetcher: fetcher})
	if _, err := svc.CreateStore(e.Ctx, secrets.Store{Name: "legacy", Type: secrets.TypeAWS, Region: "us-east-1",
		Role: "arn:aws:iam::123456789012:role/r", UserRefs: true},
		&secrets.Credential{AccessKeyID: "AKIAIOSFODNN7EXAMPLE", SecretAccessKey: "k"}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateStore(e.Ctx, secrets.Store{Name: "team", Type: secrets.TypeVault, Audience: "team",
		Address: "https://vault.example.com", Role: "r", UserRefs: true}, nil); err != nil {
		t.Fatal(err)
	}
	sessions := oidcSessions(e.Service, svc)
	// Before the server names it, the store is unknown to it.
	if _, err := sessions(t.Context(), srv, "legacy"); !errors.Is(err, oidcapi.ErrUnknownStore) {
		t.Errorf("an unused store: %v", err)
	}
	for _, r := range []secrets.Ref{{Name: "legacy", Store: "legacy", Path: "p", Env: "LEGACY"}, {Name: "team", Store: "team", Path: "p", Env: "TEAM"}} {
		if _, err := svc.CreateRef(e.Ctx, vmstest.Bob, r); err != nil {
			t.Fatal(err)
		}
	}
	sess, err := sessions(t.Context(), srv, "Legacy")
	if err != nil || sess.Kind != secrets.SessionAWS || sess.AccessKeyID != "ASIA" {
		t.Fatalf("session = %+v, %v", sess, err)
	}
	if !strings.Contains(form, "Tags.member.1.Value=bob") || !strings.Contains(form, "Tags.member.2.Value=go-dev") ||
		!strings.Contains(form, "RoleSessionName=tidepool-"+v.ID) {
		t.Errorf("the login's form = %s", form)
	}
	// A federated store has no session.
	if _, err := sessions(t.Context(), srv, "team"); !errors.Is(err, oidcapi.ErrUnknownStore) {
		t.Errorf("a federated store: %v", err)
	}
	// A credential gone since the server's refs were read reads the
	// same: here the configuration declares the name over it.
	cfg.SecretStores = config.SecretStores{{Name: "legacy", Type: secrets.TypeAWS, Audience: "sts.amazonaws.com", Region: "us-east-1",
		Role: "arn:aws:iam::123456789012:role/r"}}
	if _, err := sessions(t.Context(), srv, "legacy"); !errors.Is(err, oidcapi.ErrUnknownStore) {
		t.Errorf("a declared store: %v", err)
	}
	if _, err := e.Store.DB().Exec(`DROP TABLE vms`); err != nil {
		t.Fatal(err)
	}
	if _, err := sessions(t.Context(), srv, "legacy"); err == nil || errors.Is(err, oidcapi.ErrUnknownStore) {
		t.Errorf("a broken database: %v", err)
	}
}

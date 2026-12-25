package vmsapi_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/api/apitest"
	"github.com/josegonzalez/tidepool/internal/homeseed"
	"github.com/josegonzalez/tidepool/internal/secrets"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmsapi"
)

// TestSecretsJSON: a plan and a home seed say where secrets are, as the
// specification has them, and hold no value.
func TestSecretsJSON(t *testing.T) {
	t.Parallel()
	v := apitest.New(t)
	stores := []secrets.Store{{Name: "vault", Type: secrets.TypeVault, Audience: "vault", Address: "https://vault.example.com",
		Role: "tidepool", Mount: "oidc", Namespace: "team"}, {Name: "aws", Type: secrets.TypeAWS, Audience: "sts.amazonaws.com",
		Region: "us-east-1", Role: "arn:aws:iam::123456789012:role/tidepool", StoredCredential: true}}
	npm := vms.SecretFetch{Ref: secrets.Ref{Name: "npm", Store: "vault", Path: "users/ada/npm", Key: "token", Env: "NPM_TOKEN"},
		Available: true}
	netrc := vms.SecretFetch{Ref: secrets.Ref{Name: "netrc", Store: "aws", Path: "netrc", File: ".netrc"}, User: true}
	if vmsapi.PlanJSON(vms.Plan{}).Secrets != nil {
		t.Error("a plan without secrets has some")
	}
	plan := vmsapi.PlanJSON(vms.Plan{Steps: []string{vms.StepAccount, vms.StepSecrets},
		Secrets: &vms.SecretsPlan{Stores: stores, Refs: []vms.SecretFetch{npm, netrc}}})
	refs := plan.Secrets.Refs
	if len(refs) != 2 || *refs[0].Env != "NPM_TOKEN" || refs[0].File != nil || refs[0].Mode != nil || *refs[0].Source.Key != "token" ||
		!refs[0].Source.Available || *refs[1].File != ".netrc" || *refs[1].Mode != "0600" || !refs[1].Source.User ||
		refs[1].Source.Available || refs[1].Source.Key != nil {
		t.Errorf("refs = %+v", refs)
	}
	// A store with a stored credential is marked, so the agent asks for
	// a session.
	if st := plan.Secrets.Stores; len(st) != 2 || *st[0].Mount != "oidc" || st[0].Region != nil || *st[1].Region != "us-east-1" ||
		st[0].Credential != nil || st[1].Credential == nil || !*st[1].Credential {
		t.Errorf("stores = %+v", st)
	}
	body, _ := json.Marshal(plan.Secrets)
	v.CheckSchema(t, "AgentSecrets", body)

	seed := vmsapi.HomeSeedJSON(vms.HomeSeed{Stores: stores[:1], Sources: map[int]vms.SecretFetch{1: npm},
		Files: []homeseed.File{{Path: ".bashrc", Mode: "0644", Content: "x"}, {Path: ".npmrc", Mode: "0600", Secret: "npm"}}})
	if seed.Files[0].Secret != nil || seed.Files[1].Secret == nil || seed.Files[1].Secret.Path != "users/ada/npm" ||
		seed.Stores == nil || len(*seed.Stores) != 1 {
		t.Errorf("seed = %+v", seed)
	}
	body, _ = json.Marshal(seed)
	v.CheckSchema(t, "AgentHomeSeed", body)
	if strings.Contains(string(body), "value") {
		t.Errorf("the seed has a value: %s", body)
	}
	if vmsapi.HomeSeedJSON(vms.HomeSeed{}).Stores != nil {
		t.Error("a seed without secrets names stores")
	}
}

package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/agent/agenttest"
	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/directsession"
	"github.com/josegonzalez/tidepool/internal/homeseed"
	"github.com/josegonzalez/tidepool/internal/secrets"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/tunnel"
)

// secretValue is a value the fake store holds. No error, summary or
// report may repeat it.
const secretValue = "s3cret-value"

// fakeVault is a Vault that takes the token "token-for-vault" and
// holds a few secrets. Reading "denied" answers 403 with a body that
// repeats a value and the tokens, as a store might.
type fakeVault struct {
	srv    *httptest.Server
	mu     sync.Mutex
	logins int
	tokens []string
}

func newFakeVault(t *testing.T) *fakeVault {
	t.Helper()
	v := &fakeVault{}
	v.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch p := strings.TrimPrefix(r.URL.Path, "/v1/"); p {
		case "auth/jwt/login":
			var in map[string]string
			_ = json.NewDecoder(r.Body).Decode(&in)
			v.mu.Lock()
			v.logins++
			v.mu.Unlock()
			if in["jwt"] != "token-for-vault" {
				w.WriteHeader(http.StatusForbidden)
				_, _ = io.WriteString(w, "bad jwt "+in["jwt"])
				return
			}
			_, _ = io.WriteString(w, `{"auth":{"client_token":"vault-session"}}`)
		case "hang":
			// A store that doesn't answer until the caller gives up.
			<-r.Context().Done()
		case "big":
			_, _ = io.WriteString(w, `{"data":{"v":"`+strings.Repeat("x", 60<<10)+`"}}`)
		case "npm", "netrc", "cert":
			_, _ = io.WriteString(w, `{"data":{"token":"`+secretValue+`","text":"machine x password `+secretValue+`","nul":"a\u0000b"}}`)
		default:
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, "denied: vault-session token-for-vault "+secretValue)
		}
	}))
	t.Cleanup(v.srv.Close)
	return v
}

// fetcher is a secret fetcher whose tokens name their store.
func (v *fakeVault) fetcher() *secretFetcher {
	return &secretFetcher{client: &secrets.Fetcher{HTTP: secrets.NewHTTPClient(5 * time.Second)},
		token: func(_ context.Context, store string) (string, error) {
			v.mu.Lock()
			defer v.mu.Unlock()
			v.tokens = append(v.tokens, store)
			if store == "no-token" {
				return "", errors.New("the control server refused")
			}
			return "token-for-" + store, nil
		}}
}

func (v *fakeVault) stores() []gen.AgentSecretStore {
	return []gen.AgentSecretStore{{Name: "vault", Type: secrets.TypeVault, Audience: "vault", Address: &v.srv.URL, Role: new("tidepool")},
		{Name: "no-token", Type: secrets.TypeVault, Audience: "vault", Address: &v.srv.URL, Role: new("tidepool")}}
}

func source(name, store, path, key string, user bool) gen.AgentSecretSource {
	s := gen.AgentSecretSource{Name: name, Store: store, Path: path, User: user, Available: true}
	if key != "" {
		s.Key = &key
	}
	return s
}

// noSecrets fails the test when s repeats a value or a token.
func noSecrets(t *testing.T, what, s string) {
	t.Helper()
	for _, secret := range []string{secretValue, "vault-session", "token-for-vault", "denied"} {
		if strings.Contains(s, secret) {
			t.Errorf("%s repeats %q: %s", what, secret, s)
		}
	}
}

// secretSteps are steps whose secrets come from a fake Vault and whose
// files are written into home.
func secretSteps(t *testing.T) (steps, *agenttest.Machine, *fakeVault, string) {
	t.Helper()
	s, m := newSteps(t)
	m.Exec("/usr/bin/chown")
	v := newFakeVault(t)
	home := t.TempDir()
	s.fetcher = v.fetcher()
	s.seeder = &homeSeeder{secrets: s.fetcher,
		write: func(_ context.Context, _ gen.AgentAccount, _ string, dryRun bool, allow map[string]bool, r io.Reader) (homeseed.Result, error) {
			return homeseed.ApplyDir(home, r, homeseed.Options{DryRun: dryRun, Allow: allow})
		}}
	return s, m, v, home
}

func TestSecretsStep(t *testing.T) {
	t.Parallel()
	s, m, v, home := secretSteps(t)
	envFile := secretEnvFile(10000)
	p := testPlan("r1", gen.Secrets)
	if out, err := s.secrets(t.Context(), p); err != nil || out != "the server has no secret refs" {
		t.Errorf("no refs = %q, %v", out, err)
	}
	unavailable := source("gone", "elsewhere", "x", "", true)
	unavailable.Available = false
	s.owner = &ownerSteps{}
	s.owner.setSecretFiles(p.Account, map[string][]byte{"old": []byte("an earlier run's")})
	if out, err := s.secrets(t.Context(), p); err != nil || out != "the server has no secret refs" || len(s.owner.secretFiles(p.Account)) != 0 {
		t.Errorf("no refs again = %q, %v", out, err)
	}
	p.Secrets = &gen.AgentSecrets{Stores: v.stores(), Refs: []gen.AgentSecretRef{
		{Source: source("npm", "Vault", "npm", "token", false), Env: new("NPM_TOKEN")},
		{Source: source("netrc", "vault", "netrc", "text", false), File: new(".netrc"), Mode: new("0400")},
		{Source: source("mine", "vault", "denied", "", true), Env: new("MINE")},
		{Source: unavailable, Env: new("GONE")},
		{Source: source("binary", "vault", "npm", "nul", true), Env: new("BINARY")},
		{Source: source("nokey", "vault", "npm", "missing", true), File: new(".nokey")},
		{Source: source("badmode", "vault", "npm", "token", true), File: new(".badmode"), Mode: new("9999")},
		{Source: source("outside", "vault", "npm", "token", true), File: new("../outside")},
		{Source: source("untokened", "no-token", "npm", "", true), Env: new("A")},
		{Source: source("untokened-too", "no-token", "npm", "", true), Env: new("B")},
	}}
	out, err := s.secrets(t.Context(), p)
	if err != nil {
		t.Fatal(err)
	}
	noSecrets(t, "the step's detail", out)
	for _, want := range []string{
		"fetched 2 secrets: 1 environment variables, 1 files written\nnetrc (store vault), npm (store Vault)",
		"skipped mine (store vault): reading the secret: the store answered 403 Forbidden",
		"skipped gone (store elsewhere): the secret store doesn't exist or isn't one this secret ref may use",
		"skipped binary (store vault): the value holds a NUL byte",
		"skipped nokey (store vault): the secret has no such key",
		"skipped badmode (store vault): ",
		"skipped outside (store vault): ",
		"skipped untokened (store no-token): getting an identity token: the control server refused",
		"skipped untokened-too (store no-token): getting an identity token: the control server refused",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the detail lacks %q:\n%s", want, out)
		}
	}
	// One login for the store, and one token asked of each.
	if v.logins != 1 || !slices.Equal(v.tokens, []string{"vault", "no-token"}) {
		t.Errorf("%d logins, tokens for %v", v.logins, v.tokens)
	}
	// The variables are in root's file, which the account's group reads.
	if got := m.Read(envFile); got != string(directsession.EncodeSecretEnv(map[string]string{"NPM_TOKEN": secretValue})) {
		t.Errorf("the variables file = %q", got)
	}
	if fi, err := os.Stat(m.Path(envFile)); err != nil || fi.Mode().Perm() != 0o440 {
		t.Errorf("the variables file's mode: %v, %v", fi, err)
	}
	if !slices.Contains(m.Ran(), "chown 0:10000 "+envFile+".new") {
		t.Errorf("ran %q", m.Ran())
	}
	if b, _ := os.ReadFile(filepath.Join(home, ".netrc")); string(b) != "machine x password "+secretValue {
		t.Errorf(".netrc = %q", b)
	}
	if fi, err := os.Stat(filepath.Join(home, ".netrc")); err != nil || fi.Mode().Perm() != 0o400 {
		t.Errorf(".netrc's mode: %v, %v", fi, err)
	}
	// What the files hold is kept for masking what the owner's commands
	// print, and a run without secret files keeps none.
	if got := s.owner.secretFiles(p.Account); !slices.Equal(got, []string{"machine x password " + secretValue}) {
		t.Errorf("the files' values kept = %d", len(got))
	}

	// A template's secret that can't be fetched fails the step, naming
	// the ref and the store and nothing the store said.
	p.Secrets.Refs = []gen.AgentSecretRef{{Source: source("deploy", "vault", "denied", "", false), Env: new("DEPLOY")}}
	_, err = s.secrets(t.Context(), p)
	if err == nil || err.Error() != "the secret deploy (store vault): reading the secret: the store answered 403 Forbidden" {
		t.Errorf("a template's secret that is refused: %v", err)
	}
	noSecrets(t, "the step's error", detail(err))
	if m.Read(envFile) == "" {
		t.Error("a failed step removed the variables")
	}

	// A run with only files removes the variables.
	p.Secrets.Refs = []gen.AgentSecretRef{{Source: source("cert", "vault", "cert", "token", false), File: new(".cert")}}
	if out, err := s.secrets(t.Context(), p); err != nil || !strings.HasPrefix(out, "fetched 1 secrets: 0 environment variables, 1 files") {
		t.Errorf("files only = %q, %v", out, err)
	}
	if _, err := os.Stat(m.Path(envFile)); !os.IsNotExist(err) {
		t.Errorf("the variables file is still there: %v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(home, ".cert")); string(b) != secretValue {
		t.Errorf(".cert = %q", b)
	}
}

func TestSecretsStepFailures(t *testing.T) {
	t.Parallel()
	s, m, v, _ := secretSteps(t)
	envFile := secretEnvFile(10000)
	p := testPlan("r1", gen.Secrets)
	env := []gen.AgentSecretRef{{Source: source("npm", "vault", "npm", "token", false), Env: new("NPM_TOKEN")}}
	file := []gen.AgentSecretRef{{Source: source("npm", "vault", "npm", "token", false), File: new(".npmrc")}}
	p.Secrets = &gen.AgentSecrets{Stores: v.stores(), Refs: env}

	bad := p
	bad.Account = gen.AgentAccount{Login: "ada"}
	if _, err := s.secrets(t.Context(), bad); err == nil || !strings.Contains(err.Error(), "no login, uid and gid") {
		t.Errorf("an account without ids: %v", err)
	}
	// A step that is stopped ends, rather than skip the owner's refs.
	stopped, cancel := context.WithCancel(t.Context())
	cancel()
	mine := p
	mine.Secrets = &gen.AgentSecrets{Stores: v.stores(), Refs: []gen.AgentSecretRef{
		{Source: source("mine", "vault", "npm", "", true), Env: new("MINE")}}}
	if _, err := s.secrets(stopped, mine); !errors.Is(err, context.Canceled) {
		t.Errorf("a stopped step: %v", err)
	}
	// The variables file can't be given to the account's group.
	m.Fail("chown", errors.New("exit status 1"), "not permitted")
	if _, err := s.secrets(t.Context(), p); err == nil || !strings.Contains(err.Error(), "writing the secret variables: chown failed") {
		t.Errorf("a failed chown: %v", err)
	}
	m.RemoveAll("/usr/bin/chown")
	if _, err := s.secrets(t.Context(), p); err == nil || !strings.Contains(err.Error(), "chown isn't installed") {
		t.Errorf("no chown: %v", err)
	}
	// Until it is the group's, it doesn't take the old one's place, and
	// nothing of it is left.
	if entries, err := os.ReadDir(m.Path(directsession.SecretEnvDir)); err != nil || len(entries) != 0 {
		t.Errorf("the variables' folder after a failed chown: %v, %v", entries, err)
	}
	m.RemoveAll(directsession.SecretEnvDir)
	m.Write(directsession.SecretEnvDir, "a file")
	if _, err := s.secrets(t.Context(), p); err == nil || !strings.Contains(err.Error(), "writing the secret variables") {
		t.Errorf("a file in the folder's place: %v", err)
	}
	m.RemoveAll(directsession.SecretEnvDir)
	// Files need the home's writer.
	p.Secrets.Refs = file
	failing := *s.seeder
	failing.write = func(context.Context, gen.AgentAccount, string, bool, map[string]bool, io.Reader) (homeseed.Result, error) {
		return homeseed.Result{}, errors.New("no space")
	}
	s.seeder = &failing
	if _, err := s.secrets(t.Context(), p); err == nil || !strings.Contains(err.Error(), "writing the secret files: no space") {
		t.Errorf("a failed write: %v", err)
	}
	s.seeder = nil
	if _, err := s.secrets(t.Context(), p); err == nil || !strings.Contains(err.Error(), "can't write files") {
		t.Errorf("no writer: %v", err)
	}
	// Without a fetcher, nothing is fetched.
	s.fetcher = nil
	p.Secrets.Refs = env
	if _, err := s.secrets(t.Context(), p); err == nil || !strings.Contains(err.Error(), "can't fetch secrets") {
		t.Errorf("no fetcher: %v", err)
	}

	// A run without the step clears every account's variables.
	m.Write(envFile, "A=1\x00")
	m.Write(secretEnvFile(10001), "B=2\x00")
	s.clearSecretEnv()
	if m.Read(envFile) != "" || m.Read(secretEnvFile(10001)) != "" {
		t.Error("the variables are still there")
	}
	m.RemoveAll(directsession.SecretEnvDir)
	s.clearSecretEnv()
}

func TestBooterFetchesSecrets(t *testing.T) {
	t.Parallel()
	b := newBooter(t)
	b.m.Exec("/usr/bin/chown")
	v := newFakeVault(t)
	b.steps.fetcher = v.fetcher()
	envFile := secretEnvFile(10000)
	p := testPlan("r1", gen.Secrets)
	p.Secrets = &gen.AgentSecrets{Stores: v.stores(), Refs: []gen.AgentSecretRef{
		{Source: source("npm", "vault", "npm", "token", false), Env: new("NPM_TOKEN")}}}
	b.plan(t.Context(), p)
	if r := result(t, b.wire.waitFor(t, tunnel.MessageBootstrap, 1)[0]); !r.Ok {
		t.Fatalf("result = %+v", r)
	}
	for _, step := range b.wire.waitFor(t, tunnel.MessageStep, 2) {
		noSecrets(t, "a step report", step)
	}
	if b.m.Read(envFile) == "" {
		t.Fatal("the step set no variables")
	}
	// A later run without the step, as after the refs were removed,
	// clears them.
	b.plan(t.Context(), testPlan("r2"))
	if r := result(t, b.wire.waitFor(t, tunnel.MessageBootstrap, 2)[1]); !r.Ok {
		t.Fatalf("result = %+v", r)
	}
	if b.m.Read(envFile) != "" {
		t.Error("a run without secrets kept the variables")
	}
}

func TestHomeSeederFetchesSecrets(t *testing.T) {
	t.Parallel()
	v := newFakeVault(t)
	home := t.TempDir()
	s := &seedArchive{}
	stores := v.stores()
	s.Stores = &stores
	held := func(path string, src gen.AgentSecretSource) gen.AgentHomeSeedFile {
		return gen.AgentHomeSeedFile{Path: path, Mode: "0600", Secret: &src}
	}
	s.Files = append(s.Files, homeFile(".profile", "0644", "x"), held(".cert", source("cert", "vault", "cert", "token", false)),
		held(".mine", source("mine", "vault", "denied", "", true)), held(".npmrc", source("npm", "vault", "npm", "token", true)))
	h := testSeeder(t, s, home)
	h.secrets = v.fetcher()
	// The files that hold a secret are kept for masking what the
	// owner's commands print, beside the secrets step's: those written,
	// and never for a preview.
	o := &ownerSteps{stateDir: t.TempDir()}
	o.setSecretFiles(ada(false), map[string][]byte{".netrc": []byte("machine x password pw")})
	h.held = o.setSeedSecretFiles
	if _, err := h.apply(t.Context(), ada(false), true, nil); err != nil || len(o.secretFiles(ada(false))) != 1 {
		t.Fatalf("a preview kept %q, %v", o.secretFiles(ada(false)), err)
	}
	res, err := h.apply(t.Context(), ada(false), false, nil)
	if got := o.secretFiles(ada(false)); !slices.Equal(got, []string{"machine x password pw", secretValue}) {
		t.Errorf("the secret files kept = %d values", len(got))
	}
	if state, _ := os.ReadFile(filepath.Join(o.stateDir, secretFilesName)); !strings.Contains(string(state), `"seed_paths":["/home/ada/.cert","/home/ada/.npmrc"]`) ||
		!strings.Contains(string(state), `"paths":["/home/ada/.netrc"]`) || strings.Contains(string(state), secretValue) {
		t.Errorf("the state = %s", state)
	}
	// The secrets step's next run replaces its own, and leaves the
	// seed's.
	o.setSecretFiles(ada(false), nil)
	if got := o.secretFiles(ada(false)); !slices.Equal(got, []string{secretValue}) {
		t.Errorf("after a run without secret refs, kept %d values", len(got))
	}
	if err != nil || res.WrittenCount != 3 || res.SkippedCount != 1 || res.Skipped[0].Path != ".mine" ||
		res.Skipped[0].Reason != "the secret mine (store vault) couldn't be fetched: reading the secret: the store answered 403 Forbidden" {
		t.Fatalf("apply = %+v, %v", res, err)
	}
	noSecrets(t, "the seed's summary", seedSummary(res, false))
	for _, name := range []string{".cert", ".npmrc"} {
		if b, _ := os.ReadFile(filepath.Join(home, name)); string(b) != secretValue {
			t.Errorf("%s = %q", name, b)
		}
	}
	if _, err := os.Stat(filepath.Join(home, ".mine")); !os.IsNotExist(err) {
		t.Errorf(".mine was written: %v", err)
	}
	// One login to the store for the preview, and one for the apply.
	if v.logins != 2 {
		t.Errorf("%d logins for one store in two applies", v.logins)
	}
	// A template's file whose secret can't be fetched fails the seed,
	// so the step is tried again.
	s.Files = []gen.AgentHomeSeedFile{held(".deploy", source("deploy", "vault", "denied", "", false))}
	_, err = h.apply(t.Context(), ada(false), false, nil)
	if err == nil || err.Error() != "fetching the secret deploy (store vault) for .deploy: reading the secret: the store answered 403 Forbidden" {
		t.Errorf("a template's file that is refused: %v", err)
	}
	if _, ok := errors.AsType[*contentError](err); ok {
		t.Error("a secret that can't be fetched reads as content that can't be written")
	}
	noSecrets(t, "the seed's error", detail(err))
	stopped, cancel := context.WithCancel(t.Context())
	cancel()
	s.Files = []gen.AgentHomeSeedFile{held(".mine", source("mine", "vault", "npm", "", true))}
	if _, err := h.apply(stopped, ada(false), false, nil); !errors.Is(err, context.Canceled) {
		t.Errorf("a stopped seed: %v", err)
	}
	// A seed that names no stores fetches nothing.
	s.Stores = nil
	if res, err := h.apply(t.Context(), ada(false), false, nil); err != nil || res.SkippedCount != 1 {
		t.Errorf("a seed without stores = %+v, %v", res, err)
	}
}

// TestAgentIdentityToken: the agent asks the control server for a
// store's token with the identity its tunnel opened with.
func TestAgentIdentityToken(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	e.newToken(t)
	a := e.newAgent(t, t.TempDir())
	if _, err := a.identityToken(t.Context(), "vault"); err == nil || !strings.Contains(err.Error(), "no identity") {
		t.Errorf("a token without an identity: %v", err)
	}
	if a.boot.steps.fetcher == nil || a.boot.steps.fetcher.client.HTTP == nil || a.boot.steps.seeder.secrets == nil {
		t.Error("the agent has no secret fetcher")
	}
	run(t, a)
	e.tunnelSerial(t, "")
	// The hub has the tunnel before the agent's own goroutine has kept
	// the identity it opened with.
	eventually(t, "the tunnel's identity", func() bool { return a.seedID.Load() != nil })
	if got, err := a.identityToken(t.Context(), "vault"); err != nil || got != "token-for-vault" {
		t.Errorf("token = %q, %v", got, err)
	}
	if _, err := a.identityToken(t.Context(), "unknown"); err == nil {
		t.Error("a token for an unknown store")
	}
	s, err := a.storeSession(t.Context(), "stored")
	if err != nil || s.Kind != secrets.SessionVault || s.Token != "session-for-stored" || s.AccessKeyID != "" ||
		!s.ExpiresAt.Equal(time.Unix(1700000600, 0)) {
		t.Errorf("session = %+v, %v", s, err)
	}
	if _, err := a.storeSession(t.Context(), "unknown"); err == nil {
		t.Error("a session for an unknown store")
	}
}

// TestAgentStoreSessionWithoutIdentity: no session is asked for before
// the tunnel opened.
func TestAgentStoreSessionWithoutIdentity(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	e.newToken(t)
	a := e.newAgent(t, t.TempDir())
	if _, err := a.storeSession(t.Context(), "stored"); err == nil || !strings.Contains(err.Error(), "no identity") {
		t.Errorf("a session without an identity: %v", err)
	}
}

// TestSecretsStepStoredCredential: a store with a stored credential is
// read with the control server's session, without a login of the
// agent's own, and a session that can't be had or opened fails the
// template's refs.
func TestSecretsStepStoredCredential(t *testing.T) {
	t.Parallel()
	s, _, v, _ := secretSteps(t)
	var asked []string
	s.fetcher.session = func(_ context.Context, store string) (secrets.StoreSession, error) {
		asked = append(asked, store)
		switch store {
		case "stored":
			return secrets.StoreSession{Kind: secrets.SessionVault, Token: "vault-session"}, nil
		case "wrong-kind":
			return secrets.StoreSession{Kind: secrets.SessionAWS, AccessKeyID: "a", SecretAccessKey: "b"}, nil
		}
		return secrets.StoreSession{}, errors.New("the control server refused")
	}
	stores := []gen.AgentSecretStore{
		{Name: "stored", Type: secrets.TypeVault, Address: &v.srv.URL, Credential: new(true)},
		{Name: "wrong-kind", Type: secrets.TypeVault, Address: &v.srv.URL, Credential: new(true)},
		{Name: "refused", Type: secrets.TypeVault, Address: &v.srv.URL, Credential: new(true)},
	}
	p := testPlan("r1", gen.Secrets)
	p.Secrets = &gen.AgentSecrets{Stores: stores, Refs: []gen.AgentSecretRef{
		{Source: source("npm", "stored", "npm", "token", false), Env: new("NPM_TOKEN")}}}
	out, err := s.secrets(t.Context(), p)
	if err != nil || !strings.Contains(out, "fetched 1 secrets") {
		t.Fatalf("secrets = %q, %v", out, err)
	}
	v.mu.Lock()
	logins, tokens := v.logins, len(v.tokens)
	v.mu.Unlock()
	if logins != 0 || tokens != 0 || !slices.Equal(asked, []string{"stored"}) {
		t.Errorf("logins %d, tokens %d, sessions %v", logins, tokens, asked)
	}
	for _, store := range []string{"wrong-kind", "refused"} {
		p.Secrets.Refs = []gen.AgentSecretRef{{Source: source("npm", store, "npm", "token", false), Env: new("NPM_TOKEN")}}
		_, err := s.secrets(t.Context(), p)
		if err == nil {
			t.Errorf("%s: the step succeeded", store)
			continue
		}
		noSecrets(t, store, err.Error())
	}
	// A fetcher that can't get sessions fails the ref too.
	s.fetcher.session = nil
	p.Secrets.Refs = []gen.AgentSecretRef{{Source: source("npm", "stored", "npm", "token", false), Env: new("NPM_TOKEN")}}
	if _, err := s.secrets(t.Context(), p); err == nil || !strings.Contains(err.Error(), "can't get store sessions") {
		t.Errorf("no session func: %v", err)
	}
}

// TestSecretsStepFallsBack: the owner's ref wins a variable or a file
// the template sets too, and one that is skipped leaves the template's
// value in place.
func TestSecretsStepFallsBack(t *testing.T) {
	t.Parallel()
	s, m, v, home := secretSteps(t)
	envFile := secretEnvFile(10000)
	unavailable := source("mine-gone", "closed", "x", "", true)
	unavailable.Available = false
	p := testPlan("r1", gen.Secrets)
	p.Secrets = &gen.AgentSecrets{Stores: v.stores(), Refs: []gen.AgentSecretRef{
		// The template's refs, which the owner's below would replace.
		{Source: source("tpl-npm", "vault", "npm", "token", false), Env: new("NPM_TOKEN")},
		{Source: source("tpl-netrc", "vault", "netrc", "token", false), File: new(".netrc")},
		{Source: source("tpl-cert", "vault", "denied", "", false), Env: new("CERT")},
		// A store the owner may not use, a store that refuses, and one
		// that answers.
		{Source: unavailable, Env: new("NPM_TOKEN")},
		{Source: source("mine-netrc", "vault", "denied", "", true), File: new(".netrc")},
		{Source: source("mine-cert", "vault", "cert", "text", true), Env: new("CERT")},
	}}
	out, err := s.secrets(t.Context(), p)
	if err != nil {
		t.Fatal(err)
	}
	noSecrets(t, "the step's detail", out)
	for _, want := range []string{"fetched 3 secrets: 2 environment variables, 1 files written\nmine-cert (store vault), tpl-netrc (store vault), tpl-npm (store vault)",
		"skipped mine-gone (store closed): ", "skipped mine-netrc (store vault): reading the secret: the store answered 403 Forbidden"} {
		if !strings.Contains(out, want) {
			t.Errorf("the detail lacks %q:\n%s", want, out)
		}
	}
	// The template's value stays where the owner's was skipped, and the
	// owner's wins where it was fetched: the template's ref for CERT,
	// which the store refuses, doesn't fail the step while the owner's
	// value stands in for it.
	want := directsession.EncodeSecretEnv(map[string]string{"NPM_TOKEN": secretValue, "CERT": "machine x password " + secretValue})
	if got := m.Read(envFile); got != string(want) {
		t.Errorf("the variables file = %q", got)
	}
	if b, _ := os.ReadFile(filepath.Join(home, ".netrc")); string(b) != secretValue {
		t.Errorf(".netrc = %q", b)
	}

	// A plan without secrets removes what an earlier run left.
	p.Secrets = nil
	if out, err := s.secrets(t.Context(), p); err != nil || out != "the server has no secret refs" {
		t.Errorf("no refs = %q, %v", out, err)
	}
	if m.Read(envFile) != "" {
		t.Error("a run without refs kept the variables")
	}
}

// TestSecretsStepLimits: the variables are capped in all, and a store
// that doesn't answer one of the owner's refs is skipped rather than
// failing the step.
func TestSecretsStepLimits(t *testing.T) {
	t.Parallel()
	s, m, v, _ := secretSteps(t)
	envFile := secretEnvFile(10000)
	big := func(name, env string, user bool) gen.AgentSecretRef {
		return gen.AgentSecretRef{Source: source(name, "vault", "big", "v", user), Env: &env}
	}
	p := testPlan("r1", gen.Secrets)
	p.Secrets = &gen.AgentSecrets{Stores: v.stores()}
	// 16 template values of 60 KiB fit, with one of the owner's; the
	// owner's next is skipped, and the template's small value for its
	// variable is used instead.
	for i := range 16 {
		p.Secrets.Refs = append(p.Secrets.Refs, big(fmt.Sprint("tpl-", i), fmt.Sprint("BIG_", i), false))
	}
	p.Secrets.Refs = append(p.Secrets.Refs, gen.AgentSecretRef{Source: source("tpl-small", "vault", "npm", "token", false), Env: new("MINE_2")},
		big("mine-1", "MINE_1", true), big("mine-2", "MINE_2", true))
	out, err := s.secrets(t.Context(), p)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "fetched 18 secrets: 18 environment variables") ||
		!strings.Contains(out, "skipped mine-2 (store vault): the server's secret variables would take over 1024 KiB in all") {
		t.Errorf("detail = %s", out[:min(len(out), 600)])
	}
	got := m.Read(envFile)
	if len(got) > directsession.MaxSecretEnv || !strings.Contains(got, "MINE_2="+secretValue+"\x00") || !strings.Contains(got, "MINE_1=xxx") {
		t.Errorf("the variables file is %d bytes", len(got))
	}
	// A template's value past the limit fails the step.
	p.Secrets.Refs = p.Secrets.Refs[:16]
	p.Secrets.Refs = append(p.Secrets.Refs, big("tpl-16", "BIG_16", false), big("tpl-17", "BIG_17", false))
	if _, err := s.secrets(t.Context(), p); err == nil ||
		err.Error() != "the secret tpl-17 (store vault): the server's secret variables would take over 1024 KiB in all" {
		t.Errorf("template values past the limit: %v", err)
	}

	// The owner's refs never fail the step: with a template's value of
	// 60 KiB, 20 of the owner's and one more for the template's
	// variable, those that fit are used and the rest skipped.
	p.Secrets.Refs = []gen.AgentSecretRef{big("tpl-x", "X", false)}
	for i := range 20 {
		p.Secrets.Refs = append(p.Secrets.Refs, big(fmt.Sprint("mine-", i), fmt.Sprint("MINE_", i), true))
	}
	p.Secrets.Refs = append(p.Secrets.Refs, big("mine-x", "X", true))
	out, err = s.secrets(t.Context(), p)
	if err != nil {
		t.Fatalf("the owner's refs failed the step: %v", err)
	}
	got = m.Read(envFile)
	if !strings.Contains(out, "fetched 17 secrets: 17 environment variables") || strings.Contains(out, "tpl-x") ||
		!strings.Contains(out, "mine-x (store vault)") || strings.Count(out, "skipped mine-") != 4 ||
		len(got) > directsession.MaxSecretEnv || strings.Count(got, "\x00") != 17 || !strings.Contains(got, "\x00X=xxx") {
		t.Errorf("the owner's refs past the limit: %d bytes, %s", len(got), out[:min(len(out), 900)])
	}
	// With the owner's for the template's variable first, the 16 that
	// fit beside the template's value are used and the rest skipped,
	// the last of them for no more room than the template's leaves.
	last := len(p.Secrets.Refs) - 1
	p.Secrets.Refs[1], p.Secrets.Refs[last] = p.Secrets.Refs[last], p.Secrets.Refs[1]
	if out, err = s.secrets(t.Context(), p); err != nil || !strings.Contains(out, "fetched 17 secrets") {
		t.Errorf("the owner's ref for the template's variable first = %v, %s", err, out[:min(len(out), 300)])
	}
	// A template's ref that can't be fetched still fails the step when
	// the owner's value for its variable has no room.
	p.Secrets.Refs = nil
	for i := range 17 {
		p.Secrets.Refs = append(p.Secrets.Refs, big(fmt.Sprint("tpl-", i), fmt.Sprint("BIG_", i), false))
	}
	p.Secrets.Refs = append(p.Secrets.Refs, gen.AgentSecretRef{Source: source("tpl-cert", "vault", "denied", "", false), Env: new("CERT")},
		big("mine-cert", "CERT", true))
	if _, err := s.secrets(t.Context(), p); err == nil ||
		!strings.HasPrefix(err.Error(), "the secret tpl-cert (store vault): reading the secret: the store answered 403") {
		t.Errorf("a template's ref refused, with no room for the owner's: %v", err)
	}

	// A store that hangs on the owner's ref is skipped, with the
	// owner's later refs of it; the template's ref of it is still
	// fetched, with the step's own time.
	s.fetcher.userTimeout = 50 * time.Millisecond
	p.Secrets.Refs = []gen.AgentSecretRef{
		{Source: source("tpl-npm", "vault", "npm", "token", false), Env: new("NPM_TOKEN")},
		{Source: source("mine-slow", "vault", "hang", "", true), Env: new("SLOW")},
		{Source: source("mine-next", "vault", "npm", "token", true), Env: new("NEXT")},
	}
	out, err = s.secrets(t.Context(), p)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"fetched 1 secrets", "skipped mine-slow (store vault): the store didn't answer in time",
		"skipped mine-next (store vault): the store didn't answer in time"} {
		if !strings.Contains(out, want) {
			t.Errorf("the detail lacks %q:\n%s", want, out)
		}
	}
	// A login that ran out of the owner's time is tried again for the
	// template's ref.
	s.fetcher = v.fetcher()
	s.fetcher.userTimeout = time.Nanosecond
	p.Secrets.Refs = p.Secrets.Refs[:2]
	if out, err = s.secrets(t.Context(), p); err != nil || !strings.Contains(out, "fetched 1 secrets") || !strings.Contains(out, "skipped mine-slow") {
		t.Errorf("a login out of time = %q, %v", out, err)
	}
}

// TestFailedFilesDontKeepOldSecrets: a write of the secret files that
// fails, which the owner's processes can bring about each time, doesn't keep
// a variable or a file that was changed or taken away.
func TestFailedFilesDontKeepOldSecrets(t *testing.T) {
	t.Parallel()
	h := newSecretHome(t)
	h.refs(fileRef(".old"), gen.AgentSecretRef{Source: source("gone", "vault", "npm", "token", false), Env: new("GONE")})
	h.refresh()
	write := h.seeder.write
	vars := func() string { return strings.Join(h.owner.secretEnv(10000), " ") }
	fails := func(err error) {
		seeder := *h.seeder
		seeder.write = func(context.Context, gen.AgentAccount, string, bool, map[string]bool, io.Reader) (homeseed.Result, error) {
			return homeseed.Result{}, err
		}
		h.seeder = &seeder
	}
	fails(errors.New("no space"))
	h.refs(fileRef(".new"), gen.AgentSecretRef{Source: source("kept", "vault", "npm", "token", false), Env: new("KEPT")})
	late, cancel := context.WithDeadline(t.Context(), time.Now().Add(time.Hour))
	defer cancel()
	out, err := h.fetchSecrets(late, h.p, true)
	if err == nil || !strings.Contains(err.Error(), "the secret variables were set, but the files weren't all written: ") ||
		!strings.Contains(err.Error(), "no space") {
		t.Errorf("the refresh = %v", err)
	}
	h.has(out, "removed 1 secret files of refs no longer set")
	env := vars()
	if strings.Contains(env, "GONE") || !strings.Contains(env, "KEPT") {
		t.Errorf("the variables = %q", env)
	}
	// A writer that stays has the remover left out, and one that was ended
	// with the refresh ends it.
	fails(&staysError{also: []error{errUnsaid}})
	h.refs(fileRef(".new"))
	if _, err := h.fetchSecrets(t.Context(), h.p, true); !errors.Is(err, errStays) {
		t.Errorf("a writer that stays = %v", err)
	}
	if env := vars(); strings.Contains(env, "KEPT") {
		t.Errorf("the variables after a writer that stays = %q", env)
	}
	fails(errors.New("no space"))
	seeder := *h.seeder
	ctx, end := context.WithCancel(t.Context())
	seeder.write = func(context.Context, gen.AgentAccount, string, bool, map[string]bool, io.Reader) (homeseed.Result, error) {
		end()
		return homeseed.Result{}, context.Canceled
	}
	h.seeder = &seeder
	h.refs(fileRef(".new"), gen.AgentSecretRef{Source: source("late", "vault", "npm", "token", false), Env: new("LATE")})
	if _, err := h.fetchSecrets(ctx, h.p, true); !errors.Is(err, context.Canceled) {
		t.Errorf("a refresh that was ended = %v", err)
	}
	if env := vars(); strings.Contains(env, "LATE") {
		t.Errorf("the variables after a refresh that was ended = %q", env)
	}
	h.seeder.write = write
	h.refresh()
	if h.read(".new") != secretValue || !strings.Contains(vars(), "LATE") {
		t.Error("the next refresh didn't write the secrets")
	}
}

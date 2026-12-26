package secrets

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

var (
	testKeyOnce sync.Once
	testKey     *rsa.PrivateKey
)

// gcpTestKey is a service account key of a throwaway RSA key.
func gcpTestKey(t *testing.T) (string, *rsa.PrivateKey) {
	t.Helper()
	testKeyOnce.Do(func() {
		k, err := rsa.GenerateKey(rand.Reader, 1024)
		if err != nil {
			panic(err)
		}
		testKey = k
	})
	der, _ := x509.MarshalPKCS8PrivateKey(testKey)
	b, _ := json.Marshal(map[string]string{"type": "service_account", "client_email": "reader@proj.iam.gserviceaccount.com",
		"private_key_id": "kid1", "private_key": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))})
	return string(b), testKey
}

func TestCheckCredential(t *testing.T) {
	t.Parallel()
	key, rk := gcpTestKey(t)
	var k map[string]string
	_ = json.Unmarshal([]byte(key), &k)
	k["private_key"] = string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rk)}))
	pkcs1b, _ := json.Marshal(k)
	pkcs1 := string(pkcs1b)
	k["private_key"] = "nope"
	noPEM, _ := json.Marshal(k)
	k["private_key"] = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("junk")}))
	badDER, _ := json.Marshal(k)
	k["type"] = "user"
	wrongType, _ := json.Marshal(k)
	cases := []struct {
		typ   string
		c     Credential
		field string
	}{
		{TypeVault, Credential{RoleID: "r", SecretID: "s"}, ""},
		{TypeVault, Credential{RoleID: "r"}, "credential.secret_id"},
		{TypeVault, Credential{RoleID: "r", SecretID: "s", ClientSecret: "x"}, "credential.client_secret"},
		{TypeVault, Credential{RoleID: "r\n", SecretID: "s"}, "credential.role_id"},
		{TypeAWS, Credential{AccessKeyID: "AKIAIOSFODNN7EXAMPLE", SecretAccessKey: "s"}, ""},
		{TypeAWS, Credential{AccessKeyID: "short", SecretAccessKey: "s"}, "credential.access_key_id"},
		{TypeAWS, Credential{AccessKeyID: "AKIAIOSFODNN7EXAMPLE", SecretAccessKey: "s\x00"}, "credential.secret_access_key"},
		{TypeGCP, Credential{Key: key}, ""},
		{TypeGCP, Credential{Key: pkcs1}, ""},
		{TypeGCP, Credential{Key: "{"}, "credential.key"},
		{TypeGCP, Credential{Key: string(wrongType)}, "credential.key"},
		{TypeGCP, Credential{Key: string(noPEM)}, "credential.key"},
		{TypeGCP, Credential{Key: string(badDER)}, "credential.key"},
		{TypeAzure, Credential{ClientSecret: "s"}, ""},
		{TypeAzure, Credential{ClientSecret: strings.Repeat("s", 513)}, "credential.client_secret"},
		{"nope", Credential{}, "type"},
	}
	for _, c := range cases {
		p := CheckCredential(c.typ, c.c)
		switch {
		case c.field == "" && len(p) > 0:
			t.Errorf("%s %+v: %v", c.typ, c.c.Fields(), p)
		case c.field != "" && (len(p) == 0 || p[0].Field != c.field):
			t.Errorf("%s %+v: got %v, want %s", c.typ, c.c.Fields(), p, c.field)
		}
	}
	if got := (Credential{RoleID: "a", SecretID: "b"}).Fields(); !reflect.DeepEqual(got, []string{"role_id", "secret_id"}) {
		t.Errorf("Fields = %v", got)
	}
	if SessionKind(TypeGCP) != SessionBearer || SessionKind(TypeVault) != SessionVault || SessionKind(TypeAWS) != SessionAWS {
		t.Error("SessionKind")
	}
}

func TestCheckStoreStoredCredential(t *testing.T) {
	t.Parallel()
	cases := []struct {
		st    Store
		field string
	}{
		{Store{Name: "v", Type: TypeVault, Address: "https://v", StoredCredential: true}, ""},
		{Store{Name: "v", Type: TypeVault, Address: "https://v", Role: "r", StoredCredential: true}, ""},
		{Store{Name: "v", Type: TypeVault, Address: "https://v", Role: "a/b", StoredCredential: true}, "role"},
		{Store{Name: "v", Type: TypeVault, Address: "https://v", StoredCredential: true, UserRefs: true}, "user_refs"},
		{Store{Name: "a", Type: TypeAWS, Region: "us-east-1", StoredCredential: true}, ""},
		{Store{Name: "a", Type: TypeAWS, Region: "us-east-1", StoredCredential: true, UserRefs: true}, "user_refs"},
		{Store{Name: "a", Type: TypeAWS, Region: "us-east-1", Role: "arn:aws:iam::123456789012:role/r", StoredCredential: true, UserRefs: true}, ""},
		{Store{Name: "g", Type: TypeGCP, StoredCredential: true}, ""},
		{Store{Name: "g", Type: TypeGCP, StoredCredential: true, UserRefs: true}, "user_refs"},
		{Store{Name: "g", Type: TypeGCP, Audience: "x", StoredCredential: true}, "audience"},
		{Store{Name: "v", Type: TypeVault, Address: "https://v", Audience: "a\n", StoredCredential: true}, "audience"},
		{Store{Name: "z", Type: TypeAzure, Address: "https://k", Role: "c", Tenant: "t", StoredCredential: true}, ""},
		{Store{Name: "v", Type: TypeVault, Address: "http://v", StoredCredential: true}, "address"},
		{Store{Name: "v", Type: TypeVault, Address: "http://v", Audience: "a", Role: "r"}, ""},
	}
	for _, c := range cases {
		p := CheckStore(c.st)
		switch {
		case c.field == "" && len(p) > 0:
			t.Errorf("%+v: %v", c.st, p)
		case c.field != "" && (len(p) == 0 || p[0].Field != c.field):
			t.Errorf("%+v: got %v, want %s", c.st, p, c.field)
		}
	}
	if p := CheckStore(Store{Name: "v", Type: TypeVault, Address: "http://v", StoredCredential: true}); len(p) == 0 ||
		!strings.Contains(p[0].Msg, "sends the stored credential") {
		t.Errorf("an http address with a credential: %v", p)
	}
}

// credCloud fakes the stores' login endpoints for stored credentials.
type credCloud struct {
	srv   *httptest.Server
	mu    sync.Mutex
	forms map[string]url.Values
	heads map[string]http.Header
	// answer replaces a path's answer, and status its status.
	answer map[string]string
	status map[string]int
}

func newCredCloud(t *testing.T) (*credCloud, *Fetcher) {
	t.Helper()
	c := &credCloud{forms: map[string]url.Values{}, heads: map[string]http.Header{}, answer: map[string]string{}, status: map[string]int{}}
	c.srv = httptest.NewServer(http.HandlerFunc(c.serve))
	t.Cleanup(c.srv.Close)
	u := c.srv.URL
	return c, &Fetcher{HTTP: storeClient(c.srv), Now: func() time.Time { return time.Unix(1700000000, 0).UTC() },
		AWSSTS: u + "/sts/%s/", AWSSecrets: u + "/secretsmanager/%s/", GCPIAM: u + "/giam", GCPSecrets: u + "/gsm",
		GCPOAuth: u + "/goauth", AzureLogin: u + "/login"}
}

func (c *credCloud) serve(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	c.mu.Lock()
	if strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
		c.forms[r.URL.Path], _ = url.ParseQuery(string(body))
	} else {
		c.forms[r.URL.Path] = url.Values{"json": {string(body)}}
	}
	c.heads[r.URL.Path] = r.Header.Clone()
	status, answer, ok := c.status[r.URL.Path], c.answer[r.URL.Path], true
	if answer == "" {
		ok = false
	}
	c.mu.Unlock()
	if status != 0 {
		w.WriteHeader(status)
		_, _ = io.WriteString(w, echoed)
		return
	}
	if ok {
		_, _ = io.WriteString(w, answer)
		return
	}
	switch {
	case strings.HasSuffix(r.URL.Path, "/login") && strings.HasPrefix(r.URL.Path, "/vault/"):
		_, _ = io.WriteString(w, `{"auth":{"client_token":"vault-token","lease_duration":600}}`)
	case strings.HasPrefix(r.URL.Path, "/vault/v1/secret"):
		_, _ = io.WriteString(w, `{"data":{"v":"s3cret-value"}}`)
	case strings.HasPrefix(r.URL.Path, "/sts/"):
		res := "GetSessionTokenResult"
		if strings.Contains(string(body), "AssumeRole") {
			res = "AssumeRoleResult"
		}
		_, _ = io.WriteString(w, "<R><"+res+"><Credentials><AccessKeyId>ASIATEMP</AccessKeyId><SecretAccessKey>tmp-secret</SecretAccessKey>"+
			"<SessionToken>tmp-session</SessionToken><Expiration>2023-11-14T22:28:20Z</Expiration></Credentials></"+res+"></R>")
	case r.URL.Path == "/goauth/token":
		_, _ = io.WriteString(w, `{"access_token":"gcp-access","expires_in":7200}`)
	case strings.HasPrefix(r.URL.Path, "/giam/"):
		_, _ = io.WriteString(w, `{"accessToken":"sa-access","expireTime":"2023-11-14T23:13:20Z"}`)
	case strings.HasPrefix(r.URL.Path, "/login/"):
		_, _ = io.WriteString(w, `{"access_token":"azure-access","expires_in":0}`)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (c *credCloud) form(path string) url.Values {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.forms[path]
}

func (c *credCloud) header(path string) http.Header {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.heads[path]
}

func (c *credCloud) set(path, answer string, status int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.answer[path], c.status[path] = answer, status
}

var t0 = time.Unix(1700000000, 0).UTC()

func TestLoginWithCredentialVault(t *testing.T) {
	t.Parallel()
	c, f := newCredCloud(t)
	ctx := context.Background()
	st := Store{Name: "v", Type: TypeVault, Address: c.srv.URL + "/vault", Namespace: "team", StoredCredential: true}
	cred := Credential{RoleID: "role", SecretID: "sec"}
	s, err := f.LoginWithCredential(ctx, st, cred, SessionTags{})
	if err != nil {
		t.Fatal(err)
	}
	if s.Kind != SessionVault || s.Token != "vault-token" || !s.ExpiresAt.Equal(t0.Add(10*time.Minute)) {
		t.Errorf("session = %+v", s)
	}
	if got := c.form("/vault/v1/auth/approle/login").Get("json"); got != `{"role_id":"role","secret_id":"sec"}` {
		t.Errorf("login body = %s", got)
	}
	if c.header("/vault/v1/auth/approle/login").Get("X-Vault-Namespace") != "team" {
		t.Error("no namespace")
	}
	st.Mount = "ar"
	if _, err := f.LoginWithCredential(ctx, st, cred, SessionTags{}); err != nil || c.form("/vault/v1/auth/ar/login") == nil {
		t.Errorf("custom mount: %v", err)
	}
	for _, a := range []string{`{"auth":{"client_token":"t","lease_duration":0}}`, `{"auth":{"client_token":"t","lease_duration":3601}}`} {
		c.set("/vault/v1/auth/ar/login", a, 0)
		if _, err := f.LoginWithCredential(ctx, st, cred, SessionTags{}); err == nil || !strings.Contains(err.Error(), "token_ttl") {
			t.Errorf("%s: %v", a, err)
		}
	}
	// A renewable token is handed out only when its explicit max TTL
	// stops it within the hour and it has no period.
	c.set("/vault/v1/auth/ar/login", `{"auth":{"client_token":"renewable","lease_duration":600,"renewable":true}}`, 0)
	for lookup, ok := range map[string]bool{
		`{"data":{"explicit_max_ttl":3600,"period":0}}`:  true,
		`{"data":{"explicit_max_ttl":0,"period":0}}`:     false,
		`{"data":{"explicit_max_ttl":3601,"period":0}}`:  false,
		`{"data":{"explicit_max_ttl":600,"period":600}}`: false,
	} {
		c.set("/vault/v1/auth/token/lookup-self", lookup, 0)
		_, err := f.LoginWithCredential(ctx, st, cred, SessionTags{})
		if ok != (err == nil) || (err != nil && !strings.Contains(err.Error(), "token_type to batch or its token_explicit_max_ttl")) {
			t.Errorf("lookup %s: %v", lookup, err)
		}
	}
	if c.header("/vault/v1/auth/token/lookup-self").Get("X-Vault-Token") != "renewable" {
		t.Error("the lookup isn't the token's own")
	}
	c.set("/vault/v1/auth/token/lookup-self", "", http.StatusForbidden)
	if _, err := f.LoginWithCredential(ctx, st, cred, SessionTags{}); err == nil || !strings.Contains(err.Error(), "looking up") {
		t.Errorf("a refused lookup: %v", err)
	}
	c.set("/vault/v1/auth/ar/login", `{"auth":{}}`, 0)
	if _, err := f.LoginWithCredential(ctx, st, cred, SessionTags{}); err == nil || !strings.Contains(err.Error(), "no token") {
		t.Errorf("no token: %v", err)
	}
	c.set("/vault/v1/auth/ar/login", "", http.StatusForbidden)
	_, err = f.LoginWithCredential(ctx, st, cred, SessionTags{})
	if err == nil || strings.Contains(err.Error(), "denied") || !strings.Contains(err.Error(), "403") {
		t.Errorf("refused: %v", err)
	}
	if _, err := f.LoginWithCredential(ctx, st, Credential{RoleID: "r"}, SessionTags{}); err == nil {
		t.Error("an incomplete credential logged in")
	}
	st.Address = "http://bad host"
	if _, err := f.LoginWithCredential(ctx, st, cred, SessionTags{}); err == nil {
		t.Error("a bad address logged in")
	}
}

func TestLoginWithCredentialAWS(t *testing.T) {
	t.Parallel()
	c, f := newCredCloud(t)
	ctx := context.Background()
	cred := Credential{AccessKeyID: "AKIAIOSFODNN7EXAMPLE", SecretAccessKey: "long-secret"}
	st := Store{Name: "a", Type: TypeAWS, Region: "us-east-1", Role: "arn:aws:iam::123456789012:role/r", StoredCredential: true}
	s, err := f.LoginWithCredential(ctx, st, cred, SessionTags{User: "ann", Template: "web", Server: "vm1"})
	if err != nil {
		t.Fatal(err)
	}
	if s.Kind != SessionAWS || s.AccessKeyID != "ASIATEMP" || s.SecretAccessKey != "tmp-secret" || s.SessionToken != "tmp-session" ||
		!s.ExpiresAt.Equal(t0.Add(15*time.Minute)) {
		t.Errorf("session = %+v", s)
	}
	form := c.form("/sts/us-east-1/")
	want := map[string]string{"Action": "AssumeRole", "RoleArn": st.Role, "DurationSeconds": "900", "Tags.member.1.Key": "user",
		"Tags.member.1.Value": "ann", "Tags.member.2.Key": "template", "Tags.member.2.Value": "web",
		"TransitiveTagKeys.member.1": "user", "TransitiveTagKeys.member.2": "template", "RoleSessionName": "tidepool-vm1"}
	for k, v := range want {
		if form.Get(k) != v {
			t.Errorf("%s = %q, want %q", k, form.Get(k), v)
		}
	}
	if auth := c.header("/sts/us-east-1/").Get("Authorization"); !strings.Contains(auth, "AKIAIOSFODNN7EXAMPLE/20231114/us-east-1/sts/aws4_request") {
		t.Errorf("authorization = %s", auth)
	}
	// Without a role, and without a template tag.
	st.Role = ""
	if _, err := f.LoginWithCredential(ctx, st, cred, SessionTags{User: "ann"}); err != nil {
		t.Fatal(err)
	}
	if form := c.form("/sts/us-east-1/"); form.Get("Action") != "GetSessionToken" || form.Get("RoleArn") != "" {
		t.Errorf("form = %v", form)
	}
	st.Role = "arn:aws:iam::123456789012:role/r"
	if _, err := f.LoginWithCredential(ctx, st, cred, SessionTags{User: "ann"}); err != nil {
		t.Fatal(err)
	}
	if form := c.form("/sts/us-east-1/"); form.Get("Tags.member.2.Key") != "" || form.Get("Tags.member.1.Value") != "ann" {
		t.Errorf("form = %v", form)
	}
	c.set("/sts/us-east-1/", "<R><AssumeRoleResult></AssumeRoleResult></R>", 0)
	if _, err := f.LoginWithCredential(ctx, st, cred, SessionTags{}); err == nil || !strings.Contains(err.Error(), "no credentials") {
		t.Errorf("no credentials: %v", err)
	}
	c.set("/sts/us-east-1/", "", http.StatusForbidden)
	if _, err := f.LoginWithCredential(ctx, st, cred, SessionTags{}); err == nil || strings.Contains(err.Error(), "denied") {
		t.Errorf("refused: %v", err)
	}
	f.AWSSTS = "http://bad host/%s"
	if _, err := f.LoginWithCredential(ctx, st, cred, SessionTags{}); err == nil {
		t.Error("a bad endpoint logged in")
	}
}

func TestLoginWithCredentialGCP(t *testing.T) {
	t.Parallel()
	c, f := newCredCloud(t)
	ctx := context.Background()
	key, rk := gcpTestKey(t)
	st := Store{Name: "g", Type: TypeGCP, StoredCredential: true}
	s, err := f.LoginWithCredential(ctx, st, Credential{Key: key}, SessionTags{})
	if err != nil {
		t.Fatal(err)
	}
	if s.Kind != SessionBearer || s.Token != "gcp-access" || !s.ExpiresAt.Equal(t0.Add(time.Hour)) {
		t.Errorf("session = %+v", s)
	}
	form := c.form("/goauth/token")
	if form.Get("grant_type") != "urn:ietf:params:oauth:grant-type:jwt-bearer" {
		t.Errorf("form = %v", form)
	}
	parts := strings.Split(form.Get("assertion"), ".")
	if len(parts) != 3 {
		t.Fatalf("assertion = %s", form.Get("assertion"))
	}
	sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(&rk.PublicKey, crypto.SHA256, sum[:], sig); err != nil {
		t.Errorf("signature: %v", err)
	}
	var claims map[string]any
	raw, _ := base64.RawURLEncoding.DecodeString(parts[1])
	_ = json.Unmarshal(raw, &claims)
	if claims["iss"] != "reader@proj.iam.gserviceaccount.com" || claims["aud"] != c.srv.URL+"/goauth/token" ||
		claims["exp"].(float64)-claims["iat"].(float64) != 3600 || claims["iat"].(float64) != float64(t0.Unix()-10) {
		t.Errorf("claims = %v", claims)
	}
	// Acting as the store's service account.
	st.Role = "other@proj.iam.gserviceaccount.com"
	if s, err = f.LoginWithCredential(ctx, st, Credential{Key: key}, SessionTags{}); err != nil {
		t.Fatal(err)
	}
	if s.Token != "sa-access" || !s.ExpiresAt.Equal(t0.Add(time.Hour)) {
		t.Errorf("session = %+v", s)
	}
	iam := "/giam/v1/projects/-/serviceAccounts/other@proj.iam.gserviceaccount.com:generateAccessToken"
	if got := c.form(iam).Get("json"); !strings.Contains(got, `"lifetime":"3600s"`) {
		t.Errorf("iam body = %s", got)
	}
	c.set(iam, `{}`, 0)
	if _, err := f.LoginWithCredential(ctx, st, Credential{Key: key}, SessionTags{}); err == nil || !strings.Contains(err.Error(), "no token") {
		t.Errorf("no sa token: %v", err)
	}
	c.set(iam, "", http.StatusForbidden)
	if _, err := f.LoginWithCredential(ctx, st, Credential{Key: key}, SessionTags{}); err == nil {
		t.Error("a refused act-as logged in")
	}
	c.set("/goauth/token", `{"expires_in":10}`, 0)
	if _, err := f.LoginWithCredential(ctx, st, Credential{Key: key}, SessionTags{}); err == nil || !strings.Contains(err.Error(), "no token") {
		t.Errorf("no token: %v", err)
	}
	c.set("/goauth/token", "", http.StatusUnauthorized)
	if _, err := f.LoginWithCredential(ctx, st, Credential{Key: key}, SessionTags{}); err == nil || strings.Contains(err.Error(), "denied") {
		t.Errorf("refused: %v", err)
	}
	f.GCPOAuth = "http://bad host"
	if _, err := f.LoginWithCredential(ctx, st, Credential{Key: key}, SessionTags{}); err == nil {
		t.Error("a bad endpoint logged in")
	}
}

func TestLoginWithCredentialAzure(t *testing.T) {
	t.Parallel()
	c, f := newCredCloud(t)
	ctx := context.Background()
	st := Store{Name: "z", Type: TypeAzure, Address: c.srv.URL + "/kv", Role: "client", Tenant: "tenant", StoredCredential: true}
	s, err := f.LoginWithCredential(ctx, st, Credential{ClientSecret: "cs"}, SessionTags{})
	if err != nil {
		t.Fatal(err)
	}
	if s.Kind != SessionBearer || s.Token != "azure-access" || !s.ExpiresAt.Equal(t0.Add(time.Hour)) {
		t.Errorf("session = %+v", s)
	}
	if form := c.form("/login/tenant/oauth2/v2.0/token"); form.Get("client_secret") != "cs" || form.Get("client_id") != "client" {
		t.Errorf("form = %v", form)
	}
	c.set("/login/tenant/oauth2/v2.0/token", `{"access_token":"a","expires_in":600}`, 0)
	if s, _ = f.LoginWithCredential(ctx, st, Credential{ClientSecret: "cs"}, SessionTags{}); !s.ExpiresAt.Equal(t0.Add(10 * time.Minute)) {
		t.Errorf("expiry = %v", s.ExpiresAt)
	}
	c.set("/login/tenant/oauth2/v2.0/token", `{}`, 0)
	if _, err := f.LoginWithCredential(ctx, st, Credential{ClientSecret: "cs"}, SessionTags{}); err == nil {
		t.Error("no token")
	}
	c.set("/login/tenant/oauth2/v2.0/token", "", http.StatusUnauthorized)
	if _, err := f.LoginWithCredential(ctx, st, Credential{ClientSecret: "cs"}, SessionTags{}); err == nil || strings.Contains(err.Error(), "denied") {
		t.Errorf("refused: %v", err)
	}
	f.AzureLogin = "http://bad host"
	if _, err := f.LoginWithCredential(ctx, st, Credential{ClientSecret: "cs"}, SessionTags{}); err == nil {
		t.Error("a bad endpoint logged in")
	}
}

func TestOpen(t *testing.T) {
	t.Parallel()
	c, f := newCredCloud(t)
	ctx := context.Background()
	vault := Store{Name: "v", Type: TypeVault, Address: c.srv.URL + "/vault", StoredCredential: true}
	sess, err := f.Open(vault, StoreSession{Kind: SessionVault, Token: "vault-token"})
	if err != nil {
		t.Fatal(err)
	}
	if v, err := sess.Get(ctx, "secret/x"); err != nil || string(v) != `{"v":"s3cret-value"}` {
		t.Errorf("Get = %s, %v", v, err)
	}
	if c.header("/vault/v1/secret/x").Get("X-Vault-Token") != "vault-token" {
		t.Error("the session's token wasn't sent")
	}
	ok := []struct {
		st Store
		s  StoreSession
	}{
		{Store{Type: TypeAWS, Region: "us-east-1"}, StoreSession{Kind: SessionAWS, AccessKeyID: "a", SecretAccessKey: "s"}},
		{Store{Type: TypeGCP}, StoreSession{Kind: SessionBearer, Token: "t"}},
		{Store{Type: TypeAzure, Address: "https://k"}, StoreSession{Kind: SessionBearer, Token: "t"}},
	}
	for _, o := range ok {
		if _, err := f.Open(o.st, o.s); err != nil {
			t.Errorf("%s: %v", o.st.Type, err)
		}
	}
	bad := []struct {
		st Store
		s  StoreSession
	}{
		{vault, StoreSession{Kind: SessionBearer, Token: "t"}},
		{vault, StoreSession{Kind: SessionVault}},
		{Store{Type: TypeAWS}, StoreSession{Kind: SessionAWS, AccessKeyID: "a"}},
		{Store{Type: TypeGCP}, StoreSession{Kind: SessionBearer}},
		{Store{Type: "nope"}, StoreSession{Kind: SessionBearer, Token: "t"}},
	}
	for _, b := range bad {
		if _, err := f.Open(b.st, b.s); err == nil {
			t.Errorf("%s %+v opened", b.st.Type, b.s)
		}
	}
	if (&Fetcher{}).now().IsZero() {
		t.Error("now")
	}
}

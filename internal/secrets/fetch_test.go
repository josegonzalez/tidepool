package secrets

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const idToken = "header.claims.signature"

// cloud is a fake of the four backends on one server: Vault under
// /vault, and the others' endpoints under their own prefixes. It
// records what it was asked.
type cloud struct {
	srv  *httptest.Server
	seen []string
	// fail makes the path answer the status, with a body that repeats
	// every credential and value the request could carry.
	fail map[string]int
	// answer replaces a path's answer.
	answer map[string]string
}

// echoed is what a failing fake store writes back: the worst a real
// store could, which no error may repeat.
const echoed = "denied: token header.claims.signature vault-token aws-secret gcp-access azure-access value s3cret-value"

// storeClient is NewHTTPClient's client on connections of srv's own: any
// test's httptest.Server closes the idle ones of http.DefaultTransport as
// it closes, which can fail a request being answered (#248).
func storeClient(srv *httptest.Server) *http.Client {
	c := NewHTTPClient(5 * time.Second)
	c.Transport = srv.Client().Transport
	return c
}

func newCloud(t *testing.T) (*cloud, *Fetcher) {
	t.Helper()
	c := &cloud{fail: map[string]int{}, answer: map[string]string{}}
	c.srv = httptest.NewServer(http.HandlerFunc(c.serve))
	t.Cleanup(c.srv.Close)
	u := c.srv.URL
	return c, &Fetcher{HTTP: storeClient(c.srv), Now: func() time.Time { return time.Unix(1700000000, 0) },
		AWSSTS: u + "/sts/%s/", AWSSecrets: u + "/secretsmanager/%s/", GCPSTS: u + "/gsts", GCPIAM: u + "/giam", GCPSecrets: u + "/gsm",
		AzureLogin: u + "/login"}
}

func (c *cloud) serve(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	path := r.URL.Path
	c.seen = append(c.seen, r.Method+" "+r.URL.RequestURI())
	if status := c.fail[path]; status != 0 {
		w.WriteHeader(status)
		_, _ = io.WriteString(w, echoed)
		return
	}
	if a, ok := c.answer[path]; ok {
		_, _ = io.WriteString(w, a)
		return
	}
	write := func(v any) { _ = json.NewEncoder(w).Encode(v) }
	bearer := func(token string) bool {
		if r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(http.StatusUnauthorized)
			return false
		}
		return true
	}
	switch {
	case path == "/vault/v1/auth/jwt/login" || path == "/vault/v1/auth/oidc/login":
		var in map[string]string
		_ = json.Unmarshal(body, &in)
		if in["jwt"] != idToken || in["role"] != "tidepool" || r.Header.Get("X-Vault-Request") != "true" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		write(map[string]any{"auth": map[string]any{"client_token": "vault-token"}})
	case strings.HasPrefix(path, "/vault/v1/"):
		if r.Header.Get("X-Vault-Token") != "vault-token" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		switch strings.TrimPrefix(path, "/vault/v1/") {
		case "secret/data/npm":
			write(map[string]any{"data": map[string]any{"data": map[string]any{"token": "s3cret-value", "port": 8080},
				"metadata": map[string]any{"version": 3}}})
		case "kv1/npm":
			write(map[string]any{"data": map[string]any{"token": "v1-value"}})
		case "ns":
			write(map[string]any{"data": map[string]any{"namespace": r.Header.Get("X-Vault-Namespace")}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	case path == "/sts/us-east-1/":
		form := string(body)
		if !strings.Contains(form, "WebIdentityToken="+idToken) || !strings.Contains(form, "Action=AssumeRoleWithWebIdentity") ||
			!strings.Contains(form, "RoleArn=arn%3Aaws%3Aiam%3A%3A123456789012%3Arole%2Ftidepool") {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_, _ = io.WriteString(w, `<AssumeRoleWithWebIdentityResponse><AssumeRoleWithWebIdentityResult><Credentials>`+
			`<AccessKeyId>AKID</AccessKeyId><SecretAccessKey>aws-secret</SecretAccessKey><SessionToken>aws-session</SessionToken>`+
			`</Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>`)
	case path == "/secretsmanager/us-east-1/":
		auth := r.Header.Get("Authorization")
		if !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 Credential=AKID/20231114/us-east-1/secretsmanager/aws4_request, "+
			"SignedHeaders=content-type;host;x-amz-date;x-amz-security-token;x-amz-target, Signature=") ||
			r.Header.Get("X-Amz-Security-Token") != "aws-session" || r.Header.Get("X-Amz-Target") != "secretsmanager.GetSecretValue" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		var in map[string]string
		_ = json.Unmarshal(body, &in)
		if in["SecretId"] == "binary" {
			write(map[string]any{"SecretBinary": base64.StdEncoding.EncodeToString([]byte("bin-value"))})
			return
		}
		write(map[string]any{"SecretString": `{"token":"s3cret-value"}`})
	case path == "/gsts/v1/token":
		var in map[string]string
		_ = json.Unmarshal(body, &in)
		if in["subjectToken"] != idToken || in["audience"] != gcpStore.Audience {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		write(map[string]any{"access_token": "gcp-federated"})
	case path == "/giam/v1/projects/-/serviceAccounts/reader@proj.iam.gserviceaccount.com:generateAccessToken":
		if bearer("gcp-federated") {
			write(map[string]any{"accessToken": "gcp-access"})
		}
	case strings.HasPrefix(path, "/gsm/v1/"):
		if r.Header.Get("Authorization") != "Bearer gcp-federated" && r.Header.Get("Authorization") != "Bearer gcp-access" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		write(map[string]any{"payload": map[string]any{"data": base64.StdEncoding.EncodeToString([]byte("s3cret-value"))}})
	case path == "/login/contoso.onmicrosoft.com/oauth2/v2.0/token":
		form := string(body)
		if !strings.Contains(form, "client_assertion="+idToken) || !strings.Contains(form, "client_id="+azureStore.Role) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		write(map[string]any{"access_token": "azure-access"})
	case strings.HasPrefix(path, "/kv/secrets/"):
		if bearer("azure-access") {
			write(map[string]any{"value": "s3cret-value"})
		}
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

// stores are the four stores, pointed at the fake.
func (c *cloud) stores() (vault, aws, gcp, azure Store) {
	vault, aws, gcp, azure = vaultStore, awsStore, gcpStore, azureStore
	vault.Address, azure.Address = c.srv.URL+"/vault/", c.srv.URL+"/kv"
	return
}

func get(t *testing.T, f *Fetcher, st Store, path, key string) (string, error) {
	t.Helper()
	sess, err := f.Login(context.Background(), st, idToken)
	if err != nil {
		return "", err
	}
	value, err := sess.Get(context.Background(), path)
	if err != nil {
		return "", err
	}
	value, err = Pick(value, key)
	return string(value), err
}

func TestFetch(t *testing.T) {
	t.Parallel()
	c, f := newCloud(t)
	vault, aws, gcp, azure := c.stores()
	oidcVault := vault
	oidcVault.Mount, oidcVault.Namespace = "oidc", "team/dev"
	account := gcp
	account.Role = "reader@proj.iam.gserviceaccount.com"
	cases := []struct {
		name      string
		store     Store
		path, key string
		want      string
		asked     string
	}{
		{"vault kv2 field", vault, "secret/data/npm", "token", "s3cret-value", "GET /vault/v1/secret/data/npm"},
		{"vault kv2 number", vault, "/secret/data/npm/", "port", "8080", ""},
		{"vault kv2 whole", vault, "secret/data/npm", "", `{"port":8080,"token":"s3cret-value"}`, ""},
		{"vault kv1", vault, "kv1/npm", "token", "v1-value", ""},
		{"vault mount and namespace", oidcVault, "ns", "namespace", "team/dev", "POST /vault/v1/auth/oidc/login"},
		{"aws string", aws, "prod/npm", "token", "s3cret-value", "POST /secretsmanager/us-east-1/"},
		{"aws binary", aws, "binary", "", "bin-value", ""},
		{"gcp latest", gcp, "projects/p/secrets/npm", "", "s3cret-value", "GET /gsm/v1/projects/p/secrets/npm/versions/latest:access"},
		{"gcp version as a service account", account, "projects/p/secrets/npm/versions/2", "", "s3cret-value",
			"GET /gsm/v1/projects/p/secrets/npm/versions/2:access"},
		{"azure", azure, "npm token", "", "s3cret-value", "GET /kv/secrets/npm%20token?api-version=7.4"},
	}
	for _, tc := range cases {
		c.seen = nil
		got, err := get(t, f, tc.store, tc.path, tc.key)
		if err != nil || got != tc.want {
			t.Errorf("%s: %q, %v, want %q", tc.name, got, err, tc.want)
		}
		if tc.asked != "" && !strings.Contains(strings.Join(c.seen, "\n"), tc.asked) {
			t.Errorf("%s: asked %q, want %q among them", tc.name, c.seen, tc.asked)
		}
	}
	if _, err := f.Login(context.Background(), Store{Type: "keychain"}, idToken); err == nil || !strings.Contains(err.Error(), "upgrade") {
		t.Errorf("an unknown type: %v", err)
	}
}

// A store that refuses, and repeats the token and a value in its
// answer, gives an error that names what was asked and the status, and
// nothing of the answer.
func TestFetchErrorsHoldNoSecrets(t *testing.T) {
	t.Parallel()
	c, f := newCloud(t)
	vault, aws, gcp, azure := c.stores()
	account := gcp
	account.Role = "reader@proj.iam.gserviceaccount.com"
	cases := []struct {
		fail  string
		store Store
		path  string
		want  string
	}{
		{"/vault/v1/auth/jwt/login", vault, "secret/data/npm", "logging in to Vault: the store answered 403 Forbidden"},
		{"/vault/v1/secret/data/npm", vault, "secret/data/npm", "reading the secret: the store answered 403 Forbidden"},
		{"/sts/us-east-1/", aws, "prod/npm", "assuming the AWS role: the store answered 403 Forbidden"},
		{"/secretsmanager/us-east-1/", aws, "prod/npm", "reading the secret: the store answered 403 Forbidden"},
		{"/gsts/v1/token", gcp, "projects/p/secrets/npm", "exchanging the token with Google: the store answered 403 Forbidden"},
		{"/giam/v1/projects/-/serviceAccounts/reader@proj.iam.gserviceaccount.com:generateAccessToken", account,
			"projects/p/secrets/npm", "getting the service account's token: the store answered 403 Forbidden"},
		{"/gsm/v1/projects/p/secrets/npm/versions/latest:access", gcp, "projects/p/secrets/npm",
			"reading the secret: the store answered 403 Forbidden"},
		{"/login/contoso.onmicrosoft.com/oauth2/v2.0/token", azure, "npm", "logging in to Azure: the store answered 403 Forbidden"},
		{"/kv/secrets/npm", azure, "npm", "reading the secret: the store answered 403 Forbidden"},
	}
	for _, tc := range cases {
		c.fail = map[string]int{tc.fail: http.StatusForbidden}
		_, err := get(t, f, tc.store, tc.path, "")
		if err == nil || err.Error() != tc.want {
			t.Errorf("%s: %v, want %q", tc.fail, err, tc.want)
			continue
		}
		if se, ok := errors.AsType[*Error](err); !ok || se.Status != http.StatusForbidden {
			t.Errorf("%s: the error isn't an *Error with the status: %#v", tc.fail, err)
		}
		for _, secret := range []string{idToken, "vault-token", "aws-secret", "gcp-access", "azure-access", "s3cret-value", "denied"} {
			if strings.Contains(err.Error(), secret) {
				t.Errorf("%s: the error repeats %q: %v", tc.fail, secret, err)
			}
		}
	}
}

func TestFetchBadAnswers(t *testing.T) {
	t.Parallel()
	c, f := newCloud(t)
	vault, aws, gcp, azure := c.stores()
	account := gcp
	account.Role = "reader@proj.iam.gserviceaccount.com"
	big := `{"data":{"x":"` + strings.Repeat("a", maxResponse) + `"}}`
	cases := []struct {
		path, answer string
		store        Store
		secret       string
		want         string
	}{
		{"/vault/v1/auth/jwt/login", "not json s3cret-value", vault, "x", "logging in to Vault: the store's answer isn't JSON"},
		{"/vault/v1/auth/jwt/login", "{}", vault, "x", "logging in to Vault: the answer has no token"},
		{"/vault/v1/x", "{}", vault, "x", "reading the secret: the answer has no data"},
		{"/vault/v1/x", big, vault, "x", "reading the secret: the store's answer is over 1 MiB"},
		{"/sts/us-east-1/", "<x/>", aws, "x", "assuming the AWS role: the answer has no credentials"},
		{"/gsts/v1/token", "{}", gcp, "x", "exchanging the token with Google: the answer has no token"},
		{"/giam/v1/projects/-/serviceAccounts/reader@proj.iam.gserviceaccount.com:generateAccessToken", "{}", account, "x",
			"exchanging the token with Google: the answer has no token"},
		{"/gsm/v1/x/versions/latest:access", "{}", gcp, "x", "reading the secret: the answer has no payload"},
		{"/login/contoso.onmicrosoft.com/oauth2/v2.0/token", "{}", azure, "x", "logging in to Azure: the answer has no token"},
		{"/kv/secrets/x", "{}", azure, "x", "reading the secret: the answer has no value"},
	}
	for _, tc := range cases {
		c.answer = map[string]string{tc.path: tc.answer}
		if _, err := get(t, f, tc.store, tc.secret, ""); err == nil || err.Error() != tc.want {
			t.Errorf("%s: %v, want %q", tc.path, err, tc.want)
		}
	}
	// A kv2 answer whose inner data isn't an object is given whole.
	c.answer = map[string]string{"/vault/v1/x": `{"data":{"data":"text","metadata":{}}}`}
	if got, err := get(t, f, vault, "x", "data"); err != nil || got != "text" {
		t.Errorf("an odd kv2 answer: %q, %v", got, err)
	}
}

func TestFetchUnreachableAndRedirects(t *testing.T) {
	t.Parallel()
	c, f := newCloud(t)
	vault, aws, gcp, azure := c.stores()
	// A redirect is an answer, not followed: the token doesn't go along.
	c.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c.seen = append(c.seen, r.URL.Path)
		http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
	})
	if _, err := f.Login(context.Background(), vault, idToken); err == nil || !strings.Contains(err.Error(), "answered 307") ||
		len(c.seen) != 1 {
		t.Errorf("a redirect: %v, asked %v", err, c.seen)
	}
	host := strings.TrimPrefix(c.srv.URL, "http://")
	c.srv.Close()
	for _, st := range []Store{vault, aws, gcp, azure} {
		_, err := f.Login(context.Background(), st, idToken)
		if err == nil || !strings.Contains(err.Error(), "reaching "+host+": ") || strings.Contains(err.Error(), "/v1/") {
			t.Errorf("%s: a closed store: %v", st.Type, err)
		}
	}
	// An address that isn't a URL fails before anything is sent.
	bad := vault
	bad.Address = "http://bad host"
	if _, err := f.Login(context.Background(), bad, idToken); err == nil {
		t.Error("a bad address logged in")
	}
	for _, sess := range []Session{&vaultSession{f: f, st: bad}, &bearerSession{f: f, url: func(string) string { return "http://bad host" }}} {
		if _, err := sess.Get(context.Background(), "x"); err == nil {
			t.Error("a bad address was read")
		}
	}
	for _, change := range []func(*Fetcher){
		func(f *Fetcher) { f.AWSSTS = "http://bad host/%s" },
		func(f *Fetcher) { f.GCPSTS = "http://bad host" },
		func(f *Fetcher) { f.AzureLogin = "http://bad host" },
	} {
		g := *f
		change(&g)
		for _, st := range []Store{aws, gcp, azure} {
			if _, err := g.Login(context.Background(), st, idToken); err == nil {
				t.Errorf("%s logged in to a bad endpoint", st.Type)
			}
		}
	}
	g := *f
	g.AWSSecrets = "http://bad host/%s"
	if _, err := (&awsSession{f: &g, st: aws}).Get(context.Background(), "x"); err == nil {
		t.Error("a bad AWS endpoint was read")
	}
}

func TestPick(t *testing.T) {
	t.Parallel()
	if _, err := Pick([]byte("plain"), "k"); err == nil || !strings.Contains(err.Error(), "isn't a JSON object") {
		t.Errorf("a key of plain text: %v", err)
	}
	if _, err := Pick([]byte(`{"a":"b"}`), "k"); !errors.Is(err, ErrNoKey) {
		t.Errorf("a missing key: %v", err)
	}
	if got, err := Pick([]byte(`{"a":null}`), "a"); err != nil || len(got) != 0 {
		t.Errorf("a null field: %q, %v", got, err)
	}
	if got, err := Pick([]byte(`{"a":{"b":1}}`), "a"); err != nil || string(got) != `{"b":1}` {
		t.Errorf("an object's field: %q, %v", got, err)
	}
	if _, err := Pick(make([]byte, MaxValueBytes+1), ""); err == nil || !strings.Contains(err.Error(), "over 64 KiB") {
		t.Errorf("a large value: %v", err)
	}
}

// AWS's own test vector for Signature Version 4 (get-vanilla).
func TestSignV4(t *testing.T) {
	t.Parallel()
	req := httptest.NewRequest(http.MethodGet, "https://example.amazonaws.com", nil)
	req.Header = http.Header{}
	SignV4(req, nil, "us-east-1", "service", "AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
		time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC))
	want := "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, " +
		"Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
	if got := req.Header.Get("Authorization"); got != want {
		t.Errorf("Authorization = %q, want %q", got, want)
	}
}

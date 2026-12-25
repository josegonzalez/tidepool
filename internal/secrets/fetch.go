package secrets

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// The agent's clients for the four backends (§7.19.2, §7.19.3). Each
// logs in with Tidepool's identity token and reads one secret per call,
// over plain HTTPS with the standard library: Vault's JWT auth, AWS
// AssumeRoleWithWebIdentity, and GCP and Azure workload identity
// federation. What a login returns is kept in memory by the Session and
// never written anywhere.

const (
	// maxResponse bounds what is read of a store's answer.
	maxResponse = 1 << 20
	gcpScope    = "https://www.googleapis.com/auth/cloud-platform"
	azureScope  = "https://vault.azure.net/.default"
	azureAPI    = "7.4"
)

// Error is a store's refusal: what was asked and the HTTP status. It
// holds nothing of the store's answer, which could repeat the token or
// a value, so an error is safe in a progress line or a log.
type Error struct {
	Op     string
	Status int
}

func (e *Error) Error() string {
	return fmt.Sprintf("%s: the store answered %d %s", e.Op, e.Status, http.StatusText(e.Status))
}

// ErrNoKey means a ref's key isn't a field of the secret.
var ErrNoKey = errors.New("the secret has no such key")

// Session reads secrets of one store after a login.
type Session interface {
	// Get returns the secret at the path, as the store holds it; Pick
	// takes a ref's key from it.
	Get(ctx context.Context, path string) ([]byte, error)
}

// Fetcher logs in to stores.
type Fetcher struct {
	// HTTP makes the requests; it must not follow redirects, since a
	// redirect would carry the store's token along (NewHTTPClient).
	HTTP *http.Client
	// Now is the time, for AWS's signatures; time.Now when nil.
	Now func() time.Time
	// The endpoints, for tests; the backends' own when empty. AWSSTS and
	// AWSSecrets take the region in place of %s.
	// GCPOAuth is Google's OAuth token endpoint's base, which a stored
	// service account key's assertion is sent to (§7.19.4).
	AWSSTS, AWSSecrets, GCPSTS, GCPIAM, GCPSecrets, GCPOAuth, AzureLogin string
}

// NewHTTPClient returns a client for a Fetcher: no redirects, and no
// request longer than timeout.
func NewHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
}

func endpoint(override, def string) string {
	if override != "" {
		return override
	}
	return def
}

// call sends the request and decodes a 200's JSON answer into out, or
// returns an *Error for any other status.
func (f *Fetcher) call(req *http.Request, op string, out any) error {
	body, err := f.raw(req, op)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("%s: the store's answer isn't JSON", op)
	}
	return nil
}

func (f *Fetcher) raw(req *http.Request, op string) ([]byte, error) {
	resp, err := f.HTTP.Do(req)
	if err != nil {
		// A URL error's text holds the whole URL, and a path may be
		// private; keep its cause and the host.
		if ue, ok := errors.AsType[*url.Error](err); ok {
			err = ue.Err
		}
		return nil, fmt.Errorf("%s: reaching %s: %w", op, req.URL.Host, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil {
		return nil, fmt.Errorf("%s: reading the store's answer: %w", op, err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, &Error{Op: op, Status: resp.StatusCode}
	}
	if len(body) > maxResponse {
		return nil, fmt.Errorf("%s: the store's answer is over %d MiB", op, maxResponse>>20)
	}
	return body, nil
}

func jsonRequest(ctx context.Context, method, u string, body any) (*http.Request, error) {
	var r io.Reader
	if body != nil {
		// The bodies are maps of strings, which always marshal.
		b, _ := json.Marshal(body)
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, r)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return req, nil
}

func formRequest(ctx context.Context, u string, form url.Values) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return req, nil
}

// Login presents the identity token to the store and returns a session
// that reads its secrets.
func (f *Fetcher) Login(ctx context.Context, st Store, token string) (Session, error) {
	switch st.Type {
	case TypeVault:
		return f.vaultLogin(ctx, st, token)
	case TypeAWS:
		return f.awsLogin(ctx, st, token)
	case TypeGCP:
		return f.gcpLogin(ctx, st, token)
	case TypeAzure:
		return f.azureLogin(ctx, st, token)
	}
	return nil, fmt.Errorf("the agent doesn't know %q stores; it may need an upgrade", st.Type)
}

// Pick takes a ref's key from a secret: the whole value without a key,
// or the field of a JSON object, a string as it is, null as the empty
// value and anything else as JSON.
func Pick(value []byte, key string) ([]byte, error) {
	if key != "" {
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(value, &obj); err != nil {
			return nil, errors.New("the secret isn't a JSON object, so it has no keys")
		}
		field, ok := obj[key]
		if !ok {
			return nil, ErrNoKey
		}
		var s string
		if json.Unmarshal(field, &s) == nil {
			value = []byte(s)
		} else {
			value = field
		}
	}
	if len(value) > MaxValueBytes {
		return nil, fmt.Errorf("the value is over %d KiB", MaxValueBytes>>10)
	}
	return value, nil
}

// escapePath escapes each part of a path for a URL.
func escapePath(p string) string {
	parts := strings.Split(strings.Trim(p, "/"), "/")
	for i, part := range parts {
		parts[i] = url.PathEscape(part)
	}
	return strings.Join(parts, "/")
}

// Vault: a JWT auth login, then reads with the client token. A
// key-value version 2 secret's fields are under data.data.

type vaultSession struct {
	f     *Fetcher
	st    Store
	token string
}

func (s *vaultSession) request(ctx context.Context, method, p string, body any) (*http.Request, error) {
	req, err := jsonRequest(ctx, method, strings.TrimRight(s.st.Address, "/")+"/v1/"+escapePath(p), body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Vault-Request", "true")
	if s.st.Namespace != "" {
		req.Header.Set("X-Vault-Namespace", s.st.Namespace)
	}
	if s.token != "" {
		req.Header.Set("X-Vault-Token", s.token)
	}
	return req, nil
}

func (f *Fetcher) vaultLogin(ctx context.Context, st Store, token string) (Session, error) {
	s := &vaultSession{f: f, st: st}
	mount := st.Mount
	if mount == "" {
		mount = DefaultVaultMount
	}
	req, err := s.request(ctx, http.MethodPost, "auth/"+mount+"/login", map[string]string{"role": st.Role, "jwt": token})
	if err != nil {
		return nil, err
	}
	var out struct {
		Auth struct {
			ClientToken string `json:"client_token"`
		} `json:"auth"`
	}
	if err := f.call(req, "logging in to Vault", &out); err != nil {
		return nil, err
	}
	if out.Auth.ClientToken == "" {
		return nil, errors.New("logging in to Vault: the answer has no token")
	}
	s.token = out.Auth.ClientToken
	return s, nil
}

func (s *vaultSession) Get(ctx context.Context, p string) ([]byte, error) {
	req, err := s.request(ctx, http.MethodGet, p, nil)
	if err != nil {
		return nil, err
	}
	var out struct {
		Data map[string]json.RawMessage `json:"data"`
	}
	if err := s.f.call(req, "reading the secret", &out); err != nil {
		return nil, err
	}
	if out.Data == nil {
		return nil, errors.New("reading the secret: the answer has no data")
	}
	// Version 2 of the key-value engine wraps the fields.
	if inner, ok := out.Data["data"]; ok && out.Data["metadata"] != nil {
		var fields map[string]json.RawMessage
		if json.Unmarshal(inner, &fields) == nil && fields != nil {
			return inner, nil
		}
	}
	return json.Marshal(out.Data)
}

// AWS: AssumeRoleWithWebIdentity, then GetSecretValue signed with the
// role's temporary credentials (Signature Version 4).

type awsSession struct {
	f                      *Fetcher
	st                     Store
	keyID, secret, session string
}

func (f *Fetcher) awsLogin(ctx context.Context, st Store, token string) (Session, error) {
	u := fmt.Sprintf(endpoint(f.AWSSTS, "https://sts.%s.amazonaws.com/"), st.Region)
	req, err := formRequest(ctx, u, url.Values{"Action": {"AssumeRoleWithWebIdentity"}, "Version": {"2011-06-15"},
		"RoleArn": {st.Role}, "RoleSessionName": {"tidepool"}, "DurationSeconds": {"900"}, "WebIdentityToken": {token}})
	if err != nil {
		return nil, err
	}
	body, err := f.raw(req, "assuming the AWS role")
	if err != nil {
		return nil, err
	}
	var out struct {
		Result struct {
			Credentials struct {
				AccessKeyID     string `xml:"AccessKeyId"`
				SecretAccessKey string `xml:"SecretAccessKey"`
				SessionToken    string `xml:"SessionToken"`
			} `xml:"Credentials"`
		} `xml:"AssumeRoleWithWebIdentityResult"`
	}
	c := &out.Result.Credentials
	if err := xml.Unmarshal(body, &out); err != nil || c.AccessKeyID == "" || c.SecretAccessKey == "" {
		return nil, errors.New("assuming the AWS role: the answer has no credentials")
	}
	return &awsSession{f: f, st: st, keyID: c.AccessKeyID, secret: c.SecretAccessKey, session: c.SessionToken}, nil
}

func (s *awsSession) Get(ctx context.Context, p string) ([]byte, error) {
	body, _ := json.Marshal(map[string]string{"SecretId": p})
	u := fmt.Sprintf(endpoint(s.f.AWSSecrets, "https://secretsmanager.%s.amazonaws.com/"), s.st.Region)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-amz-json-1.1")
	req.Header.Set("X-Amz-Target", "secretsmanager.GetSecretValue")
	if s.session != "" {
		req.Header.Set("X-Amz-Security-Token", s.session)
	}
	now := time.Now
	if s.f.Now != nil {
		now = s.f.Now
	}
	SignV4(req, body, s.st.Region, "secretsmanager", s.keyID, s.secret, now())
	var out struct {
		SecretString *string `json:"SecretString"`
		SecretBinary []byte  `json:"SecretBinary"`
	}
	if err := s.f.call(req, "reading the secret", &out); err != nil {
		return nil, err
	}
	if out.SecretString != nil {
		return []byte(*out.SecretString), nil
	}
	return out.SecretBinary, nil
}

func hmacSHA256(key []byte, data string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(data))
	return h.Sum(nil)
}

func hexSHA256(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// SignV4 signs the request with AWS Signature Version 4: the host, the
// date and every header set on it are signed, along with the body.
func SignV4(req *http.Request, body []byte, region, service, keyID, secret string, now time.Time) {
	stamp := now.UTC().Format("20060102T150405Z")
	day := stamp[:8]
	req.Header.Set("X-Amz-Date", stamp)
	headers := map[string]string{"host": req.URL.Host}
	for k, v := range req.Header {
		headers[strings.ToLower(k)] = strings.Join(strings.Fields(strings.Join(v, ",")), " ")
	}
	names := make([]string, 0, len(headers))
	for k := range headers {
		names = append(names, k)
	}
	sort.Strings(names)
	var canon strings.Builder
	for _, k := range names {
		canon.WriteString(k + ":" + headers[k] + "\n")
	}
	signed := strings.Join(names, ";")
	p := req.URL.EscapedPath()
	if p == "" {
		p = "/"
	}
	request := strings.Join([]string{req.Method, p, req.URL.Query().Encode(), canon.String(), signed, hexSHA256(body)}, "\n")
	scope := day + "/" + region + "/" + service + "/aws4_request"
	toSign := "AWS4-HMAC-SHA256\n" + stamp + "\n" + scope + "\n" + hexSHA256([]byte(request))
	key := hmacSHA256(hmacSHA256(hmacSHA256(hmacSHA256([]byte("AWS4"+secret), day), region), service), "aws4_request")
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+keyID+"/"+scope+", SignedHeaders="+signed+
		", Signature="+hex.EncodeToString(hmacSHA256(key, toSign)))
}

// bearerSession reads secrets with an OAuth access token.
type bearerSession struct {
	f     *Fetcher
	token string
	// url is the URL of the secret at a path, and value takes the
	// secret from the store's answer.
	url   func(path string) string
	value func(body []byte) ([]byte, error)
}

func (s *bearerSession) Get(ctx context.Context, p string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.url(p), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+s.token)
	body, err := s.f.raw(req, "reading the secret")
	if err != nil {
		return nil, err
	}
	return s.value(body)
}

// GCP: the token is exchanged at the Security Token Service for a
// federated access token, which reads Secret Manager itself or, when the
// store names a service account, gets a token of that account first.

func (f *Fetcher) gcpLogin(ctx context.Context, st Store, token string) (Session, error) {
	// #nosec G101 -- the token types' names, not credentials.
	req, err := jsonRequest(ctx, http.MethodPost, endpoint(f.GCPSTS, "https://sts.googleapis.com")+"/v1/token", map[string]string{
		"grantType":          "urn:ietf:params:oauth:grant-type:token-exchange",
		"audience":           st.Audience,
		"scope":              gcpScope,
		"requestedTokenType": "urn:ietf:params:oauth:token-type:access_token",
		"subjectToken":       token,
		"subjectTokenType":   "urn:ietf:params:oauth:token-type:jwt",
	})
	if err != nil {
		return nil, err
	}
	var out struct {
		AccessToken string `json:"access_token"`
	}
	if err := f.call(req, "exchanging the token with Google", &out); err != nil {
		return nil, err
	}
	access := out.AccessToken
	if access != "" && st.Role != "" {
		var err error
		if access, _, err = f.gcpActAs(ctx, st.Role, access, ""); err != nil {
			return nil, err
		}
	}
	if access == "" {
		return nil, errors.New("exchanging the token with Google: the answer has no token")
	}
	return f.gcpSession(access), nil
}

// gcpActAs gets a token of the service account with an access token
// that may act as it; lifetime, such as 3600s, is the token's when set.
func (f *Fetcher) gcpActAs(ctx context.Context, account, access, lifetime string) (string, time.Time, error) {
	body := map[string]any{"scope": []string{gcpScope}}
	if lifetime != "" {
		body["lifetime"] = lifetime
	}
	req, err := jsonRequest(ctx, http.MethodPost, endpoint(f.GCPIAM, "https://iamcredentials.googleapis.com")+
		"/v1/projects/-/serviceAccounts/"+url.PathEscape(account)+":generateAccessToken", body)
	if err != nil {
		return "", time.Time{}, err
	}
	req.Header.Set("Authorization", "Bearer "+access)
	var sa struct {
		AccessToken string    `json:"accessToken"`
		ExpireTime  time.Time `json:"expireTime"`
	}
	if err := f.call(req, "getting the service account's token", &sa); err != nil {
		return "", time.Time{}, err
	}
	return sa.AccessToken, sa.ExpireTime, nil
}

// gcpSession reads Secret Manager with an access token.
func (f *Fetcher) gcpSession(access string) Session {
	base := endpoint(f.GCPSecrets, "https://secretmanager.googleapis.com")
	return &bearerSession{f: f, token: access,
		url: func(p string) string {
			p = strings.Trim(p, "/")
			if !strings.Contains(p, "/versions/") {
				p += "/versions/latest"
			}
			return base + "/v1/" + escapePath(p) + ":access"
		},
		value: func(body []byte) ([]byte, error) {
			var out struct {
				Payload struct {
					Data *string `json:"data"`
				} `json:"payload"`
			}
			if err := json.Unmarshal(body, &out); err != nil || out.Payload.Data == nil {
				return nil, errors.New("reading the secret: the answer has no payload")
			}
			return base64.StdEncoding.DecodeString(*out.Payload.Data)
		}}
}

// Azure: the token is the client assertion of the application's
// federated credential, which gets an access token for Key Vault.

func (f *Fetcher) azureLogin(ctx context.Context, st Store, token string) (Session, error) {
	req, err := formRequest(ctx, endpoint(f.AzureLogin, "https://login.microsoftonline.com")+"/"+url.PathEscape(st.Tenant)+
		"/oauth2/v2.0/token", url.Values{"grant_type": {"client_credentials"}, "client_id": {st.Role}, "scope": {azureScope},
		"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"}, "client_assertion": {token}})
	if err != nil {
		return nil, err
	}
	var out struct {
		AccessToken string `json:"access_token"`
	}
	if err := f.call(req, "logging in to Azure", &out); err != nil {
		return nil, err
	}
	if out.AccessToken == "" {
		return nil, errors.New("logging in to Azure: the answer has no token")
	}
	return f.azureSession(st, out.AccessToken), nil
}

// azureSession reads the store's key vault with an access token.
func (f *Fetcher) azureSession(st Store, access string) Session {
	base := strings.TrimRight(st.Address, "/")
	return &bearerSession{f: f, token: access,
		url: func(p string) string { return base + "/secrets/" + escapePath(p) + "?api-version=" + azureAPI },
		value: func(body []byte) ([]byte, error) {
			var out struct {
				Value *string `json:"value"`
			}
			if err := json.Unmarshal(body, &out); err != nil || out.Value == nil {
				return nil, errors.New("reading the secret: the answer has no value")
			}
			return []byte(*out.Value), nil
		}}
}

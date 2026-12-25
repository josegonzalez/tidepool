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
	"encoding/xml"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Stored credentials (§7.19.4). For a store that can't accept a
// federated identity token, an admin may give Tidepool a credential of
// the store's own. The control server keeps it sealed, logs in with it
// on an agent's behalf and hands the agent only the short-lived session
// the login gives, which the agent reads the store with as it would
// after a federated login. The credential never leaves the control
// server, and the control server never reads a secret with it.

// Session kinds: what a StoreSession holds.
const (
	// SessionVault is a Vault client token.
	SessionVault = "vault_token"
	// SessionAWS is a set of temporary AWS credentials.
	SessionAWS = "aws"
	// SessionBearer is an OAuth access token, for GCP and Azure.
	SessionBearer = "bearer"
)

// MaxSessionLifetime is the longest a session handed to an agent may
// last, whatever the store would allow.
const MaxSessionLifetime = time.Hour

// awsSessionSeconds is how long AWS's temporary credentials last: the
// least STS gives.
const awsSessionSeconds = 900

// DefaultAppRoleMount is where Vault's AppRole auth method is mounted
// when a store with a stored credential names no mount.
const DefaultAppRoleMount = "approle"

// maxKeyJSON bounds a GCP service account key.
const maxKeyJSON = 16 << 10

// gcpClockSkew is how far in the past a GCP assertion says it was
// issued.
const gcpClockSkew = 10 * time.Second

// Credential is a store's stored credential. Which fields it has
// depends on the store's type: role_id and secret_id (a Vault AppRole),
// access_key_id and secret_access_key (an AWS access key), key (a GCP
// service account's JSON key) or client_secret (an Azure application's
// secret, for the store's role and tenant).
type Credential struct {
	RoleID          string `json:"role_id,omitempty"`
	SecretID        string `json:"secret_id,omitempty"`
	AccessKeyID     string `json:"access_key_id,omitempty"`
	SecretAccessKey string `json:"secret_access_key,omitempty"`
	Key             string `json:"key,omitempty"`
	ClientSecret    string `json:"client_secret,omitempty"`
}

// fields are the credential's fields by name.
func (c Credential) fields() map[string]string {
	return map[string]string{"role_id": c.RoleID, "secret_id": c.SecretID, "access_key_id": c.AccessKeyID,
		"secret_access_key": c.SecretAccessKey, "key": c.Key, "client_secret": c.ClientSecret}
}

// Fields names the fields the credential has, in order, for the audit
// log: never their values.
func (c Credential) Fields() []string {
	var out []string
	for name, v := range c.fields() {
		if v != "" {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

// CredentialFields names the fields a store type's credential takes.
func CredentialFields(typ string) []string {
	switch typ {
	case TypeVault:
		return []string{"role_id", "secret_id"}
	case TypeAWS:
		return []string{"access_key_id", "secret_access_key"}
	case TypeGCP:
		return []string{"key"}
	case TypeAzure:
		return []string{"client_secret"}
	}
	return nil
}

var accessKeyRE = regexp.MustCompile(`^[A-Z0-9]{16,128}$`)

// gcpKey is the part of a service account's JSON key a login uses.
type gcpKey struct {
	Type         string `json:"type"`
	ClientEmail  string `json:"client_email"`
	PrivateKey   string `json:"private_key"`
	PrivateKeyID string `json:"private_key_id"`
}

// parseGCPKey reads a service account's JSON key and its RSA key.
func parseGCPKey(s string) (gcpKey, *rsa.PrivateKey, error) {
	var k gcpKey
	if len(s) > maxKeyJSON || json.Unmarshal([]byte(s), &k) != nil {
		return k, nil, errors.New("must be a service account's JSON key")
	}
	if k.Type != "service_account" || !gcpAccount.MatchString(k.ClientEmail) {
		return k, nil, errors.New("must be a service account's JSON key, with its type and client_email")
	}
	block, _ := pem.Decode([]byte(k.PrivateKey))
	if block == nil {
		return k, nil, errors.New("must hold the service account's private key")
	}
	var key any
	var err error
	if key, err = x509.ParsePKCS8PrivateKey(block.Bytes); err != nil {
		key, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	}
	rk, ok := key.(*rsa.PrivateKey)
	if err != nil || !ok {
		return k, nil, errors.New("must hold the service account's RSA private key")
	}
	return k, rk, nil
}

// CheckCredential lists what's wrong with a credential for a store of
// the type: each field the type takes must be set, and no other.
func CheckCredential(typ string, c Credential) []Problem {
	var out []Problem
	add := func(field, msg string) { out = append(out, Problem{Field: "credential." + field, Msg: msg}) }
	want := CredentialFields(typ)
	if want == nil {
		return []Problem{{Field: "type", Msg: "must be one of " + strings.Join(Types, ", ")}}
	}
	fields := c.fields()
	for _, name := range slices.Sorted(maps.Keys(fields)) {
		v := fields[name]
		switch {
		case !slices.Contains(want, name) && v != "":
			add(name, "isn't a field of "+typ+" stores' credentials")
		case slices.Contains(want, name) && v == "":
			add(name, "must be set")
		}
	}
	if len(out) > 0 {
		return out
	}
	switch typ {
	case TypeVault:
		for _, name := range want {
			if !plain(fields[name], 256) {
				add(name, "must be 1-256 printable characters")
			}
		}
	case TypeAWS:
		if !accessKeyRE.MatchString(c.AccessKeyID) {
			add("access_key_id", "must be an AWS access key's id, such as AKIAIOSFODNN7EXAMPLE")
		}
		if !plain(c.SecretAccessKey, 256) {
			add("secret_access_key", "must be 1-256 printable characters")
		}
	case TypeGCP:
		if _, _, err := parseGCPKey(c.Key); err != nil {
			add("key", err.Error())
		}
	case TypeAzure:
		if !plain(c.ClientSecret, 512) {
			add("client_secret", "must be 1-512 printable characters")
		}
	}
	return out
}

// StoreSession is what a login with a stored credential gives, which
// the control server hands to the agent of a server that uses the
// store: never the credential itself.
type StoreSession struct {
	// Kind is SessionVault, SessionAWS or SessionBearer.
	Kind string
	// Token is a Vault client token or an access token.
	Token string
	// AccessKeyID, SecretAccessKey and SessionToken are AWS's
	// temporary credentials.
	AccessKeyID, SecretAccessKey, SessionToken string
	// ExpiresAt is when the session ends, at most MaxSessionLifetime
	// after the login.
	ExpiresAt time.Time
}

// SessionTags are the claims a login with a stored credential passes
// on where the store can take them: AWS's session tags, so a role's
// policy can tell users apart.
type SessionTags struct {
	User, Template string
	// Server is the server's id, which names an AWS role session.
	Server string
}

func (f *Fetcher) now() time.Time {
	if f.Now != nil {
		return f.Now()
	}
	return time.Now()
}

// capExpiry is the earlier of the store's expiry and the longest a
// session may last; a zero expiry is the longest.
func (f *Fetcher) capExpiry(at time.Time) time.Time {
	limit := f.now().Add(MaxSessionLifetime)
	if at.IsZero() || at.After(limit) {
		return limit
	}
	return at
}

// LoginWithCredential logs in to the store with its stored credential,
// for the control server, and returns the session for the agent. Its
// errors say what was asked and the HTTP status, never the store's
// answer.
func (f *Fetcher) LoginWithCredential(ctx context.Context, st Store, c Credential, tags SessionTags) (StoreSession, error) {
	if p := CheckCredential(st.Type, c); len(p) > 0 {
		return StoreSession{}, fmt.Errorf("the stored credential's %s %s", p[0].Field, p[0].Msg)
	}
	switch st.Type {
	case TypeVault:
		return f.vaultAppRole(ctx, st, c)
	case TypeAWS:
		return f.awsCredential(ctx, st, c, tags)
	case TypeGCP:
		return f.gcpKeyLogin(ctx, st, c)
	default:
		return f.azureSecret(ctx, st, c)
	}
}

// vaultAppRole logs in with an AppRole. A token that would outlive
// MaxSessionLifetime, or never expire, is refused rather than handed
// out, since Tidepool can't shorten it: the AppRole's token_ttl and
// token_max_ttl must be an hour or less.
func (f *Fetcher) vaultAppRole(ctx context.Context, st Store, c Credential) (StoreSession, error) {
	s := &vaultSession{f: f, st: st}
	mount := st.Mount
	if mount == "" {
		mount = DefaultAppRoleMount
	}
	req, err := s.request(ctx, http.MethodPost, "auth/"+mount+"/login", map[string]string{"role_id": c.RoleID, "secret_id": c.SecretID})
	if err != nil {
		return StoreSession{}, err
	}
	var out struct {
		Auth struct {
			ClientToken   string `json:"client_token"`
			LeaseDuration int64  `json:"lease_duration"`
			Renewable     bool   `json:"renewable"`
		} `json:"auth"`
	}
	if err := f.call(req, "logging in to Vault with the AppRole", &out); err != nil {
		return StoreSession{}, err
	}
	if out.Auth.ClientToken == "" {
		return StoreSession{}, errors.New("logging in to Vault with the AppRole: the answer has no token")
	}
	ttl := time.Duration(out.Auth.LeaseDuration) * time.Second
	if ttl <= 0 || ttl > MaxSessionLifetime {
		return StoreSession{}, errVaultLifetime
	}
	// A renewable token could be renewed past the hour by whoever holds
	// it, unless its explicit max TTL stops it there.
	if out.Auth.Renewable {
		if err := f.vaultBounded(ctx, st, out.Auth.ClientToken); err != nil {
			return StoreSession{}, err
		}
	}
	return StoreSession{Kind: SessionVault, Token: out.Auth.ClientToken, ExpiresAt: f.capExpiry(f.now().Add(ttl))}, nil
}

// errVaultLifetime refuses an AppRole whose tokens could outlive
// MaxSessionLifetime.
var errVaultLifetime = errors.New("logging in to Vault with the AppRole: its tokens can last longer than an hour; " +
	"set the AppRole's token_ttl to 1h or less, and its token_type to batch or its token_explicit_max_ttl to 1h or less without a token_period")

// vaultBounded checks, by looking the token up, that a renewable token
// can't be renewed past MaxSessionLifetime: it must have an explicit
// max TTL of an hour or less and no period.
func (f *Fetcher) vaultBounded(ctx context.Context, st Store, token string) error {
	s := &vaultSession{f: f, st: st, token: token}
	req, err := s.request(ctx, http.MethodGet, "auth/token/lookup-self", nil)
	if err != nil {
		return err
	}
	var out struct {
		Data struct {
			ExplicitMaxTTL int64 `json:"explicit_max_ttl"`
			Period         int64 `json:"period"`
		} `json:"data"`
	}
	if err := f.call(req, "looking up the Vault token", &out); err != nil {
		return err
	}
	limit := time.Duration(out.Data.ExplicitMaxTTL) * time.Second
	if out.Data.Period > 0 || limit <= 0 || limit > MaxSessionLifetime {
		return errVaultLifetime
	}
	return nil
}

// awsCredential gets temporary credentials with an access key: the
// store's role, assumed with the user's session tags, or the key's own
// access through GetSessionToken when the store has no role.
func (f *Fetcher) awsCredential(ctx context.Context, st Store, c Credential, tags SessionTags) (StoreSession, error) {
	form := url.Values{"Version": {"2011-06-15"}, "DurationSeconds": {fmt.Sprint(awsSessionSeconds)}}
	op := "getting an AWS session token"
	if st.Role != "" {
		op = "assuming the AWS role"
		form.Set("Action", "AssumeRole")
		form.Set("RoleArn", st.Role)
		form.Set("RoleSessionName", "tidepool-"+tags.Server)
		n := 0
		for _, t := range [][2]string{{"user", tags.User}, {"template", tags.Template}} {
			if t[1] == "" {
				continue
			}
			n++
			form.Set(fmt.Sprintf("Tags.member.%d.Key", n), t[0])
			form.Set(fmt.Sprintf("Tags.member.%d.Value", n), t[1])
			form.Set(fmt.Sprintf("TransitiveTagKeys.member.%d", n), t[0])
		}
	} else {
		form.Set("Action", "GetSessionToken")
	}
	body := []byte(form.Encode())
	u := fmt.Sprintf(endpoint(f.AWSSTS, "https://sts.%s.amazonaws.com/"), st.Region)
	req, err := formRequest(ctx, u, form)
	if err != nil {
		return StoreSession{}, err
	}
	SignV4(req, body, st.Region, "sts", c.AccessKeyID, c.SecretAccessKey, f.now())
	raw, err := f.raw(req, op)
	if err != nil {
		return StoreSession{}, err
	}
	type creds struct {
		AccessKeyID     string    `xml:"AccessKeyId"`
		SecretAccessKey string    `xml:"SecretAccessKey"`
		SessionToken    string    `xml:"SessionToken"`
		Expiration      time.Time `xml:"Expiration"`
	}
	// The result's element is named for the action.
	var out struct {
		Assume  creds `xml:"AssumeRoleResult>Credentials"`
		Session creds `xml:"GetSessionTokenResult>Credentials"`
	}
	ok := xml.Unmarshal(raw, &out) == nil
	cr := out.Session
	if st.Role != "" {
		cr = out.Assume
	}
	if !ok || cr.AccessKeyID == "" || cr.SecretAccessKey == "" || cr.SessionToken == "" {
		return StoreSession{}, errors.New(op + ": the answer has no credentials")
	}
	return StoreSession{Kind: SessionAWS, AccessKeyID: cr.AccessKeyID, SecretAccessKey: cr.SecretAccessKey,
		SessionToken: cr.SessionToken, ExpiresAt: f.capExpiry(cr.Expiration)}, nil
}

// expiresIn is the expiry an OAuth answer's expires_in gives, capped.
func (f *Fetcher) expiresIn(seconds int64) time.Time {
	if seconds <= 0 {
		return f.capExpiry(time.Time{})
	}
	return f.capExpiry(f.now().Add(time.Duration(seconds) * time.Second))
}

// gcpKeyLogin signs an assertion with the service account's key and
// exchanges it at Google's OAuth endpoint for an access token, then
// acts as the store's service account when it names one.
func (f *Fetcher) gcpKeyLogin(ctx context.Context, st Store, c Credential) (StoreSession, error) {
	key, rk, _ := parseGCPKey(c.Key)
	tokenURL := endpoint(f.GCPOAuth, "https://oauth2.googleapis.com") + "/token"
	// Issued a little in the past, so a clock of Google's that runs
	// behind ours doesn't refuse it as not yet valid.
	now := f.now().Add(-gcpClockSkew)
	assertion, err := signJWT(rk, key.PrivateKeyID, map[string]any{"iss": key.ClientEmail, "scope": gcpScope, "aud": tokenURL,
		"iat": now.Unix(), "exp": now.Add(MaxSessionLifetime).Unix()})
	if err != nil {
		return StoreSession{}, fmt.Errorf("signing the service account's assertion: %w", err)
	}
	req, err := formRequest(ctx, tokenURL, url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"},
		"assertion": {assertion}})
	if err != nil {
		return StoreSession{}, err
	}
	var out struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int64  `json:"expires_in"`
	}
	if err := f.call(req, "logging in to Google with the service account's key", &out); err != nil {
		return StoreSession{}, err
	}
	if out.AccessToken == "" {
		return StoreSession{}, errors.New("logging in to Google with the service account's key: the answer has no token")
	}
	sess := StoreSession{Kind: SessionBearer, Token: out.AccessToken, ExpiresAt: f.expiresIn(out.ExpiresIn)}
	if st.Role != "" {
		tok, at, err := f.gcpActAs(ctx, st.Role, out.AccessToken, fmt.Sprintf("%ds", int(MaxSessionLifetime/time.Second)))
		if err != nil {
			return StoreSession{}, err
		}
		if tok == "" {
			return StoreSession{}, errors.New("getting the service account's token: the answer has no token")
		}
		sess.Token, sess.ExpiresAt = tok, f.capExpiry(at)
	}
	return sess, nil
}

// signJWT signs the claims RS256 with the key.
func signJWT(key *rsa.PrivateKey, kid string, claims map[string]any) (string, error) {
	header := map[string]string{"alg": "RS256", "typ": "JWT"}
	if kid != "" {
		header["kid"] = kid
	}
	h, _ := json.Marshal(header)
	c, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	enc := base64.RawURLEncoding
	signing := enc.EncodeToString(h) + "." + enc.EncodeToString(c)
	sum := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		return "", err
	}
	return signing + "." + enc.EncodeToString(sig), nil
}

// azureSecret gets an access token for Key Vault with the
// application's client secret.
func (f *Fetcher) azureSecret(ctx context.Context, st Store, c Credential) (StoreSession, error) {
	req, err := formRequest(ctx, endpoint(f.AzureLogin, "https://login.microsoftonline.com")+"/"+url.PathEscape(st.Tenant)+
		"/oauth2/v2.0/token", url.Values{"grant_type": {"client_credentials"}, "client_id": {st.Role}, "scope": {azureScope},
		"client_secret": {c.ClientSecret}})
	if err != nil {
		return StoreSession{}, err
	}
	var out struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int64  `json:"expires_in"`
	}
	if err := f.call(req, "logging in to Azure with the client secret", &out); err != nil {
		return StoreSession{}, err
	}
	if out.AccessToken == "" {
		return StoreSession{}, errors.New("logging in to Azure with the client secret: the answer has no token")
	}
	return StoreSession{Kind: SessionBearer, Token: out.AccessToken, ExpiresAt: f.expiresIn(out.ExpiresIn)}, nil
}

// SessionKind is the kind of session a store of the type is given.
func SessionKind(typ string) string {
	switch typ {
	case TypeVault:
		return SessionVault
	case TypeAWS:
		return SessionAWS
	}
	return SessionBearer
}

// Open returns a session that reads the store with what the control
// server's login gave, for the agent of a store with a stored
// credential.
func (f *Fetcher) Open(st Store, s StoreSession) (Session, error) {
	if s.Kind != SessionKind(st.Type) {
		return nil, fmt.Errorf("the control server gave a %q session for a %q store", s.Kind, st.Type)
	}
	switch st.Type {
	case TypeVault:
		if s.Token == "" {
			return nil, errors.New("the control server's Vault session has no token")
		}
		return &vaultSession{f: f, st: st, token: s.Token}, nil
	case TypeAWS:
		if s.AccessKeyID == "" || s.SecretAccessKey == "" {
			return nil, errors.New("the control server's AWS session has no credentials")
		}
		return &awsSession{f: f, st: st, keyID: s.AccessKeyID, secret: s.SecretAccessKey, session: s.SessionToken}, nil
	case TypeGCP, TypeAzure:
		if s.Token == "" {
			return nil, errors.New("the control server's session has no token")
		}
		if st.Type == TypeGCP {
			return f.gcpSession(s.Token), nil
		}
		return f.azureSession(st, s.Token), nil
	}
	return nil, fmt.Errorf("the agent doesn't know %q stores; it may need an upgrade", st.Type)
}

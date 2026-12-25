// Package oidc is the control server's OIDC issuer (PRD §7.19.3): it
// signs short-lived identity tokens that secret stores accept through
// federation (Vault's JWT auth, AWS AssumeRoleWithWebIdentity, and GCP
// and Azure workload identity federation), and builds the discovery
// document and the JWKS they verify the tokens with.
//
// Tokens are compact JWS (RFC 7515) signed RS256 with the OIDC signing
// key of internal/pki, made with the standard library alone. Each key
// is named in the token header's kid and in the JWKS by its fingerprint,
// the hex SHA-256 of its PKIX public key, the one pki_keys records, so
// the JWKS can carry a second key while the signing key is rotated
// (#127) and a verifier picks the right one.
//
// Every token issued is audited with its id, audience, key and expiry,
// never the token itself, and a token is handed out only once its entry
// is written.
package oidc

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"slices"
	"strings"
	"time"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/pki"
)

const (
	// Algorithm is the only signing algorithm, RS256.
	Algorithm = "RS256"
	// TokenLifetime is how long an identity token is valid.
	TokenLifetime = 10 * time.Minute
	// DiscoveryPath and JWKSPath are where the discovery document and the
	// JWKS are served, under the issuer URL.
	DiscoveryPath = "/.well-known/openid-configuration"
	JWKSPath      = "/oidc/jwks"
	// MaxAudience is the longest audience a token takes, in bytes.
	MaxAudience = 256
	// IssueAction is the audit action of an issued token.
	IssueAction = "oidc_token.issue"
)

// Errors.
var (
	// ErrNoIssuer means server.public_url is empty, so there is no
	// issuer URL a secret store could fetch the keys from.
	ErrNoIssuer = errors.New("oidc: server.public_url is not set, so there is no issuer URL")
	// ErrAudience means an audience is empty, too long, or holds a
	// control character.
	ErrAudience = fmt.Errorf("oidc: the audience must be 1-%d printable characters", MaxAudience)
)

// Keys gives the signing key and the published keys at each use, so a
// rotated key (§8.7.4) applies at once: pki.PKI.
type Keys interface {
	// OIDCSigner is the key that signs tokens now, an RSA key.
	OIDCSigner() crypto.Signer
	// OIDCPublicKeys are the keys the JWKS publishes: the signing key,
	// and during a rotation the key before or after it.
	OIDCPublicKeys() []*rsa.PublicKey
}

// staticKeys is one key that signs and is the only one published.
type staticKeys struct{ k crypto.Signer }

func (s staticKeys) OIDCSigner() crypto.Signer { return s.k }
func (s staticKeys) OIDCPublicKeys() []*rsa.PublicKey {
	return []*rsa.PublicKey{s.k.Public().(*rsa.PublicKey)}
}

// Options configures an Issuer.
type Options struct {
	// Keys gives the signing key and the published keys: pki.PKI. When
	// nil, Key is the only key.
	Keys Keys
	// Key signs the tokens when Keys is nil, an RSA key.
	Key crypto.Signer
	// Issuer returns the issuer URL now, normally server.public_url; it
	// is called per use, so a reloaded public_url applies at once. An
	// empty URL issues nothing and publishes nothing.
	Issuer func() string
	// Recorder audits each token issued.
	Recorder *audit.Recorder
	// Clock dates the tokens.
	Clock clock.Clock
}

// Issuer signs identity tokens and publishes its keys. It is safe for
// concurrent use.
type Issuer struct {
	keys   Keys
	issuer func() string
	rec    *audit.Recorder
	clock  clock.Clock
}

// New returns an Issuer for the keys, whose signing key must be an RSA
// key.
func New(o Options) (*Issuer, error) {
	keys := o.Keys
	if keys == nil {
		keys = staticKeys{o.Key}
	}
	if _, ok := keys.OIDCSigner().Public().(*rsa.PublicKey); !ok {
		return nil, fmt.Errorf("oidc: the signing key is a %T, not an RSA key", keys.OIDCSigner().Public())
	}
	i := &Issuer{keys: keys, issuer: o.Issuer, rec: o.Recorder, clock: o.Clock}
	if i.clock == nil {
		i.clock = clock.New()
	}
	return i, nil
}

// KeyID is a key's kid: the hex SHA-256 of its PKIX public key, as
// pki_keys records it.
func KeyID(k *rsa.PublicKey) string {
	// Marshalling an RSA public key can't fail.
	der, _ := x509.MarshalPKIXPublicKey(k)
	return pki.Fingerprint(der)
}

// URL returns the issuer URL, server.public_url without a trailing
// slash, or ErrNoIssuer.
func (i *Issuer) URL() (string, error) {
	u := strings.TrimRight(i.issuer(), "/")
	if u == "" {
		return "", ErrNoIssuer
	}
	return u, nil
}

// Discovery is the OpenID Provider Metadata document (OpenID Connect
// Discovery 1.0 §3), with what secret stores read. Tidepool has no
// authorization endpoint: its tokens are handed to agents, not obtained
// through a sign-in flow.
type Discovery struct {
	Issuer                           string   `json:"issuer"`
	JWKSURI                          string   `json:"jwks_uri"`
	ResponseTypesSupported           []string `json:"response_types_supported"`
	SubjectTypesSupported            []string `json:"subject_types_supported"`
	IDTokenSigningAlgValuesSupported []string `json:"id_token_signing_alg_values_supported"`
	ClaimsSupported                  []string `json:"claims_supported"`
}

// Claims names the private claims of a server's token (§7.19.3).
const (
	ClaimUser     = "user"
	ClaimTemplate = "template"
	ClaimVM       = "vm"
	ClaimStore    = "store"
	// ClaimAWSTags holds AWS session tags, in AWS's nested format:
	// principal_tags, each a list of one value, and transitive_tag_keys.
	ClaimAWSTags = "https://aws.amazon.com/tags"
)

// Discovery returns the discovery document, or ErrNoIssuer.
func (i *Issuer) Discovery() (Discovery, error) {
	u, err := i.URL()
	if err != nil {
		return Discovery{}, err
	}
	return Discovery{
		Issuer:                           u,
		JWKSURI:                          u + JWKSPath,
		ResponseTypesSupported:           []string{"id_token"},
		SubjectTypesSupported:            []string{"public"},
		IDTokenSigningAlgValuesSupported: []string{Algorithm},
		ClaimsSupported: []string{"iss", "sub", "aud", "exp", "nbf", "iat", "jti",
			ClaimUser, ClaimTemplate, ClaimVM, ClaimStore, ClaimAWSTags},
	}, nil
}

// JWK is an RSA public key as a JSON Web Key (RFC 7517, RFC 7518 §6.3).
type JWK struct {
	Kty string `json:"kty"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	N   string `json:"n"`
	E   string `json:"e"`
}

// JWKS is a JSON Web Key Set: the signing key, and during a rotation
// the key before or after it.
type JWKS struct {
	Keys []JWK `json:"keys"`
}

func publicJWK(kid string, k *rsa.PublicKey) JWK {
	return JWK{Kty: "RSA", Use: "sig", Alg: Algorithm, Kid: kid,
		N: b64(k.N.Bytes()), E: b64(big.NewInt(int64(k.E)).Bytes())}
}

// JWKS returns the published keys.
func (i *Issuer) JWKS() JWKS {
	var out JWKS
	for _, k := range i.keys.OIDCPublicKeys() {
		out.Keys = append(out.Keys, publicJWK(KeyID(k), k))
	}
	return out
}

// Request is a token to issue.
type Request struct {
	// Subject is the token's sub, such as vm:<id>.
	Subject string
	// Audience is the secret store's audience, the token's aud.
	Audience string
	// Claims are the private claims, such as user, template and vm.
	Claims map[string]string
	// SessionTags, when set, are the token's AWS session tags
	// (ClaimAWSTags): each a principal tag of the role session that
	// AssumeRoleWithWebIdentity makes, and transitive, so a role's
	// policy can tell users apart with ${aws:PrincipalTag/user}.
	SessionTags map[string]string
	// Target is what the audit entry names, and Details what it adds,
	// such as the secret store.
	Target  audit.Target
	Details map[string]any
}

// Token is an issued token. Value is the token itself, which is never
// logged or audited.
type Token struct {
	Value     string
	ID        string
	KeyID     string
	IssuedAt  time.Time
	ExpiresAt time.Time
}

// reserved are the registered claims a Request's Claims can't set.
var reserved = map[string]bool{"iss": true, "sub": true, "aud": true, "exp": true, "nbf": true, "iat": true, "jti": true}

// ValidAudience reports whether s can be a token's audience: 1 to
// MaxAudience bytes of printable characters.
func ValidAudience(s string) bool {
	if s == "" || len(s) > MaxAudience {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f || r == 0xfffd {
			return false
		}
	}
	return true
}

// Issue signs a token valid for TokenLifetime, audits it as
// oidc_token.issue with the actor in ctx, and returns it. A token whose
// entry can't be written isn't returned.
func (i *Issuer) Issue(ctx context.Context, r Request) (Token, error) {
	iss, err := i.URL()
	if err != nil {
		return Token{}, err
	}
	if !ValidAudience(r.Audience) {
		return Token{}, ErrAudience
	}
	now := i.clock.Now().UTC().Truncate(time.Second)
	key := i.keys.OIDCSigner()
	t := Token{ID: rand.Text(), KeyID: KeyID(key.Public().(*rsa.PublicKey)), IssuedAt: now, ExpiresAt: now.Add(TokenLifetime)}
	claims := map[string]any{}
	for k, v := range r.Claims {
		if reserved[k] {
			return Token{}, fmt.Errorf("oidc: the claim %q is set by the issuer", k)
		}
		claims[k] = v
	}
	if len(r.SessionTags) > 0 {
		tags := map[string][]string{}
		for k, v := range r.SessionTags {
			tags[k] = []string{v}
		}
		claims[ClaimAWSTags] = map[string]any{"principal_tags": tags, "transitive_tag_keys": slices.Sorted(maps.Keys(tags))}
	}
	claims["iss"] = iss
	claims["sub"] = r.Subject
	claims["aud"] = r.Audience
	claims["iat"] = now.Unix()
	claims["nbf"] = now.Unix()
	claims["exp"] = t.ExpiresAt.Unix()
	claims["jti"] = t.ID
	if t.Value, err = sign(key, t.KeyID, claims); err != nil {
		return Token{}, err
	}
	details := map[string]any{}
	for k, v := range r.Details {
		details[k] = v
	}
	details["jti"], details["sub"], details["aud"] = t.ID, r.Subject, r.Audience
	details["kid"], details["expires_at"] = t.KeyID, t.ExpiresAt.Format(time.RFC3339)
	err = i.rec.Record(ctx, audit.Entry{Action: IssueAction, Target: r.Target, Details: details})
	if err != nil {
		return Token{}, fmt.Errorf("oidc: auditing a token: %w", err)
	}
	return t, nil
}

// sign returns the compact JWS of the claims, signed by key, whose id is
// kid.
func sign(key crypto.Signer, kid string, claims map[string]any) (string, error) {
	// Maps of strings and numbers always marshal.
	header, _ := json.Marshal(map[string]string{"alg": Algorithm, "typ": "JWT", "kid": kid})
	payload, _ := json.Marshal(claims)
	input := b64(header) + "." + b64(payload)
	sum := sha256.Sum256([]byte(input))
	sig, err := key.Sign(rand.Reader, sum[:], crypto.SHA256)
	if err != nil {
		return "", fmt.Errorf("oidc: signing a token: %w", err)
	}
	return input + "." + b64(sig), nil
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

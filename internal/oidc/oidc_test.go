package oidc_test

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/logtest"
	"github.com/josegonzalez/tidepool/internal/oidc"
	"github.com/josegonzalez/tidepool/internal/store"
	"github.com/josegonzalez/tidepool/internal/store/storetest"
)

var (
	keyOnce sync.Once
	keys    [2]*rsa.PrivateKey
)

// testKeys are two RSA keys shared by the tests, since making one takes
// a while.
func testKeys(t *testing.T) [2]*rsa.PrivateKey {
	t.Helper()
	keyOnce.Do(func() {
		for i := range keys {
			keys[i], _ = rsa.GenerateKey(rand.Reader, 2048)
		}
	})
	return keys
}

type env struct {
	st    *store.Store
	clock *clock.Fake
	iss   *oidc.Issuer
	url   string
	logs  *logtest.Buffer
}

func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{st: storetest.New(t), clock: clock.NewFake(time.Date(2026, 12, 17, 10, 0, 0, 500, time.UTC)),
		url: "https://tidepool.example.com/", logs: &logtest.Buffer{}}
	rec := audit.New(audit.Options{Store: e.st, Clock: e.clock, Logger: slog.New(slog.NewJSONHandler(e.logs, nil))})
	e.iss = newIssuer(t, oidc.Options{Key: testKeys(t)[0], Issuer: func() string { return e.url }, Recorder: rec, Clock: e.clock})
	return e
}

func agentCtx() context.Context {
	return audit.WithActor(context.Background(), audit.Actor{Kind: audit.KindAgent, ID: "s1", Name: "vm:s1"})
}

func serverRequest() oidc.Request {
	return oidc.Request{Subject: "vm:s1", Audience: "sts.amazonaws.com",
		Claims: map[string]string{oidc.ClaimUser: "jose", oidc.ClaimTemplate: "go-dev", oidc.ClaimVM: "s1"},
		Target: audit.Target{Type: "vm", ID: "s1"}, Details: map[string]any{"store": "aws", "jti": "overridden"}}
}

func TestIssueVerifiesAgainstJWKS(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	tok, err := e.iss.Issue(agentCtx(), serverRequest())
	if err != nil {
		t.Fatal(err)
	}
	if !tok.IssuedAt.Equal(time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)) || tok.ExpiresAt.Sub(tok.IssuedAt) != oidc.TokenLifetime {
		t.Errorf("issued %v, expires %v", tok.IssuedAt, tok.ExpiresAt)
	}
	// The JWKS round-trips through JSON, as a secret store fetches it.
	b, _ := json.Marshal(e.iss.JWKS())
	var set oidc.JWKS
	if err := json.Unmarshal(b, &set); err != nil {
		t.Fatal(err)
	}
	claims, err := oidc.Verify(set, tok.Value, e.clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]any{
		"iss": "https://tidepool.example.com", "sub": "vm:s1", "aud": "sts.amazonaws.com",
		"user": "jose", "template": "go-dev", "vm": "s1", "jti": tok.ID,
		"iat": float64(tok.IssuedAt.Unix()), "nbf": float64(tok.IssuedAt.Unix()), "exp": float64(tok.ExpiresAt.Unix()),
	}
	if len(claims) != len(want) {
		t.Errorf("claims = %v, want %v", claims, want)
	}
	for k, v := range want {
		if claims[k] != v {
			t.Errorf("claim %s = %v, want %v", k, claims[k], v)
		}
	}
	var header map[string]string
	h, _ := base64.RawURLEncoding.DecodeString(strings.Split(tok.Value, ".")[0])
	_ = json.Unmarshal(h, &header)
	if header["alg"] != "RS256" || header["typ"] != "JWT" || header["kid"] != oidc.KeyID(&testKeys(t)[0].PublicKey) || tok.KeyID != header["kid"] {
		t.Errorf("header = %v, token kid %q", header, tok.KeyID)
	}

	// It stops verifying when it expires.
	e.clock.Advance(oidc.TokenLifetime)
	if _, err := oidc.Verify(set, tok.Value, e.clock.Now()); err == nil {
		t.Error("an expired token verified")
	}
	if _, err := oidc.Verify(set, tok.Value, tok.IssuedAt.Add(-time.Second)); err == nil {
		t.Error("a token verified before nbf")
	}
}

func TestIssueAudits(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	tok, err := e.iss.Issue(agentCtx(), serverRequest())
	if err != nil {
		t.Fatal(err)
	}
	var action, actor, target, details string
	err = e.st.ReadDB().QueryRowContext(t.Context(), `SELECT action, actor_name, target_type || '/' || target_id, details FROM audit_events`).
		Scan(&action, &actor, &target, &details)
	if err != nil {
		t.Fatal(err)
	}
	if action != oidc.IssueAction || actor != "vm:s1" || target != "vm/s1" {
		t.Errorf("entry = %s by %s on %s", action, actor, target)
	}
	var d map[string]any
	_ = json.Unmarshal([]byte(details), &d)
	if d["jti"] != tok.ID || d["aud"] != "sts.amazonaws.com" || d["kid"] != tok.KeyID || d["sub"] != "vm:s1" ||
		d["expires_at"] != tok.ExpiresAt.Format(time.RFC3339) {
		t.Errorf("details = %v", d)
	}
	sig := strings.Split(tok.Value, ".")[2]
	if strings.Contains(details, sig) || strings.Contains(e.logs.String(), sig) {
		t.Error("the token reached the audit log or the server log")
	}
}

func TestIssueRefuses(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	for name, mod := range map[string]func(*oidc.Request){
		"empty audience":    func(r *oidc.Request) { r.Audience = "" },
		"long audience":     func(r *oidc.Request) { r.Audience = strings.Repeat("a", oidc.MaxAudience+1) },
		"control character": func(r *oidc.Request) { r.Audience = "a\nb" },
		"invalid utf-8":     func(r *oidc.Request) { r.Audience = "a\xffb" },
	} {
		r := serverRequest()
		mod(&r)
		if _, err := e.iss.Issue(agentCtx(), r); !errors.Is(err, oidc.ErrAudience) {
			t.Errorf("%s: err = %v, want ErrAudience", name, err)
		}
	}
	r := serverRequest()
	r.Claims["aud"] = "other"
	if _, err := e.iss.Issue(agentCtx(), r); err == nil || !strings.Contains(err.Error(), `"aud"`) {
		t.Errorf("a reserved claim: err = %v", err)
	}
	e.url = ""
	if _, err := e.iss.Issue(agentCtx(), serverRequest()); !errors.Is(err, oidc.ErrNoIssuer) {
		t.Errorf("no issuer: err = %v", err)
	}
	var n int
	_ = e.st.ReadDB().QueryRowContext(t.Context(), `SELECT count(*) FROM audit_events`).Scan(&n)
	if n != 0 {
		t.Errorf("%d entries for refused tokens; the caller audits refusals", n)
	}
	if !oidc.ValidAudience(strings.Repeat("a", oidc.MaxAudience)) || !oidc.ValidAudience("//iam.googleapis.com/projects/1/x") {
		t.Error("a valid audience is refused")
	}
}

func TestIssueFailsWithoutAudit(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	_ = e.st.Close()
	if tok, err := e.iss.Issue(agentCtx(), serverRequest()); err == nil || tok.Value != "" {
		t.Errorf("Issue = %q, %v with the audit log unwritable", tok.Value, err)
	}
}

func TestDiscovery(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.url = "https://example.com/tidepool/"
	d, err := e.iss.Discovery()
	if err != nil {
		t.Fatal(err)
	}
	if d.Issuer != "https://example.com/tidepool" || d.JWKSURI != "https://example.com/tidepool/oidc/jwks" ||
		d.IDTokenSigningAlgValuesSupported[0] != "RS256" {
		t.Errorf("discovery = %+v", d)
	}
	e.url = ""
	if _, err := e.iss.Discovery(); !errors.Is(err, oidc.ErrNoIssuer) {
		t.Errorf("no issuer: err = %v", err)
	}
	if _, err := e.iss.URL(); !errors.Is(err, oidc.ErrNoIssuer) {
		t.Errorf("no issuer: URL err = %v", err)
	}
}

func TestJWKS(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	set := e.iss.JWKS()
	if len(set.Keys) != 1 {
		t.Fatalf("keys = %+v", set.Keys)
	}
	k := set.Keys[0]
	if k.Kty != "RSA" || k.Use != "sig" || k.Alg != "RS256" || k.E != "AQAB" || len(k.Kid) != 64 {
		t.Errorf("key = %+v", k)
	}
	// The set returned is a copy.
	set.Keys[0].Kid = "x"
	if e.iss.JWKS().Keys[0].Kid == "x" {
		t.Error("JWKS returned the issuer's own slice")
	}
}

func TestVerifyRefuses(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	tok, err := e.iss.Issue(agentCtx(), serverRequest())
	if err != nil {
		t.Fatal(err)
	}
	now := e.clock.Now()
	set := e.iss.JWKS()
	parts := strings.Split(tok.Value, ".")
	enc := func(v any) string { b, _ := json.Marshal(v); return base64.RawURLEncoding.EncodeToString(b) }
	other := newIssuer(t, oidc.Options{Key: testKeys(t)[1], Issuer: func() string { return "https://x" },
		Recorder: audit.New(audit.Options{Store: e.st, Clock: e.clock, Logger: slog.New(slog.NewJSONHandler(e.logs, nil))}), Clock: e.clock})
	otherTok, err := other.Issue(agentCtx(), serverRequest())
	if err != nil {
		t.Fatal(err)
	}
	otherParts := strings.Split(otherTok.Value, ".")
	badKey := oidc.JWKS{Keys: []oidc.JWK{set.Keys[0]}}
	badKey.Keys[0].E = "!!"
	for name, c := range map[string]struct {
		set   oidc.JWKS
		token string
	}{
		"not a JWS":       {set, "a.b"},
		"bad header":      {set, "!!." + parts[1] + "." + parts[2]},
		"none algorithm":  {set, enc(map[string]string{"alg": "none", "kid": tok.KeyID}) + "." + parts[1] + "."},
		"unknown kid":     {set, otherTok.Value},
		"bad signature":   {set, parts[0] + "." + parts[1] + ".!!"},
		"wrong signature": {set, parts[0] + "." + parts[1] + "." + otherParts[2]},
		"changed claims":  {set, parts[0] + "." + enc(map[string]any{"sub": "vm:s2"}) + "." + parts[2]},
		"unreadable key":  {badKey, tok.Value},
	} {
		if _, err := oidc.Verify(c.set, c.token, now); err == nil {
			t.Errorf("%s: verified", name)
		}
	}
	// A token whose signed claims aren't JSON.
	if _, err := oidc.Verify(set, parts[0]+".!!."+parts[2], now); err == nil {
		t.Error("unreadable claims verified")
	}
	// Both keys verify when a set carries both, as during a rotation.
	both := oidc.JWKS{Keys: append(set.Keys, other.JWKS().Keys...)}
	for _, v := range []string{tok.Value, otherTok.Value} {
		if _, err := oidc.Verify(both, v, now); err != nil {
			t.Errorf("a set of both keys: %v", err)
		}
	}
}

func newIssuer(t *testing.T, o oidc.Options) *oidc.Issuer {
	t.Helper()
	i, err := oidc.New(o)
	if err != nil {
		t.Fatal(err)
	}
	return i
}

// failingSigner is an RSA key whose signing fails, as a KMS that can't
// be reached would.
type failingSigner struct{ *rsa.PrivateKey }

func (failingSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errors.New("unreachable")
}

func TestNewRefusesOtherKeys(t *testing.T) {
	t.Parallel()
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := oidc.New(oidc.Options{Key: k}); err == nil {
		t.Error("an Ed25519 key was taken")
	}
}

func TestIssueSignFails(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	iss := newIssuer(t, oidc.Options{Key: failingSigner{testKeys(t)[0]}, Issuer: func() string { return "https://x" },
		Recorder: audit.New(audit.Options{Store: e.st}), Clock: e.clock})
	if _, err := iss.Issue(agentCtx(), serverRequest()); err == nil || !strings.Contains(err.Error(), "unreachable") {
		t.Errorf("err = %v", err)
	}
	// The issuer's default clock is the system's.
	iss = newIssuer(t, oidc.Options{Key: testKeys(t)[0], Issuer: func() string { return "https://x" },
		Recorder: audit.New(audit.Options{Store: e.st})})
	tok, err := iss.Issue(agentCtx(), serverRequest())
	if err != nil || time.Since(tok.IssuedAt) > time.Minute {
		t.Errorf("Issue = %v, %v", tok.IssuedAt, err)
	}
}

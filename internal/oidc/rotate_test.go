package oidc_test

import (
	"crypto"
	"crypto/rsa"
	"encoding/base64"
	"strings"
	"sync"
	"testing"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/oidc"
	"github.com/josegonzalez/tidepool/internal/store/storetest"
)

// rotating is a key source whose signing key and published keys a test
// changes, as a rotation does (§8.7.4).
type rotating struct {
	mu        sync.Mutex
	signer    *rsa.PrivateKey
	published []*rsa.PublicKey
}

func (r *rotating) OIDCSigner() crypto.Signer {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.signer
}

func (r *rotating) OIDCPublicKeys() []*rsa.PublicKey {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.published
}

func (r *rotating) set(signer *rsa.PrivateKey, published ...*rsa.PublicKey) {
	r.mu.Lock()
	r.signer, r.published = signer, published
	r.mu.Unlock()
}

// TestIssuerFollowsARotation publishes the next key beside the signing
// one, then signs with it: the JWKS and the tokens' kid follow at once.
func TestIssuerFollowsARotation(t *testing.T) {
	t.Parallel()
	ks := testKeys(t)
	old, next := ks[0], ks[1]
	src := &rotating{}
	src.set(old, &old.PublicKey)
	iss := newIssuer(t, oidc.Options{Keys: src, Issuer: func() string { return "https://x" },
		Recorder: audit.New(audit.Options{Store: storetest.New(t)})})
	kid := func(k *rsa.PrivateKey) string { return oidc.KeyID(&k.PublicKey) }

	src.set(old, &old.PublicKey, &next.PublicKey)
	jwks := iss.JWKS()
	if len(jwks.Keys) != 2 || jwks.Keys[0].Kid != kid(old) || jwks.Keys[1].Kid != kid(next) {
		t.Fatalf("JWKS during publish = %+v", jwks)
	}
	tok, err := iss.Issue(agentCtx(), serverRequest())
	if err != nil || tok.KeyID != kid(old) {
		t.Fatalf("token during publish: kid %q, %v", tok.KeyID, err)
	}
	src.set(next, &next.PublicKey, &old.PublicKey)
	tok, err = iss.Issue(agentCtx(), serverRequest())
	if err != nil || tok.KeyID != kid(next) {
		t.Fatalf("token after activation: kid %q, %v", tok.KeyID, err)
	}
	header, _ := base64.RawURLEncoding.DecodeString(strings.SplitN(tok.Value, ".", 2)[0])
	if !strings.Contains(string(header), kid(next)) {
		t.Error("the token's header names another key")
	}
}

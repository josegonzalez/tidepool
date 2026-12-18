package agent

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/tunnel"
)

// maxResponse bounds a response body the agent reads.
const maxResponse = 64 << 10

// APIError is a refusal from the control server.
type APIError struct {
	Status     int
	Code       string
	Message    string
	RetryAfter time.Duration
}

func (e *APIError) Error() string {
	return fmt.Sprintf("agent: the control server answered %d %s: %s", e.Status, e.Code, e.Message)
}

// tlsConfig is the agent's TLS configuration for the agent listener:
// TLS 1.3, trusting only the TLS CA, presenting cert when given.
func tlsConfig(roots *x509.CertPool, now func() time.Time, cert *tls.Certificate) *tls.Config {
	c := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, Time: now, NextProtos: []string{"http/1.1"}}
	if cert != nil {
		c.Certificates = []tls.Certificate{*cert}
	}
	return c
}

// post sends body as JSON to the agent listener and decodes the answer
// into out, presenting cert when given.
func (a *Agent) post(ctx context.Context, path string, cert *tls.Certificate, body, out any) error {
	b, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.url+path, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	// Each request has a connection of its own, which the server closes
	// for a join, so nothing is pooled.
	tr := &http.Transport{TLSClientConfig: tlsConfig(a.roots, a.clock.Now, cert), DialContext: a.dial, DisableKeepAlives: true,
		TLSHandshakeTimeout: tunnel.HandshakeTimeout, ResponseHeaderTimeout: tunnel.ResponseTimeout}
	defer tr.CloseIdleConnections()
	resp, err := (&http.Client{Transport: tr, CheckRedirect: tunnel.NoRedirects}).Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return responseError(resp, data)
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("agent: reading the control server's answer: %w", err)
	}
	return nil
}

// responseError reads a refusal.
func responseError(resp *http.Response, data []byte) error {
	e := &APIError{Status: resp.StatusCode}
	var body gen.Error
	if json.Unmarshal(data, &body) == nil {
		e.Code, e.Message = body.Error.Code, body.Error.Message
	}
	if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && s > 0 {
		e.RetryAfter = time.Duration(s) * time.Second
	}
	return e
}

// join exchanges a join token for a new identity (POST /agent/join),
// without presenting any certificate.
func (a *Agent) join(ctx context.Context, token string) (Identity, error) {
	k, csr := newKey()
	var c gen.AgentCertificate
	if err := a.post(ctx, "/agent/join", nil, gen.AgentJoinRequest{Token: token, Csr: csr}, &c); err != nil {
		return Identity{}, err
	}
	return identityFrom(k, []byte(c.Certificate))
}

// renew exchanges the current identity for a new one (POST
// /agent/renew). The server revokes the current certificate at once.
func (a *Agent) renew(ctx context.Context, cur Identity) (Identity, error) {
	k, csr := newKey()
	var c gen.AgentCertificate
	if err := a.post(ctx, "/agent/renew", &cur.Cert, gen.AgentRenewRequest{Csr: csr}, &c); err != nil {
		return Identity{}, err
	}
	return identityFrom(k, []byte(c.Certificate))
}

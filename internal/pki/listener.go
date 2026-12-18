package pki

import (
	"crypto/tls"
	"sync"
)

// AgentTLSConfig returns the TLS configuration of the agent listener
// (§13.12): TLS 1.3 and HTTP/1.1 only, a server certificate from the TLS
// CA naming host, made again once half its lifetime has passed, and
// client certificates verified against the TLS CA when the client sends
// one. A request without one, such as /agent/join, still connects; the
// route's access rule decides whether it needs one.
func (p *PKI) AgentTLSConfig(host string) (*tls.Config, error) {
	first, err := p.IssueServer(host)
	if err != nil {
		return nil, err
	}
	var mu sync.Mutex
	current := first
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		NextProtos: []string{"http/1.1"},
		ClientAuth: tls.VerifyClientCertIfGiven,
		ClientCAs:  p.CertPool(),
		Time:       p.clock.Now,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			mu.Lock()
			defer mu.Unlock()
			leaf := current.Leaf
			if !p.clock.Now().Before(leaf.NotBefore.Add(leaf.NotAfter.Sub(leaf.NotBefore) / 2)) {
				// On a failure the one in use, still valid for half its
				// life, is kept.
				if next, err := p.IssueServer(host); err == nil {
					current = next
				}
			}
			return current, nil
		},
	}, nil
}

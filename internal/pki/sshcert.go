package pki

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"time"

	"golang.org/x/crypto/ssh"
)

// UserCertLifetime is how long a certificate the gateway logs in to a
// server's sshd with is valid (§7.11.3, §8.7.1).
const UserCertLifetime = time.Hour

// UserCertSkew is how far before it is signed a certificate is valid
// from, so a server whose clock is a little behind still takes it.
const UserCertSkew = time.Minute

// UserCertRequest is what SignUserCert signs.
type UserCertRequest struct {
	// Key is the public key the certificate is for: the gateway's
	// own key for one connection, never a user's key.
	Key ssh.PublicKey
	// Principal is the one login the certificate names. Required.
	Principal string
	// Also are more names that may log in with it: a registered host's
	// certificate names the plain login too until its sshd takes the one
	// that names the host.
	Also []string
	// KeyID names the certificate in sshd's logs.
	KeyID string
	// Extensions and CriticalOptions are the certificate's (see
	// ssh.Permissions); nil is none.
	Extensions      map[string]string
	CriticalOptions map[string]string
	// Until ends it before UserCertLifetime does, when it isn't zero.
	Until time.Time
}

// SignUserCert signs a user certificate with the active SSH CA, valid for
// UserCertLifetime, or until r.Until, from now (from UserCertSkew before now). The serial is
// random.
func (p *PKI) SignUserCert(r UserCertRequest) (*ssh.Certificate, error) {
	if r.Key == nil || r.Principal == "" {
		return nil, errors.New("pki: a user certificate needs a key and a principal")
	}
	now := p.clock.Now()
	until := now.Add(UserCertLifetime)
	if !r.Until.IsZero() && r.Until.Before(until) {
		until = r.Until
	}
	var serial [8]byte
	_, _ = rand.Read(serial[:])
	c := &ssh.Certificate{
		Key:             r.Key,
		Serial:          binary.BigEndian.Uint64(serial[:]),
		CertType:        ssh.UserCert,
		KeyId:           r.KeyID,
		ValidPrincipals: append([]string{r.Principal}, r.Also...),
		ValidAfter:      uint64(now.Add(-UserCertSkew).Unix()), //nolint:gosec // the clock is after 1970
		ValidBefore:     uint64(until.Unix()),                  //nolint:gosec // the clock is after 1970
		Permissions: ssh.Permissions{
			CriticalOptions: maps.Clone(r.CriticalOptions),
			Extensions:      maps.Clone(r.Extensions),
		},
	}
	if err := c.SignCert(rand.Reader, p.SSHCA()); err != nil {
		return nil, fmt.Errorf("pki: signing a user certificate: %w", err)
	}
	return c, nil
}

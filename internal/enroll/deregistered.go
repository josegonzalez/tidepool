package enroll

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/josegonzalez/tidepool/internal/pki"
)

// Cleanup is what the agent of a deregistered host undid there and what it
// left, in words for an admin (§7.35.11).
type Cleanup struct {
	Removed []string `json:"removed"`
	Left    []string `json:"left"`
}

// HostGone finds the recorded deregistration of a host (Options.HostGone).
type HostGone func(ctx context.Context, id string, issued time.Time, did *Cleanup) (removeHomes, gone bool, err error)

// deregisteredWindow is how far the time an agent signed may be from the
// server's.
const deregisteredWindow = 5 * time.Minute

// ErrStale means that an agent signed another time than the server's.
var ErrStale = errors.New("enroll: the request was signed at another time than the control server's")

// DeregisteredDigest is what an agent signs, with its certificate's key, to
// ask at the time at whether its host is deregistered and to say what it
// undid there (report, "" for nothing).
func DeregisteredDigest(serial, host string, at time.Time, report string) []byte {
	h := sha256.New()
	for _, part := range []string{"tidepool: is this host deregistered", serial, host, strconv.FormatInt(at.Unix(), 10), report} {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(part)))
		_, _ = h.Write(n[:])
		_, _ = h.Write([]byte(part))
	}
	return h.Sum(nil)
}

// DeregisteredRequest is a host's agent asking whether its host is
// deregistered, with its certificate, which was revoked with the host and may
// have expired since.
type DeregisteredRequest struct {
	Cert *x509.Certificate
	// At is when it was signed, Report what the agent undid, as signed, and
	// Did what that says, nil for nothing.
	At     time.Time
	Report string
	Did    *Cleanup
	// Signature is of DeregisteredDigest.
	Signature []byte
}

// Deregistered returns the id of the deregistered host whose agent asks,
// and whether the homes of the accounts it made go too. gone is false
// unless that very host's deregistration is recorded, after the certificate
// was issued: a host that is live, or that a restored database doesn't know,
// is never said to be gone. ErrCertInvalid means that the certificate isn't
// one of this server's for a host, that another agent of the host replaced
// it, or that the signature isn't its key's.
func (s *Service) Deregistered(ctx context.Context, r DeregisteredRequest) (host string, removeHomes, gone bool, err error) {
	c := r.Cert
	id, err := pki.AgentIdentity(c)
	if err != nil || id.Kind != pki.KindHost {
		return "", false, false, ErrCertInvalid
	}
	serial := pki.SerialString(c.SerialNumber.Bytes())
	key, ok := c.PublicKey.(*ecdsa.PublicKey)
	if !ok || !ecdsa.VerifyASN1(key, DeregisteredDigest(serial, id.ID, r.At, r.Report), r.Signature) {
		return "", false, false, ErrCertInvalid
	}
	// It was valid when it was made. It says who asks, and nothing of
	// whether they still may do anything else.
	if _, err := c.Verify(x509.VerifyOptions{Roots: s.pki.CertPool(), CurrentTime: c.NotBefore.Add(time.Second),
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return "", false, false, ErrCertInvalid
	}
	if s.clock.Now().Sub(r.At).Abs() > deregisteredWindow {
		return "", false, false, ErrStale
	}
	// The row may be gone (Purge).
	var reason string
	err = s.st.ReadDB().QueryRowContext(ctx, `SELECT coalesce(revoke_reason, '') FROM agent_certs WHERE serial = ?`, serial).Scan(&reason)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", false, false, fmt.Errorf("enroll: reading the certificate %s: %w", serial, err)
	}
	if reason == ReasonRejoined {
		return "", false, false, ErrCertInvalid
	}
	if s.hostGone == nil {
		return "", false, false, nil
	}
	removeHomes, gone, err = s.hostGone(ctx, id.ID, c.NotBefore, r.Did)
	return id.ID, removeHomes, gone, err
}

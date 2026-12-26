package gateway

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"strconv"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/hosts"
	"github.com/josegonzalez/tidepool/internal/pki"
)

// tryTimeout bounds asking a host's sshd about a certificate, whose agent
// waits for the answer.
const tryTimeout = 15 * time.Second

// errAsked ends a login once sshd has said that it takes the certificate.
var errAsked = errors.New("gateway: sshd was only asked")

// askSigner has a client offer a certificate and stop before it signs: sshd
// answers an offer only when the certificate may log in, and lets nobody in
// without a signature.
type askSigner struct {
	ssh.Signer
	taken bool
}

func (a *askSigner) Sign(io.Reader, []byte) (*ssh.Signature, error) {
	a.taken = true
	return nil, errAsked
}

// SignWithAlgorithm is what the client calls instead of Sign where it can.
func (a *askSigner) SignWithAlgorithm(io.Reader, []byte, string) (*ssh.Signature, error) {
	return a.Sign(nil, nil)
}

// TryHostName asks the sshd of a registered host whether it takes a
// certificate that names the host alone for the login (hosts.Options.TryName).
// Nobody is logged in, and the host key isn't checked, as the certificate
// is worth nothing without its key, which never leaves the gateway. An
// error says that sshd didn't answer the question.
func (s *Server) TryHostName(ctx context.Context, h hosts.Host, login string) (bool, error) {
	if s.o.DialHost == nil {
		return false, errors.New("this gateway reaches no registered hosts")
	}
	ctx, cancel := context.WithTimeout(ctx, tryTimeout)
	defer cancel()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	key, _ := ssh.NewSignerFromSigner(priv)
	cert, err := s.o.CA.SignUserCert(pki.UserCertRequest{Key: key.PublicKey(), Principal: hosts.CertPrefix(h.ID) + login,
		KeyID:           "tidepool:check:" + pki.Identity{Kind: pki.KindHost, ID: h.ID}.String(),
		CriticalOptions: map[string]string{"source-address": tunnelSource}})
	if err != nil {
		return false, err
	}
	nc, err := s.o.DialHost(ctx, h)
	if err != nil {
		return false, err
	}
	defer func() { _ = nc.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = nc.Close() })
	defer stop()
	signer, _ := ssh.NewCertSigner(cert, key)
	ask := &askSigner{Signer: signer}
	cc, _, _, err := ssh.NewClientConn(nc, net.JoinHostPort(h.Name, strconv.Itoa(SSHPort)), &ssh.ClientConfig{User: login,
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(ask)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), //nolint:gosec // nothing is sent that is worth anything to another machine
		ClientVersion:   s.o.Version})
	switch {
	case err == nil:
		_ = cc.Close()
		return false, errors.New("sshd let the login in without a key")
	case ask.taken:
		return true, nil
	case refusedLogin(err):
		return false, nil
	}
	return false, err
}

package agent

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
)

// caBundleFile holds, in the state directory, the TLS CA bundle the
// control server last sent over a verified connection (§8.7.4).
const caBundleFile = "ca-bundle.pem"

// trust is the TLS CA roots the agent trusts: the bundle the control
// server last sent, saved in the state directory, and the CA file
// user-data wrote, which is read again for each connection, as the join
// token is, so a start's fresh user-data counts at once (§8.7.4).
type trust struct {
	dir  string
	file func() ([]byte, error)
	log  *slog.Logger

	mu     sync.Mutex
	fileCA []byte
	stored []byte
}

// newTrust starts from the CA file's contents, initial, and the bundle
// saved in dir, when it holds certificates.
func newTrust(dir string, initial []byte, file func() ([]byte, error), log *slog.Logger) *trust {
	t := &trust{dir: dir, file: file, log: log, fileCA: initial}
	if b, err := os.ReadFile(filepath.Join(dir, caBundleFile)); err == nil && len(certificates(b)) > 0 { // #nosec G304 -- the operator's state directory.
		t.stored = b
	}
	return t
}

// certificates returns the certificates a PEM bundle holds, skipping
// blocks that aren't certificates or don't parse.
func certificates(data []byte) []*x509.Certificate {
	var out []*x509.Certificate
	for rest := data; ; {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			return out
		}
		if b.Type != "CERTIFICATE" {
			continue
		}
		if c, err := x509.ParseCertificate(b.Bytes); err == nil {
			out = append(out, c)
		}
	}
}

// reload reads the CA file again, keeping what it last read when the
// file can't be read or holds no certificate.
func (t *trust) reload() {
	if t.file == nil {
		return
	}
	b, err := t.file()
	if err == nil && len(certificates(b)) == 0 {
		err = errors.New("it holds no PEM certificate")
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if err != nil {
		t.log.Warn("agent: reading the CA file failed; trusting what it held before", slog.String("error", err.Error()))
		return
	}
	t.fileCA = b
}

// all returns every trusted root.
func (t *trust) all() []*x509.Certificate {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append(certificates(t.stored), certificates(t.fileCA)...)
}

// pool reads the CA file again and returns a pool of every trusted
// root, for a new connection.
func (t *trust) pool() *x509.CertPool {
	t.reload()
	p := x509.NewCertPool()
	for _, c := range t.all() {
		p.AddCert(c)
	}
	return p
}

// keys returns the ECDSA keys of the trusted roots, which sign the agent
// binaries (§7.6.4).
func (t *trust) keys() []*ecdsa.PublicKey {
	var out []*ecdsa.PublicKey
	for _, c := range t.all() {
		if k, ok := c.PublicKey.(*ecdsa.PublicKey); ok {
			out = append(out, k)
		}
	}
	return out
}

// save keeps the bundle the control server sent over a verified
// connection, as the join and renew answers and the plan carry it. A
// bundle with no certificate, or the one already kept, changes nothing.
// When saving fails the bundle is kept in memory.
func (t *trust) save(bundle []byte) {
	if len(certificates(bundle)) == 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if bytes.Equal(bundle, t.stored) {
		return
	}
	t.stored = append([]byte(nil), bundle...)
	err := os.MkdirAll(t.dir, 0o700)
	if err == nil {
		err = writeFile(t.dir, caBundleFile, t.stored)
	}
	if err != nil {
		t.log.Error("agent: saving the CA bundle failed; keeping it in memory", slog.String("error", err.Error()))
		return
	}
	t.log.Info("agent: the control server's CA bundle changed", slog.Int("roots", len(certificates(t.stored))))
}

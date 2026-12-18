package agent

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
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

// caFileSumFile holds, beside the bundle, the SHA-256 of the CA file as
// it was when the bundle was saved.
const caFileSumFile = "ca-bundle.ca-file.sha256"

// trust is the TLS CA roots the agent trusts (§8.7.4). The bundle the
// control server last sent, saved in the state directory, is
// authoritative, so a retired root stops being trusted even though the
// CA file user-data wrote still names it. The CA file's roots are
// trusted while no bundle is saved, and when the file has changed since
// the bundle was saved, which a start's fresh user-data does. The file
// is read again for each connection, as the join token is, so fresh
// user-data counts at once.
type trust struct {
	dir  string
	file func() ([]byte, error)
	log  *slog.Logger

	mu     sync.Mutex
	fileCA []byte
	stored []byte
	// storedSum is the SHA-256 of the CA file when stored was saved.
	storedSum string
}

// newTrust starts from the CA file's contents, initial, and the bundle
// saved in dir, when it holds certificates.
func newTrust(dir string, initial []byte, file func() ([]byte, error), log *slog.Logger) *trust {
	t := &trust{dir: dir, file: file, log: log, fileCA: initial}
	if b, err := os.ReadFile(filepath.Join(dir, caBundleFile)); err == nil && len(certificates(b)) > 0 { // #nosec G304 -- the operator's state directory.
		t.stored = b
		if s, err := os.ReadFile(filepath.Join(dir, caFileSumFile)); err == nil { // #nosec G304 -- the operator's state directory.
			t.storedSum = string(bytes.TrimSpace(s))
		}
	}
	return t
}

// sum returns the hex SHA-256 of data.
func sum(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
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

// all returns every trusted root: the saved bundle's, and the CA file's
// while there is no saved bundle or the file has changed since it was
// saved.
func (t *trust) all() []*x509.Certificate {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := certificates(t.stored)
	if len(out) == 0 || sum(t.fileCA) != t.storedSum {
		out = append(out, certificates(t.fileCA)...)
	}
	return out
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
// connection, as the join and renew answers and the plan carry it, with
// the SHA-256 of the CA file it was sent beside, so the file's roots
// stop counting until the file changes. A bundle with no certificate, or
// the one already kept beside the same CA file, changes nothing. When
// saving fails the bundle is kept in memory.
func (t *trust) save(bundle []byte) {
	if len(certificates(bundle)) == 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	fileSum := sum(t.fileCA)
	changed := !bytes.Equal(bundle, t.stored)
	if !changed && fileSum == t.storedSum {
		return
	}
	t.stored, t.storedSum = append([]byte(nil), bundle...), fileSum
	err := os.MkdirAll(t.dir, 0o700)
	if err == nil {
		err = writeFile(t.dir, caBundleFile, t.stored)
	}
	if err == nil {
		err = writeFile(t.dir, caFileSumFile, []byte(fileSum+"\n"))
	}
	if err != nil {
		t.log.Error("agent: saving the CA bundle failed; keeping it in memory", slog.String("error", err.Error()))
		return
	}
	if changed {
		t.log.Info("agent: the control server's CA bundle changed", slog.Int("roots", len(certificates(t.stored))))
	}
}

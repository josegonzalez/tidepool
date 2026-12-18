// Package agentbin serves the agent binaries the control server hands to
// servers (PRD §7.6.4, §13.12): GET /agent/download on the main listener
// for cloud-init installs, and GET /agent/binary on the agent listener
// for agents that upgrade themselves.
//
// The control server serves the binaries of its own version, one per
// architecture the agent is built for (linux amd64 and arm64). At
// startup it hashes each and signs the hash, with the architecture and
// the version, with the TLS CA's key; the answer carries the version,
// the hash and the signature in headers, and an agent checks them
// against the CA certificate it already trusts (Verify) before it
// replaces itself.
package agentbin

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"sync"
)

// Arches are the architectures the agent is built for, all Linux (§7.6).
var Arches = []string{"amd64", "arm64"}

// The headers of a binary's answer, and of every answer on the agent
// listener (Version).
const (
	// HeaderVersion names the control server's version on every answer
	// of the agent listener, so an agent sees when it differs from its
	// own.
	HeaderVersion = "Tidepool-Version"
	// HeaderBinaryVersion is the served binary's version.
	HeaderBinaryVersion = "Tidepool-Agent-Version"
	// HeaderSHA256 is the served binary's SHA-256, in hex.
	HeaderSHA256 = "Tidepool-Agent-Sha256"
	// HeaderSignature is the TLS CA's signature of Message, base64.
	HeaderSignature = "Tidepool-Agent-Signature"
)

// MaxSize bounds a binary the server serves and an agent downloads.
const MaxSize = 256 << 20

// Binary is one architecture's agent binary.
type Binary struct {
	Arch      string
	Version   string
	Path      string
	Size      int64
	SHA256    [sha256.Size]byte
	Signature []byte
}

// prefix starts every message the TLS CA signs for a binary. Its first
// byte, 't', can't start a DER SEQUENCE (0x30), the start of every
// certificate and other X.509 structure the CA signs, so no signature
// of a binary can be taken for one of those, nor the other way round.
const prefix = "tidepool-agent-binary-v1\x00"

// Message is what the TLS CA signs for a binary: prefix, then the
// architecture and the version, each ended by a NUL, which neither can
// hold, and the binary's SHA-256.
func Message(arch, version string, sum [sha256.Size]byte) []byte {
	m := make([]byte, 0, len(prefix)+len(arch)+len(version)+2+sha256.Size)
	m = append(m, prefix...)
	m = append(m, arch...)
	m = append(m, 0)
	m = append(m, version...)
	m = append(m, 0)
	return append(m, sum[:]...)
}

// Verify reports whether sig is ca's signature of the binary arch and
// version name whose SHA-256 is sum.
func Verify(ca *ecdsa.PublicKey, arch, version string, sum [sha256.Size]byte, sig []byte) bool {
	d := sha256.Sum256(Message(arch, version, sum))
	return ecdsa.VerifyASN1(ca, d[:], sig)
}

// Options configures Load.
type Options struct {
	// Dir holds the binaries, as Dir/linux/<arch>/tidepool.
	Dir string
	// Self is the server's own executable and SelfArch its
	// architecture, served for SelfArch when Dir has no binary for it.
	// SelfArch is empty when the server doesn't run on Linux.
	Self, SelfArch string
	// Version is the server's version, which the binaries share.
	Version string
	// Signer is the TLS CA's key (pki.PKI.BinarySigner).
	Signer crypto.Signer
	Logger *slog.Logger
}

// Store is the binaries found at startup.
type Store struct {
	version string
	mu      sync.RWMutex
	bins    map[string]Binary
}

// Load finds, hashes and signs the binary of each architecture. An
// architecture without one is logged and answered 404 agent_unavailable.
func Load(o Options) (*Store, error) {
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	s := &Store{version: o.Version, bins: map[string]Binary{}}
	for _, arch := range Arches {
		path := filepath.Join(o.Dir, "linux", arch, "tidepool")
		if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) && arch == o.SelfArch && o.Self != "" {
			path = o.Self
		}
		b, err := load(path, arch, o.Version, o.Signer)
		if errors.Is(err, fs.ErrNotExist) {
			o.Logger.Info("agent binaries: none for this architecture; agents on it can't download or upgrade",
				slog.String("arch", arch), slog.String("path", path))
			continue
		}
		if err != nil {
			return nil, err
		}
		s.bins[arch] = b
		o.Logger.Info("agent binaries: serving", slog.String("arch", arch), slog.String("path", path),
			slog.String("version", o.Version), slog.String("sha256", hex.EncodeToString(b.SHA256[:])))
	}
	return s, nil
}

// load hashes and signs one binary.
func load(path, arch, version string, signer crypto.Signer) (Binary, error) {
	f, err := os.Open(path) // #nosec G304 -- the operator's binaries.
	if err != nil {
		return Binary{}, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return Binary{}, fmt.Errorf("agent binaries: %w", err)
	}
	if !fi.Mode().IsRegular() || fi.Size() > MaxSize {
		return Binary{}, fmt.Errorf("agent binaries: %s must be a regular file of at most %d bytes", path, MaxSize)
	}
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return Binary{}, fmt.Errorf("agent binaries: reading %s: %w", path, err)
	}
	b := Binary{Arch: arch, Version: version, Path: path, Size: n}
	h.Sum(b.SHA256[:0])
	if b.Signature, err = sign(signer, b); err != nil {
		return Binary{}, fmt.Errorf("agent binaries: signing %s: %w", path, err)
	}
	return b, nil
}

// sign signs a binary's Message.
func sign(signer crypto.Signer, b Binary) ([]byte, error) {
	d := sha256.Sum256(Message(b.Arch, b.Version, b.SHA256))
	return signer.Sign(rand.Reader, d[:], crypto.SHA256)
}

// Resign signs every binary again with signer, as when a rotated TLS CA
// becomes active (§8.7.4). On a failure the binaries keep the
// signatures they had.
func (s *Store) Resign(signer crypto.Signer) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := make(map[string]Binary, len(s.bins))
	for arch, b := range s.bins {
		sig, err := sign(signer, b)
		if err != nil {
			return fmt.Errorf("agent binaries: signing %s again: %w", b.Path, err)
		}
		b.Signature = sig
		next[arch] = b
	}
	s.bins = next
	return nil
}

// Get returns arch's binary.
func (s *Store) Get(arch string) (Binary, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	b, ok := s.bins[arch]
	return b, ok
}

// Version is the server's version.
func (s *Store) Version() string { return s.version }

// known reports whether arch is one the agent is built for.
func known(arch string) bool { return slices.Contains(Arches, arch) }

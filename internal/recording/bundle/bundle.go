// Package bundle writes and verifies a recording's signed export bundle
// (PRD §7.30.3): a gzipped tar of the recording's .cast file, its
// session's metadata and its related audit events, with a manifest of
// each file's size and SHA-256, and an SSH signature of the manifest
// (sshsig.go) by the installation's key, the gateway host key, which
// users already know the installation by and which is never rotated
// (§8.7.4), so a bundle verifies however old it is.
//
// The entries come in a fixed order, the manifest and its signature
// last, so a bundle is written as the recording streams, from the
// control server's disk or from its archive, without a temporary file:
//
//	session.json   the session and its recording, as the API shows them
//	audit.jsonl    the related audit events, oldest first, one per line
//	recording.cast the recording
//	manifest.json  the files' names, sizes and SHA-256
//	manifest.sig   an SSH signature of manifest.json
//
// Anyone can check a bundle without Tidepool:
//
//	tar xzf bundle.tar.gz
//	ssh-keygen -Y verify -f allowed_signers -I tidepool -n tidepool-recording-export \
//	  -s manifest.sig < manifest.json
//
// and compare each file's SHA-256 with the manifest's.
package bundle

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// Namespace is the SSH signature namespace of a bundle's manifest.
const Namespace = "tidepool-recording-export"

// Format is the manifest format this package writes and reads.
const Format = 1

// The entries' names.
const (
	SessionName  = "session.json"
	AuditName    = "audit.jsonl"
	CastName     = "recording.cast"
	ManifestName = "manifest.json"
	SigName      = "manifest.sig"
)

// maxSmall is the most a manifest, a signature or the metadata may be
// when read back.
const maxSmall = 64 << 20

// Manifest lists a bundle's files.
type Manifest struct {
	Format      int       `json:"format"`
	RecordingID string    `json:"recording_id"`
	SessionID   string    `json:"session_id"`
	CreatedAt   time.Time `json:"created_at"`
	// Installation is the control server's public URL, when it has one.
	Installation string `json:"installation,omitempty"`
	Signer       Signer `json:"signer"`
	Files        []File `json:"files"`
}

// Signer names the key that signs the manifest.
type Signer struct {
	// PublicKey is in authorized_keys form.
	PublicKey   string `json:"public_key"`
	Fingerprint string `json:"fingerprint"`
}

// File is one of a bundle's files.
type File struct {
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// Input is what a bundle holds.
type Input struct {
	Signer       ssh.Signer
	RecordingID  string
	SessionID    string
	Installation string
	CreatedAt    time.Time
	// Session is session.json's content.
	Session []byte
	// Audit is audit.jsonl, of AuditSize bytes, read as it is written so
	// it is never held whole; when AuditSHA256 is set it must have that
	// SHA-256, as the recording must.
	Audit       io.Reader
	AuditSize   int64
	AuditSHA256 string
	// Cast is the recording, of CastSize bytes; when CastSHA256 is set,
	// the recording must have that SHA-256, or the bundle is left
	// without its manifest and Write fails.
	Cast       io.Reader
	CastSize   int64
	CastSHA256 string
}

// ErrMismatch means the recording, or the audit entries, read weren't
// the ones expected.
var ErrMismatch = errors.New("bundle: a file doesn't match its expected size and SHA-256")

// Write writes the bundle to w and returns its manifest's SHA-256.
func Write(w io.Writer, in Input) (string, error) {
	pub := in.Signer.PublicKey()
	m := Manifest{Format: Format, RecordingID: in.RecordingID, SessionID: in.SessionID, CreatedAt: in.CreatedAt.UTC(),
		Installation: in.Installation, Signer: SignerOf(pub)}
	gz := gzip.NewWriter(w)
	tw := tar.NewWriter(gz)
	add := func(name string, size int64, r io.Reader) (File, error) {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: size, ModTime: m.CreatedAt,
			Typeflag: tar.TypeReg, Format: tar.FormatPAX}); err != nil {
			return File{}, err
		}
		h := sha256.New()
		n, err := io.Copy(io.MultiWriter(tw, h), io.LimitReader(r, size))
		if err == nil && n != size {
			err = ErrMismatch
		}
		return File{Name: name, Size: n, SHA256: hex.EncodeToString(h.Sum(nil))}, err
	}
	for _, f := range []struct {
		name string
		size int64
		r    io.Reader
		sum  string
	}{
		{SessionName, int64(len(in.Session)), bytes.NewReader(in.Session), ""},
		{AuditName, in.AuditSize, in.Audit, in.AuditSHA256},
		{CastName, in.CastSize, in.Cast, in.CastSHA256},
	} {
		file, err := add(f.name, f.size, f.r)
		if err == nil && f.sum != "" && file.SHA256 != f.sum {
			err = ErrMismatch
		}
		if err != nil {
			return "", fmt.Errorf("bundle: writing %s: %w", f.name, err)
		}
		m.Files = append(m.Files, file)
	}
	manifest, _ := json.MarshalIndent(m, "", "  ")
	manifest = append(manifest, '\n')
	sig, err := SignSSH(in.Signer, Namespace, manifest)
	if err != nil {
		return "", err
	}
	for _, f := range []struct {
		name string
		data []byte
	}{{ManifestName, manifest}, {SigName, sig}} {
		if _, err := add(f.name, int64(len(f.data)), bytes.NewReader(f.data)); err != nil {
			return "", fmt.Errorf("bundle: writing %s: %w", f.name, err)
		}
	}
	if err := tw.Close(); err != nil {
		return "", fmt.Errorf("bundle: finishing: %w", err)
	}
	if err := gz.Close(); err != nil {
		return "", fmt.Errorf("bundle: finishing: %w", err)
	}
	sum := sha256.Sum256(manifest)
	return hex.EncodeToString(sum[:]), nil
}

// SignerOf describes a signing key as a manifest names it.
func SignerOf(pub ssh.PublicKey) Signer {
	return Signer{PublicKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))), Fingerprint: ssh.FingerprintSHA256(pub)}
}

// Verified is a bundle that verified: its manifest and the key that
// signed it, which the caller still has to trust.
type Verified struct {
	Manifest Manifest
	Key      ssh.PublicKey
}

// ErrInvalid means a bundle is damaged, changed or not a bundle.
var ErrInvalid = errors.New("bundle: the bundle isn't valid")

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrInvalid}, args...)...)
}

// The most entries, and the longest entry name, Verify reads.
const (
	maxEntries = 16
	maxName    = 256
)

// Verify reads a bundle and checks it: it holds exactly the manifest's
// files, each of its size and SHA-256, and the manifest's signature is
// valid and made by the key the manifest names. Whether that key is the
// installation's is for the caller to check against a key it trusts.
func Verify(r io.Reader) (Verified, error) {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return Verified{}, invalid("it isn't a gzipped tar file")
	}
	tr := tar.NewReader(gz)
	seen := map[string]File{}
	var manifest, sig []byte
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return Verified{}, invalid("it can't be read: %v", err)
		}
		// A bundle has five files with short names; a reader keeps no
		// more than a few, so a crafted one can't grow its memory.
		if len(seen) >= maxEntries {
			return Verified{}, invalid("it holds more than %d files", maxEntries)
		}
		if len(hdr.Name) > maxName {
			return Verified{}, invalid("an entry's name is longer than %d bytes", maxName)
		}
		if hdr.Typeflag != tar.TypeReg {
			return Verified{}, invalid("%q isn't a regular file", hdr.Name)
		}
		if _, dup := seen[hdr.Name]; dup {
			return Verified{}, invalid("it holds %q twice", hdr.Name)
		}
		h := sha256.New()
		var keep *bytes.Buffer
		if hdr.Name == ManifestName || hdr.Name == SigName {
			keep = &bytes.Buffer{}
		}
		dst := io.Writer(h)
		if keep != nil {
			dst = io.MultiWriter(h, keep)
		}
		src := io.Reader(tr)
		if keep != nil {
			src = io.LimitReader(tr, maxSmall)
		}
		n, err := io.Copy(dst, src)
		if err != nil {
			return Verified{}, invalid("%q can't be read: %v", hdr.Name, err)
		}
		seen[hdr.Name] = File{Name: hdr.Name, Size: n, SHA256: hex.EncodeToString(h.Sum(nil))}
		switch hdr.Name {
		case ManifestName:
			manifest = keep.Bytes()
		case SigName:
			sig = keep.Bytes()
		}
	}
	if manifest == nil || sig == nil {
		return Verified{}, invalid("it has no %s or %s; it may have been cut short", ManifestName, SigName)
	}
	key, err := VerifySSH(sig, Namespace, manifest)
	if err != nil {
		return Verified{}, err
	}
	var m Manifest
	if err := json.Unmarshal(manifest, &m); err != nil {
		return Verified{}, invalid("its manifest can't be read: %v", err)
	}
	if m.Format != Format {
		return Verified{}, invalid("its manifest is format %d, and this version reads format %d", m.Format, Format)
	}
	if m.Signer.PublicKey != SignerOf(key).PublicKey {
		return Verified{}, invalid("its manifest names another key than the one that signed it")
	}
	want := map[string]bool{ManifestName: true, SigName: true}
	for _, f := range m.Files {
		want[f.Name] = true
		got, ok := seen[f.Name]
		switch {
		case !ok:
			return Verified{}, invalid("%q is missing", f.Name)
		case got.Size != f.Size || got.SHA256 != f.SHA256:
			return Verified{}, invalid("%q was changed: its SHA-256 is %s, not %s", f.Name, got.SHA256, f.SHA256)
		}
	}
	var extra []string
	for name := range seen {
		if !want[name] {
			extra = append(extra, strconv.Quote(name))
		}
	}
	if len(extra) > 0 {
		slices.Sort(extra)
		return Verified{}, invalid("it holds files the manifest doesn't list: %s", strings.Join(extra, ", "))
	}
	return Verified{Manifest: m, Key: key}, nil
}
